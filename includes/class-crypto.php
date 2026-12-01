<?php

/**
 * Cryptographic operations, human-proof verification, anti-replay, and rate limiting.
 *
 * @package MarcoPetrucci\CryptoMailto
 */

namespace MarcoPetrucci\CryptoMailto;

if (!defined('ABSPATH')) {
  exit;
}

/** Handles AES-256-GCM encryption/decryption, client PoW/interaction proof validation, anti-replay tracking, and per-IP rate limiting. */
final class Crypto
{
  private Config $config;

  /** @var array<string, string> In-memory cache to avoid duplicate encryption within the same request */
  private array $encoded_cache = [];

  /** Stores the shared Config dependency. */
  public function __construct(Config $config)
  {
    $this->config = $config;
  }

  /** Derives a 32-char site-bound HMAC token sent to the frontend for AJAX verification. */
  public function get_client_token(): string
  {
    return substr(hash_hmac('sha256', $this->config->aad(), $this->config->raw_key()), 0, 32);
  }

  /** Derives the base key material exposed to the browser in Static Site Mode. */
  public function get_static_seed(): string
  {
    return base64_encode(hash_hmac('sha256', Config::STATIC_CIPHER_AAD, $this->config->raw_key(), true));
  }

  /** Returns the PBKDF2 iteration count for Static Site Mode (clamped to safe bounds). */
  public function get_static_iterations(): int
  {
    $default = $this->config->is_strict() ? 50000 : 10000;
    return max(1000, min(200000, (int) apply_filters('cryptomail_static_iterations', $default)));
  }

  /** Returns the Proof-of-Work leading zero-bit difficulty based on strict mode. */
  public function get_pow_diff(): int
  {
    return $this->config->is_strict() ? 15 : 10;
  }

  /** Encrypts the payload using Authenticated Encryption (AES-256-GCM), using PBKDF2-SHA256 in Static Site Mode */
  public function encode(string $string): string
  {
    if (!function_exists('openssl_encrypt')) {
      return '';
    }

    $cache_key = strtolower($string);
    if (isset($this->encoded_cache[$cache_key])) {
      return $this->encoded_cache[$cache_key];
    }

    $iv  = random_bytes(12);
    $tag = '';

    // Static Site Mode: derive a per-email AES key with PBKDF2 so the browser can decrypt offline.
    if ($this->config->is_static_mode()) {
      $salt        = random_bytes(16);
      $derived_key = hash_pbkdf2('sha256', $this->get_static_seed(), $salt, $this->get_static_iterations(), 32, true);
      $ciphertext  = openssl_encrypt(
        $string,
        'aes-256-gcm',
        $derived_key,
        OPENSSL_RAW_DATA,
        $iv,
        $tag,
        Config::STATIC_CIPHER_AAD,
        16
      );

      if ($ciphertext === false) {
        return '';
      }

      // Web Crypto AES-GCM expects ciphertext || tag
      return $this->encoded_cache[$cache_key] = base64_encode($salt . $iv . $ciphertext . $tag);
    }

    // Dynamic Server Mode: encrypt with the site's server-only 256-bit key.
    $ciphertext = openssl_encrypt(
      $string,
      'aes-256-gcm',
      $this->config->raw_key(),
      OPENSSL_RAW_DATA,
      $iv,
      $tag,
      $this->config->aad(),
      16
    );

    if ($ciphertext === false) {
      return '';
    }

    return $this->encoded_cache[$cache_key] = base64_encode($iv . $tag . $ciphertext);
  }

  /**
   * Decrypts a decoded binary server-side payload (12-byte IV + 16-byte Auth Tag + Ciphertext).
   *
   * @return string|false
   */
  public function decrypt_server_payload(string $data)
  {
    $iv         = substr($data, 0, 12);
    $tag        = substr($data, 12, 16);
    $ciphertext = substr($data, 28);

    return openssl_decrypt(
      $ciphertext,
      'aes-256-gcm',
      $this->config->raw_key(),
      OPENSSL_RAW_DATA,
      $iv,
      $tag,
      $this->config->aad()
    );
  }

  /** Verifies the client token, human interaction telemetry (press hold, DOM age, interaction bitmask, hardware score), and SHA-256 Proof-of-Work nonce. */
  private function validate_human_proof(string $payload, string $proof, string $token): bool
  {
    if ($proof === '' || $token === '' || !hash_equals($this->get_client_token(), $token)) {
      return false;
    }

    $decoded = base64_decode($proof, true);
    $parts   = ($decoded !== false && base64_encode($decoded) === $proof) ? explode('|', $decoded) : [];
    if (count($parts) !== 6) {
      return false;
    }

    foreach ($parts as $part) {
      if (!ctype_digit($part)) {
        return false;
      }
    }

    [$ts, $hold_ms, $dom_age, $i_mask, $hw_score, $pow_nonce] = $parts;
    // Allow a small clock-skew window (-60s to +120s) to reject stale/precomputed proofs.
    $skew = time() - (int) $ts;
    if ($skew < -60 || $skew > 120) {
      return false;
    }

    $is_strict = $this->config->is_strict();
    $is_key    = (((int) $i_mask & 8) !== 0); // Bit 3 indicates keyboard/assistive activation.
    $min_hold  = $is_key ? 0 : 1;
    $min_age   = $is_strict ? 300 : 0;
    $min_hw    = $is_strict ? 3 : 2;
    $min_mask  = $is_strict ? 7 : 3;

    if (
      (int) $hold_ms < $min_hold || (int) $hold_ms > 25000 ||
      (int) $dom_age < $min_age || (int) $dom_age > 3600000 ||
      (int) $hw_score < $min_hw || (int) $hw_score > 4 ||
      (int) $i_mask > 15 || ((int) $i_mask & $min_mask) !== $min_mask
    ) {
      return false;
    }

    // Verify SHA-256 Proof-of-Work has at least $pow_diff leading zero bits.
    $base     = substr($payload, -16) . ":{$ts}:{$hold_ms}:{$dom_age}:{$i_mask}:{$hw_score}:" . substr($token, 0, 12) . ':';
    $pow_diff = $this->get_pow_diff();
    $digest   = hash('sha256', $base . $pow_nonce, true);
    return (unpack('N', substr($digest, 0, 4))[1] >> (32 - $pow_diff)) === 0;
  }

  /**
   * Enforces per-IP rate limiting and single-use anti-replay protection.
   * Uses the external object cache when available, falling back to a bounded transient bucket.
   *
   * @return int HTTP status code: 200 (allowed), 403 (bot/replay), or 429 (rate limited).
   */
  public function verify_and_guard(string $payload, string $proof, string $token, string $ip): int
  {
    $limit = (int) apply_filters('cryptomail_rate_limit', 25);
    if ($limit <= 0) {
      return 429;
    }

    // Hash IP and proof+payload so raw IPs/payloads are never stored in cache keys.
    $ip_hash    = 'rl_' . substr(hash('sha256', $ip . $this->config->raw_key()), 0, 16);
    $replay_key = 'rp_' . substr(hash('sha256', $proof . '|' . $payload), 0, 16);

    // Fast path: atomic operations via external object cache (Redis / Memcached).
    if (wp_using_ext_object_cache()) {
      if ((int) wp_cache_get($ip_hash, 'cryptomail') >= $limit) {
        return 429;
      }

      $is_valid  = $this->validate_human_proof($payload, $proof, $token);
      $is_unique = $is_valid && wp_cache_add($replay_key, 1, 'cryptomail', 300);
      $cost      = $is_unique ? 1 : 3; // Penalize invalid/replayed requests 3x toward the rate limit.

      if (!wp_cache_add($ip_hash, $cost, 'cryptomail', MINUTE_IN_SECONDS)) {
        if ((int) wp_cache_incr($ip_hash, $cost, 'cryptomail') > $limit) {
          return 429;
        }
      }

      return $is_unique ? 200 : 403;
    }

    // Fallback path: store replay & rate-limit buckets in a single WordPress transient.
    $now    = time();
    $bucket = get_transient(Config::GUARD_TRANSIENT);
    $bucket = is_array($bucket) ? $bucket : ['rp' => [], 'rl' => []];
    $rp     = isset($bucket['rp']) && is_array($bucket['rp'])
      ? array_filter($bucket['rp'], static fn($exp): bool => (int) $exp > $now)
      : [];
    $rl     = isset($bucket['rl']) && is_array($bucket['rl'])
      ? array_filter($bucket['rl'], static fn($row): bool => is_array($row) && (int) ($row['e'] ?? 0) > $now)
      : [];

    $entry = $rl[$ip_hash] ?? ['c' => 0, 'e' => $now + MINUTE_IN_SECONDS];
    if ((int) $entry['c'] >= $limit) {
      return 429;
    }

    $is_valid  = $this->validate_human_proof($payload, $proof, $token);
    $is_unique = $is_valid && !isset($rp[$replay_key]);

    $entry['c']   = (int) $entry['c'] + ($is_unique ? 1 : 3);
    $rl[$ip_hash] = $entry;
    if ($is_unique) {
      $rp[$replay_key] = $now + 300;
    }

    // Cap bucket sizes at 500 entries each, evicting the oldest-expiring records.
    if (count($rp) > 500) {
      asort($rp);
      $rp = array_slice($rp, -500, null, true);
    }
    if (count($rl) > 500) {
      uasort($rl, static fn(array $a, array $b): int => ((int) $a['e']) <=> ((int) $b['e']));
      $rl = array_slice($rl, -500, null, true);
    }

    set_transient(Config::GUARD_TRANSIENT, ['rp' => $rp, 'rl' => $rl], 300);

    return $is_unique ? 200 : 403;
  }
}
