<?php

/**
 * Plugin configuration, option management, sanitization, and shared helpers.
 *
 * @package MarcoPetrucci\CryptoMailto
 */

namespace MarcoPetrucci\CryptoMailto;

if (!defined('ABSPATH')) {
  exit;
}

/**
 * Central configuration store and shared utility methods.
 *
 * Lazily loads WordPress options, manages the AES-256 secret key, sanitizes settings, and purges third-party page caches on updates.
 */
final class Config
{
  public const VERSION = '1.4.0';
  public const CIPHER_AAD = 'cryptomail_v1';
  public const STATIC_CIPHER_AAD = 'cryptomail_static_v1';

  public const SETTINGS_SLUG = 'crypto-mailto-defender';
  public const SECRET_OPTION = 'cryptomail_aes_secret';
  public const GUARD_TRANSIENT = 'cryptomail_guard_bucket';
  public const EDITOR_TRANSIENT_PREFIX = 'cryptomail_ed_';
  public const DOMAIN_PATTERN = '(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}';
  public const DOMAIN_REGEX = '/^' . self::DOMAIN_PATTERN . '$/';

  /** Settings: option name = 'cryptomail_' . key. Property names must match the keys. */
  public const DEFAULTS = [
    'strict_protection'   => 1,
    'obfuscate_plain'     => 1,
    'static_mode'         => 0,
    'open_on_first_click' => 0,
    'reveal_all_matching' => 1,
    'show_loader'         => 1,
    'mask_character'      => '*',
    'mask_length'         => 8,
    'hint_text'           => '(click to reveal)',
    'target_emails'       => '',
  ];

  private string $plugin_file;
  private string $raw_key = '';
  private string $aad = '';
  private string $mask_character = '*';
  private int $mask_length = 8;
  private string $hint_text = '';
  private string $target_emails = '';
  /** @var list<string> Parsed lowercase list of specific emails/domains to protect (empty = scan whole site) */
  private array $target_email_list = [];
  private bool $strict_protection = true;
  private bool $obfuscate_plain = true;
  private bool $static_mode = false;
  private bool $open_on_first_click = false;
  private bool $reveal_all_matching = true;
  private bool $show_loader = true;
  private bool $initialized = false;
  private bool $cache_purged = false;

  /** Stores the main plugin file path for URL and filesystem resolution. */
  public function __construct(string $plugin_file)
  {
    $this->plugin_file = $plugin_file;
  }

  /** Lazily loads options, encryption key, and derived configuration once per request. */
  public function init(): void
  {
    if ($this->initialized) {
      return;
    }

    $this->raw_key = (string) base64_decode($this->get_secret(), true);
    // Bind server-side ciphertexts to the site's home URL via AAD.
    $this->aad     = self::CIPHER_AAD . '|' . untrailingslashit((string) get_option('home'));

    foreach (self::DEFAULTS as $key => $default) {
      $val        = get_option('cryptomail_' . $key, $default);
      $this->$key = is_int($default) ? ($key === 'mask_length' ? (int) $val : (bool) $val) : (string) $val;
    }

    $this->static_mode       = (bool) apply_filters('cryptomail_static_mode', $this->static_mode);
    $this->hint_text         = $this->resolve_hint($this->hint_text);
    $this->target_email_list = $this->parse_target_emails($this->target_emails);
    $this->initialized       = true;
  }

  /** Hooks page-cache purging to every plugin option update. */
  public function register_cache_purge_hooks(): void
  {
    foreach (array_keys(self::DEFAULTS) as $opt_key) {
      add_action('update_option_cryptomail_' . $opt_key, [$this, 'purge_page_caches'], 10, 0);
    }
  }

  /** Returns the public URL to a file relative to the plugin root. */
  public function plugin_url(string $relative = ''): string
  {
    return plugin_dir_url($this->plugin_file) . ltrim($relative, '/');
  }

  /** Returns the absolute filesystem path to a file relative to the plugin root. */
  public function plugin_path(string $relative = ''): string
  {
    return plugin_dir_path($this->plugin_file) . ltrim($relative, '/');
  }

  /** Returns the plugin basename (e.g. "crypto-mailto-defender/crypto-mailto-defender.php"). */
  public function plugin_basename(): string
  {
    return plugin_basename($this->plugin_file);
  }

  /** Returns the full wp-admin URL for the plugin settings page. */
  public function settings_url(): string
  {
    return admin_url('options-general.php?page=' . self::SETTINGS_SLUG);
  }

  /** Safely reads and sanitizes a string value from $_SERVER. */
  public function server_var(string $key): string
  {
    return isset($_SERVER[$key]) ? sanitize_text_field(wp_unslash($_SERVER[$key])) : '';
  }

  /** Safely reads and sanitizes a string value from $_POST. */
  public function post_var(string $key): string
  {
    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified via HMAC token + PoW in Crypto::verify_and_guard().
    return isset($_POST[$key]) && is_string($_POST[$key]) ? sanitize_text_field(wp_unslash($_POST[$key])) : '';
  }

  /** Safely reads and sanitizes a string value from $_REQUEST (optionally as a slug/key). */
  public function request_var(string $key, bool $as_key = false): string
  {
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended
    if (!isset($_REQUEST[$key]) || !is_string($_REQUEST[$key])) {
      return '';
    }
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended
    return $as_key ? sanitize_key(wp_unslash($_REQUEST[$key])) : sanitize_text_field(wp_unslash($_REQUEST[$key]));
  }

  /** Returns the 32-byte raw AES-256 secret key. */
  public function raw_key(): string
  {
    $this->init();
    return $this->raw_key;
  }

  /** Returns the Additional Authenticated Data (AAD) bound to server-side AES-GCM payloads. */
  public function aad(): string
  {
    $this->init();
    return $this->aad;
  }

  /** Whether strict hardware-interaction & anti-bot checks are enabled. */
  public function is_strict(): bool
  {
    $this->init();
    return $this->strict_protection;
  }

  /** Whether unlinked plain-text email addresses should be protected. */
  public function obfuscate_plain(): bool
  {
    $this->init();
    return $this->obfuscate_plain;
  }

  /** Whether Static Site Mode (client-side Web Crypto decryption) is active. */
  public function is_static_mode(): bool
  {
    $this->init();
    return $this->static_mode;
  }

  /** Whether clicking a protected email immediately opens the mail client on first click. */
  public function open_on_first_click(): bool
  {
    $this->init();
    return $this->open_on_first_click;
  }

  /** Whether revealing one email reveals all identical occurrences on the page. */
  public function reveal_all_matching(): bool
  {
    $this->init();
    return $this->reveal_all_matching;
  }

  /** Whether to show a spinner loader while decrypting. */
  public function show_loader(): bool
  {
    $this->init();
    return $this->show_loader;
  }

  /** Returns the single character used to mask email prefixes. */
  public function mask_character(): string
  {
    $this->init();
    return $this->mask_character;
  }

  /** Returns the fixed mask length (0 means match the original email prefix length). */
  public function mask_length(): int
  {
    $this->init();
    return $this->mask_length;
  }

  /** Returns the resolved frontend hint text shown next to masked emails. */
  public function hint_text(): string
  {
    $this->init();
    return $this->hint_text;
  }

  /**
   * Returns the normalized list of targeted email addresses and "@domain" rules.
   *
   * @return list<string>
   */
  public function target_email_list(): array
  {
    $this->init();
    return $this->target_email_list;
  }

  /**
   * Returns the initialized value for any key defined in DEFAULTS.
   *
   * @return bool|int|string
   */
  public function get_value(string $key)
  {
    $this->init();
    return array_key_exists($key, self::DEFAULTS) ? $this->$key : '';
  }

  /** Retrieves the base64-encoded 32-byte AES secret from the database, generating and persisting a new one atomically if missing or invalid. */
  private function get_secret(): string
  {
    $secret = get_option(self::SECRET_OPTION);
    $raw    = is_string($secret) ? base64_decode($secret, true) : false;

    if ($raw === false || strlen($raw) !== 32) {
      $generated = base64_encode(random_bytes(32));
      // Use add_option() first to avoid overwriting a secret created by a concurrent request.
      if (add_option(self::SECRET_OPTION, $generated, '', true)) {
        return $generated;
      }
      $existing = get_option(self::SECRET_OPTION);
      $raw      = is_string($existing) ? base64_decode($existing, true) : false;
      if ($raw !== false && strlen($raw) === 32) {
        return $existing;
      }
      update_option(self::SECRET_OPTION, $generated, true);
      return $generated;
    }

    return $secret;
  }

  /**
   * Returns the localized default hint strings for 2-click and 1-click modes.
   *
   * @return array{0:string,1:string}
   */
  public function get_default_hints(): array
  {
    return [
      __('(click to reveal)', 'crypto-mailto-defender'),
      __('(click to reveal and send)', 'crypto-mailto-defender'),
    ];
  }

  /** Adapts default hint text to match the current open_on_first_click setting. */
  public function resolve_hint(string $saved): string
  {
    [$plain, $send] = $this->get_default_hints();
    if (in_array($saved, [self::DEFAULTS['hint_text'], '(click to reveal and send)', $plain, $send], true)) {
      return $this->open_on_first_click ? $send : $plain;
    }
    return $saved;
  }

  /**
   * Parses a separated list into unique, valid, lowercase email addresses and "@domain.tld" wildcard rules.
   *
   * @return list<string>
   */
  public function parse_target_emails(string $raw): array
  {
    if (trim($raw) === '') {
      return [];
    }

    $parts = preg_split('/[\r\n,;\s]+/', $raw) ?: [];
    $rules = [];
    foreach ($parts as $part) {
      $token = strtolower(trim($part));
      if ($token === '') {
        continue;
      }
      $token = (string) preg_replace('/^mailto:/i', '', $token);
      if (is_email($token)) {
        $rules[$token] = $token;
        continue;
      }
      $domain = (string) preg_replace('/^\*?@/', '', $token);
      if ($domain !== '' && preg_match(self::DOMAIN_REGEX, $domain)) {
        $rules['@' . $domain] = '@' . $domain;
      }
    }

    return array_values($rules);
  }

  /**
   * Sanitizes a single plugin setting value according to its type in DEFAULTS.
   *
   * @param mixed $value
   * @return int|string
   */
  public function sanitize_setting(string $key, $value)
  {
    if ($key === 'mask_length') {
      return min(absint($value), 50);
    }
    if ($key === 'target_emails') {
      $rules = $this->parse_target_emails(sanitize_textarea_field((string) $value));
      return implode(',', $rules);
    }
    if (is_int(self::DEFAULTS[$key])) {
      return $value ? 1 : 0;
    }
    $value = sanitize_text_field($value);
    return $key === 'mask_character' ? mb_substr($value, 0, 1, 'UTF-8') : $value;
  }

  /** Clears common WordPress page caches once per request when settings change. */
  public function purge_page_caches(): void
  {
    if ($this->cache_purged) {
      return;
    }
    $this->cache_purged = true;

    // Do NOT call wp_cache_flush() here: it flushes Redis/Memcached object cache, not page caches.
    foreach (['rocket_clean_domain', 'w3tc_flush_all'] as $fn) {
      if (function_exists($fn)) {
        call_user_func($fn);
      }
    }
    if (function_exists('wp_cache_clean_cache')) {
      call_user_func('wp_cache_clean_cache', $GLOBALS['file_prefix'] ?? '', true);
    }
    // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Invoking third-party LiteSpeed Cache hook.
    do_action('litespeed_purge_all');
  }

  /** Set default options and flag redirect in the database upon plugin activation */
  public static function activate(): void
  {
    foreach (self::DEFAULTS as $key => $default) {
      add_option('cryptomail_' . $key, $default);
    }
    add_option(self::SECRET_OPTION, base64_encode(random_bytes(32)), '', true);
    add_option('cryptomail_activation_redirect', true);
  }
}
