<?php

/**
 * Public AJAX endpoint for server-side email decryption.
 *
 * @package MarcoPetrucci\CryptoMailto
 */

namespace MarcoPetrucci\CryptoMailto;

if (!defined('ABSPATH')) {
  exit;
}

/** Handles the `cryptomail_reveal` AJAX action for both logged-in and guest visitors. */
final class Ajax
{
  private Config $config;
  private Crypto $crypto;

  /** Stores Config and Crypto dependencies. */
  public function __construct(Config $config, Crypto $crypto)
  {
    $this->config = $config;
    $this->crypto = $crypto;
  }

  /** AJAX endpoint for secure decryption with Rate Limiting & Anti-Bot checks */
  public function reveal_email(): void
  {
    $this->config->init();

    // 1. Verify POST method, Origin / Referer / XHR / Sec-Fetch / Content-Type headers and block automated User-Agents
    $method = $this->config->server_var('REQUEST_METHOD');
    $ct     = $this->config->server_var('CONTENT_TYPE');
    $lang   = $this->config->server_var('HTTP_ACCEPT_LANGUAGE');
    $sfs    = $this->config->server_var('HTTP_SEC_FETCH_SITE');
    $sfm    = $this->config->server_var('HTTP_SEC_FETCH_MODE');
    $sfd    = $this->config->server_var('HTTP_SEC_FETCH_DEST');
    $xhr    = $this->config->server_var('HTTP_X_REQUESTED_WITH');
    $ua     = $this->config->server_var('HTTP_USER_AGENT');

    $raw_origin   = $this->config->server_var('HTTP_ORIGIN');
    $raw_referer  = $this->config->server_var('HTTP_REFERER');
    $sec_ch_ua    = $this->config->server_var('HTTP_SEC_CH_UA');
    $site_host    = wp_parse_url(home_url(), PHP_URL_HOST);
    $origin_host  = wp_parse_url(esc_url_raw($raw_origin), PHP_URL_HOST) ?: '';
    $referer_host = wp_parse_url(esc_url_raw($raw_referer), PHP_URL_HOST) ?: '';

    $origin_matches  = $origin_host !== '' && $site_host && strtolower($origin_host) === strtolower($site_host);
    $referer_matches = $referer_host !== '' && $site_host && strtolower($referer_host) === strtolower($site_host);
    // Modern browsers over HTTPS always send Sec-Fetch-* headers on fetch()/XHR requests.
    $expects_sfs     = is_ssl() && (bool) preg_match('/(?:(?:Chrome|Chromium|Edg)\/(?:[89]\d|[1-9]\d{2,})|Firefox\/(?:9\d|[1-9]\d{2,})|Version\/(?:1[7-9]|[2-9]\d)\.\d+[^\n]*Safari\/)/i', $ua);
    $is_strict       = $this->config->is_strict();

    // Reject non-browser clients, headless drivers, scrapers, and cross-site requests.
    if (
      $method !== 'POST' ||
      stripos($ct, 'application/x-www-form-urlencoded') !== 0 ||
      ($is_strict && $lang === '') ||
      ($is_strict && $expects_sfs && ($sfs === '' || $sfm === '' || $sfd === '')) ||
      (($is_strict || $sfs === '') && !$origin_matches && !$referer_matches) ||
      ($sfs !== '' && !in_array($sfs, ['same-origin', 'same-site'], true)) ||
      ($sfm !== '' && !in_array($sfm, ['cors', 'same-origin'], true)) ||
      ($sfd !== '' && $sfd !== 'empty') ||
      strtolower($xhr) !== 'xmlhttprequest' ||
      ($sec_ch_ua !== '' && stripos($sec_ch_ua, 'headless') !== false) ||
      $ua === '' ||
      preg_match('/(?:HeadlessChrome|Headless|PhantomJS|SlimerJS|Puppeteer|Playwright|Selenium|WebDriver|Cypress|Splash|curl|wget|python|urllib|scrapy|go-http-client|colly|axios|node-fetch|undici|deno\/|bun\/|got\s|superagent|guzzlehttp|httpx|aiohttp|okhttp|libwww|mechanize|faraday|httpie|k6\/|locust|powershell|java\/|ruby|perl|postman|insomnia|zgrab|masscan|httrack|lighthouse|screaming\s?frog|firecrawl|crawl4ai|apify|googlebot|bingbot|duckduckbot|duckassistbot|applebot|gptbot|oai-searchbot|chatgpt-user|claudebot|anthropic-ai|mistralai-user|deepseekbot|bytespider|ccbot|perplexitybot|amazonbot|google-extended|meta-externalagent|meta-externalfetcher|facebookexternalhit|cohere-ai|diffbot|ahrefsbot|semrushbot|mj12bot|dotbot|petalbot|blexbot|dataforseobot|seznambot|yeti\/|yandexbot|baiduspider)/i', $ua)
    ) {
      wp_send_json_error(['message' => __('Unauthorized request.', 'crypto-mailto-defender')], 403);
    }

    if (($raw_origin !== '' && !$origin_matches) || ($raw_referer !== '' && !$referer_matches)) {
      wp_send_json_error(['message' => __('Origin mismatch.', 'crypto-mailto-defender')], 403);
    }

    // 2. Extract and validate parameters before touching rate-limit / anti-replay storage
    $payload = $this->config->post_var('payload');
    $proof   = $this->config->post_var('proof');
    $token   = $this->config->post_var('token');
    if (
      $payload === '' ||
      strlen($payload) > 8192 ||
      $proof === '' ||
      strlen($proof) > 128 ||
      strlen($token) !== 32 ||
      !preg_match('/^[A-Za-z0-9+\/=]+$/', $payload) ||
      !preg_match('/^[A-Za-z0-9+\/=]+$/', $proof)
    ) {
      wp_send_json_error(['message' => __('Invalid request parameters.', 'crypto-mailto-defender')], 400);
    }

    // Ensure the payload decodes to at least 12-byte IV + 16-byte GCM tag + 1 byte of ciphertext.
    $data = base64_decode($payload, true);
    if ($data === false || strlen($data) <= 28 || base64_encode($data) !== $payload) {
      wp_send_json_error(['message' => __('Invalid payload format.', 'crypto-mailto-defender')], 400);
    }

    // 3. Human proof, anti-replay and rate limiting checks in a single pass
    $ip     = $this->config->server_var('REMOTE_ADDR') ?: 'unknown';
    $ip     = (string) apply_filters('cryptomail_client_ip', $ip);
    $status = $this->crypto->verify_and_guard($payload, $proof, $token, $ip);

    if ($status === 429) {
      wp_send_json_error(['message' => __('Too many requests. Please slow down.', 'crypto-mailto-defender')], 429);
    }
    if ($status !== 200) {
      wp_send_json_error(['message' => __('Bot protection triggered.', 'crypto-mailto-defender')], 403);
    }

    // 4. AES-256-GCM Decryption
    if (!function_exists('openssl_decrypt')) {
      wp_send_json_error(['message' => __('Decryption unavailable.', 'crypto-mailto-defender')], 500);
    }

    $decrypted = $this->crypto->decrypt_server_payload($data);

    if ($decrypted !== false) {
      wp_send_json_success(['email' => $decrypted]);
    } else {
      wp_send_json_error(['message' => __('Decryption failed. Integrity check error.', 'crypto-mailto-defender')], 400);
    }
  }
}
