<?php

/**
 * Plugin Name: Crypto Mailto Defender
 * Description: Enterprise spam protection. Encrypts mailto: links server-side with AES-256 and securely decrypts them via AJAX (or client-side in Static Site Mode) upon human interaction.
 * Version: 1.4.0
 * Author: Marco Petrucci
 * Author URI: https://linktr.ee/marco00petrucci
 * Text Domain: crypto-mailto-defender
 * Requires at least: 6.3
 * Requires PHP: 7.4
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 */

namespace MarcoPetrucci\CryptoMailto;

if (!defined('ABSPATH')) {
  exit; // Exit if accessed directly
}

require_once __DIR__ . '/includes/class-config.php';

/**
 * Main plugin bootstrapper.
 *
 * Lazily instantiates subsystems based on the current request context (AJAX, wp-admin, CLI/cron, or public frontend) to minimize overhead.
 */
final class Plugin
{
  private static ?self $instance = null;
  private Config $config;
  private ?Crypto $crypto = null;
  private ?Admin $admin = null;
  private ?Ajax $ajax = null;
  private ?Rewriter $rewriter = null;

  /** Returns the single Plugin instance, creating it on first call. */
  public static function instance(): self
  {
    if (self::$instance === null) {
      self::$instance = new self();
    }
    return self::$instance;
  }

  /** Wires WordPress hooks according to the current execution context. */
  private function __construct()
  {
    $this->config = new Config(__FILE__);
    $this->config->register_cache_purge_hooks();

    // Register AJAX endpoints for both logged-in and anonymous visitors.
    if (wp_doing_ajax()) {
      add_action('wp_ajax_cryptomail_reveal', [$this, 'handle_ajax_reveal']);
      add_action('wp_ajax_nopriv_cryptomail_reveal', [$this, 'handle_ajax_reveal']);
      add_action('wp_ajax_cryptomail_save_settings', [$this, 'handle_ajax_save_settings']);
    }

    // Load only the admin UI on standard wp-admin page requests.
    if (is_admin() && !wp_doing_ajax()) {
      $this->admin()->register();
      return;
    }

    // Skip output buffering during background cron jobs and WP-CLI commands.
    if ((defined('DOING_CRON') && constant('DOING_CRON')) || (defined('WP_CLI') && constant('WP_CLI'))) {
      return;
    }

    // Avoid buffering the plugin's own AJAX responses.
    if (wp_doing_ajax()) {
      $action = $this->config->request_var('action', true);
      if ($action === 'cryptomail_reveal' || $action === 'cryptomail_save_settings') {
        return;
      }
    }

    // Enable frontend HTML/JSON email obfuscation.
    $this->rewriter()->register();
  }

  /** Prevents cloning of the instance. */
  private function __clone() {}

  /** Prevents unserializing the instance. */
  public function __wakeup(): void
  {
    throw new \RuntimeException('Cannot unserialize singleton.');
  }

  /** Returns the shared plugin configuration service. */
  public function config(): Config
  {
    return $this->config;
  }

  /** Lazily loads and returns the cryptography & anti-bot service. */
  public function crypto(): Crypto
  {
    if ($this->crypto === null) {
      require_once __DIR__ . '/includes/class-crypto.php';
      $this->crypto = new Crypto($this->config);
    }
    return $this->crypto;
  }

  /** Lazily loads and returns the admin settings controller. */
  public function admin(): Admin
  {
    if ($this->admin === null) {
      require_once __DIR__ . '/includes/class-admin.php';
      $this->admin = new Admin($this->config);
    }
    return $this->admin;
  }

  /** Lazily loads and returns the public AJAX decryption handler. */
  public function ajax(): Ajax
  {
    if ($this->ajax === null) {
      require_once __DIR__ . '/includes/class-ajax.php';
      $this->ajax = new Ajax($this->config, $this->crypto());
    }
    return $this->ajax;
  }

  /** Lazily loads and returns the frontend output rewriter. */
  public function rewriter(): Rewriter
  {
    if ($this->rewriter === null) {
      require_once __DIR__ . '/includes/class-rewriter.php';
      $this->rewriter = new Rewriter($this->config, $this->crypto());
    }
    return $this->rewriter;
  }

  /** WordPress AJAX callback for decrypting a protected email payload. */
  public function handle_ajax_reveal(): void
  {
    $this->ajax()->reveal_email();
  }

  /** WordPress AJAX callback for auto-saving admin settings. */
  public function handle_ajax_save_settings(): void
  {
    $this->admin()->ajax_save_settings();
  }
}

// Initialize default options and encryption secret on plugin activation.
register_activation_hook(__FILE__, [Config::class, 'activate']);

// Boot the plugin once all WordPress plugins are loaded.
add_action('plugins_loaded', static function (): void {
  Plugin::instance();
});
