<?php

/**
 * Uninstall Crypto Mailto Defender.
 *
 * Removes all plugin options, transients, and cached guard entries when deleted from WordPress.
 *
 * @package MarcoPetrucci\CryptoMailto
 */

namespace MarcoPetrucci\CryptoMailto;

// Abort if not invoked by WordPress during plugin deletion.
if (!defined('WP_UNINSTALL_PLUGIN')) {
  exit;
}

require_once __DIR__ . '/includes/class-config.php';

(static function (): void {
  // Removes all plugin options, transients, and cached entries for the current site.
  $cleanup_site = static function (): void {
    foreach (array_keys(Config::DEFAULTS) as $key) {
      delete_option('cryptomail_' . $key);
    }
    delete_option(Config::SECRET_OPTION);
    delete_option('cryptomail_activation_redirect');
    delete_transient(Config::GUARD_TRANSIENT);
    delete_transient('cm_guard_bucket'); // Legacy transient key from earlier versions.

    // Flush the plugin's dedicated object-cache group if supported by the cache backend.
    if (
      function_exists('wp_cache_supports') &&
      wp_cache_supports('flush_group') &&
      function_exists('wp_cache_flush_group')
    ) {
      wp_cache_flush_group('cryptomail');
    }

    // Delete any per-user editor-context transients stored in the options table.
    global $wpdb;
    $like_transient = $wpdb->esc_like('_transient_' . Config::EDITOR_TRANSIENT_PREFIX) . '%';
    $like_timeout   = $wpdb->esc_like('_transient_timeout_' . Config::EDITOR_TRANSIENT_PREFIX) . '%';

    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
    $wpdb->query(
      $wpdb->prepare(
        "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
        $like_transient,
        $like_timeout
      )
    );
  };

  // Clean up across every subsite in a multisite network, or just the single site.
  if (is_multisite()) {
    $site_ids = get_sites([
      'fields' => 'ids',
      'number' => 0,
    ]);
    foreach ($site_ids as $site_id) {
      switch_to_blog((int) $site_id);
      $cleanup_site();
      restore_current_blog();
    }
  } else {
    $cleanup_site();
  }
})();
