<?php

/**
 * Admin settings page template.
 *
 * @package MarcoPetrucci\CryptoMailto
 * @var \MarcoPetrucci\CryptoMailto\Admin $cryptomail_admin
 * @var string $cryptomail_version
 */

namespace MarcoPetrucci\CryptoMailto;

if (!defined('ABSPATH')) {
  exit;
}
?>
<div class="wrap cryptomail-dashboard-wrap">
  <h1 class="screen-reader-text">Crypto Mailto Defender</h1>

  <!-- Decorative blurred background accents -->
  <div class="cryptomail-bg-shape cryptomail-shape-1"></div>
  <div class="cryptomail-bg-shape cryptomail-shape-2"></div>

  <!-- Dashboard header with logo, title, and installed version badge -->
  <div class="cryptomail-header">
    <div class="cryptomail-brand">
      <div class="cryptomail-logo-icon">
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" aria-hidden="true" focusable="false" xmlns="http://www.w3.org/2000/svg">
          <path d="M16 10H8C6.89543 10 6 10.8954 6 12V16C6 17.1046 6.89543 18 8 18H16C17.1046 18 18 17.1046 18 16V12C18 10.8954 17.1046 10 16 10Z" fill="white" />
          <path d="M12 10V7C12 5.34315 10.6569 4 9 4C7.34315 4 6 5.34315 6 7" stroke="white" stroke-width="2" stroke-linecap="round" />
        </svg>
      </div>
      <div>
        <p class="cryptomail-title" aria-hidden="true"><?php esc_html_e('Crypto Mailto Defender', 'crypto-mailto-defender'); ?></p>
        <p><?php esc_html_e('Manage and configure the AES-256 encrypted email protection for your users.', 'crypto-mailto-defender'); ?></p>
      </div>
    </div>
    <div class="cryptomail-version-badge">v<?php echo esc_html($cryptomail_version); ?></div>
  </div>

  <div class="cryptomail-grid-layout">
    <div class="cryptomail-main-col">
      <form method="post" action="options.php">
        <?php
        settings_fields('cryptomail_settings_group');

        $cryptomail_admin->render_card(
          __('Protection', 'crypto-mailto-defender'),
          __('Decide how aggressively addresses are hidden from bots and scrapers.', 'crypto-mailto-defender'),
          [
            static fn() => $cryptomail_admin->render_switch_field(
              'strict_protection',
              __('Hardware Interaction Required', 'crypto-mailto-defender'),
              __('When enabled, decryption triggers ONLY upon a verified physical interaction (measuring press duration and blocking automated browser drivers). This prevents headless bots like Puppeteer or Selenium from scraping addresses.', 'crypto-mailto-defender')
            ),
            static fn() => $cryptomail_admin->render_switch_field(
              'obfuscate_plain',
              __('Protect Unlinked Emails', 'crypto-mailto-defender'),
              __('Automatically finds and protects emails that are just written in text, without a mailto: link. Once revealed by the user, they will automatically become clickable mail links.', 'crypto-mailto-defender')
            ),
            [$cryptomail_admin, 'render_static_mode_field'],
            [$cryptomail_admin, 'render_target_emails_field'],
          ]
        );

        $cryptomail_admin->render_card(
          __('Behavior', 'crypto-mailto-defender'),
          __('Control what happens when a visitor interacts with a protected address.', 'crypto-mailto-defender'),
          [
            static fn() => $cryptomail_admin->render_switch_field(
              'show_loader',
              __('Show Spinner Loader While Decrypting', 'crypto-mailto-defender'),
              __('When enabled, replaces the masked characters (e.g. ********) with an animated loading spinner while the email is being decrypted.', 'crypto-mailto-defender')
            ),
            static fn() => $cryptomail_admin->render_switch_field(
              'reveal_all_matching',
              __('Reveal All Identical Emails Simultaneously', 'crypto-mailto-defender'),
              __('When enabled, clicking an email address will automatically decrypt and reveal all other occurrences of that exact same email address across the current page.', 'crypto-mailto-defender')
            ),
            static fn() => $cryptomail_admin->render_switch_field(
              'open_on_first_click',
              __('Open Mail Client on First Click', 'crypto-mailto-defender'),
              __('When enabled, clicking an obfuscated email will immediately reveal the address AND open the default email client (1-click action). When disabled, the first click only reveals the text, requiring a second click to send an email.', 'crypto-mailto-defender')
            ),
          ]
        );

        $cryptomail_admin->render_card(
          __('Appearance', 'crypto-mailto-defender'),
          __('Customize how protected addresses look before they are revealed.', 'crypto-mailto-defender'),
          [
            [$cryptomail_admin, 'render_hint_field'],
            [$cryptomail_admin, 'render_masking_fields'],
          ]
        );
        ?>
        <!-- Fallback submit button when JavaScript auto-save is unavailable -->
        <noscript>
          <div class="cryptomail-noscript-save">
            <button type="submit" class="cryptomail-btn-primary">
              <?php esc_html_e('Save Configuration', 'crypto-mailto-defender'); ?>
            </button>
          </div>
        </noscript>
      </form>
    </div>
  </div>

  <!-- Live auto-save status toast controlled by cryptomail-admin.js -->
  <div id="cryptomail_save_toast" class="cryptomail-toast" role="status" aria-live="polite" aria-atomic="true" hidden>
    <span class="cryptomail-toast-icon" aria-hidden="true"></span>
    <span class="cryptomail-toast-text"></span>
    <button type="button" class="cryptomail-toast-retry" hidden><?php esc_html_e('Retry', 'crypto-mailto-defender'); ?></button>
  </div>
</div>