<?php

/**
 * Admin settings dashboard, AJAX auto-save, notices, and activation redirect.
 *
 * @package MarcoPetrucci\CryptoMailto
 */

namespace MarcoPetrucci\CryptoMailto;

if (!defined('ABSPATH')) {
  exit;
}

/** Manages the WordPress Settings -> Crypto Mailto Defender page, AJAX auto-save endpoint, environment notices, and post-activation redirect. */
final class Admin
{
  private Config $config;

  /** Stores the shared Config dependency. */
  public function __construct(Config $config)
  {
    $this->config = $config;
  }

  /** Registers admin hooks, settings registration, notices, and plugin action links. */
  public function register(): void
  {
    add_action('admin_enqueue_scripts', [$this, 'enqueue_admin_assets']);
    add_action('admin_menu', [$this, 'add_admin_menu']);
    add_action('admin_init', [$this, 'register_settings']);
    add_action('admin_init', [$this, 'redirect_after_activation']);
    add_action('admin_notices', [$this, 'admin_notices']);
    add_filter('plugin_action_links_' . $this->config->plugin_basename(), [$this, 'add_settings_link']);
  }

  /** Enqueues admin CSS/JS and localized strings only on this plugin's settings page. */
  public function enqueue_admin_assets(string $hook): void
  {
    if ($hook !== 'settings_page_' . Config::SETTINGS_SLUG) {
      return;
    }

    wp_enqueue_style(
      'cryptomail-admin-style',
      $this->config->plugin_url('assets/css/cryptomail-admin.css'),
      [],
      Config::VERSION
    );

    wp_enqueue_script(
      'cryptomail-admin-script',
      $this->config->plugin_url('assets/js/cryptomail-admin.js'),
      [],
      Config::VERSION,
      true
    );

    [$default_hint, $default_hint_action] = $this->config->get_default_hints();

    wp_localize_script('cryptomail-admin-script', 'cryptomailAdminL10n', [
      'defaultHint'       => $default_hint,
      'defaultHintAction' => $default_hint_action,
      'modeAll'           => __('All site emails (auto-scan)', 'crypto-mailto-defender'),
      'modeTargetedOne'   => __('Targeted only (1 rule)', 'crypto-mailto-defender'),
      /* translators: %d: number of configured email/domain rules */
      'modeTargetedMany'  => __('Targeted only (%d rules)', 'crypto-mailto-defender'),
      'domainTag'         => __('domain', 'crypto-mailto-defender'),
      /* translators: %s: email address or domain rule to remove */
      'removeLabel'       => __('Remove %s', 'crypto-mailto-defender'),
      'invalidEntry'      => __('Enter a valid email (info@example.com) or domain (example.com).', 'crypto-mailto-defender'),
      'duplicateEntry'    => __('Already in the list.', 'crypto-mailto-defender'),
      'domainPattern'     => Config::DOMAIN_PATTERN,
      'ajaxUrl'           => admin_url('admin-ajax.php'),
      'nonce'             => wp_create_nonce('cryptomail_save_settings'),
      'savingText'        => __('Saving…', 'crypto-mailto-defender'),
      'savedText'         => __('Changes saved', 'crypto-mailto-defender'),
      'saveErrorText'     => __('Could not save changes.', 'crypto-mailto-defender'),
      'retryText'         => __('Retry', 'crypto-mailto-defender'),
    ]);
  }

  /** Adds the plugin settings entry under WordPress Settings -> Crypto Mailto Defender. */
  public function add_admin_menu(): void
  {
    add_options_page(
      __('Crypto Mailto Defender', 'crypto-mailto-defender'),
      __('Crypto Mailto Defender', 'crypto-mailto-defender'),
      'manage_options',
      Config::SETTINGS_SLUG,
      [$this, 'render_admin_page']
    );
  }

  /** AJAX handler that validates, sanitizes, and persists batched setting updates. */
  public function ajax_save_settings(): void
  {
    check_ajax_referer('cryptomail_save_settings', 'nonce');

    if (!current_user_can('manage_options')) {
      wp_send_json_error(['message' => __('Permission denied.', 'crypto-mailto-defender')], 403);
    }

    // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Nonce verified above; values sanitized via Config::sanitize_setting().
    $raw_settings = isset($_POST['settings']) && is_array($_POST['settings']) ? wp_unslash($_POST['settings']) : [];
    if (empty($raw_settings)) {
      wp_send_json_error(['message' => __('No settings provided.', 'crypto-mailto-defender')], 400);
    }

    $saved = [];
    foreach ($raw_settings as $key => $value) {
      if (!is_string($key) || !array_key_exists($key, Config::DEFAULTS) || is_array($value)) {
        continue;
      }
      $sanitized = $this->config->sanitize_setting($key, $value);
      update_option('cryptomail_' . $key, $sanitized);
      $saved[$key] = $sanitized;
    }

    if (empty($saved)) {
      wp_send_json_error(['message' => __('No valid settings provided.', 'crypto-mailto-defender')], 400);
    }

    wp_send_json_success(['saved' => $saved]);
  }

  /** Registers all plugin options with the WordPress Settings API (used for noscript fallback). */
  public function register_settings(): void
  {
    foreach (Config::DEFAULTS as $key => $default) {
      register_setting('cryptomail_settings_group', 'cryptomail_' . $key, [
        'type'              => is_int($default) ? 'integer' : 'string',
        'default'           => $default,
        'sanitize_callback' => fn($value) => $this->config->sanitize_setting($key, $value),
      ]);
    }
  }

  /** Displays admin warnings if OpenSSL is missing or the site is served over plain HTTP. */
  public function admin_notices(): void
  {
    if (!current_user_can('manage_options') && !is_super_admin()) {
      return;
    }

    if (!function_exists('openssl_encrypt')) {
      echo '<div class="notice notice-error"><p><strong>Crypto Mailto Defender:</strong> '
        . esc_html__('PHP OpenSSL extension is not installed or enabled. Email protection is currently inactive.', 'crypto-mailto-defender')
        . '</p></div>';
    }

    $home_scheme = (string) wp_parse_url(home_url(), PHP_URL_SCHEME);
    $host        = (string) wp_parse_url(home_url(), PHP_URL_HOST);
    if ($home_scheme !== 'https' && !in_array($host, ['localhost', '127.0.0.1', '::1'], true)) {
      echo '<div class="notice notice-warning"><p><strong>Crypto Mailto Defender:</strong> '
        . esc_html__('HTTPS is required for browser Web Crypto API verification. Visitors on plain HTTP connections will not be able to reveal protected emails.', 'crypto-mailto-defender')
        . '</p></div>';
    }
  }

  /** Redirect the user to the settings page after plugin activation */
  public function redirect_after_activation(): void
  {
    if (wp_doing_ajax() || !current_user_can('manage_options')) {
      return;
    }

    if (get_option('cryptomail_activation_redirect', false)) {
      delete_option('cryptomail_activation_redirect');

      // phpcs:ignore WordPress.Security.NonceVerification.Recommended
      if (!isset($_GET['activate-multi'])) {
        wp_safe_redirect($this->config->settings_url());
        exit;
      }
    }
  }

  /** Prepends a "Settings" shortcut link on the Plugins list screen. */
  public function add_settings_link(array $links): array
  {
    $settings_link = '<a href="' . esc_url($this->config->settings_url()) . '">' . esc_html__('Settings', 'crypto-mailto-defender') . '</a>';
    array_unshift($links, $settings_link);
    return $links;
  }

  /** Loads configuration and renders the settings dashboard template. */
  public function render_admin_page(): void
  {
    if (!current_user_can('manage_options')) {
      return;
    }

    $this->config->init();

    $cryptomail_admin   = $this;
    $cryptomail_version = Config::VERSION;

    require $this->config->plugin_path('templates/admin-page.php');
  }

  /** Renders a titled card containing one or more settings fields */
  public function render_card(string $title, string $subtitle, array $renderers): void
  {
?>
    <section class="cryptomail-card">
      <header class="cryptomail-card-header">
        <h2 class="cryptomail-card-title"><?php echo esc_html($title); ?></h2>
        <p class="cryptomail-card-sub"><?php echo esc_html($subtitle); ?></p>
      </header>
      <div class="cryptomail-card-body">
        <?php foreach ($renderers as $renderer) : ?>
          <div class="cryptomail-field">
            <?php call_user_func($renderer); ?>
          </div>
        <?php endforeach; ?>
      </div>
    </section>
  <?php
  }

  /** Shared markup renderer for the toggle-switch settings fields */
  public function render_switch_field(string $key, string $label, string $description): void
  {
    $option_name = 'cryptomail_' . $key;
    $value       = (int) $this->config->get_value($key);
    $desc_id     = $option_name . '_desc';
  ?>
    <div class="cryptomail-switch-row">
      <div class="cryptomail-switch-text">
        <label for="<?php echo esc_attr($option_name); ?>"><strong><?php echo esc_html($label); ?></strong></label>
        <p id="<?php echo esc_attr($desc_id); ?>" class="description">
          <?php echo esc_html($description); ?>
        </p>
      </div>
      <span class="cryptomail-switch">
        <input type="hidden" name="<?php echo esc_attr($option_name); ?>" value="0">
        <input type="checkbox" role="switch" id="<?php echo esc_attr($option_name); ?>" name="<?php echo esc_attr($option_name); ?>" value="1" aria-describedby="<?php echo esc_attr($desc_id); ?>" <?php checked(1, $value, true); ?>>
        <span class="cryptomail-slider" aria-hidden="true"></span>
      </span>
    </div>
  <?php
  }

  /** Renders the Static Site Mode toggle and its inline security notice. */
  public function render_static_mode_field(): void
  {
    $this->render_switch_field(
      'static_mode',
      __('Static Site Mode (Client-Side Decryption)', 'crypto-mailto-defender'),
      __('Decrypts emails locally in the browser using Web Crypto API (AES-256-GCM + PBKDF2-SHA256) with zero admin-ajax.php requests. Enable this only when exporting WordPress to a static website (Simply Static, Staatic, WP2Static, Strattic, etc.).', 'crypto-mailto-defender')
    );
  ?>
    <div id="cryptomail_static_notice" class="cryptomail-inline-notice" role="note" <?php echo $this->config->is_static_mode() ? '' : 'hidden'; ?>>
      <strong><?php esc_html_e('Static Site Mode active:', 'crypto-mailto-defender'); ?></strong>
      <?php esc_html_e('No server AJAX calls will be made. Because a static site has no PHP backend, key derivation material is bundled in the page script—keep this disabled on dynamic WordPress sites for maximum server-side security. Re-export your static site after toggling this option.', 'crypto-mailto-defender'); ?>
    </div>
  <?php
  }

  /** Renders the masking character and mask length inputs. */
  public function render_masking_fields(): void
  {
  ?>
    <div class="cryptomail-masking-fields">
      <div>
        <label for="cryptomail_mask_character"><strong><?php esc_html_e('Masking Character', 'crypto-mailto-defender'); ?></strong></label><br>
        <input type="text" id="cryptomail_mask_character" name="cryptomail_mask_character" value="<?php echo esc_attr($this->config->mask_character()); ?>" maxlength="1" class="cryptomail-input-small" aria-describedby="cryptomail_mask_character_desc">
        <p id="cryptomail_mask_character_desc" class="description"><?php esc_html_e('Character used to hide the email (e.g. *, •, -).', 'crypto-mailto-defender'); ?></p>
      </div>
      <div>
        <label for="cryptomail_mask_length"><strong><?php esc_html_e('Mask Length', 'crypto-mailto-defender'); ?></strong></label><br>
        <input type="number" id="cryptomail_mask_length" name="cryptomail_mask_length" value="<?php echo esc_attr((string) $this->config->mask_length()); ?>" min="0" max="50" class="cryptomail-input-small" aria-describedby="cryptomail_mask_length_desc">
        <p id="cryptomail_mask_length_desc" class="description"><?php esc_html_e('Fixed number of characters. Set to 0 to match the exact length of the real email prefix.', 'crypto-mailto-defender'); ?></p>
      </div>
    </div>
  <?php
  }

  /** Renders the interactive chip/tag widget for optional targeted email or domain rules. */
  public function render_target_emails_field(): void
  {
    $rules      = $this->config->target_email_list();
    $count      = count($rules);
    $is_target  = $count > 0;
    $mode_label = $is_target
      ? sprintf(
        /* translators: %d: number of configured email/domain rules */
        _n('Targeted only (%d rule)', 'Targeted only (%d rules)', $count, 'crypto-mailto-defender'),
        $count
      )
      : __('All site emails (auto-scan)', 'crypto-mailto-defender');

    $site_host = strtolower((string) preg_replace('/^www\./i', '', (string) wp_parse_url(home_url(), PHP_URL_HOST)));
    $site_rule = preg_match(Config::DOMAIN_REGEX, $site_host) ? '@' . $site_host : '';
  ?>
    <div id="cryptomail_target_emails_widget" class="cryptomail-target-widget">
      <div class="cryptomail-field-head">
        <label for="cryptomail_tag_input" class="cryptomail-field-label"><strong><?php esc_html_e('Protect Specific Emails or Domains (Optional)', 'crypto-mailto-defender'); ?></strong></label>
        <span id="cryptomail_target_mode_badge" class="cryptomail-mode-badge <?php echo $is_target ? 'is-targeted' : 'is-all'; ?>" aria-live="polite" aria-atomic="true">
          <span class="cryptomail-mode-dot" aria-hidden="true"></span>
          <span class="cryptomail-mode-text"><?php echo esc_html($mode_label); ?></span>
        </span>
      </div>

      <input type="hidden" id="cryptomail_target_emails_value" name="cryptomail_target_emails" value="<?php echo esc_attr(implode(',', $rules)); ?>">

      <div class="cryptomail-tag-box" id="cryptomail_tag_box">
        <?php foreach ($rules as $rule) :
          $is_domain = $rule[0] === '@';
          $display   = $is_domain ? '*' . $rule : $rule;
        ?>
          <span class="cryptomail-chip <?php echo $is_domain ? 'is-domain' : 'is-email'; ?>" data-value="<?php echo esc_attr($rule); ?>">
            <?php if ($is_domain) : ?>
              <span class="cryptomail-chip-kind"><?php esc_html_e('domain', 'crypto-mailto-defender'); ?></span>
            <?php endif; ?>
            <span class="cryptomail-chip-text"><?php echo esc_html($display); ?></span>
            <?php
            /* translators: %s: email address or domain rule to remove */
            $remove_aria = sprintf(__('Remove %s', 'crypto-mailto-defender'), $display);
            ?>
            <button type="button" class="cryptomail-chip-remove" aria-label="<?php echo esc_attr($remove_aria); ?>">&times;</button>
          </span>
        <?php endforeach; ?>

        <div class="cryptomail-tag-entry">
          <input
            type="text"
            id="cryptomail_tag_input"
            class="cryptomail-tag-input"
            placeholder="<?php esc_attr_e('Add email (info@example.com) or domain (example.com)…', 'crypto-mailto-defender'); ?>"
            aria-describedby="cryptomail_target_emails_desc"
            autocomplete="off"
            spellcheck="false">
          <button type="button" id="cryptomail_tag_add" class="cryptomail-tag-add"><?php esc_html_e('Add', 'crypto-mailto-defender'); ?></button>
        </div>
      </div>

      <p id="cryptomail_target_error" class="cryptomail-inline-error" role="alert" hidden></p>

      <div class="cryptomail-target-meta">
        <div class="cryptomail-target-examples">
          <span><code>info@example.com</code> <?php esc_html_e('single email', 'crypto-mailto-defender'); ?></span>
          <span><code>example.com</code> <?php esc_html_e('or', 'crypto-mailto-defender'); ?> <code>@example.com</code> <?php esc_html_e('all emails on that domain', 'crypto-mailto-defender'); ?></span>
        </div>
        <?php if ($site_rule !== '') : ?>
          <button
            type="button"
            class="cryptomail-quick-add"
            data-value="<?php echo esc_attr($site_rule); ?>"
            <?php echo in_array($site_rule, $rules, true) ? 'hidden' : ''; ?>>
            <?php
            /* translators: %s: site domain rule starting with @ (e.g. @example.com) */
            echo '+ ' . esc_html(sprintf(__('All *%s', 'crypto-mailto-defender'), $site_rule));
            ?>
          </button>
        <?php endif; ?>
      </div>

      <p id="cryptomail_target_emails_desc" class="description">
        <?php esc_html_e('Leave empty to automatically scan and protect all emails across the site. Adding at least one email or domain disables full-site scanning and protects only matching addresses.', 'crypto-mailto-defender'); ?>
      </p>
    </div>
  <?php
  }

  /** Renders the frontend hint text input field. */
  public function render_hint_field(): void
  {
  ?>
    <label for="cryptomail_hint_text_input" class="cryptomail-field-label"><strong><?php esc_html_e('Hint Text', 'crypto-mailto-defender'); ?></strong></label>
    <input type="text" id="cryptomail_hint_text_input" name="cryptomail_hint_text" value="<?php echo esc_attr($this->config->hint_text()); ?>" placeholder="<?php echo esc_attr($this->config->resolve_hint(Config::DEFAULTS['hint_text'])); ?>" aria-describedby="cryptomail_hint_text_desc">
    <p id="cryptomail_hint_text_desc" class="description">
      <?php esc_html_e('Text displayed next to the obfuscated email address on the frontend. Leave empty or type "NULL" to display nothing.', 'crypto-mailto-defender'); ?>
    </p>
<?php
  }
}
