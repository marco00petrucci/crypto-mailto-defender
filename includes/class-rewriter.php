<?php

/**
 * Frontend asset loader, editor/builder context detector, and HTML/JSON output rewriter.
 *
 * @package MarcoPetrucci\CryptoMailto
 */

namespace MarcoPetrucci\CryptoMailto;

if (!defined('ABSPATH')) {
  exit;
}

/** Enqueues frontend assets, detects page-builder/editor contexts to avoid corrupting editable content, and rewrites mailto: links and plain-text emails in HTML/JSON output. */
final class Rewriter
{
  private const BUILDER_PARAMS = ['elementor-preview', 'elementor_library', 'et_fb', 'et_vb', 'et_pb_preview', 'et_bfb', 'bricks', 'brickspreview', 'fl_builder', 'fl_builder_preview', 'ct_builder', 'ct_inner', 'oxygen', 'oxygen_iframe', 'vc_editable', 'vc_action', 'vcv-action', 'vcv-editable', 'brizy-edit', 'brizy-edit-iframe', 'is-editor-iframe', 'fb-edit', 'fusion_load_nonce', 'builder', 'breakdance', 'breakdance_iframe', 'cs_preview_state', 'cornerstone_preview', 'cs-render', 'tve', 'tar_editor_page', 'zionbuilder-preview', 'zionbuilder-barebone-preview', 'seedprod_builder', 'dslc', 'so_live_editor', 'siteorigin_panels_live_editor', 'td_action', 'lc_action_launch_editing', 'lc_page_editing_mode', 'pagelayer-live', 'kubio-preview', 'colibri-preview', 'mpce-edit', 'op3-editor', 'fse-preview', 'wp-find-template', 'legacy-widget-preview', 'wp_scrape_key', 'gutenberg-frame', 'customize_changeset_uuid', 'wp_customize', 'uxb_iframe'];
  private const BUILDER_ACTION_REGEX = '/^(?:edit|elementor|bricks|fl_builder|ct_|et_|vc_|vcv|brizy|architect|tve|kubio|pagelayer|fusion|breakdance|zion|divi|oxy)/i';
  private const SKIP_AJAX_ACTION_REGEX = '/(?:^|[_-])(?:heartbeat|save|edit|admin|builder|update|delete|install|query-attachments|oembed)(?:$|[_-])/i';

  private Config $config;
  private Crypto $crypto;
  private bool $buffer_started = false;
  private ?bool $skip_cache = null;

  /** Stores Config and Crypto dependencies. */
  public function __construct(Config $config, Crypto $crypto)
  {
    $this->config = $config;
    $this->crypto = $crypto;
  }

  /** Registers frontend script/style hooks and the global output buffer. */
  public function register(): void
  {
    add_action('wp_enqueue_scripts', [$this, 'enqueue_frontend_assets']);
    add_action('init', [$this, 'start_output_buffer'], 1);
  }

  /** Enqueues frontend CSS/JS and passes runtime configuration to `cryptomailConfig`. */
  public function enqueue_frontend_assets(): void
  {
    if ($this->is_builder_or_editor_context()) {
      return;
    }

    // Visiting a normal frontend page clears any lingering editor-context transient for this user.
    if ($this->can_edit_site()) {
      $ed_key = Config::EDITOR_TRANSIENT_PREFIX . get_current_user_id();
      if (get_transient($ed_key) !== false) {
        delete_transient($ed_key);
      }
    }

    $this->config->init();

    wp_enqueue_style(
      'cryptomail-frontend-css',
      $this->config->plugin_url('assets/css/cryptomail-frontend.css'),
      [],
      Config::VERSION
    );
    wp_style_add_data('cryptomail-frontend-css', 'path', $this->config->plugin_path('assets/css/cryptomail-frontend.css'));

    wp_enqueue_script(
      'cryptomail-frontend-js',
      $this->config->plugin_url('assets/js/cryptomail-frontend.js'),
      [],
      Config::VERSION,
      [
        'in_footer' => true,
        'strategy'  => 'defer',
      ]
    );

    $config = [
      'strictMode'       => $this->config->is_strict() ? '1' : '0',
      'openOnFirstClick' => $this->config->open_on_first_click() ? '1' : '0',
      'revealAll'        => $this->config->reveal_all_matching() ? '1' : '0',
      'showLoader'       => $this->config->show_loader() ? '1' : '0',
      'errorMsg'         => __('Decryption failed. Request blocked.', 'crypto-mailto-defender'),
      /* translators: %s: revealed email address */
      'revealedMsg'      => __('Email revealed: %s', 'crypto-mailto-defender'),
    ];

    // Expose either Static Mode PBKDF2 material or Dynamic Mode AJAX endpoint + PoW parameters.
    if ($this->config->is_static_mode()) {
      $config['staticMode'] = '1';
      $config['staticKey']  = $this->crypto->get_static_seed();
      $config['staticIter'] = (string) $this->crypto->get_static_iterations();
    } else {
      $config['ajaxUrl'] = admin_url('admin-ajax.php');
      $config['token']   = $this->crypto->get_client_token();
      $config['powDiff'] = (string) $this->crypto->get_pow_diff();
    }

    wp_localize_script('cryptomail-frontend-js', 'cryptomailConfig', $config);
  }

  /** Checks whether the current user has capabilities to edit site content or theme options. */
  private function can_edit_site(): bool
  {
    return function_exists('current_user_can')
      && (current_user_can('edit_posts') || current_user_can('edit_pages') || current_user_can('edit_theme_options'));
  }

  /** Detects if the current request is inside an editor, customizer, or page builder context to prevent encrypting emails inside editor forms or saving masked HTML into the database. */
  private function is_builder_or_editor_context(): bool
  {
    if ($this->skip_cache !== null) {
      return $this->skip_cache;
    }

    $is_admin_page = is_admin() && !wp_doing_ajax();
    $skip          = $is_admin_page
      || is_customize_preview()
      || (defined('XMLRPC_REQUEST') && XMLRPC_REQUEST);

    $ed_key = '';

    if (!$skip && $this->can_edit_site()) {
      $user_id = get_current_user_id();
      $ed_key  = $user_id > 0 ? Config::EDITOR_TRANSIENT_PREFIX . $user_id : '';

      // phpcs:disable WordPress.Security.NonceVerification.Recommended
      $uri     = $this->config->server_var('REQUEST_URI');
      $rest_p  = '/' . rest_get_url_prefix() . '/';
      $is_rest = (defined('REST_REQUEST') && REST_REQUEST)
        || isset($_REQUEST['rest_route'])
        || ($uri !== '' && strpos($uri, $rest_p) !== false);

      $context = $this->config->request_var('context', true);
      $action  = $this->config->request_var('action', true);

      // Forminator sends preview_data as "[]", "{}", or "false" on normal frontend AJAX loads
      $has_preview_data = false;
      if (isset($_REQUEST['preview_data'])) {
        if (is_array($_REQUEST['preview_data'])) {
          $has_preview_data = !empty($_REQUEST['preview_data']);
        } elseif (is_string($_REQUEST['preview_data'])) {
          $trimmed          = strtolower(sanitize_text_field(wp_unslash($_REQUEST['preview_data'])));
          $has_preview_data = $trimmed !== '' && !in_array($trimmed, ['false', '0', '[]', '{}', 'null'], true);
        }
      }

      $is_preview = (function_exists('is_preview') && is_preview())
        || (isset($_REQUEST['is_preview']) && filter_var(wp_unslash($_REQUEST['is_preview']), FILTER_VALIDATE_BOOLEAN))
        || (isset($_REQUEST['preview']) && filter_var(wp_unslash($_REQUEST['preview']), FILTER_VALIDATE_BOOLEAN))
        || $has_preview_data;

      $skip = $context === 'edit'
        || $is_rest
        || $is_preview
        || (bool) preg_match(self::BUILDER_ACTION_REGEX, $action)
        || did_action('elementor/editor/before_enqueue_scripts')
        || did_action('cs_before_preview_frame')
        || (function_exists('\bricks_is_builder') && \bricks_is_builder())
        || (function_exists('\bricks_is_builder_call') && \bricks_is_builder_call())
        || (function_exists('\et_core_is_fb_enabled') && \et_core_is_fb_enabled())
        || (class_exists('\FLBuilderModel') && method_exists('\FLBuilderModel', 'is_builder_active') && \FLBuilderModel::is_builder_active())
        || (function_exists('\vc_is_page_editable') && \vc_is_page_editable())
        || (function_exists('\vc_is_inline') && \vc_is_inline())
        || (function_exists('\fusion_is_preview_frame') && \fusion_is_preview_frame())
        || (function_exists('\fusion_is_builder_frame') && \fusion_is_builder_frame())
        || (function_exists('\Breakdance\isRequestFromBuilderIframe') && \Breakdance\isRequestFromBuilderIframe());

      if (!$skip) {
        $query_keys = array_map('sanitize_key', wp_unslash(array_keys($_REQUEST)));
        $sec_dest   = sanitize_key($this->config->server_var('HTTP_SEC_FETCH_DEST'));
        $has_extra  = isset($_REQUEST['extra']) && is_array($_REQUEST['extra']);
        $referers   = array_filter([
          'http'       => $this->config->server_var('HTTP_REFERER'),
          'wp'         => $this->config->request_var('_wp_http_referer'),
          'extra_wp'   => $has_extra && isset($_REQUEST['extra']['_wp_http_referer']) && is_string($_REQUEST['extra']['_wp_http_referer']) ? sanitize_text_field(wp_unslash($_REQUEST['extra']['_wp_http_referer'])) : '',
          'extra_url'  => $has_extra && isset($_REQUEST['extra']['referer_url']) && is_string($_REQUEST['extra']['referer_url']) ? sanitize_text_field(wp_unslash($_REQUEST['extra']['referer_url'])) : '',
          'direct_url' => $this->config->request_var('referer_url'),
        ]);

        $admin_path                = (string) wp_parse_url(admin_url(), PHP_URL_PATH);
        $has_frontend_http_referer = false;

        if (isset($referers['http'])) {
          $http_ref_path = (string) wp_parse_url($referers['http'], PHP_URL_PATH);
          if ($admin_path === '' || strpos($http_ref_path, $admin_path) !== 0) {
            $has_frontend_http_referer = true;
          }
        }

        if (wp_doing_ajax() || $is_rest || isset($_SERVER['HTTP_X_WP_NONCE']) || $sec_dest !== 'document') {
          foreach ($referers as $referer) {
            $ref_path = (string) wp_parse_url($referer, PHP_URL_PATH);
            if (
              ($admin_path !== '' && strpos($ref_path, $admin_path) === 0 && strpos($ref_path, 'admin-ajax.php') === false) ||
              ($ref_path !== '' && strpos($ref_path, $rest_p) !== false)
            ) {
              $skip = true;
              break;
            }
            $from_referer = [];
            wp_parse_str((string) wp_parse_url($referer, PHP_URL_QUERY), $from_referer);
            $ref_context = isset($from_referer['context']) ? sanitize_key($from_referer['context']) : '';
            $ref_action  = isset($from_referer['action']) ? sanitize_key($from_referer['action']) : '';
            $ref_preview = !empty($from_referer['preview']) || !empty($from_referer['is_preview']) || !empty($from_referer['preview_id']);
            if ($ref_context === 'edit' || $ref_preview || preg_match(self::BUILDER_ACTION_REGEX, $ref_action)) {
              $skip = true;
              break;
            }
            if (!empty($from_referer)) {
              $query_keys = array_merge($query_keys, array_map('sanitize_key', array_keys($from_referer)));
            }
          }
        }

        if (!$skip) {
          $skip = !empty(array_intersect(self::BUILDER_PARAMS, $query_keys))
            || (wp_doing_ajax() && !$has_frontend_http_referer && $ed_key !== '' && (bool) get_transient($ed_key));
        }
      }
      // phpcs:enable WordPress.Security.NonceVerification.Recommended
    }

    $result = (bool) apply_filters('cryptomail_skip_request', $skip);

    // Set editor transient only for actual editor/builder contexts, not generic wp-admin screens
    if ($result && !$is_admin_page && $ed_key !== '' && !get_transient($ed_key)) {
      set_transient($ed_key, 1, 600);
    }

    if ($result || did_action('wp') > 0 || wp_doing_ajax()) {
      $this->skip_cache = $result;
    }

    return $result;
  }

  /** Starts capturing output across standard frontend pages as well as frontend AJAX/REST requests */
  public function start_output_buffer(): void
  {
    if ($this->buffer_started) {
      return;
    }

    if ((defined('DOING_CRON') && constant('DOING_CRON')) || (defined('WP_CLI') && constant('WP_CLI'))) {
      return;
    }

    if ($this->is_builder_or_editor_context()) {
      return;
    }

    if (wp_doing_ajax()) {
      $action = $this->config->request_var('action', true);
      if (
        $action === '' ||
        $action === 'cryptomail_reveal' ||
        preg_match(self::BUILDER_ACTION_REGEX, $action) ||
        preg_match(self::SKIP_AJAX_ACTION_REGEX, $action)
      ) {
        return;
      }
    }

    $this->buffer_started = true;
    ob_start([$this, 'process_buffer']);
  }

  /** Universal buffer router: automatically distinguishes between full HTML documents, AJAX HTML fragments, and JSON payloads */
  public function process_buffer(string $buffer): string
  {
    // 0ms C-level early exit before invoking PCRE engine
    if ($buffer === '' || (strpos($buffer, '@') === false && strpos($buffer, '\u0040') === false)) {
      return $buffer;
    }

    if ($this->is_builder_or_editor_context() || is_feed() || is_robots() || is_trackback()) {
      return $buffer;
    }

    $allowed_ct = wp_doing_ajax() ? '#text/html|json|text/plain#i' : '#text/html|json#i';
    foreach (headers_list() as $header) {
      if (stripos($header, 'content-type:') === 0 && !preg_match($allowed_ct, $header)) {
        return $buffer;
      }
    }

    $this->config->init();

    if (!empty($this->config->target_email_list())) {
      if (empty($this->find_present_targets($buffer, true))) {
        return $buffer;
      }
    } elseif (!preg_match('/[\w.+-]@[\w-]+\.[a-z]/i', $buffer) && strpos($buffer, '\u0040') === false) {
      return $buffer;
    }

    // JSON payloads (AJAX forms, REST, WooCommerce fragments)
    $first_char = $buffer[strspn($buffer, " \t\n\r")] ?? '';
    if ($first_char === '{' || $first_char === '[') {
      $decoded = json_decode($buffer, false);
      if (json_last_error() === JSON_ERROR_NONE && (is_array($decoded) || is_object($decoded))) {
        $modified = false;
        $data     = $this->process_json_recursive($decoded, $modified);
        return $modified ? (wp_json_encode($data) ?: $buffer) : $buffer;
      }
    }

    return $this->process_html_fragment($buffer);
  }

  /**
   * Recursively traverses any JSON structure and obfuscates only strings containing HTML or emails.
   *
   * @param mixed $data
   * @return mixed
   */
  private function process_json_recursive($data, bool &$modified)
  {
    if (is_array($data) || is_object($data)) {
      foreach ($data as $key => $value) {
        // Skip technical keys that are not meant for HTML rendering
        if (is_string($key) && in_array($key, ['id', 'slug', 'redirect', 'url', 'nonce', '_wpnonce', 'action', 'status', 'type', 'settings', 'editLink'], true)) {
          continue;
        }
        $new = $this->process_json_recursive($value, $modified);
        if (is_object($data)) {
          $data->{$key} = $new;
        } else {
          $data[$key] = $new;
        }
      }
      return $data;
    }

    if (is_string($data) && strpos($data, '@') !== false && strpos($data, '<') !== false) {
      $new_data = $this->process_html_fragment($data);
      if ($new_data !== $data) {
        $modified = true;
        return $new_data;
      }
    }

    return $data;
  }

  /**
   * Returns only the configured target emails or "@domain" rules actually present in $haystack (longest first).
   *
   * @return list<string>
   */
  private function find_present_targets(string $haystack, bool $check_json_escape = false): array
  {
    $has_escaped = $check_json_escape && strpos($haystack, '\u0040') !== false;
    $present     = [];

    foreach ($this->config->target_email_list() as $rule) {
      if (
        stripos($haystack, $rule) !== false ||
        ($has_escaped && stripos($haystack, str_replace('@', '\u0040', $rule)) !== false)
      ) {
        $present[] = $rule;
      }
    }

    if (count($present) > 1) {
      usort($present, static fn(string $a, string $b): int => strlen($b) <=> strlen($a));
    }

    return $present;
  }

  /**
   * Builds a PCRE alternation matching exact target emails and "@domain.tld" wildcards.
   *
   * @param list<string> $rules
   */
  private function build_targets_regex(array $rules): string
  {
    $domains = [];
    foreach ($rules as $rule) {
      if ($rule !== '' && $rule[0] === '@') {
        $domains[$rule] = true;
      }
    }

    $patterns = [];
    foreach ($rules as $rule) {
      if ($rule === '') {
        continue;
      }
      if ($rule[0] === '@') {
        $patterns[] = '[A-Za-z0-9._%+-]++' . preg_quote($rule, '/');
      } else {
        $at = strpos($rule, '@');
        if ($at !== false && isset($domains[substr($rule, $at)])) {
          continue;
        }
        $patterns[] = preg_quote($rule, '/');
      }
    }

    return implode('|', $patterns);
  }

  /** Returns a PCRE (*SKIP)(*F) pattern that skips specified HTML tags, HTML comments, and optionally any tag. */
  private function skip_tags_pattern(string $tags, bool $skip_any_tag = false): string
  {
    return '(?:<svg\b[^>]*+(?<=\/)>|<(' . $tags . ')\b[^>]*+>.*?<\/\1>|<!--.*?-->' . ($skip_any_tag ? '|<[^>]*+>' : '') . ')(*SKIP)(*F)';
  }

  /** Rewrites mailto: anchors and plain-text emails inside an HTML document or fragment. */
  public function process_html_fragment(string $html): string
  {
    if ($html === '' || strpos($html, '@') === false) {
      return $html;
    }

    $this->config->init();

    // Slice off <head>...</head> in 0ms on full HTML documents only (avoids cutting AJAX/JSON fragments)
    $head_prefix = '';
    if (preg_match('/^(?:\xEF\xBB\xBF)?(?:\s|<!--.*?-->)*(?:<!DOCTYPE\b|<html\b|<head\b)/is', $html)) {
      $head_end  = stripos($html, '</head>');
      $slice_pos = $head_end !== false ? ($head_end + 7) : stripos($html, '<body');
      if ($slice_pos !== false) {
        $head_prefix = substr($html, 0, $slice_pos);
        $html        = substr($html, $slice_pos);
        if (strpos($html, '@') === false) {
          return $head_prefix . $html;
        }
      }
    }

    $is_targeted = !empty($this->config->target_email_list());
    $present     = $is_targeted ? $this->find_present_targets($html) : [];
    if ($is_targeted && empty($present)) {
      return $head_prefix . $html;
    }

    // 1. Process mailto: links (supports quoted and HTML5 unquoted href attributes)
    $mailto_changed = false;
    $targets_re     = '';
    if (stripos($html, 'mailto:') !== false) {
      if ($is_targeted) {
        $targets_re      = $this->build_targets_regex($present);
        $quoted_target   = '((?:' . $targets_re . ')(?:\?(?:(?!\3).)*?)?)\s*';
        $unquoted_target = '((?:' . $targets_re . ')(?:\?[^\s"\'=<>`]*?)?)';
      } else {
        $quoted_target   = '((?:(?!\3).)+?)';
        $unquoted_target = '([^\s"\'=<>`]+)';
      }

      $mailto_href = '(?|(["\'])\s*(?:mailto:\s*)+' . $quoted_target . '\3|()(?:mailto:\s*)+' . $unquoted_target . '(?=[\s>]))';
      $replaced    = preg_replace_callback(
        '/' . $this->skip_tags_pattern('head|script|style|textarea|pre|code|noscript|template|svg') . '|<a\b([^>]*?)\shref\s*=\s*' . $mailto_href . '([^>]*)>(.*?)<\/a>/isS',
        [$this, 'replace_link'],
        $html
      );
      if ($replaced !== null && $replaced !== $html) {
        $html           = $replaced;
        $mailto_changed = true;
      }
    }

    // 2. Process plain text emails (emails inside <button> use <span> to avoid invalid nested interactive <a> elements)
    if ($this->config->obfuscate_plain() && strpos($html, '@') !== false) {
      if ($is_targeted) {
        if ($mailto_changed) {
          $present = $this->find_present_targets($html);
          if (empty($present)) {
            return $head_prefix . $html;
          }
          $targets_re = '';
        }
        if ($targets_re === '') {
          $targets_re = $this->build_targets_regex($present);
        }
        $email_core = $targets_re;
      } else {
        $email_core = '[A-Za-z0-9._%+-]++@' . Config::DOMAIN_PATTERN;
      }
      $plain_target = '(?<![A-Za-z0-9._%+-])(' . $email_core . ')(?![A-Za-z0-9-]|\.[A-Za-z0-9-])';

      if (stripos($html, '<button') !== false) {
        $btn_inner_regex = '/' . $this->skip_tags_pattern('a|script|style|svg', true) . '|' . $plain_target . '/isS';
        $html = preg_replace_callback(
          '/' . $this->skip_tags_pattern('head|script|style|textarea|pre|code|noscript|template') . '|<button\b[^>]*+>.*?<\/button>/isS',
          fn(array $bm): string => strpos($bm[0], '@') === false
            ? $bm[0]
            : (preg_replace_callback($btn_inner_regex, fn(array $em): string => $this->replace_plain_email($em, true), $bm[0]) ?? $bm[0]),
          $html
        ) ?? $html;
      }

      $html = preg_replace_callback(
        '/' . $this->skip_tags_pattern('head|title|a|button|script|style|textarea|pre|code|option|select|noscript|template|svg|iframe|object', true) . '|' . $plain_target . '/isS',
        [$this, 'replace_plain_email'],
        $html
      ) ?? $html;
    }

    return $head_prefix . $html;
  }

  /**
   * Validates the email, guards against asset filenames or re-masking, and builds the masked placeholder markup.
   *
   * @return array{attr_masked:string,masked_html:string}|null
   */
  private function prepare_mask(string $email): ?array
  {
    $at = strpos($email, '@');
    if ($at === false || !is_email($email)) {
      return null;
    }

    $prefix = substr($email, 0, $at);
    $domain = substr($email, $at + 1);

    // Ignore retina assets and package identifiers (e.g. image@2x.png, script@1.2.js)
    if (preg_match('/\.(?:png|jpe?g|gif|webp|avif|svg|ico|css|m?js|map|json|xml|woff2?|ttf|eot|mp4|webm)$/i', $domain)) {
      return null;
    }

    $char = mb_substr($this->config->mask_character(), 0, 1, 'UTF-8');
    if ($char === '') {
      $char = '*';
    }
    if (preg_match('/^' . preg_quote($char, '/') . '+$/u', $prefix)) {
      return null;
    }

    $mask_len   = $this->config->mask_length();
    $length     = $mask_len === 0 ? strlen($prefix) : $mask_len;
    $mask_chars = str_repeat($char, $length);
    $hint       = trim($this->config->hint_text());
    $has_hint   = $hint !== '' && strtoupper($hint) !== 'NULL';
    $suffix     = '@' . $domain . ($has_hint ? ' ' . $hint : '');
    $sr_hint    = $has_hint
      ? ''
      : '<span class="cryptomail-sr-only"> ' . esc_html($this->config->resolve_hint(Config::DEFAULTS['hint_text'])) . '</span>';

    /* translators: %s: email domain name */
    $attr_masked = sprintf(__('Protected email at %s', 'crypto-mailto-defender'), $domain);

    return [
      'attr_masked' => $attr_masked,
      'masked_html' => '<span class="cryptomail-masked-email"><span class="cryptomail-mask" aria-hidden="true">'
        . esc_html($mask_chars)
        . '</span><span class="cryptomail-sr-only">'
        . esc_html__('Protected email', 'crypto-mailto-defender')
        . ' </span>'
        . esc_html($suffix)
        . $sr_hint
        . '</span>',
    ];
  }

  /** Merges a space-separated value (e.g. class or rel) into an HTML attribute string without duplicates. */
  private function merge_attribute(string $attrs, string $name, string $extra): string
  {
    $pattern = '/\s' . $name . '\s*=\s*(?|(["\'])([^"\']*)\1|()([^\s"\'=<>`]+))/i';
    if (preg_match($pattern, $attrs, $rm)) {
      $values = array_unique(preg_split('/\s+/', trim($rm[2] . ' ' . $extra), -1, PREG_SPLIT_NO_EMPTY));
      $merged = esc_attr(implode(' ', $values));
      return preg_replace_callback($pattern, static fn(): string => ' ' . $name . '="' . $merged . '"', $attrs, 1) ?? $attrs;
    }
    return $attrs . ' ' . $name . '="' . esc_attr($extra) . '"';
  }

  /** Callback for `preg_replace_callback`: encrypts a matched `<a href="mailto:...">` link and replaces any visible email occurrences in its text/attributes with masked placeholders. */
  private function replace_link(array $m): string
  {
    $before_attrs = $m[2];
    $mailto_raw   = $m[4];
    $after_attrs  = $m[5];
    $inner_html   = $m[6];

    $mailto_raw = html_entity_decode($mailto_raw, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    $mailto_raw = str_replace(["\r", "\n"], ["%0D", "%0A"], $mailto_raw);

    $segments = explode('?', $mailto_raw, 2);
    $email    = trim($segments[0]);
    $query    = isset($segments[1]) ? trim($segments[1]) : '';

    $mask = $this->prepare_mask($email);
    if ($mask === null) {
      return $m[0];
    }

    $masked_html = $mask['masked_html'];

    // If the query string itself contains an email (e.g. cc=...), encrypt it together with the address.
    $embed_query = $query !== '' && (strpos($query, '@') !== false || stripos($query, '%40') !== false);
    $encoded     = $this->crypto->encode($embed_query ? ($email . '?' . $query) : $email);

    if ($encoded === '') {
      return $m[0]; // Encryption unavailable: leave the original markup untouched.
    }

    // Replace email inside visible text nodes with the masked HTML (callback avoids PCRE $0/\1 backreferences)
    $masked_inner = preg_replace_callback(
      '/<[^>]*+>(*SKIP)(*F)|' . preg_quote($email, '/') . '/i',
      static fn(): string => $masked_html,
      $inner_html
    ) ?? $inner_html;
    $is_text_link       = ($masked_inner !== $inner_html);
    $escaped_attr       = esc_attr($mask['attr_masked']);
    // Also scrub raw email occurrences inside inner element attributes (e.g. title, aria-label, alt).
    $masked_inner_after = str_ireplace($email, $escaped_attr, $masked_inner);
    $inner_attr_changed = ($masked_inner_after !== $masked_inner);
    $masked_inner       = $masked_inner_after;
    $raw_attrs          = $before_attrs . $after_attrs;
    $attrs              = str_ireplace($email, $escaped_attr, $raw_attrs);
    $attr_changed       = ($attrs !== $raw_attrs) || $inner_attr_changed;

    $attrs = $this->merge_attribute($attrs, 'rel', 'nofollow');

    if ($is_text_link) {
      $attrs = $this->merge_attribute($attrs, 'class', 'cryptomail-text-link');
    }

    $query_attr  = ($query !== '' && !$embed_query) ? ' data-cryptomail-query="' . esc_attr($query) . '"' : '';
    $masked_attr = $attr_changed ? ' data-cryptomail-masked-attr="' . $escaped_attr . '"' : '';
    // Add role="button" in 2-click mode so Space/Enter behave consistently for screen readers.
    $role_attr   = ($is_text_link && !$this->config->open_on_first_click() && !preg_match('/(?:^|\s)role\s*=/i', $attrs))
      ? ' role="button" data-cryptomail-role="1"'
      : '';

    return '<a' . $attrs . ' href="#"' . $role_attr . ' data-cryptomail-payload="' . esc_attr($encoded) . '"' . $query_attr . $masked_attr . '>' . $masked_inner . '</a>';
  }

  /** Callback for `preg_replace_callback`: wraps a plain-text email in an interactive masked `<a>` (or `<span>` when nested inside a `<button>`). */
  private function replace_plain_email(array $m, bool $as_span = false): string
  {
    $email = $m[2];

    $mask = $this->prepare_mask($email);
    if ($mask === null) {
      return $m[0];
    }

    $encoded = $this->crypto->encode($email);
    if ($encoded === '') {
      return $m[0]; // Encryption unavailable: leave the original markup untouched.
    }

    $tag         = $as_span ? 'span' : 'a';
    $extra_attrs = $as_span
      ? ''
      : ' href="#" rel="nofollow"' . (!$this->config->open_on_first_click() ? ' role="button" data-cryptomail-role="1"' : '');

    return sprintf(
      '<%1$s%2$s class="cryptomail-text-link cryptomail-plain-email" data-cryptomail-payload="%3$s">%4$s</%1$s>',
      $tag,
      $extra_attrs,
      esc_attr($encoded),
      $mask['masked_html']
    );
  }
}
