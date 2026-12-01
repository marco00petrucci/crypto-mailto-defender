=== Crypto Mailto Defender ===
Contributors: marco00petrucci
Donate link: https://www.paypal.me/marco00petrucci
Tags: email, mailto, spam, antispam, email-protection
Requires at least: 6.3
Tested up to: 7.2
Stable tag: 1.4.0
Requires PHP: 7.4
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

🛡️ Enterprise-grade email spam protection. Encrypts mailto: links and plain emails with AES-256-GCM and unlocks them only for real humans.

== Description ==

Standard obfuscation tricks—ROT13, CSS direction, HTML entities, or Base64/XOR—are easily bypassed by modern scrapers, AI crawlers, and headless browsers.

🔐 **Crypto Mailto Defender** uses **real AES-256-GCM cryptography**. Your email addresses never appear in the HTML source or DOM until a verified human interacts with them.

### ⚡ How It Works
1. **Global or Targeted Interception:** Captures final output early, matching every `mailto:` link and plain-text email—or only the specific addresses and domains you configure.
2. **AES-256-GCM Encryption:** Encrypts each address with a unique 256-bit key, 96-bit IV, and 128-bit auth tag, replacing it with a customizable mask (e.g., `********@domain.com`).
3. **Human Proof & Decryption:** On click or tap, the frontend validates physical interaction telemetry and decrypts via **server-side AJAX** (default, secret key never leaves your server) or **Static Site Mode** (client-side Web Crypto AES-256-GCM + PBKDF2-SHA256 with zero `admin-ajax.php` calls).

### ✨ Key Features
* 🎯 **Global or Targeted Protection:** Protect all emails site-wide, or restrict encryption to specific emails (`info@example.com`) and wildcard domains (`*@example.com`).
* 📦 **Static Site Mode:** Client-side Web Crypto decryption (AES-256-GCM + PBKDF2-SHA256) with no server calls—compatible with **Simply Static, Staatic, WP2Static, and Strattic**.
* 🚀 **0ms Early-Exit Engine:** Skips PCRE scanning when `@` (or a target rule) is absent; frontend JS loads non-blockingly via `defer`.
* 🤖 **Anti-Headless Bot Shield:** Blocks Puppeteer, Playwright, Selenium, WebDriver, cURL, and Python scrapers via press timing, pointer telemetry, WebGL checks, `isTrusted`, and Same-Origin headers.
* ⚡ **100% Cache-Friendly:** Works with **Cloudflare, WP Rocket, LiteSpeed Cache, and W3 Total Cache** without expiring nonces.
* 🌐 **Page Builder Compatible:** Works with **Elementor, Divi, Bricks, Oxygen, Beaver Builder, WPBakery, Breakdance, Gutenberg**, headers, footers, widgets, and AJAX/REST responses.
* 📋 **1-Step or 2-Step UX:** Reveal text links first or launch `mailto:` immediately.
* 🛡️ **Built-In Rate Limiting:** Protects `admin-ajax.php` with `REMOTE_ADDR`, anti-replay checks, and Object Cache support.
* ♿ **Accessible by Design:** Keyboard navigation (`Tab` + `Enter`/`Space`), `aria-live` announcements, and screen-reader friendly markup.

### 💖 Support & Acknowledgements
100% free and open-source with no paid "Pro" tier. If it helps keep spam away, consider [buying me a coffee via PayPal](https://paypal.me/marco00petrucci).

Inspired by Spencer Mortensen's [Email Obfuscation](https://spencermortensen.com/articles/email-obfuscation/).

== Installation ==

1. Upload the plugin to `/wp-content/plugins/crypto-mailto-defender` or install via **Plugins > Add New**.
2. Activate the plugin from the **Plugins** screen.
3. Configure Static Site Mode, targeted rules, masking style, hint text, and strict protection under **Settings > Crypto Mailto Defender**.

== Frequently Asked Questions ==

= 📦 Does it work with static site generators (Simply Static, Staatic, WP2Static)? =
Yes. Enable **Static Site Mode (Client-Side Decryption)** in **Settings > Crypto Mailto Defender** before exporting. Emails are encrypted with AES-256-GCM + per-email PBKDF2-SHA256 and decrypted locally in the browser via Web Crypto after human-interaction verification, with zero `admin-ajax.php` requests. Keep this disabled on dynamic WordPress sites for maximum server-side security.

= 📬 Can I use this for multiple email addresses on the same page? =
Yes. Client-side in-memory caching ensures identical emails on the same page—even with different `?subject=` or `?body=` parameters—decrypt only once.

= 🎯 Can I protect only specific email addresses or domains? =
Yes. Add individual emails (`info@example.com`) or domains (`example.com` / `@example.com`) in settings to disable full-site scanning and encrypt only matching addresses.

= 🎨 Does it work with Elementor, Divi, Bricks, or Gutenberg? =
Yes. Output buffering hooks early on `init`, covering themes, page builders, headers, footers, popups, and SVG buttons.

= ⚡ Will it break with WP Rocket, Cloudflare, or LiteSpeed Cache? =
No. Decryption uses hardware interaction proofs, a deterministic HMAC token, and origin headers, working even on long-cached pages.

= 🚫 What happens if JavaScript is disabled? =
Addresses remain encrypted and masked (`********@domain.com`). JavaScript is required to reveal them; provide a contact form for non-JS visitors.

= 🔍 Will masking emails hurt SEO? =
No. Masked links automatically include `rel="nofollow"`.

= 🤖 Is it 100% bot-proof? =
No. It stops source harvesters and common headless browsers, but a determined attacker driving a real browser can still reveal an address. In Static Site Mode, key derivation material is present in the page script because no PHP server exists. Use a contact form if an address must never be exposed.

= ☁️ Does it work behind Cloudflare or a reverse proxy? =
Rate limiting uses `REMOTE_ADDR`. Restore the real visitor IP at server level or via `cryptomail_client_ip`, and adjust limits with `cryptomail_rate_limit`.

= 🔒 Requirements? =
PHP OpenSSL extension and HTTPS (required by the browser Web Crypto API).

= ✏️ Does it affect page builders or the editor? =
Automatically skipped in editors, Customizer, and builder previews. Use `cryptomail_skip_request` for custom exclusions.

== Screenshots ==

1. Admin Dashboard settings for Crypto Mailto Defender.

== Changelog ==

= 1.4.0 =
* **Feature:** Added **Static Site Mode (Client-Side Decryption)** for static WordPress exports (Simply Static, Staatic, WP2Static, Strattic, etc.), using browser Web Crypto AES-256-GCM + PBKDF2-SHA256 with zero `admin-ajax.php` requests.
* **Compatibility:** Tested compatibility up to WordPress 7.2.
* **Architecture:** Refactored plugin into modular OOP components (`includes/`, `templates/`) with conditional loading and a dedicated multisite-ready `uninstall.php`.
* **Fix:** Fixed loading spinner not rendering on subsequent email reveals when decryption completes within a single frame or hits the in-memory cache.

= 1.3.1 =
* **Fix:** Resolved WordPress Plugin Check warnings and removed duplicate `Tested up to` header.

= 1.3.0 =
* **Feature:** Added **Targeted Protection** chip UI for specific emails or wildcard domains.
* **Security:** Bound AES-256-GCM AAD to `home` URL; unified anti-replay (300s TTL) and rate limiting (500-entry bucket, 3x failed penalty); added `Content-Type`, `Accept-Language`, `Sec-CH-UA` checks; race-safe secret key init.
* **Accessibility:** Added `aria-live="polite"`, `aria-hidden="true"` masks with SR fallback, `role="button"`, `<span>` inside `<button>`, and `prefers-reduced-motion`.
* **Compatibility:** Moved `mailto:` query strings to `data-cryptomail-query`; accepted `Origin`/`Referer` fallback; added mouse fallbacks, non-HTTPS admin notice, Forminator fix, and uninstall cleanup.

= 1.2.0 =
* **Security:** Upgraded to **AES-256-GCM**, multi-factor human-proof telemetry (SHA-256 PoW), anti-replay, object-cache rate limiting, and deterministic HMAC token.
* **Features:** Added 1-click toggle, simultaneous reveal, loading spinner, auto-syncing hint, and `cryptomail_skip_request`, `cryptomail_client_ip`, `cryptomail_rate_limit` filters.
* **Performance:** Hooked output buffering on `init` with 0ms early-exit, `<head>` slicing, `defer` JS, and raised min WP to **6.3**.

= 1.1.0 =
* **Security:** Added hardware interaction checks (hold duration & CRC32).
* **Performance:** Added early-exit, cache-friendly AJAX verification, and in-memory caching.

= 1.0.1 =
* **Feature:** Migrated to global output buffering; added AJAX rate limiting and conditional asset injection.

= 1.0.0 =
* Initial release.

== Upgrade Notice ==

= 1.4.0 =
Added Static Site Mode for static WordPress exports (Simply Static, Staatic, WP2Static, etc.) using client-side Web Crypto AES-256-GCM + PBKDF2-SHA256 decryption with zero admin-ajax.php calls.
