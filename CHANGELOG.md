# Changelog

## 1.1.0 (unreleased)

### Section 23.6: Scanner hardening
- Tests for hostile file names and contents (escaped on every screen), broken, binary and backtracking-bait files (bounded time, no errors), oversized files (never read) and a 3,000-file site (bounded batches and memory, each file once).
- Security review of every scanner request; readme describes the scanner, its WordPress.org checksum requests and its limits.

### Section 23.5: Scheduled scans, alerts, retention
- Scheduled full scans and integrity checks, each off, daily, weekly, monthly or every N days, started in the background one at a time.
- Email alert rules for new high-risk threats (immediate) and suspicious files (off), through the existing alert system: one email per new detection, no code in the email.
- Scan history retention (default 180 days); open findings, decisions, quarantined files and the action history are kept.
- Multisite: scanner limited to super administrators on the main site; the menu is hidden from everyone else.
- Full uninstall removes the quarantine folder.

### Section 23.4: Malware Scanner menu and actions
- New **Malware Scanner** admin menu: Security Overview, Start New Scan (live progress, cancel, resume), Scan History, Detected Threats with detail reports, File Integrity, Trusted Files, Excluded Files, Scanner Settings.
- Explicit administrator actions with nonce, capability and (for file changes) confirmation, each logged: reviewed, false positive, reopen, trust, exclude, quarantine and restore, delete, download, compare with and restore the official copy.
- `wp-config.php` and Web Logs' own files are never moved or deleted; restore never overwrites; official copies are written only when they match the official checksum.

### Section 23.3: File integrity
- Core files compared with the official WordPress.org checksums for the installed version and locale: modified (high for PHP and JavaScript), missing, and unexpected files in wp-admin and wp-includes. Bundled themes and plugins in wp-content are not compared.
- Plugins from WordPress.org compared with their official release checksums: modified, missing and unexpected executable files. Other plugins and all themes are reported as "could not verify", never as clean.
- When checksums cannot be retrieved or the setting is off, the result says so ("not verified" or "disabled").
- Only the WordPress version, locale and plugin slugs and versions are sent, with a user agent that does not contain the site address. Checksums are cached; failures are retried on the next scan.
- Deleted files are marked in the baseline and counted; their findings are resolved.
- New, changed, permission-changed and deleted configuration files (wp-config.php, .htaccess, .user.ini, php.ini) are reported. wp-config.php one level above WordPress is included where WordPress itself would load it.
- Trusted files (exact content) are not reported; a finding is resolved when the file matches again.
- Integrity checks run as the last phase of a scan, one unit per step, and resume across batches. Nothing is repaired or overwritten.

### Section 23.2: Malware detection engine
- Signatures: 20 bundled signatures (backdoors, encoded payloads, web shells, uploaders, mailers, injected JavaScript, redirect rules), stored in the local signature table and updated with plugin releases; extra signatures through the `mdwl_scanner_signatures` filter, validated first.
- PHP analyzer:
  - reads tokens, not text, and never runs the code;
  - follows request input through variables to eval, shell commands, includes, callbacks, dynamic calls and file writes;
  - recognizes hidden function names (split strings, `strrev`, `str_rot13`), decoding chains, long encoded strings and `chr()` chains;
  - one risky function alone is never a finding; sanitizing calls, casts, `isset()` and fixed name prefixes clear request input.
- JavaScript and HTML: decoded scripts that are executed or written, conditional redirects, hidden iframes, scripts from IP addresses, scripts in SVG images.
- File rules: double extensions, executable files and server handlers in uploads, PHP hidden in images, hidden executable files, `auto_prepend_file`, world-writable PHP files.
- Results: severity, signature or heuristic, line number, short masked snippet (encoded data shortened); stored once per finding, resolved when the file is cleaned, reopened if the same code returns; administrator decisions are kept.
- Unchanged files are analyzed again only when the engine or signatures change; trusted files are skipped while their content is the same.
- Activity log: one entry per file with new high-risk or suspicious findings.
- No findings on WordPress core, WooCommerce, Contact Form 7, ACF Pro or Web Logs itself (9,156 files).

### Section 23.1: Malware scanner foundation
- Schema 1.3.0:
  - 7 scanner tables;
  - `mdwl_run_scans` and `mdwl_manage_threats` capabilities.
- Scans:
  - only directories WordPress is configured to use, and custom directories inside them;
  - path traversal, look-alike prefixes and NUL bytes are refused;
  - symbolic links are reported, never followed;
  - scanned files are only read, never executed.
- Background batches:
  - Action Scheduler, or WP-Cron;
  - with a time, memory and file budget;
  - resumable position, one worker per scan, a watchdog, cancel and resume;
  - one scan at a time.
- Integrity baseline:
  - md5 and sha256 from one streamed read;
  - unchanged files reuse stored hashes, so a rescan of 6,087 plugin files takes 5 s instead of 53 s;
  - new, modified and permission-changed files are detected.


### Phase 10: Multisite, security and performance
- Multisite:
  - site-specific logs, with nothing written to sites where Web Logs is not set up;
  - per-site de-duplication and discovery cache;
  - Network Admin → Web Logs overview for super administrators;
  - site created and site deleted events in the main site's log.
- Event type labels are registered once translations may load: no WordPress 6.7+ "translation loading triggered too early" notice.
- Performance:
  - an entry's metadata is written in a single insert, so each event now costs 2 queries;
  - the Logs screen looks up a page's users in one query, including deleted users (103 → 8 queries);
  - ordinary front-end page views get no extra queries.
- Readiness:
  - WooCommerce's own status-note strings use `translate()`, so they are not taken as this plugin's strings;
  - readme.txt gains Installation and FAQ sections;
  - `WC tested up to` header;
  - `.distignore`, `.gitignore` and `README.md`.
- Tests:
  - new multisite and performance suites;
  - fake credentials in tests are built at runtime, so GitHub push protection no longer blocks them.

## 1.0.0 (first commit, not released)

### Section 22: Third-party plugin logs
- Adapter architecture: `MDWL_Adapter` and `MDWL_Adapters`, with the `mdwl_register_adapters` action. Existing integrations are reported through it.
- Adapter errors are isolated: recorded per adapter, never thrown into the monitored plugin, and shown as the **Error** status.
- Action Scheduler adapter: failed actions are recorded live, and failures from before monitoring started can be imported through its public API.
- Imports run in background batches, keep the original time and source, are marked **Imported**, are never duplicated and never alert.
- Log detection: documented log interfaces, plus storage named like logs (post types, REST routes, tables), reported by name only.
- Coverage statuses: Fully Supported (tested), Partially Supported (including untested integrations), Log Import Supported, Error (adapter errors).
- Plugin Monitor: new Integration Assistant tab per plugin, showing the status, monitoring methods, logging interfaces, events by support level, why no automatic integration exists, import controls and progress, and adapter errors.

### Admin redesign
- All Web Logs screens restyled: masthead with section navigation, cards, badges, tables and forms. No external fonts or assets; animations respect reduced motion.

### Phase 9: Alerts, retention and export
- Email alerts (off by default): administrator accounts, role escalation, plugin deletion, theme switch, repeated failed logins, WooCommerce refunds and failed payments, email transport failures (with a threshold), and logging errors.
- Each alert can be sent immediately, collected into an hourly or daily digest, or switched off.
- Alert delivery:
  - up to 10 recipients;
  - duplicate prevention per throttle window;
  - subject and message templates;
  - a test email;
  - notification history.
- Background queue sent by Action Scheduler when available, otherwise WP-Cron. Up to 3 attempts, with retries after 5 and 30 minutes. Each alert is claimed before sending, so it is never sent twice.
- Alert emails are never written to the email log and never raise alerts, so a failing alert cannot loop.
- Retention:
  - activity and email logs each have their own period: 30 to 365 days, or forever (the default);
  - hourly cleanup in batches, which continues in the background;
  - alert history is kept for 90 days.
- Manual deletion (older than an age, or all) with a confirmation box. It needs `mdwl_delete_logs` and is recorded in the activity log.
- Database & Retention screen: storage per table, entry counts and dates, retention periods, last and next cleanup.
- Email log export as CSV or JSON. Headers and the body preview are included only for users who may see sensitive data, and each export is recorded.

### Phase 8: Specialized integrations
- Advanced Custom Fields (tested with ACF PRO 6.8.10): field groups with their fields, ACF post types, taxonomies and options pages (created, updated, trashed, restored, deleted); field values on posts, users, terms, comments and options pages, with password fields masked and unchanged values dropped.
- WPForms, Gravity Forms, Elementor (documents and Pro forms) and WooCommerce Bookings: integrations written from each plugin's documentation, checked only against stand-in plugins. The Integrations screen marks them "not yet tested with this plugin".
- Shared form logging: rejected submissions and stored spam, emails linked to each submission, field labels only.
- Booking emails are related to the booking in the email log.
- `MDWL_Logger::source_of()` finds a plugin's source from its main class, whatever folder it is installed in.

### Phase 7: Email and forms
- Every `wp_mail()` email recorded with an honest status: accepted by transport (not delivery), failed (with the error), handled by another plugin, or no result.
- Recipients, sender, subject, safe headers, attachment names, the plugin that sent it, and the related user, order or form.
- Optional body preview (off by default), sanitized and masked.
- Email Monitoring screen: status links, recipient and subject search, date, source and status filters, emails by source, error report, email detail.
- `email.failed` activity events; failed emails on the overview.
- Contact Form 7: form create, update (field by field), delete; submissions sent, mail failed, validation failed, spam, aborted, with the emails they sent and no submitted values.
- Database schema 1.2.0: `details` column on the email log.
- The plugin's database-error notice now uses the "Web Logs" label.

### Phase 6: WooCommerce
- WooCommerce integration, HPOS compatible (declared), using WooCommerce's CRUD hooks.
- Products and variations: create, update, price, stock, status, trash, restore, delete. Product categories, tags, brands and attributes.
- Orders: create, update, customer/billing/shipping changes (field names only), status, cancellation, trash, restore, delete, notes.
- Payments: initiated, completed (transaction ID), failed (with reason). Refunds: created, updated, deleted.
- Coupons, customer details, product reviews, store, tax, shipping and payment gateway settings, tax rates, shipping zones and methods.
- Attribution to the plugin that made a change through WooCommerce's API.
- WooCommerce screen, order links, and the integration shown as specialized in Plugin Monitor and Integrations.
- The wp-admin label is now "Web Logs". The plugin name is unchanged.
- Test sandbox (`tests/sandbox.php`) that runs WooCommerce in a throwaway WordPress install.

### Phase 5: Admin dashboard
- "ManpreetDev Web Logs" admin menu with 14 sections: Overview, All Activity Logs, User Activities, Content Activities, Plugin Monitor, Theme Monitor, WooCommerce, Forms Monitoring, Email Monitoring, Security Monitoring, Integrations, Email Alerts, Database & Retention, Settings.
- Overview figures and a 14-day activity chart.
- Activity log tables with search, date, user, category, action, source and status filters, and pagination.
- Event detail view with before/after values.
- CSV and JSON export, with a formula-injection guard; exports are logged.
- Plugin Monitor with detail tabs and enable/disable controls; Theme Monitor; Security Monitoring figures; storage statistics.
- Settings screen; settings changes are logged.

### Phase 4: WordPress Core monitoring
- Users: registration, creation, profile changes (redacted emails), deletion, role and capability changes, password change and reset, login, logout.
- Security: failed logins (with reason), repeated failures per client, password reset requests, admin created or deleted, privilege escalation, super admin changes, REST authentication failures, open registration into a privileged role.
- Core posts, pages, templates, global styles, navigation and custom CSS, with publish and unpublish events; media upload, edit, trash, restore and delete; categories, tags and menus; comments and their moderation.
- 69 core settings grouped by settings screen, Customizer theme modifications and widgets.
- Plugins and themes: install, activate, deactivate, switch, update (with versions), failures and delete; WordPress core updates.
- New settings: `failed_login_threshold`, `failed_login_window`. New filter: `mdwl_comment_types`.
- Fix: secrets in scalar plugin options were not masked.

### Phase 3: Automatic plugin discovery
- Plugin inventory with monitoring modes (discovered, scanning, generic, specialized, partial, unsupported, disabled, error).
- Evidence-based discovery of plugin post types, taxonomies, registered settings, REST namespaces, cron hooks and capabilities.
- Deferred rescans after plugin lifecycle changes, daily reconciliation, manual scan endpoint.
- Per-plugin enable/disable monitoring.
- Generic monitoring of plugin-owned posts, post meta, terms, term assignments, registered settings and REST writes.
- Fix: non-numeric object IDs were stored as 0 because of `$wpdb->field_types`.

### Phase 2: Central logger and privacy
- Central event logger with normalization, before/after diffs, per-request deduplication and evidence-based source attribution (new `source_method` column, schema 1.1.0).
- Sensitive-data masking for field names and value patterns (card numbers, tokens, hashes, keys, reset links).
- Capabilities: `mdwl_view_logs`, `mdwl_view_sensitive_logs`, `mdwl_export_logs`, `mdwl_manage_settings`, `mdwl_manage_alerts`, `mdwl_delete_logs`.
- Settings: IP tracking mode, user agent storage, extra masked keys, excluded events.
- Developer API: `mdwl_log` and `mdwl_register_event` actions; `mdwl_pre_log_event`, `mdwl_attribute_source`, `mdwl_sensitive_keys` and `mdwl_client_ip` filters; `mdwl_event_logged` action.

### Phase 1: Foundation and database
- Plugin bootstrap, activation (single site and network) and deactivation.
- Custom tables: logs, log meta, alert queue, event registry, plugin inventory, plugin capabilities, email logs.
- Schema versioning with automatic upgrade and safe failure handling.
- Uninstall keeps data unless full deletion is enabled.
