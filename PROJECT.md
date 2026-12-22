# ManpreetDev Web Logs

Free, GPL-2.0-or-later WordPress activity monitoring and audit logging plugin.

| | |
|---|---|
| Plugin name | ManpreetDev Web Logs |
| Author | Manpreet Singh |
| Slug / text domain | `manpreetdev-web-logs` |
| Main file | `manpreetdev-web-logs.php` |
| Code prefix | `MDWL_` (classes, constants), `mdwl_` (options, hooks, tables, capabilities) |
| Version | 1.1.0 (in development) |

No paid services, license keys, tracking or mandatory external APIs.

## Development environment (checked 2026-12-11)

- Project path: `wp-content/plugins/manpreetdev-web-logs` in the local install at `C:\Apache24\htdocs\wordpress\customplugins\development`
- WordPress 7.2, single site (not multisite), table prefix `wp_`, `WP_DEBUG` off
- PHP 8.4.22 CLI (the plugin targets PHP 7.4+), MySQL 8.4.9, utf8mb4
- WordPress can be booted from the CLI (`require 'wp-load.php'`), which the integration tests use
- Not installed globally: wp-cli, PHPUnit, PHPCS/WPCS. Composer is available through herd-lite.
- The PHP CLI prints harmless startup warnings (`mysqli` already loaded, `pdo_firebird` missing). They come from php.ini, not from this plugin.
- Plugins available for later integration testing are kept in `wp-content/plugins/Backup/`: WooCommerce, Contact Form 7, ACF Pro, Plugin Check and others

## Architecture

```
Plugin Discovery → Generic Monitoring → Specialized Integrations
        ↘                 ↓                     ↙
          Central Event Processing (validate, normalize, dedupe,
          attribute source, mask secrets, store, evaluate alerts)
                          ↓
                   Custom DB tables
                          ↓
         Admin dashboard · Email alerts · CSV/JSON export
```

Rules every module follows:

1. **Logging never breaks WordPress.** Every write is wrapped. A database failure is recorded and backed off. It is never thrown into the request.
2. **No guessed attribution.** The source is resolved in this order: explicit integration source → registered custom event source → known hook or integration context → request context and registered object ownership → `core` / `unknown`. The plugin that *performed* an action (`source`) is kept separate from the object that was *changed* (`object_type` / `object_id`).
3. **No faked coverage.** `EVENT-COVERAGE.md` and the Plugin Monitor screen show exactly what is supported, partly supported or unsupported.
4. **Privacy by default.** No passwords, tokens, secrets, card numbers, cookies or auth headers are stored. Email bodies and form values are not stored by default.
5. **Per-site isolation.** All tables use `$wpdb->prefix`, so every multisite site has its own tables. `blog_id` is also stored on each row so data stays traceable in network-wide views and exports.
6. **No full filesystem scans on page requests.** Discovery runs on plugin lifecycle events, on a schedule, or manually.

## Module responsibilities

Only the files that exist are listed as built. The rest is planned and is created in the phase that needs it. Empty scaffold folders are not committed.

| Path | Responsibility | Phase |
|---|---|---|
| `manpreetdev-web-logs.php` | Headers, constants, includes, activation/deactivation hooks | 1 ✅ |
| `uninstall.php` | Per-site opt-in data deletion; preserves logs by default | 1 ✅ |
| `includes/class-database.php` | Table names, dbDelta schema, schema versioning/migrations, drop, uninstall cleanup | 1 ✅ |
| `includes/class-activator.php` | Single-site and network activation, new-site setup, site-deletion table cleanup | 1 ✅ |
| `includes/class-deactivator.php` | Unschedules `mdwl_*` cron hooks; never deletes data | 1 ✅ |
| `includes/class-plugin.php` | Hook wiring, settings defaults and access, DB-failure admin notice | 1–2 ✅ |
| `includes/class-logger.php` | Central pipeline: validate, normalize, attribute source, mask, exclude, deduplicate, store, `mdwl_event_logged` | 2 ✅ |
| `includes/class-privacy.php` | Masking of sensitive keys and values | 2 ✅ |
| `includes/class-permissions.php` | `mdwl_*` capabilities: grant and remove | 2 ✅ |
| `discovery/class-discovery.php` | Captures who registered post types, taxonomies, settings and REST namespaces; rescan triggers; request and ownership attribution | 3 ✅ |
| `discovery/class-plugin-scanner.php` | Scan: inventory, detections, pruning, registry sync, monitoring modes, enable/disable, admin-post endpoints | 3 ✅ |
| `monitoring/class-generic-monitor.php` | Posts, media, meta, terms and settings for core objects (Phase 4) and plugin-owned objects (Phase 3); REST writes to plugin routes | 3–4 ✅ |
| `monitoring/class-user-monitor.php` | Users, roles and capabilities, passwords, logins, failed and repeated logins, privilege escalation, REST auth failures | 4 ✅ |
| `monitoring/class-comment-monitor.php` | Comments and moderation | 4 ✅ |
| `monitoring/class-system-monitor.php` | Plugin and theme install, activation, switching, updates, failures and deletion; core updates | 4 ✅ |
| `discovery/` | Plugin inventory, passive registration discovery, monitoring profiles | 3 |
| `includes/class-log-query.php` | Filtered, paged and batched log queries; overview figures | 5 ✅ |
| `includes/class-exporter.php` | CSV / JSON export (admin-post, capability, nonce, streamed, logged) | 5 ✅ |
| `admin/class-admin.php` | Menu (14 sections), section screens, detail view, settings, display helpers | 5 ✅ |
| `admin/class-logs-table.php` | Log list table: search, filters, pagination, export links | 5 ✅ |
| `admin/class-plugin-monitor-page.php` | Plugin inventory screen and detail tabs | 5 ✅ |
| `assets/css/admin.css` | Admin styles (only on this plugin's screens) | 5 ✅ |
| `integrations/woocommerce/class-woocommerce-integration.php` | Products, orders, payments, refunds, coupons, customers, reviews, store settings (HPOS-safe, CRUD hooks) | 6 ✅ |
| `tests/sandbox.php` | Throwaway WordPress with WooCommerce for the Phase 6 test | 6 ✅ |
| `monitoring/class-email-monitor.php` | Every `wp_mail()` email: capture, statuses, related objects, queries for the email screens | 7 ✅ |
| `admin/class-email-table.php` | Email log list table | 7 ✅ |
| `integrations/contact-form-7/class-contact-form-7-integration.php` | Contact Form 7 forms and submissions | 7 ✅ |
| `integrations/class-forms.php` | Shared form events and submission logging for WPForms, Gravity Forms, Elementor Pro | 8 ✅ |
| `integrations/acf/` | Advanced Custom Fields structures and values | 8 ✅ (tested) |
| `integrations/elementor/`, `integrations/wpforms/`, `integrations/gravity-forms/`, `integrations/woocommerce-bookings/` | Written from the plugins' documentation; checked against stand-ins only | 8 🧪 |
| alerts, queue, cleanup, exporter | Alerts, retries, retention, statistics | 9 |
| — | Multisite network views, performance, WordPress.org review | 10 |

Planned departures from the suggested structure:
- Schema migrations live in `MDWL_Database::maybe_upgrade()` instead of a separate `class-db-migrator.php`. If versioned data migrations grow beyond a few steps, they will be split into their own file.
- The suggested `class-logger`, `class-log-manager`, `class-event-manager`, `class-event-normalizer` and `class-event-deduplicator` are one `MDWL_Logger` class. Together they are a single linear pipeline of about 500 lines, and splitting it would only add files that pass data along. Event types are registered in memory for now; Phase 3 saves them to `mdwl_event_registry`.

## Developer API

```php
// From another plugin. Safe even when ManpreetDev Web Logs is inactive.
do_action( 'mdwl_register_event', 'acme.invoice_sent', array( 'source' => 'acme', 'label' => 'Invoice sent' ) );
do_action( 'mdwl_log', array(
	'event_key'   => 'acme.invoice_sent',   // required; category.action
	'object_type' => 'invoice',
	'object_id'   => 123,
	'description' => 'Invoice #123 emailed',
	'old_values'  => array( 'status' => 'draft' ),
	'new_values'  => array( 'status' => 'sent' ), // only changed fields are kept; secrets are masked
	'status'      => 'success',             // success | failure | info | warning
	'meta'        => array( 'gateway' => 'x' ),
) );
```

Hooks: `mdwl_pre_log_event` (filter the raw event, or return false to drop it; masking still runs afterwards), `mdwl_event_logged` (action: `$log_id`, `$row`), `mdwl_attribute_source` (filter: request or ownership attribution), `mdwl_sensitive_keys` (filter), `mdwl_client_ip` (filter, for trusted proxies), `mdwl_generic_watch_post_type` / `mdwl_generic_watch_taxonomy` (filters: integrations return false for types they cover), `mdwl_ignored_meta_keys` (filter), `mdwl_implemented_integrations` (filter: integration keys that are implemented).

Other departures (Phase 3): the suggested ten discovery files and seven monitoring files are three files: runtime capture (`class-discovery.php`), the scan (`class-plugin-scanner.php`) and the generic monitor. Each suggested detector would be a 5–15 line loop.

## Source attribution

The first step with evidence wins, and the step used is stored in `source_method`:

| Step | `source_method` | Evidence |
|---|---|---|
| 1 | `explicit` | The event names its source (this plugin's integrations, or a plugin logging its own events). This is self-declared: any plugin can claim any source, as with all PHP code. |
| 2 | `registered` | The event key was registered with a source |
| 3 | `context` | An integration wrapped the work in `MDWL_Logger::push_source()` |
| 3 | `call_stack` | The nearest plugin, mu-plugin or theme file in the PHP call stack. This plugin's own files are skipped. |
| 4 | `request` | `mdwl_attribute_source` filter (REST namespace or object ownership, from Phase 3), or WP-CLI |
| 5 | `fallback` | `core` when only WordPress core code ran; `unknown` when code outside the WordPress directory ran, such as a symlinked plugin |

The call-stack step picks the plugin nearest to the change. If plugin A calls plugin B's API and B makes the change, the source is B. This is deliberate: it gives the right answer for dispatchers such as Action Scheduler and cron, which run other plugins' callbacks.
- There is no `composer.json` yet because nothing depends on it. It will be added when PHPCS/WPCS or PHPUnit is brought in.

## Implementation plan

Each phase ends with: PHP lint, automated tests, a security/permissions review, a regression run of the earlier tests, and updates to `IMPLEMENTATION-STATUS.md` and `EVENT-COVERAGE.md`. The next phase does not start until the current one is checked and documented.

1. **Foundation and database:** bootstrap, activation/deactivation, 7 tables, schema versioning, uninstall, docs. ✅
2. **Central logger and privacy:** `MDWL_Logger::log()` API, normalization, per-request deduplication, source attribution, masking of sensitive keys/values, `mdwl_*` capabilities, safe failure handling, request ID. ✅
3. **Plugin discovery:** inventory sync on activate/deactivate/update/delete plus daily reconciliation and manual scan; passive detection of CPTs, taxonomies, REST namespaces, capabilities, registered settings and cron hooks; monitoring states; generic monitoring of plugin-owned objects; coverage data. ✅
4. **Core monitoring:** users, content, media, taxonomies, comments, plugins, themes, settings, security (logins, failed logins, role escalation).
5. **Admin dashboard:** 14 menu sections, `WP_List_Table` log views, filters, detail view with before/after, CSV/JSON export (capability- and nonce-protected).
6. **WooCommerce:** CRUD-hook based, HPOS compatible, compatibility declared through `FeaturesUtil`. ✅
7. **Email and forms:** `pre_wp_mail` / `wp_mail` / `wp_mail_succeeded` / `wp_mail_failed` observed without changing delivery; honest statuses; form submission events without stored values. ✅ (Contact Form 7; WPForms and Gravity Forms move to phase 8, where they can be tested.)
8. **Specialized integrations:** ACF ✅ (tested with ACF PRO). WPForms, Gravity Forms, Elementor and WooCommerce Bookings 🧪: code added from documentation, to be tested with the real plugins (user decision, 2026-12-22).
9. **Alerts, retention, export:** queue with retries, digests, thresholds, loop prevention, scheduled batch cleanup, storage statistics, email log export. ✅
   - **Section 22 (added by the user on 2026-12-22, mandatory):** automatic third-party plugin log detection and monitoring. Plugins are detected and profiled from their public registrations. Their own logging systems are detected through public, documented interfaces only. Two modes: live monitoring, and importing existing logs through documented interfaces, with the original timestamps and the records marked as imported. A standard adapter architecture routes everything through the central logger and its privacy rules. Coverage statuses: Fully Supported, Partially Supported, Generic Monitoring, Log Import Supported, Unsupported, Error. An integration assistant screen shows each unknown plugin's coverage. Imported events never trigger alerts. Never run unknown plugin code, read private files or tables, or change third-party logs. Implemented on 2026-12-22 after Phase 9 (see IMPLEMENTATION-STATUS.md, "Section 22").

     **Developer adapters.** Extend `MDWL_Adapter`, implement `key()`, `label()` and `plugins()`, and override what applies: `available()`, `tested()`, `register()` (wrap callbacks with `$this->guarded( 'method' )`), `coverage()`, `log_interfaces()`, `can_import()` and `import_batch( $cursor, $limit )`. An import batch returns records with `created_at` (UTC, original), a stable `import_id` and `source`. Then `add_action( 'mdwl_register_adapters', fn() => MDWL_Adapters::add( new My_Adapter() ) );`. Record only through `MDWL_Logger::log()`; imports go through `MDWL_Adapters` and `MDWL_Logger::import()`.
10. **Multisite, security, performance:** network overview, isolation tests, load tests, Plugin Check, WordPress.org readiness. ✅ (see IMPLEMENTATION-STATUS.md; Plugin Check itself not run, see there)

## Running tests

```
php tests/integration/test-phase1-foundation.php [path/to/wp-load.php]
php tests/integration/test-phase2-logger.php [path/to/wp-load.php]
php tests/integration/test-phase3-discovery.php [path/to/wp-load.php]
php tests/integration/test-phase4-core.php [path/to/wp-load.php]
php tests/integration/test-phase5-admin.php [path/to/wp-load.php]
```

The Phase 6 test needs WooCommerce, which the dev site does not run, so it uses a throwaway install instead (`tests/sandbox.php`). Put WooCommerce and a copy of this plugin side by side in a scratch plugins folder, then run:

```
MDWL_SB_WP=/path/to/wordpress MDWL_SB_PLUGINS=/scratch/plugins MDWL_SB_TMP=/scratch/tmp MDWL_SB_HPOS=yes \
  php /scratch/plugins/manpreetdev-web-logs/tests/integration/test-phase6-woocommerce.php
```

- `MDWL_SB_HPOS=no` tests posts storage.
- `MDWL_SB_ACTIVE` lists the plugins to activate (default `woocommerce/woocommerce.php`). The Phase 7 test needs `woocommerce/woocommerce.php,contact-form-7/wp-contact-form-7.php`, with both plugins in the scratch folder: `php .../tests/integration/test-phase7-email-forms.php`. It sends mail through a stub PHPMailer, so nothing leaves the machine, and it creates and removes two fixture plugins, `mdwl-fx-mail` and `mdwl-fx-mail2`.
- Phase 8: `MDWL_SB_ACTIVE=advanced-custom-fields-pro/acf.php` (copy ACF PRO from `Backup/` into the scratch plugins folder), then `php .../tests/integration/test-phase8-integrations.php`. The ACF checks use the real plugin. The checks marked `[simulated]` write stand-in plugins (`wpforms-lite`, `gravityforms`, `elementor`, `elementor-pro`, `woocommerce-bookings`) that fire the documented hooks, and remove them afterwards. When a real copy of one of those plugins is available, its integration still needs a real test like the ACF one.
- The sandbox reuses the site's database credentials from `wp-config.php` with the table prefix `mdwlsb_`. It installs WordPress and WooCommerce fresh on each run and drops every `mdwlsb_` table when it finishes.
- Uploads and WooCommerce logs go to `MDWL_SB_TMP`. Outgoing HTTP and mail are blocked.
- It creates a fixture plugin, `mdwl-fx-sync`, inside the scratch plugins folder and removes it afterwards.

The Phase 5 test creates a temporary editor account (deleted afterwards) and renders every admin screen in-process.

The tests use the real local WordPress database through `tests/bootstrap.php`. Their tables get a throwaway `mdwltest_` prefix and are dropped afterwards. Existing `mdwl_*` options, the roles option (capabilities) and this plugin's own cron events are backed up and restored, even after a fatal error. That matters when the plugin is active on the test site. The Phase 2 test briefly creates `wp-content/plugins/mdwl-test-fixture/` to test call-stack attribution, then removes it.

The Phase 3 test creates a temporary fixture plugin, `wp-content/plugins/mdwl-fixture-shop/`, with a real header. While the test runs it appears in the site's Plugins screen. It is made to look active through a filter, never by writing `active_plugins`. **Posts, terms and options are not covered by the test prefix**: they go into the real `wp_posts` / `wp_terms` / `wp_options` tables. The test's cleanup removes every post of the fixture post types, the fixture's options and transients, the core post and category it creates, and its cron event. After two consecutive runs the site was checked and nothing was left.

The Phase 4 test creates real users, posts, a page, an attachment, terms and comments, and changes real options: blog name, admin email, registration settings, a theme mod and a widget option. Every object is tracked and deleted, and every option is restored, by the cleanup. It activates, deactivates and deletes a temporary plugin, `wp-content/plugins/mdwl-fixture-p4/`, and restores `active_plugins` afterwards. It blocks outgoing mail in its own process (`pre_wp_mail`), so no notification is sent. The real site's theme is never switched; theme events are fired through their hooks.

## Section 23: Malware scanner (user-added, mandatory)

Built in sub-phases. Each one is tested and reported, then waits for the go-ahead.

| Sub-phase | Scope | Status |
|---|---|---|
| 23.1 | Tables (schema 1.3.0), capabilities, authorized paths and path validation, resumable walker, streamed hashing and integrity baseline, scan jobs (background batches, time and memory budget, claim, cancel, resume, watchdog, duplicate prevention), settings, scan events | ✅ |
| 23.2 | Detection engine: PHP analyzer (tokens, multiple indicators, never one keyword), JavaScript analyzer, signature matcher with the bundled signature file, uploads checks, file names and permissions, masked snippets with line numbers. Safe fixtures built at runtime, and false-positive measurement on real plugins | ✅ |
| 23.3 | Integrity: core checksums (api.wordpress.org), plugin checksums (downloads.wordpress.org), "could not verify" when none exist, baseline changes (new, modified, deleted, permissions), sensitive files (wp-config.php, .htaccess), trusted files | ✅ |
| 23.4 | Admin: **Malware Scanner** menu (Overview, Start New Scan with progress, Scan History, Detected Threats, File Integrity, Trusted Files, Excluded Files, Settings), detection reports, and threat actions (review, false positive, trust, exclude, download, details, compare, quarantine and restore, delete) with capability, nonce, confirmation and activity log | ✅ |
| 23.5 | Schedules (full and integrity scans separately), alerts without repeats, retention, multisite checks | ✅ |
| 23.6 | Large-site and hostile-input tests, mutations, security review, documentation, readme | ✅ |

Defaults chosen when the user said "go ahead" without choosing:
- **Official checksums:** fetched from WordPress.org. Only the WordPress version and locale, and plugin slugs and versions, are sent, never files or code. This is disclosed, and can be switched off in the scanner settings.
- **Delete and quarantine:** included in 23.4, as explicit administrator actions only. Nothing is ever deleted, changed or quarantined automatically.
- **Signatures:** a local file shipped and updated with plugin releases, plus a documented filter so code can add signatures. There is no remote signature feed.

Files: `scanner/class-scan-paths.php`, `scanner/class-file-walker.php`, `scanner/class-file-hashes.php`, `scanner/class-scanner.php`. Tests: `tests/integration/test-section23-scanner.php`, run in the sandbox once with Action Scheduler (WooCommerce active) and once with WP-Cron.
