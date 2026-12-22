# Database Schema

Schema version: **1.5.0** (`MDWL_Database::SCHEMA_VERSION`, stored per site in the `mdwl_db_version` option).

| Version | Change |
|---|---|
| 1.0.0 | Initial 7 tables (Phase 1) |
| 1.1.0 | Adds `mdwl_logs.source_method`; grants `mdwl_*` capabilities to administrators (Phase 2). Tested as an upgrade from a 1.0.0 table. |
| 1.2.0 | Adds `mdwl_email_logs.details` (Phase 7). Applied by `dbDelta()` on the first request after the update; the real dev site was upgraded this way. |
| 1.3.0 | Adds the 7 malware scanner tables (Section 23.1) and the `mdwl_run_scans` and `mdwl_manage_threats` capabilities. |
| 1.4.0 | Adds `scan_jobs.files_analyzed` and `file_integrity.analyzed_with` (Section 23.2). Columns only. |
| 1.5.0 | Adds `scan_jobs.files_deleted` (Section 23.3). Column only. |

- Table names are `{$wpdb->prefix}mdwl_*`, always derived at runtime. On multisite each site has its own tables (`wp_2_mdwl_logs`, …).
- Created and updated with `dbDelta()`. The schema is checked to be dbDelta-idempotent: running it a second time reports no changes.
- Charset and collation come from `$wpdb->get_charset_collate()` (utf8mb4 on this install).
- **All `datetime` columns are UTC.** Convert them to the site timezone only when displaying.
- Indexed `varchar` columns are at most 191 characters, so they fit the 767-byte utf8mb4 index-prefix limit on older MySQL.
- Before/after snapshots (`old_values`, `new_values`) are JSON holding only the fields that changed, never full post content dumps.

## Versioning and migrations

`MDWL_Database::maybe_upgrade()` runs on `plugins_loaded`. When the schema is current it costs one autoloaded option comparison. When the stored version is behind it:
1. runs `dbDelta()` (adds tables, columns and indexes),
2. checks that every table in `MDWL_Database::TABLES` exists (14),
3. runs versioned data migrations (none yet),
4. stores the new version.

If the tables cannot be created, it returns `false` without throwing, leaves the stored version unchanged, sets a 1-hour back-off transient (`mdwl_db_install_failed`) and shows administrators an admin notice. Reactivating the plugin clears the back-off.

dbDelta never drops or renames columns. A destructive change needs an explicit migration step keyed on the old version.

## Tables

### `mdwl_logs`: activity log

| Column | Type | Notes |
|---|---|---|
| id | bigint unsigned PK AI | |
| event_key | varchar(100) | e.g. `user.login_failed` |
| event_category | varchar(50) | `users`, `content`, `plugins`, … |
| event_action | varchar(50) | `created`, `updated`, `deleted`, … |
| object_type | varchar(50) | Type of the affected object (`post`, `user`, `plugin`, `option`, `order`, …) |
| object_id | varchar(191) | A string, because objects can be keyed by slug, plugin file or option name |
| user_id | bigint unsigned | 0 for anonymous or system actions |
| username | varchar(60) | Copied at event time so history survives user deletion |
| description | text | Human-readable summary |
| old_values / new_values | longtext NULL | Masked JSON of the changed fields |
| source | varchar(191) | Who performed the action: `core`, `unknown`, `wp-cli`, `plugin:<slug>`, `mu-plugin:<slug>`, `theme:<slug>` |
| source_method | varchar(20) | How the source was established: `explicit`, `registered`, `context`, `call_stack`, `request`, `fallback` (see PROJECT.md); `import` for records imported from a plugin's own log (Section 22): `created_at` is then the original time, `request_id` is `import`, and meta holds `import_id` and `imported_by` |
| status | varchar(20) | `success`, `failure`, `info`, `warning` |
| ip_address | varchar(45) | IPv4/IPv6; empty when IP tracking is disabled |
| user_agent | varchar(255) | Truncated |
| request_id | varchar(36) | Groups events from one request |
| blog_id | bigint unsigned | |
| created_at | datetime | UTC |

Indexes: `created_at`; `(event_key, created_at)`; `(event_category, created_at)`; `(user_id, created_at)`; `(source, created_at)`; `(object_type, object_id)`; `request_id`.

### `mdwl_log_meta`: extra structured data per log row
`meta_id` PK, `log_id`, `meta_key` varchar(191), `meta_value` longtext. Indexes: `log_id`, `meta_key`.

### `mdwl_alert_queue`: alert queue and notification history
`id`, `rule_key`, `log_id`, `dedupe_key` (suppresses duplicate alerts), `recipients`, `subject`, `payload`, `status` (`pending` queued, `sending` claimed by a sender, `sent` accepted by the mail transport, `failed` after 3 attempts, `digest` waiting for the digest, `digested` included in one), `attempts`, `last_error`, `scheduled_at`, `sent_at` NULL, `created_at`, `updated_at`.
Indexes: `(status, scheduled_at)`, `dedupe_key`, `log_id`.

### `mdwl_event_registry`: known and custom event types
`id`, `event_key` **UNIQUE**, `event_category`, `event_action`, `label`, `source` (the source given at registration, which becomes the attributed source of those events; empty for this plugin's built-in generic events), `support_level` (`supported`/`partial`/`unsupported`), `is_enabled`, `created_at`, `updated_at`.

### `mdwl_plugins`: plugin inventory
`id`, `plugin_file` **UNIQUE**, `plugin_slug`, `plugin_name`, `plugin_version`, `plugin_author`, `is_active`, `is_network_active`, `monitoring_enabled`, `monitoring_mode`, `integration_key`, `discovery_status`, `last_scanned_at` NULL, `last_activity_at` NULL, `created_at` (the discovery date), `updated_at`.

- `monitoring_mode`: `discovered`, `scanning`, `generic`, `specialized`, `partial`, `unsupported`, `disabled`, `error`.
- `discovery_status`: `present` or `removed`. Rows for deleted plugins are kept and marked `removed`, so their history is preserved.

### `mdwl_plugin_capabilities`: what was detected for each plugin
`id`, `plugin_id` (0 = unattributed), `capability_type` (`post_type`, `taxonomy`, `option`, `rest_namespace`, `cron_hook`, `capability`; `log_interface`, `log_candidate` from Section 22), `capability_key` varchar(191), `capability_label`, `detection_method` (`registration_hook`, `rest_route_callback`, `hook_callback`, `post_type_capabilities`, `own`, `unattributed`; `adapter`, `name_pattern`, `table_name` from Section 22), `monitoring_status` (`generic`, `unsupported`; `specialized` from Phase 6; `import` from Section 22), `integration_version`, `last_verified_at` NULL, `created_at`.
**UNIQUE** `(plugin_id, capability_type, capability_key)`.
REST data is stored at the namespace level (short keys). Any key longer than 191 characters, such as a very long cron hook name, is truncated.
A scan deletes stale rows only for capability types it could fully see in that request, and only for active plugins. Registered settings are visible only in admin requests, and an inactive plugin's registrations are not loaded, so those rows are kept.

### `mdwl_email_logs`: `wp_mail()` activity
`id`, `source`, `recipients` (JSON), `sender`, `subject`, `headers` (masked JSON, auth headers removed), `attachments` (JSON of file names only), `attachment_count`, `status`, `error_message`, `body_preview` (NULL unless the opt-in setting is on), `related_object_type`, `related_object_id`, `user_id`, `request_id`, `blog_id`, `details` (JSON: `email_type`, `handled_by`, `pre_wp_mail_filters`, `exception_code`), `created_at`, `updated_at`.
Each email is written once, with its result. `headers` keeps From, To, Cc and Bcc as given; addresses in other headers (such as Reply-To) are partially redacted.
`status`: `attempted`, `accepted` (accepted by the mail transport, which does **not** mean delivered), `failed`, `short_circuited` (another plugin handled the mail through `pre_wp_mail`), `delivered` (only when a provider integration confirms delivery).
Indexes: `created_at`, `(status, created_at)`, `(source, created_at)`, `(related_object_type, related_object_id)`, `request_id`.

### Malware scanner tables (Section 23)
They are created on every site, but only the main site uses them: on a network, files are shared, so only super administrators scan, from the main site. No file content is stored; scan results keep at most a short, masked code snippet.

- **`mdwl_scan_jobs`**: one row per scan.
  - Columns: `scan_type` (full, core, plugins, themes, uploads, custom, quick, deep), `status` (queued, running, completed, failed, cancelled), `trigger_type`, `user_id`, `roots` (JSON), `options` (JSON), `state` (the walker's resumable position and, after the walk, the integrity check queue and outcome (`checks.summary`: core and each plugin verified, unverified or disabled; themes unverified), JSON), `claimed_by` and `heartbeat_at` (the batch currently working on it), counters (`files_scanned`, `files_analyzed` (content checked by the detection engine), `files_skipped`, `files_new`, `files_modified`, `files_deleted`, `detections`, `errors`, `bytes_scanned`, `batches`), `scanner_version`, `last_error`, `started_at`, `finished_at`, `created_at`.
  - Indexes: `status`, `created_at`.
- **`mdwl_scan_results`**: findings.
  - Columns: `job_id`, `path_hash` (sha1 of the path), `file_path`, `file_type`, `area`, `category`, `signature_id`, `threat_name`, `severity` (critical, high, medium, low, info), `match_type` (signature, heuristic, integrity, scanner), `reason`, `line_number`, `snippet` (masked), `file_size`, `file_mtime`, `file_hash`, `fingerprint` (path, rule and file hash: a later scan that finds the same thing updates the row instead of adding one), `status` (open, reviewed, false_positive, resolved; a cleaned file's findings become resolved and are reopened if the same content returns; an administrator's decision is kept), `scanner_version`, `created_at`, `updated_at`.
  - Indexes: `job_id`, `(status, severity)`, `path_hash`, `fingerprint`.
- **`mdwl_file_integrity`**: the baseline.
  - Columns: one row per scanned file, with `path_hash` (unique), `file_path`, `area` (core, plugins, themes, uploads, content, custom, other), `component` (plugin or theme folder), `file_size`, `file_mtime`, `file_perms`, `md5`, `sha256`, `status` (baseline, new, modified, unchanged, deleted), `analyzed_with` (engine and signature version that last checked the content: an unchanged file is checked again only when this changes), `last_job_id`, `first_seen_at`, `last_seen_at`, `changed_at`.
  - Indexes: `(area, component)`, `status`, `last_job_id`.
- **`mdwl_trusted_files`**: files an administrator approved.
  - Columns: `path_hash`, `file_path`, `sha256` (trust is tied to that exact content), `reason`, `user_id`, `created_at`.
- **`mdwl_scan_exclusions`**: excluded paths.
  - Columns: `pattern`, `pattern_type` (`path`: a file or a directory and everything in it; `glob`: matched against the full path and the file name), `reason`, `user_id`, `created_at`.
- **`mdwl_malware_signatures`**: the local signature database. `MDWL_Signatures::sync()` replaces the bundled rows when the plugin ships a new signature version (`mdwl_signatures_version` option); extra signatures come from the `mdwl_scanner_signatures` filter and are validated (regex compiles, sha256 is 64 hex characters, known severity).
  - Columns: `signature_id` (unique), `name`, `signature_type`, `pattern`, `file_types`, `category`, `severity`, `description`, `source`, `version`, `is_enabled`, `updated_at`.
- **`mdwl_scan_actions`**: what administrators did with findings.
  - Columns: `result_id`, `job_id`, `action`, `file_path`, `user_id`, `details`, `created_at`.

## Options

| Option | Purpose |
|---|---|
| `mdwl_db_version` | Installed schema version (per site) |
| `mdwl_settings` | Settings array; defaults in `MDWL_Plugin::DEFAULTS`: `delete_data_on_uninstall` (false), `email_body_preview` (false), `ip_tracking` (`full` / `anonymized` / `off`, default `full`), `store_user_agent` (true), `mask_keys` (extra field names to mask), `excluded_events` (event-key patterns such as `comment.*` that are never stored) |
| `_transient_mdwl_db_install_failed` | 1-hour back-off after a failed install; logging is skipped while it is set |
| `_transient_mdwl_last_log_error` | Most recent failed log write (message and time), kept for 1 day for the admin UI |
| `mdwl_rescan_pending` | Set by plugin lifecycle events; the next admin page load runs a scan and clears it |
| `mdwl_last_scan` | Summary of the last scan: time, counts, duration, or the error |
| `mdwl_disabled_plugins` | Slugs of plugins with monitoring switched off (autoloaded, read by the logger) |
| `mdwl_rest_snapshot` | REST namespace → owning component, with the time and active-plugins hash (not autoloaded) |
| `_transient_mdwl_scan_lock` | Prevents concurrent plugin-discovery scans (5 minutes) |
| `_transient_mdwl_sums_*` | Official checksum files: core for 1 day, plugin releases for 7 days, "not available" for 1 day. Failed requests are not cached. Removed on uninstall with every `mdwl_` transient |
| `mdwl_signatures_version` | Version of the bundled signatures copied into `mdwl_malware_signatures` |
| `mdwl_scanner_settings` | Malware scanner settings, not autoloaded: `batch_size` (20–2000, default 200), `time_limit` (5–60 s, default 20), `max_file_mb` (1–50, default 5), `extensions`, `custom_dirs` (validated to sit inside a WordPress directory), `official_checksums` (default on), `schedule_full` and `schedule_integrity` (off, daily, weekly, monthly, custom; default off), `schedule_days` (1–90, default 3), `keep_days` (7–3650, default 180) |
| `mdwl_scanner_schedule_state` | Unix time each scheduled scan kind (`full`, `integrity`) last started. Not autoloaded |
| `mdwl_scanner_last_cleanup` | Unix time of the last scan-history cleanup (daily). Not autoloaded |
| `mdwl_quarantine_key` | Random part of the quarantine folder name (`uploads/mdwl-quarantine-<key>/`). The folder and its copies are removed on full uninstall |
| `_transient_mdwl_scanner_notice_<user>` | One-time notice after a Malware Scanner action (1 minute) |

WP-Cron: `mdwl_daily_reconcile` (daily scan). Malware scans use `mdwl_scan_batch` (through Action Scheduler when available) and `mdwl_scan_watchdog`, both with the job ID as argument; they exist only while a scan runs. It is scheduled on activation and re-checked on admin_init, and removed on deactivation.

Capabilities are stored in the site's roles option, not in plugin tables. They are added on activation or upgrade and removed only by an opt-in uninstall.

## Lifecycle

| Event | Effect on data |
|---|---|
| Activation | Creates tables and default settings. Safe to repeat. Network activation sets up every site. |
| New site (network active) | Sets up that site's tables |
| Deactivation | Unschedules `mdwl_*` cron hooks only. **No data is deleted.** |
| Uninstall (default) | **Logs and settings are preserved.** |
| Uninstall with `delete_data_on_uninstall` | Drops that site's tables and deletes its `mdwl_*` options and transients. Decided separately for each site. |
| Site deleted (multisite) | The site's `mdwl_*` tables are dropped along with its core tables |
