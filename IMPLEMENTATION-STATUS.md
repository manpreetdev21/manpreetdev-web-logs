# Implementation Status

| Phase | Scope | Status |
|---|---|---|
| 1 | Foundation and database | ✅ Complete, tested (2026-12-11) |
| 2 | Central logger and privacy | ✅ Complete, tested (2026-12-11) |
| 3 | Automatic plugin discovery | ✅ Complete, tested (2026-12-11) |
| 4 | WordPress Core monitoring | ✅ Complete, tested (2026-12-22) |
| 5 | Admin dashboard | ✅ Complete, tested (2026-12-22) |
| 6 | WooCommerce | ✅ Complete, tested (2026-12-22) |
| 7 | Universal email and forms | ✅ Complete, tested (2026-12-22). Contact Form 7 done; WPForms and Gravity Forms moved to phase 8 |
| 8 | Specialized integrations | ✅ Code complete (2026-12-22). ACF tested with ACF PRO 6.8.10. WPForms, Gravity Forms, Elementor and WooCommerce Bookings written from their documentation, checked against stand-ins only; real-plugin testing pending (user's decision) |
| 9 | Alerts, retention and export | ✅ Complete, tested (2026-12-22). Admin screens restyled at the user's request |
| 22 | Third-party plugin log detection and import (user-added) | ✅ Complete, tested (2026-12-22). Action Scheduler is the only importable log so far |
| 23 | Malware scanner (user-added) | ✅ 23.1–23.6 complete and tested (2026-12-22): foundation, detection, integrity, Malware Scanner menu and actions, schedules and alerts, hardening |
| 10 | Multisite, security and performance | ✅ Complete, tested (2026-12-22). Plugin Check and PHP versions other than 8.4 not run (need downloads) |

## Section 23: Malware Scanner (user-added, mandatory)

The sub-phase plan and the defaults chosen are in PROJECT.md. **23.1–23.6 are done.** The scanner has its own admin menu, **Malware Scanner**. The notes for each sub-phase follow, newest first.

### 23.6 Done: hardening, review, documentation
- `tests/integration/test-section23-hardening.php`: **⟨H⟩ passed**.
  - Hostile file names (a quote with `onmouseover`, Unicode, `&amp;`, upper-case `.PHP`, hidden and double-dot names) are all scanned and found, and are escaped on the list, detail and integrity screens. File content with `</textarea></pre><script>` appears only escaped.
  - Broken PHP, 200 KB of binary data, 50,000 nested brackets, 3 MB single-line strings and five backtracking-bait files (repeated `$_POST[`, `base64_decode(`, `\x41`, `chr(1).`, iframe tags) are analyzed in bounded time with no errors and no regular-expression failure.
  - A file over the size limit is reported as not analyzed (info) and never read.
  - 3,000 files: ⟨L⟩.
- Covered earlier and still passing: symbolic links (reported, never followed, refused by file actions), `..` and paths outside WordPress, NUL bytes, interrupted and resumed scans, dead batches taken over, damaged scan state failing cleanly, every installed plugin scanned, memory under 128 MB.
- **Security review** of every request entry point of the scanner:
  - `admin-post.php?action=mdwl_scanner`: nonce per action (`mdwl_scanner_<do>`), capability per action (`mdwl_run_scans`, `mdwl_manage_threats`, `mdwl_manage_settings`) through `MDWL_Scanner::can()`, which on Multisite also requires a super administrator on the main site; quarantine, delete, restore and restore official copy also need the ticked confirmation; every action is recorded in `scan_actions` and the activity log.
  - `admin-ajax.php?action=mdwl_scan_status`: nonce and capability; it only returns counters and advances the active scan.
  - Every file action re-validates the stored path (`validate_file()`: real path, inside WordPress, not a link) and refuses `wp-config.php` and Web Logs' own files; restore refuses to overwrite and refuses a changed quarantined copy (sha256); official copies are written only when they match the official md5.
  - Downloads are sent as `application/octet-stream` with `nosniff` and a `.txt` name, never served from uploads; the quarantine folder has a random name and deny rules for Apache and IIS plus an index file.
  - All output is escaped; snippets are masked when stored and escaped when shown; diffs are of masked text.
  - Scanned files are never included or executed (tripwire checked in 23.1). External requests go only to WordPress.org, carry versions, locale and slugs only, and stop when "Official checksums" is off.
- **Docs:** readme (scanner description, FAQ on external requests and on antivirus, privacy), CHANGELOG, EVENT-COVERAGE, PROJECT, DATABASE-SCHEMA.

### 23.5 Done: schedules, alerts, retention, multisite
- **Schedules** (Scanner Settings): a full scan and an integrity check (a Quick scan: stored hashes plus official checksums), each off, daily, weekly, monthly or every 1–90 days. The hourly Web Logs task starts a due scan in the background (`trigger_type` = scheduled, no user), one at a time, never beside a running scan, with half an hour of slack so an hourly check never slips a day. A due full scan also counts as the integrity check. State: `mdwl_scanner_schedule_state`.
- **Alerts:** two new rules in **Web Logs → Email Alerts**, sharing recipients, throttling, retries and history with the other alerts: "high-risk threat or modified core file" (immediate by default) and "suspicious file" (off by default). They follow `scanner.threat_detected` and `scanner.suspicious_file`, which are raised only for findings not seen before, so a detection is never emailed twice. Alerts carry the path and threat, never code. Email alerts as a whole stay off until an administrator turns them on.
- **Retention:** daily, `keep_days` (7–3650, default 180): resolved and deleted findings, baseline rows of long-deleted files, and finished scans that no finding refers to (never the latest completed scan). Open findings, reviewed and false-positive decisions, quarantined files, trusted files, exclusions and the action history are kept. At most 20,000 rows per table per day.
- **Multisite:** only super administrators, only on the main site (whose tables hold scan data); the menu is not registered for anyone else; schedules run on the main site only.
- **Uninstall:** with "delete all data on uninstall", the quarantine folder and its copies are removed before the options.
- `tests/integration/test-section23-schedule.php`: **21/21, twice**. `test-phase10-multisite.php`: 3 new scanner checks, all passing.

### 23.4 Done: Malware Scanner menu and actions
- Top-level **Malware Scanner** menu (shield icon): Security Overview, Start New Scan (live progress, cancel, resume), Scan History, Detected Threats (filters by status, severity, detection type, area; detail report with `&result=ID`), File Integrity, Trusted Files, Excluded Files, Scanner Settings.
- Detection report: path, signature or rule, severity, category, reason, line, masked snippet, hash, size, dates, scanner version, a recommendation and the actions.
- Actions (`MDWL_Threats`), each recorded with the acting administrator: mark reviewed, false positive (kept by later scans), reopen; trust exact content (and remove trust); exclude a path or pattern (outside paths and catch-all patterns refused); quarantine (moved to `uploads/mdwl-quarantine-<random>/`, random name without an executable extension, sha256 checked, restorable); restore; delete (hash and size kept); download a copy; compare with the official copy (diff of masked text); restore the official copy (verified against the official md5; the current file is quarantined first).
- Events: `scanner.threat_reviewed`, `scanner.false_positive`, `scanner.threat_reopened`, `scanner.file_trusted`, `scanner.trust_removed`, `scanner.file_excluded`, `scanner.exclusion_removed`, `scanner.file_quarantined`, `scanner.file_restored`, `scanner.file_deleted`.
- `tests/integration/test-section23-threats.php`: **42/42**. It runs the real admin-post and AJAX handlers. An editor gets no screen and no action; requests without a nonce or confirmation change nothing. Protected-path checks use only disposable copies in the sandbox.
- Real site: all 8 screens and a detail URL return HTTP 200 with no PHP errors and no Apache log lines.

### 23.3 Done: file integrity
- **Schema 1.5.0:** `scan_jobs.files_deleted`.
- `MDWL_Integrity`: core checksums from api.wordpress.org for the installed version and locale (modified PHP/JS high, other modified and missing executables medium, unexpected files in wp-admin and wp-includes); WordPress.org plugin checksums from downloads.wordpress.org (modified executables medium, missing low, unexpected executables medium); "could not verify" for themes, premium plugins and outages, never clean; "disabled" when the setting is off.
- Requests send only versions, locale and slugs, with a `WordPress/<version>` user agent. Responses are cached (a 404 for one day); failures are not cached.
- Deleted files are marked in the baseline, counted and their findings resolved. New, changed, permission-changed and deleted configuration files (`wp-config.php`, `.htaccess`, `.user.ini`, `php.ini`) are reported; `wp-config.php` one level up only where WordPress would load it.
- Integrity runs as the last phase of each scan, one unit per step, resuming across batches.
- `tests/integration/test-section23-integrity.php`: **36/36**, with WP-Cron and with WooCommerce.

### Mutations (23.3–23.5)
⟨M⟩

### Known limitations (23.3–23.6)
- Not real-time: files are checked when a scan runs. Scheduled scans start through WordPress scheduled tasks, so a site with no visits starts them late.
- WordPress.org publishes no theme checksums and none for premium plugins: those are "could not verify". Bundled themes and plugins inside wp-content are not compared with core checksums.
- Official copies of core files are fetched for the en_US release only; other locales can compare but not restore core files.
- Retention removes at most 20,000 rows per table per day.
- A quarantined copy keeps the file's content; it is protected by deny rules and a random folder name. On servers that ignore both (for example nginx without matching rules), the copy is still not executable because it has no PHP extension.

### 23.2 Done: detection engine
### 23.2 Done: detection engine
- **Schema 1.4.0:** `scan_jobs.files_analyzed` and `file_integrity.analyzed_with` (columns only).
- **Signatures** (`MDWL_Signatures`):
  - 20 bundled signatures: request-driven eval/assert/create_function, encoded eval payloads, `preg_replace /e`, request-driven shell commands and file writes, known web shells (WSO, c99/r57, Alfa, Indo Xploit, b374k), Leaf mailer, WP-VCD, injected JavaScript, packed JavaScript (low), search-engine redirect rules in `.htaccess`;
  - copied to `mdwl_malware_signatures` when the bundled version changes; extra signatures (regex or sha256) through the `mdwl_scanner_signatures` filter, validated first, invalid ones ignored;
  - key words in the patterns use character classes, so the plugin's own file never matches its signatures.
- **PHP analyzer** (`MDWL_PHP_Analyzer`): works on `token_get_all()` tokens and never runs code.
  - Follows request input (`$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, `HTTP_*` headers, `$GLOBALS['_GET']`) through assignments into eval/assert, shell functions and backticks, include/require, callbacks (`call_user_func`, `array_map`, `array_filter` and others, at the right argument), dynamic calls (`$f()`), `create_function` and file writes.
  - Clears input on sanitizing calls (`intval`, `absint`, `basename`, `sanitize_*`, `esc_*`, `escapeshellarg` and others), casts, `isset()`/`empty()`, a table lookup (`$map[ $_GET['k'] ]`), closures, and a fixed name prefix (`'handle_' . $x`, `WP_PLUGIN_DIR . "/$p"`, `array( __CLASS__, "action_$x" )`).
  - Recognizes hidden function names (split strings, `strrev`, `str_rot13`), decode chains, long encoded strings, long `\x` escapes and `chr()` chains.
  - Weak signs are scored together: one alone is never a finding; eval of dynamic code plus an obfuscation sign is high.
- **JavaScript and HTML** (`MDWL_JS_Analyzer`): executed or written decoded scripts, referrer/user-agent conditional redirects, hidden iframes with a remote source, scripts from bare IP addresses, scripts in SVG images.
- **File rules** (`MDWL_File_Rules`): double extensions and executable files in uploads (except empty "silence is golden" files), `.htaccess` handlers that make uploads run PHP, PHP in image files (uploads and deep scans also read media files), hidden executable files, `auto_prepend_file`/`auto_append_file` (known firewalls excepted), world-writable PHP files (not on Windows, where permissions mean nothing).
- **Results** (`MDWL_Detector`):
  - severity, signature or heuristic, category, reason, line number, file hash, size and scanner version;
  - snippet: a short window, encoded runs replaced by "[encoded data, N characters]", credentials masked when stored;
  - a heuristic on a line a signature already explains is dropped; at most 20 findings per file;
  - fingerprint (path, rule, file hash): a later scan updates the same row, keeps "false positive" and "reviewed", and reopens a resolved finding when the same content returns;
  - when a file is analyzed again, its old findings that no longer match become resolved;
  - files larger than the analysis limit are hashed and reported as "not analyzed" (info).
- **Scanner integration:** unchanged files are analyzed again only when the engine or signature version changes (`analyzed_with`); trusted files (path and sha256) are skipped and their findings resolved; trust ends when the content changes.
- **Activity log:** `scanner.threat_detected` (critical/high, warning) and `scanner.suspicious_file` (medium, info), one entry per file, only for findings not seen before.

### Tests run (23.2)
- `tests/integration/test-section23-detection.php`: **28/28 passed**, with WP-Cron and with WooCommerce (Action Scheduler).
  - 28 malicious samples (24 in a plugin folder, 4 in uploads), all found with the expected severity, match type and category; 17 harmless controls using the same functions, none reported.
  - Samples are inert text built at runtime (no malware stored in the repository), written only to the sandbox, never executed (tripwire checked).
- **False positives on real code:** WordPress 7.2 core (wp-admin, wp-includes), WooCommerce, Contact Form 7, ACF Pro and Web Logs itself: 9,156 files analyzed in about 105 s, **0 findings**. The first run reported 49 critical, 4 high and 5 medium; every rule behind them was corrected (callback argument position, table lookups, fixed prefixes, closures, `new $class`, iframe without a remote source, the signature file matching itself) and each correction has a harmless control in the test.
- `test-section23-scanner.php` (23.1): 61/61, twice. Plugins scan 63–70 s first time (now also analyzed), 5.1–5.5 s again; peak memory 70 MB (WP-Cron), 106 MB (WooCommerce).
- **Mutations: 18/18 caught**, after four test controls were added for the first-round survivors (sanitizer, `isset()`, encoded run in snippet, iframe without a remote source). Masking moved to one place (`add_result()`), which is the one mutated.

### Known limitations (23.2)
- Heuristics read one file at a time: input passed between files or through functions is not followed. Signatures and file rules cover the common one-file backdoors.
- The bundled signature list is small (20) and updated only with plugin releases; there is no remote feed (by design, see PROJECT.md).
- Encrypted or heavily packed malware with no decoder in the file is found only by the encoding signs (low or medium) or a sha256 signature.
- JavaScript checks are patterns, not a parser; minified code is matched as text.
- About 87 files/s for a first analysis on this machine.

### 23.1 Done: foundation
- **Schema 1.3.0:**
  - 7 tables (`scan_jobs`, `scan_results`, `file_integrity`, `trusted_files`, `scan_exclusions`, `malware_signatures`, `scan_actions`);
  - the `mdwl_run_scans` and `mdwl_manage_threats` capabilities;
  - the real dev site upgraded through the normal path.
- **Access:** `MDWL_Scanner::can()` requires the capability; on Multisite it also requires a super administrator, because files are shared by every site. Scans start only from the main site.
- **Paths** (`MDWL_Scan_Paths`):
  - only directories WordPress is configured to use (core, wp-content, plugins, mu-plugins, themes, uploads) and custom directories inside them;
  - everything is compared after `realpath()`;
  - `..`, NUL bytes, look-alike prefixes (`/www2` vs `/www`) and paths outside WordPress are refused;
  - `validate_file()` also refuses links and any path that differs from its real path; 23.4 will use it before every file action.
- **Scan types:**
  - core: root files plus wp-admin and wp-includes;
  - plugins, themes, uploads and custom;
  - quick: code and configuration files, cached hashes;
  - full;
  - deep: every file type, re-hashed, 4× size limit;
  - nested directories are never walked twice.
- **Walker** (`MDWL_File_Walker`):
  - its position is a small array saved after every 50 entries, so a scan resumes after a crash, repeating at most 50 entries;
  - symbolic links are reported as information and never followed;
  - unreadable directories are reported;
  - exclusions (paths and globs) skip whole directories.
- **Hashing** (`MDWL_File_Hashes`):
  - md5 and sha256 from one 1 MB-chunked read, so files are never loaded whole;
  - the first scan becomes the baseline, so nothing is reported as "new";
  - later scans report new, modified and permission-changed files;
  - a file with the same size and modification time reuses its hashes (deep scans re-hash);
  - one query per chunk reads the baseline, and one marks unchanged files.
- **Jobs** (`MDWL_Scanner`):
  - one scan at a time, and simultaneous starts back off;
  - background batches through Action Scheduler when available, otherwise WP-Cron;
  - each batch claims the job, so two workers never run it, and takes over a claim older than 3 time limits;
  - each batch is limited by time (default 20 s), files (default 200) and 75% of the memory limit, and always moves at least one chunk forward;
  - a watchdog event resumes a broken chain after 10 minutes;
  - administrators can cancel and resume;
  - a damaged saved position or options fail the scan cleanly;
  - deactivation removes queued batches, and the scan can be resumed later;
  - scanned files are opened for reading only, never included or executed (tested with a tripwire file).
- **Settings:** bounded values; custom directories validated; extensions cleaned; changes recorded with old and new values.
- **Activity log events:** scan started, completed (with counts), failed, cancelled; settings changed.

### Tests run
- `tests/integration/test-section23-scanner.php`: **61/61 passed**, twice:
  - with WooCommerce active (Action Scheduler runs the batches);
  - with WP-Cron.

  The 2 symbolic-link checks are skipped on this machine, because Windows without Developer Mode cannot create links.
- Timed scan of the sandbox's installed plugins:

| Measure | Result |
|---|---|
| First scan | 6,087 files hashed (57 MB), 1,030 non-code files skipped, 53 s in 15 batches |
| Rescan with cached hashes | 4.5–5.3 s (was 49 s before the per-chunk queries) |
| Peak memory | 44 MB (WP-Cron), 81 MB (WooCommerce loaded) |

- **Mutations:** 12/12 caught:
  - look-alike prefix;
  - `..` accepted;
  - NUL byte;
  - nested roots;
  - two workers;
  - duplicate scans;
  - cancel leaves batches;
  - time limit ignored;
  - deep scan reuses stale hashes;
  - permission change missed;
  - non-recursive root descends;
  - damaged state/options. This one was missed at first: the `try/catch` also failed the damaged position, so a damaged-options check was added.
- **Regression:** every earlier suite passes.
  - Three assertions that hard-coded 7 tables, 6 capabilities and schema 1.2.0 now read the values from the code.
  - Counts: P1 36, P2 120, P3 115, P4 96, P5 121, P6 84 + 84, P7 81, P8 55, P9 159, Section 22 65, multisite 42, performance 21.
- The real-site snapshot is unchanged after the suite: 14 tables and 8 administrator capabilities, after the upgrade.

### Security review
- No scanned file is ever included, required or evaluated: reads only (`fopen` in `rb` mode, `stat`, `scandir`).
- Every path comes from `scandir()` under a real root or from validated settings. Nothing comes from request input yet: the admin endpoints come in 23.4.
- Snippets stored with findings will go through `MDWL_Privacy::mask_string()`.
- There are no external requests yet: official checksums come in 23.3, and can be switched off.

### Known limitations (23.1)
- Symbolic-link handling is implemented but untested on this machine (no Developer Mode).
- A file added to or removed from a directory between two batches can shift the walker's position in that directory by one entry until the next scan (noted with `ponytail:`).
- The first scan of a large site is bound by disk and one insert per file: about 115 files/s here.
- Extra theme directories from `register_theme_directory()` are scanned only when added as custom directories.
- Scanner tables are created on every site of a network but used only on the main site.

## Phase 10: Multisite, Security and Performance

### Done
- **Multisite isolation:**
  - each site has its own tables, and every row stores `blog_id`;
  - `MDWL_Database::ready()` stops all logging, email logging included, on sites where Web Logs is not set up (for example, a site created while the plugin was not network-active);
  - the per-request de-duplication fingerprint includes `blog_id`;
  - the discovery option cache resets on `switch_blog`.
- **Network events:**
  - `network.site_created` and `network.site_deleted` always go to the main site's log;
  - a deleted site's Web Logs tables are dropped together with its other tables;
  - `user.removed_from_site` is recorded in the affected site's log;
  - super admin grant and revoke are recorded in the main site's log.
- **Network Admin → Web Logs** (`admin/class-network-page.php`):
  - for super administrators only (`manage_network_options`);
  - per-site counts, 50 sites per page, with links to each site's own Web Logs;
  - counts only, never entry text;
  - every `switch_to_blog` is restored in a `finally` block.
- **Translations:**
  - event labels are registered once `after_setup_theme` fires, through `MDWL_Logger::register_events()`, which removes 173 early translation calls and so the WordPress 6.7+ "translation loading triggered too early" notice;
  - an event logged earlier still flushes the queued registrations first, so it keeps its category and label.
- **Performance:**
  - an event's metadata is written in one multi-row INSERT, so each event costs 2 queries in total;
  - the Logs screen loads a page's users with one query and remembers deleted users: 103 → 8 queries;
  - the user filter dropdown uses one `get_users()` call.
- **Readiness:**
  - WooCommerce note strings go through `translate()`, not `__()` with WooCommerce's text domain;
  - the raw `$_GET` read in the notice loop is sanitized;
  - readme.txt gains Installation, FAQ and multisite privacy text;
  - `WC tested up to: 11.1.2`;
  - `.distignore`, `.gitignore` and `README.md` added.
- **GitHub push protection:** fake credentials in tests are now built at runtime, so no secret-shaped literal is committed.

### Tests run
- `tests/integration/test-phase10-multisite.php`: **42/42** on a subdirectory network (sandbox, Contact Form 7 network-active).
- `tests/performance/test-phase10-performance.php`: **21/21**. Measured on this machine (Windows, MySQL 8.4; every insert is committed to disk):

| Measure | Result |
|---|---|
| Front-end page view | 14 queries in total, **0 by Web Logs** |
| Translations before `after_setup_theme` | **0** |
| Logging 5,000 events | 14.5 ms and 2.00 queries per event; peak memory 46 MB |
| List queries on 200,000 entries | 1–66 ms; free-text search 623 ms |
| Overview data | 189 ms |
| Logs screen | 46 ms, 8 queries (50 distinct users, most deleted) |
| Export | 10 batches of 500 in 32 ms |
| Cleanup | 5,000 old entries in 5 batches, 554 ms; no orphaned metadata |

- Phase 2: 120/120, with 2 new checks: deferred registration, and metadata types in the single insert.
- Every earlier suite still passes:
  - P1: 36;
  - P2: 118 before the new checks;
  - P3: 115;
  - P4: 96;
  - P5: 121;
  - P6: 84 with HPOS, 84 with posts storage;
  - P7: 81;
  - P8: 55;
  - P9: 159;
  - Section 22: 65.
- The real-site snapshot is unchanged against the baseline.
- **Mutations:**
  - multisite: 9/9 caught;
  - translation and performance: see the run below.

### Security review
- Static review of the 36 shipped PHP files found:
  - no PHP 8-only syntax;
  - no missing ABSPATH guards;
  - no external URLs;
  - no debug output.
- Accepted with justification:
  - `set_time_limit` in long export and cleanup batches;
  - `php://output` for downloads;
  - `unserialize` with `allowed_classes => false`.
- The network page checks its capability before reading anything, and site administrators cannot reach another site's screens or entries.

### Known limitations
- Tested only on PHP 8.4, WordPress 7.2 and MySQL 8.4. `Requires PHP: 7.4` is based on a static syntax check. The Plugin Check plugin was not run.
- Archiving, spamming or deactivating a site is not recorded yet.
- Actions in Network Admin land in the main site's log, because Network Admin runs in the main site's context.
- Free-text search scans the table: 0.6 s on 200,000 entries. It is acceptable, but other filters are faster.
- There is no POT file: there is no wp-cli here, and WordPress.org builds translations from the code.

## Section 22: Third-Party Plugin Logs

Added by the user on 2026-12-22. Parts A, B and H were mostly covered by phases 3–4. This work adds C, D, E, F and G.

### Done
- **F. Adapter architecture** (`includes/class-adapters.php`):
  - `MDWL_Adapter` defines: plugins supported, availability, tested flag, live hooks, coverage (supported / partial / unsupported), documented log interfaces, and import in batches.
  - `MDWL_Adapters` is the registry, filled through `mdwl_register_adapters`.
  - The 7 existing integrations are described as built-in adapters. Their coverage comes from the event registry; untested ones report every event as partial.
- **Isolation:**
  - `guarded()` callbacks and `MDWL_Adapters::guard()` catch every Throwable.
  - Errors are stored per adapter in `mdwl_adapter_errors` (masked, with a count), never in the activity log, never thrown into the host plugin.
- **D. Import** (`MDWL_Logger::import()` and the import runner in `MDWL_Adapters`):
  - Imports go through the normal pipeline (masking, exclusions, per-plugin disable).
  - Each record keeps its original `created_at` and its source. It is marked `source_method = import` and `request_id = import`.
  - Nothing comes from the current request: no current user, no IP address, no user agent.
  - The `import` marker cannot be passed to `log()`.
  - Batches of 100 run on WP-Cron, with a resumable cursor. Records are de-duplicated by `import_id`.
  - Errors stop the import with a status. Every finished import is logged as `system.logs_imported`.
  - Imported events never queue alerts.
- **Action Scheduler adapter** (`integrations/action-scheduler/`):
  - Live: failed and timed-out actions are recorded as `action_scheduler.action_failed`. They are attributed to the plugin whose callback is hooked, otherwise to the plugin that bundles Action Scheduler.
  - Import: failed actions last changed before live monitoring started (`mdwl_adapter_live_since`), with their Action Scheduler log messages.
  - It uses the public API only. Action Scheduler's data is never changed.
- **C. Detection** (`discovery/class-log-detector.php`, run inside the plugin scan only):
  - documented interfaces of available adapters (`log_interface`);
  - post types, REST routes and tables named like logs (`log_candidate`). These are found by name only and never read or imported. Tables are attributed only when the name starts with an installed plugin's slug.
- **G. Statuses:**
  - **Fully supported**: specialized and tested.
  - **Partially supported**: untested integrations, or partial coverage.
  - **Log import supported**: a new mode, or an extra badge when live support also exists.
  - **Error**: an adapter error in the last 24 hours.
  - Generic, Unsupported and Disabled are unchanged.
  - The Integrations screen is now built from the adapter registry.
- **E. Integration Assistant** (a new tab on each plugin in Plugin Monitor). It shows:
  - status, coverage, last scan and last activity, and a rescan button;
  - monitoring methods, with what was detected and what is recorded;
  - logging interfaces and possible log storage;
  - events by support level for each adapter;
  - why no automatic integration exists, and how to add an adapter;
  - import controls and progress;
  - adapter errors.
- The Logs screen labels imported records **Imported**.

### Tests run
- `tests/integration/test-section22-adapters.php` (sandbox with WooCommerce and Action Scheduler 4.0.0): **65/65**.
- 18 mutations (deliberate code breaks): **18 caught**. Two were missed at first because the test had gaps: the import's IP address in the command-line test, and the table-owner exact match. The test was extended and both are now caught.
- Regressions:
  - P1 36, P2 118, P3 115, P4 96, P5 121;
  - P6 84/84 HPOS and 84/84 posts storage;
  - P7 81, P8 55;
  - P9 80 (Action Scheduler) and 79 (WP-Cron).
  - All pass. Six P5–P8 assertions were updated for the renamed labels ("Specialized integration" → "Fully supported (tested)"); the counts are unchanged.
- Real site:
  - snapshot unchanged against the baseline;
  - smoke test: 19 screens, including the assistant tab, all returned 200 with 0 PHP errors and 0 new error_log lines;
  - Chrome visual check of the assistant and Integrations screens.

### Bugs found and fixed during the work
- A record without an `import_id` caused a PHP warning (`wp_list_pluck`). Now `array_column`.
- `mdwl_adapter_live_since` was written for every available adapter and not autoloaded. Now it is written only for importing adapters and autoloaded, so it costs no extra query per request.
- The assistant on Web Logs' own page would have said "no automatic integration". It now explains that Web Logs logs itself.

### Security review
- Starting an import needs `mdwl_manage_settings` and a nonce, and the adapter key is sanitized. Only registered, available, importing adapters can start.
- The assistant is part of Plugin Monitor (`mdwl_view_logs`). The import button is shown only to settings managers. Every value is escaped, and adapter error text is masked before it is stored.
- Table detection runs a prepared `SHOW TABLES LIKE` query and reads no rows. No files are opened, and no plugin code is run or included.
- Imports use only documented APIs, never change the source, never alert, and cannot forge live records.

### Known limitations
- Action Scheduler is the only importable log so far. WooCommerce's `woocommerce_log` table, form-plugin entries and other private stores are listed by name at most, as Section 22 requires.
- The Action Scheduler import pages by offset. If Action Scheduler's own cleanup deletes rows during an import, a few can be skipped. Re-running is safe (`ponytail:` note in the code).
- Name detection can miss logs with unusual names, and it reports only names that contain whole words such as log, logs, logging or audit.
- Live coverage of a third-party plugin with no adapter is still limited to the WordPress APIs it uses.

## Phase 9: Alerts, Retention and Export
### Done
- **Email alerts** (`includes/class-alerts.php`, `MDWL_Alerts`). Off by default: nothing is sent until an administrator turns alerts on and adds recipients.
  - Rules: administrator accounts, role escalation, plugin deleted, theme switched, repeated failed logins, WooCommerce refund, WooCommerce payment failed, email transport failures, and monitoring errors.
  - Each rule is off, immediate or in the digest. Monitoring errors cannot be digested.
  - Rules hook `mdwl_event_logged`, so they see the masked row. Matching never breaks logging: errors are swallowed.
  - Duplicate prevention: the same rule, event and object is queued at most once per throttle window (60 minutes).
  - Email failures alert once N failures happen within M minutes (3 in 60 by default). The `email_failed` window has a single dedupe key, so many failures give one alert.
  - Queue: the existing `mdwl_alert_queue` table, with no schema change. Statuses: `pending`, `sending`, `sent`, `failed`, `digest` and `digested`.
  - The sender runs on Action Scheduler when it is loaded, otherwise on WP-Cron.
  - Each row is claimed with a conditional update before sending. A claim stuck in `sending` is released after 15 minutes by the hourly job.
  - Retries: 3 attempts, 5 and 30 minutes apart. Then the row is marked `failed` and `system.alert_failed` is logged.
  - Digest: hourly or daily, at most 200 events listed, plus a count of the rest. No empty digests are sent.
  - Monitoring errors: the logger's last write error is masked and alerted once. A failure to create the tables is alerted at most once a day and sent directly, because the queue may not exist.
  - Recursion guard: alert emails are never written to the email log, so they can never trigger the email-failure rule. They are sent as `text/plain` even when a site forces HTML mail.
  - Subject and message templates with placeholders. Test email. Notification history (last 50).
- **Retention** (`includes/class-log-cleanup.php`, `MDWL_Log_Cleanup`).
  - Separate settings for activity and email log retention: 30, 60, 90, 180 or 365 days, or forever. The default is forever.
  - Hourly job `mdwl_hourly`. It is scheduled on activation and re-created on admin load if missing.
  - Deletion runs oldest first in batches of 1,000, removing each entry's `log_meta` rows too. At most 20 batches per log per run; a continuation event takes the rest a minute later.
  - Alert history is kept 90 days.
  - `system.logs_cleaned` is logged when something was removed. The last-run summary is stored.
  - Manual deletion: activity or email log, older than 7/30/90/180/365 days or all, with a confirmation box. It requires `mdwl_delete_logs` and a nonce, and is logged as `system.logs_deleted` (`warning`, with the user). "All" includes entries created in the same second.
- **Database & Retention screen:** storage per table, entry counts and dates, retention periods, last and next run, and the manual deletion form (shown only with `mdwl_delete_logs`).
- **Email log export:** CSV and JSON from the Email Monitoring screen (`mdwl_export_logs` and a nonce).
  - Headers and the body preview are exported only with `mdwl_view_sensitive_logs`.
  - Recipients and headers are decoded in JSON.
  - CSV formula injection is neutralised.
  - Each export is logged.
- **Deactivation** also unschedules Action Scheduler sends. Queue and history are kept.
- The "planned for phase 9" notices and the phase-notice code are removed.
- **Admin redesign (user request, 2026-12-22):** an "audit ledger" theme (`assets/css/admin.css`, scoped to `.mdwl`).
  - Dark masthead with the screen title and section navigation, listing only the sections the user may open, with `aria-current`.
  - Card-style figures, boxes, tables, filter bar, settings sections and tabs.
  - Monospace figures and keys.
  - Staggered load animation, disabled under `prefers-reduced-motion`.
  - Visible focus rings.
  - Responsive: the navigation scrolls on small screens.
  - System fonts only: no external requests.
  - Markup change: the masthead and navigation in `MDWL_Admin::render()`.

### Tests run
- `php -l` on every PHP file: no syntax errors.
- `test-phase9-alerts-retention.php`: **80/80 with WooCommerce (Action Scheduler) and 79/79 without (WP-Cron)**. The Action Scheduler retry check runs only where Action Scheduler is loaded.
  - Alerts: defaults and settings sanitising, queueing, throttling, sending, the recursion guard, claims (including two senders holding the same row), retries and give-up, the threshold, digests, monitoring errors, the test email, the off switch, and plain text.
  - Retention: unlimited by default, separate periods, batches, continuation (20,000 rows deleted in about 1.2 s), and no orphaned meta.
  - Manual deletion: capability, nonce, confirmation and the allowed ages.
  - Email export: columns, sensitivity, filters and CSV injection.
  - Screens without PHP warnings, and deactivation.
- **Mutation checks:** 22 deliberate breaks, 21 caught.
  - The 22nd removed a `$sending` check in `on_event` that was redundant (the email monitor already ignores alert emails), so it was deleted.
  - One gap was found and closed: double sending when two senders race for one row was not tested.
- **Regression:** P1 36, P2 118, P3 115, P4 96, P5 121 (its two "planned phase" checks no longer apply), P6 84 with HPOS and 84 with posts storage, P7 81, P8 55: all passed.
- **Real site:** snapshot identical before and after the tests. The baseline now has the hourly cron and the last-cleanup option.
- **HTTP smoke test:** 16 screens and views return 200, with the masthead on each, no PHP errors and no new Apache error-log lines.
- Visual check in Chrome: overview, logs, alerts, database, plugin monitor and settings.

### Bugs found and fixed during the phase
- "Delete all" missed entries created in the current second (cutoff `<` now). It now uses an unbounded cutoff.
- Under Action Scheduler, a retry scheduled from inside the running send was dropped, because `as_next_scheduled_action()` returns `true` for the running action. It was then delayed to the hourly job.

### Security review
- New endpoints:
  - `mdwl_save_alerts` and `mdwl_test_alert` require `mdwl_manage_alerts` and a nonce;
  - `mdwl_cleanup_logs` requires `mdwl_delete_logs`, a nonce, a confirmation and an allowed age;
  - the email export reuses `mdwl_export_logs`.
  All of them refuse without the capability or with a bad nonce (tested).
- Input: recipients are validated with `is_email` (at most 10). Modes, periods and ages come from allow-lists. Numbers are clamped. Templates go through `sanitize_text_field` and `sanitize_textarea_field`.
- Output: all new admin output is escaped. Alert emails are plain text. Subjects have newlines removed.
- Queue SQL uses `prepare()` or integer-cast ID lists only.
- Alerts carry the stored (masked) row. Logger error messages are masked before sending.

### Known limitations
- "Sent" means accepted by the mail transport, not delivered.
- Digest and immediate alerts need WP-Cron or Action Scheduler to run. With WP-Cron disabled and no system cron, they wait.
- The default retention is forever: nothing is deleted until an administrator chooses a period.
- Alert history retention (90 days) is fixed.
- Monitoring-error alerts cover the logger's last error and table-creation failure, not every possible failure.

## Phase 7: Universal Email and Forms

### Done
- **Email monitor** (`monitoring/class-email-monitor.php`).
  - Observes `wp_mail`, `pre_wp_mail`, `phpmailer_init`, `wp_mail_succeeded` and `wp_mail_failed`. It never changes delivery: every callback returns its input untouched.
  - Statuses:
    - `accepted`: the transport accepted the email. This is **not** proof of delivery, and the screens say so.
    - `failed`: with the error message and code.
    - `short_circuited`: another plugin took over through `pre_wp_mail`. When that plugin returned false, the email counts as `failed`.
    - `attempted`: no result by the end of the request.
    - `delivered`: reserved for provider integrations, which are not built.
  - Each email is one database write, made with its result. Attempts still open at shutdown are written as `attempted`; shutdown also runs after a fatal error.
  - Recorded:
    - To, Cc and Bcc recipients;
    - sender: the From header, or what WordPress and its filters settled on;
    - subject;
    - safe headers;
    - attachment names and count;
    - the plugin, theme or core code that called `wp_mail()`;
    - acting user, request ID;
    - related object.
  - Related objects:
    - core password reset, new user, password-change and email-change emails → the user;
    - WooCommerce emails → order, product or customer, plus the email type;
    - Contact Form 7 emails → the form.
    - A relation is applied only to the next email with the matching subject, so it cannot leak onto a later email.
  - Nested mail (a plugin sending mail from inside a mail hook) keeps a separate result for each email.
  - When monitoring is switched off for a plugin, its emails are not recorded.
  - A plugin that replaces the pluggable `wp_mail()` is detected and named on the Email screen.
  - A failed email also creates an `email.failed` activity event (status failure), which appears in the overview's "Failed email events" panel.
- **Email Monitoring screen:**
  - status links with counts: All, Accepted by transport, Failed, Handled by another plugin, No result recorded;
  - recipient and subject search (Cc and Bcc included), date, source and status filters;
  - **By source** (counts per sending plugin) and **Error report** (failure messages grouped by source);
  - **email detail**, with a plain explanation of the status, the plugin that handled a short-circuited email (or "cannot be determined" when several filter `pre_wp_mail`), and a link to the other activity in the same request.
  - Headers and the body preview are shown only with `mdwl_view_sensitive_logs`.
- **Privacy:**
  - the body is not stored by default;
  - the opt-in "Email body preview" setting keeps 300 characters of plain text, with link query strings, long path tokens and secrets masked; turning it on is logged as a warning;
  - Authorization, cookie and API-key headers are masked;
  - addresses in other headers, such as a form's Reply-To with the visitor's address, are partially redacted;
  - attachments are stored as file names only.
- **Contact Form 7** (`integrations/contact-form-7/`):
  - Forms: created, updated (field by field, with the mail recipient and sender partially redacted; the form template, mail body and messages stored as a size and fingerprint), deleted.
  - Submissions:
    - sent, with the emails they produced and their status;
    - mail failed;
    - validation failed, with invalid field names;
    - spam, with spam-check agents only;
    - aborted by another plugin;
    - mail turned off by the form's settings.
  - Only field names are stored, never submitted values.
  - Form settings are read from CF7's post meta, so the integration never changes CF7's "current form".
  - Who changed a form: CF7, or a plugin that called its API, through the new shared `MDWL_Logger::caller_of()`, which the WooCommerce integration now uses too.
- **Forms Monitoring screen** lists these events. The "planned" notices are gone from the Forms and Email screens.
- **Integrations:** Contact Form 7 is shown as a specialized integration. WPForms and Gravity Forms are now planned for phase 8.
- **Schema 1.2.0:** `details` column on the email log. The real dev site upgraded on its first request after the update.

### Scope change
WPForms and Gravity Forms are not installed here. Gravity Forms is a paid plugin, and WPForms Lite would have to be downloaded. Without them their integrations cannot be tested, so they move to phase 8, which also lists them. Contact Form 7 covers the "form integrations" item of this phase.

### Bugs found and fixed during the phase
- The preview ran words together across HTML tags ("WelcomeSet"). Tags now become spaces before stripping.
- Each email cost two database writes, an insert at the attempt and an update at the result: about 15 ms per email on this server. It is now one write, about 7 ms here, which equals one plain row insert on this machine.

### Tests run
- `php -l` on every PHP file: no syntax errors.
- `test-phase7-email-forms.php`: **81/81 passed**.
  - It runs in the sandbox with WooCommerce 11.1.2 and Contact Form 7 6.2.6. A stub PHPMailer accepts or rejects each email, so nothing is sent.
  - It covers:
    - delivery untouched (the transport receives the caller's subject, recipients, sender, body and attachment);
    - every status;
    - nested mail;
    - one versus several `pre_wp_mail` plugins;
    - related objects for core, WooCommerce and Contact Form 7;
    - header masking and redaction;
    - preview masking and the default-off setting;
    - the disable switch;
    - every CF7 form and submission outcome;
    - submitted values stored nowhere (logs, meta and email log are all searched);
    - all email views, filters (including invalid ones), the detail view with and without the sensitive capability, escaping;
    - the Forms, Integrations, Overview, Settings and Plugin Monitor screens;
    - no PHP warnings.
  - Two fixture plugins check attribution and are removed afterwards.
- **Mutation checks:** 19 deliberate breaks, each caught by the suite:
  - an altered email;
  - a swallowed short-circuit;
  - unmasked secret headers;
  - Reply-To not redacted;
  - preview on by default;
  - link queries kept;
  - attachment paths stored;
  - `handled_by` guessed;
  - a relation applied to the wrong email;
  - no `email.failed` event;
  - unfinished attempts lost;
  - a disabled source still recorded;
  - submitted values stored;
  - spam reasons stored;
  - form recipients not redacted;
  - the CF7 disable switch ignored;
  - CF7 caller attribution off;
  - headers shown without the capability;
  - the subject not escaped.
- **Regression:**
  - P1 36/36, P2 118/118, P3 115/115, P4 96/96.
  - P5 123/123: two "planned phase" screen checks no longer apply.
  - P6 84/84 with HPOS and 84/84 with posts storage.
- **Real site:** snapshot identical before and after the suites. HTTP smoke test: 18 screens and views (all 14 sections plus the email tabs, filters with an injected `<script>` and a missing email) return 200, with no PHP errors and no new Apache error-log lines. Checked visually in Chrome.

### Performance
- About 7 ms per email on this server, which is the cost of one row insert here. No extra queries are made on requests that send no mail.
- The email screens run one paged query, one count and one grouped status count. The By source and Error report views each run a single grouped query.

### Security review
- No new endpoints or write actions besides the settings checkbox, which uses the existing nonce and capability.
- Every email field is escaped in the list and the detail view (mutation-tested). Filters are validated, and LIKE terms are escaped.
- Headers and the body preview require `mdwl_view_sensitive_logs`. Recipients and subjects are visible with `mdwl_view_logs`.
- Delivery is never altered, which is tested. The monitor catches its own exceptions, so a logging failure cannot stop an email.

### Known limitations
- **Subjects are stored as sent.** A form whose mail subject includes submitted values (CF7's default `"[your-subject]"`), or an email with a code in its subject, puts that text in the email log.
- **Recipients are stored in full**, because recipient search needs them. Only addresses in other headers are redacted.
- **Mail that bypasses `wp_mail()`** (direct SMTP, provider APIs, a replaced `wp_mail()` that skips the hooks) is not recorded. No provider delivery confirmation exists yet.
- **Email log export, retention and alert emails** are phase 9. Alert emails will be kept out of the email log so they cannot trigger more alerts.
- **Spam submissions** are logged one by one. A spam wave will produce many rows until retention arrives in phase 9.
- **Related objects** cover core user emails, WooCommerce and Contact Form 7 only.
- **WPForms, Gravity Forms**, and other form plugins: phase 8.

## Phase 8: Specialized Integrations

### User decision
The user chose not to download WPForms Lite or Elementor now, and to add the paid Gravity Forms and WooCommerce Bookings integrations as code to be tested later. So only ACF (ACF PRO 6.8.10 in `Backup/`) is tested against the real plugin. The other four are written from each plugin's documentation or public source. They are checked against small stand-in plugins that fire the documented hooks, and the Integrations screen labels them "Integration added, not yet tested with this plugin".

### Done
- **Shared form logging** (`integrations/class-forms.php`, `MDWL_Forms`): form events and submission outcomes for WPForms, Gravity Forms and Elementor Pro.
  - New events: `forms.form_trashed`, `forms.form_restored`, `forms.submission_rejected` and `forms.spam_stored`.
  - Each submission links the emails it sent. It becomes `submission_mail_failed` when one of them failed.
  - Only field names or labels are stored.
- **`MDWL_Logger::source_of()`**: a plugin's source from its main class or function, so attribution works whatever folder the plugin is installed in (`advanced-custom-fields` or `-pro`, `wpforms` or `wpforms-lite`).
- **ACF** (`integrations/acf/`), tested:
  - Field groups, ACF post types, taxonomies and options pages: created, updated, trashed, restored, deleted.
  - A field group and all its fields saved in one request give one event: the state is captured before the first write and compared at shutdown.
  - Values on posts, users, terms, comments and options pages: one event per object per request, with old and new values by field name and the field labels listed.
    - Unchanged values and ACF's `_name` reference meta are left out.
    - Deletions are included.
    - Password fields are masked.
  - Attribution: ACF, or the plugin that called ACF's API.
  - The generic monitor no longer reports ACF's internal post types.
- **Elementor** (`integrations/elementor/`), untested:
  - One event when a document (page, template, site settings kit) is saved in the editor: status, a layout fingerprint and page settings, before and after.
  - Autosaves and saves that change nothing are skipped.
  - Elementor's own meta is hidden from the generic post meta events.
  - Elementor Pro forms: submissions with their emails, and validation failures.
- **WPForms** (`integrations/wpforms/`), untested:
  - Forms: created, duplicated, updated (fields and settings, with addresses redacted), deleted.
  - Submissions: sent, validation failure, form-level rejection, spam blocked (check name only), spam stored.
  - Outcomes are read from WPForms' public processing object at the end of the submission.
  - Nothing is logged when there is no evidence of what happened.
- **Gravity Forms** (`integrations/gravity-forms/`), untested:
  - Forms: created, saved, duplicated, trashed, restored, deleted.
  - Submissions: sent (labels of filled fields), validation failure, spam stored.
  - The `gform_validation` result is returned unchanged.
- **WooCommerce Bookings** (`integrations/woocommerce-bookings/`), untested:
  - Booking placed, status changes, other edits (dates shown as dates), trashed, deleted.
  - In-cart bookings are not logged.
  - Booking emails are related to the booking in the email log.
- **Admin:**
  - ACF and Elementor events appear under Content Activities, bookings on the WooCommerce screen.
  - New category labels.
  - Gravity Forms form links.
  - "Untested" badges on the Integrations screen.
  - Elementor Pro maps to the Elementor integration in the plugin monitor.

### Tests run
- `php -l` on every PHP file: no syntax errors.
- `test-phase8-integrations.php`: **55/55 passed**.
  - 19 checks run against real ACF PRO 6.8.10.
  - 29 `[simulated]` checks run against stand-in plugins.
  - The rest cover the admin screens, PHP warnings and fixture cleanup.
- **Mutation checks:** 18 deliberate breaks.
  - 17 are caught.
  - The 18th removed bookkeeping in the ACF integration and changed nothing, because that code was redundant. It was deleted.
  - One test was too weak: the ACF disable switch was only checked for ACF's own calls. It now covers changes made by another plugin through ACF.
- **Regression:**
  - P1 36/36, P2 118/118, P3 115/115, P4 96/96, P5 123/123.
  - P5 and P7 now expect no "Planned" integrations.
  - P6 84/84 with HPOS and 84/84 with posts storage.
  - P7 81/81.
- **Real site:** snapshot identical before and after. HTTP smoke test: 16 screens and views return 200 with no PHP errors and no new Apache error-log lines.

### Security review
- Every new hook callback returns its input unchanged and catches its own exceptions where it runs inside another plugin's save or submission.
- No new endpoints, forms or capabilities.
- New admin output (Gravity Forms links, category labels, badges) goes through the existing escaping. The edit link requires `gravityforms_edit_forms`.
- No submitted form values are stored (tested for each plugin). WPForms notification addresses are redacted. ACF password fields are masked.

### Known limitations
- **Untested against the real plugins:** WPForms, Gravity Forms, Elementor, Elementor Pro forms and WooCommerce Bookings rely on documented hooks only. Points that could not be confirmed from the documentation:
  - whether WPForms fires `wpforms_process_after` on AJAX submissions (a shutdown check covers it either way);
  - the Elementor Pro handler's `errors` property;
  - Elementor Pro's `get_form_settings( 'id' )`;
  - whether WooCommerce Bookings uses WooCommerce's `get_data()` / `get_changes()` as expected.
- **Gravity Forms updates** record the form as saved, not field by field: Gravity Forms has no documented "before" hook.
- **ACF:**
  - when several plugins change the same object in one request, the first one is recorded as the source;
  - a field setting other than label, type or required shows only as a changed fingerprint;
  - ACF taxonomies and options pages use the same tested code as post types but were not exercised one by one.
- **Elementor:** a title or status change made in the editor can also produce a generic "post updated" event.
- **Bookings:** availability rules and resources have no documented change hooks.
- **Spam:** an Elementor honeypot or reCAPTCHA rejection is logged as a validation failure.

## Admin label change (2026-12-22, requested by the user)
- In wp-admin the plugin is now labelled **"Web Logs"**: the menu, the page titles (`Overview ‹ Web Logs`), the brand next to each screen heading and the About text on the Settings screen.
- The plugin's own name is unchanged: "ManpreetDev Web Logs" in the plugin header, the Plugins screen, readme.txt, and as the source label of this plugin's own events.
- This replaces the master prompt's instruction to use "ManpreetDev Web Logs" in the admin menu.

## Phase 6: WooCommerce

### Done
- **Integration** (`integrations/woocommerce/class-woocommerce-integration.php`). It hooks in only when WooCommerce is loaded, and the Plugin Monitor then shows WooCommerce as *Specialized Monitoring*.
  - **HPOS:** compatibility with WooCommerce's order tables is declared through `FeaturesUtil`.
  - **Hooks used:** WooCommerce's CRUD save hooks (`woocommerce_before/after_{type}_object_save`), its order, payment, refund, note, tax, shipping and attribute actions, and WordPress post hooks for trash and restore.
  - **What is compared:** each change is diffed from the object's own data, so it works the same with HPOS and with posts storage.
  - **Hand-over:** the generic monitor stops watching WooCommerce post types, so nothing is logged twice.
- **Products and variations:**
  - created, updated, price changed (regular or sale), stock changed (quantity and status), status changed, trashed, restored and deleted;
  - several saves in one request become one event, holding the first old value and the last new value;
  - the admin auto-draft → publish flow counts as created;
  - categories, tags, brands, shipping classes and attribute terms are logged as WooCommerce term events, and product attributes as `attribute_created/updated/deleted`.
- **Orders:**
  - created (only when an order leaves checkout-draft or auto-draft, so abandoned carts are not logged), updated, status changed, cancelled (warning), trashed, restored and deleted;
  - customer, billing and shipping changes are logged as `order_customer_updated`;
  - order notes are logged as added or deleted, with a flag for customer notes;
  - WooCommerce's own "Order status changed from … to …" note is folded into the status event as its reason, instead of appearing as a second event.
- **Payments:**
  - `payment_initiated` at checkout (classic checkout tested; the Store API hook shares the handler but is untested);
  - `payment_completed`, with the transaction ID and gateway;
  - `payment_failed` (status failure) when an order moves to *failed*, with the gateway's note as the reason.
- **Refunds:** created (warning: amount, currency, reason, who refunded, whether it went through the gateway) and deleted. A later save of an existing refund is logged as `refund_updated` (untested: WooCommerce has no screen for editing refunds).
- **Coupons:** created, updated (amount, limits, restrictions, expiry), trashed, restored and deleted.
- **Customers:** changes made through `WC_Customer` (addresses, names) are logged as `customer_updated`. Guest sessions are ignored, and new accounts are left to the user monitor.
- **Reviews:** created, updated, approved, unapproved, spammed, trashed, restored and deleted, logged as `woocommerce.review_*` instead of comment events.
- **Settings:**
  - every WooCommerce settings screen save, field by field;
  - grouped as general, tax, shipping or payment gateway (warning);
  - tax rates added, updated and deleted;
  - shipping zones created, updated and deleted;
  - shipping methods added, deleted and enabled or disabled.
- **Attribution:**
  - the source is WooCommerce when WooCommerce code made the change;
  - when another plugin made it through WooCommerce's API (for example a stock sync or a payment gateway), the source is that plugin, and WooCommerce is the object owner.
- **Disable switch:** turning off WooCommerce in Plugin Monitor stops all of the above.
- **Admin:**
  - the WooCommerce screen lists these events, with an action filter;
  - orders link to the right edit screen for each storage type, and the link is shown only to users who can edit orders;
  - the overview panel and the Integrations screen show the integration.
- **Privacy:**
  - for billing and shipping names, addresses, phone, email and customer notes, only *which fields changed* is stored (meta `personal_fields_changed`), never the values; country and state are kept;
  - customer IP, user agent, order key, cart hash and passwords are never recorded;
  - email addresses in WooCommerce settings (for example the PayPal account) are redacted;
  - secret-looking settings (API keys, secrets) are masked by the logger.

### Bugs found and fixed during the phase
- Classifying a setting called `WC()->payment_gateways()`, which loaded every gateway early. On a fresh install this made PayPal query order tables that did not exist yet. Now gateways are only consulted after WooCommerce has loaded them itself, and this is tested.
- In HPOS, `get_changes()` holds both the nested `billing` array and a flat `billing_country`. The flat copy overwrote the real old value with null. Flat keys that duplicate a nested key are now skipped.
- `WC_Coupon` declares no object type, so its hooks are `woocommerce_*_data_object_save`. Coupon edits were not logged until those hooks were added.
- During a product save the object already holds the new stock, so the "before" value was wrong. It is now read from the object's stored data.
- A refund created by `wc_create_refund()` is saved twice, which produced a spurious `refund_updated`. The created flag now survives the merge.
- `0` and `"0.00"` were reported as a change of the order total. Numerically equal values are now dropped.
- The status note written when an order is restored from the trash was not recognized, because `trash` is not in `wc_get_order_statuses()`.
- The paying-customer flag, order email flags and stock-reduction flags appeared as changes. They are now ignored.

### Tests run
- `php -l` on every PHP file: no syntax errors.
- `test-phase6-woocommerce.php`: **84/84 passed with HPOS, 84/84 with posts storage**.
  - It runs WooCommerce 11.1.2 in a throwaway WordPress (`tests/sandbox.php`, table prefix `mdwlsb_`), installed fresh on each run and dropped afterwards. The real site is never touched, and WooCommerce does not need to be active on it.
  - It covers every area listed under Done, including the admin flows (auto-draft products and coupons) and the privacy checks. One check searches every stored log row and meta value for the customer's name, address, phone, email, note, IP, user agent and order key.
  - Attribution is tested with a temporary fixture plugin that changes stock and completes a payment through WooCommerce's API.
  - The disable switch, the admin screens (no PHP warnings) and the side-effect check on payment gateways are tested as well.
- **Mutation checks:** 12 deliberate breaks, each caught by the suite:
  - address values stored;
  - order key, IP and user agent not ignored;
  - generic monitor not handing over;
  - outside-plugin attribution off;
  - disable switch ignored;
  - status notes not folded;
  - stock "before" read from the live object;
  - flat address copy overwriting;
  - settings emails not redacted;
  - payment gateways loaded on demand.
  - One break was not caught, removing `password` from the ignore list. `WC_Customer` keeps passwords outside its tracked changes, so the ignore entry is a second guard; the test still checks that no password is ever recorded.
- **Regression:** P1 36/36, P2 118/118, P3 115/115, P4 96/96, P5 125/125 (one check fewer than before, because the WooCommerce "planned" notice is gone).
- **Real site:** snapshot identical before and after all suites (posts, meta, users, terms, comments, options hash, plugin tables, cron, capabilities). No sandbox tables left behind.
- **HTTP smoke test after the rename:** all 14 screens return 200 with "Web Logs" titles, no PHP errors and no new Apache error-log lines. Checked visually in Chrome.

### Performance
- 0.03 ms per product or order save (two hook callbacks), measured over 500 saves.
- The merged events are written once at shutdown, about 7 ms per object changed in that request.
- No queries are added to requests that do not change WooCommerce data. Nothing is loaded on the storefront except the hook registrations.

### Security review
- No new endpoints and no new admin actions. Everything is observed through hooks.
- Order links require `edit_shop_orders`, and all output goes through the existing escaped views.
- Personal data is handled as described under Privacy above. Field titles from WooCommerce are treated as untrusted text and escaped.
- The integration never changes WooCommerce data, never blocks a hook, and runs its callbacks at `PHP_INT_MAX` priority, after WooCommerce and other plugins.

### Known limitations
- **Order line items, fees and order meta** are not diffed one by one. A change shows up through the order total and item count.
- **Third-party meta** stored on WooCommerce objects is not logged, because the generic monitor hands those post types over.
- **Tax rates:** WooCommerce's update hook does not pass the old values, so an update records the new values only.
- **Shipping zones:** the name of a deleted zone is no longer available, so the event names only the zone ID.
- **Settings saved through the new React admin** (`wc-admin` REST options) are logged by the generic option monitor only when the option belongs to a classic settings page.
- **Gateway errors** are known only when the gateway marks the order failed or adds an order note. Gateways that report errors only to the shopper leave no trace.
- **Attribution** is by call stack. A plugin that changes WooCommerce data through a REST request or a cron job is attributed by the usual request rules.
- **Bulk edits** of many products log one event per product.
- **The real dev site does not run WooCommerce.** Everything above is tested in the sandbox, not on a live store.

## Phase 5: Admin Dashboard

### Done
- **Menu "ManpreetDev Web Logs"** (labelled "Web Logs" since the Phase 6 rename) with the 14 sections of the specification, in order. Each is gated by a capability:
  - `mdwl_view_logs` for the log and monitor screens;
  - `mdwl_manage_alerts` for Email Alerts;
  - `mdwl_manage_settings` for Database & Retention and Settings.
- **Overview:**
  - figures: total, today, active users today, failed logins today, and successful, failed and warning operations over 30 days;
  - a 14-day activity chart with failures highlighted, in plain HTML and CSS plus a data table for screen readers;
  - recent plugin and security activity;
  - WooCommerce and failed-email panels, which state that those arrive in phases 6 and 7.
  Figures are cached for 5 minutes.
- **Activity log table** (`WP_List_Table`), used by All Activity Logs, User Activities, Content Activities (content, media, taxonomies, comments), Theme Monitor, Security Monitoring, WooCommerce, Forms, Email and plugin Activity History:
  - search, date range in the site timezone, and filters for user, category, action, source plugin and status;
  - pagination (50 per page) and links to the objects' edit screens when they still exist and the viewer may edit them;
  - CSV and JSON export of the current filters.
  A screen's preset (its categories, or a plugin's source) cannot be widened by request parameters.
- **Detail view:** every field, with times in the site timezone and UTC, and how the source was determined. It also shows:
  - a before/after table of the changed fields;
  - event meta;
  - a link to the other events of the same request.
- **Sensitive data:** IP address and user agent appear in the list, the detail view and exports only for `mdwl_view_sensitive_logs`.
- **Export** (`includes/class-exporter.php`):
  - admin-post only, requiring `mdwl_export_logs` and a nonce;
  - streamed in batches of 500 by id, so memory stays flat;
  - CSV with a UTF-8 BOM, and cells starting with `= + - @` or a control character prefixed with `'` (formula injection);
  - JSON with decoded before/after values and ISO UTC times;
  - every export logs `system.logs_exported` with its format, row count and filters.
- **Query layer** (`includes/class-log-query.php`):
  - filters sanitized against allow-lists;
  - every value passed through `$wpdb->prepare()`, and search uses `esc_like`;
  - dropdown values come only from indexed columns.
- **Plugin Monitor:**
  - inventory with version, status, monitoring mode (with its explanation), detected functionality and how much of it is monitored, last activity, last scan, "Scan plugins now", and per-plugin enable/disable buttons (`mdwl_manage_settings` plus a nonce; this plugin is always on);
  - detail tabs: Overview, Detected Functionality, Activity History, Settings.
- **Theme Monitor:** installed themes (version, active, parent, available update), then theme activity.
- **Security Monitoring:** figures for failed logins (24 hours), repeated failures (7 days), privilege escalations (30 days) and REST auth failures (7 days), the "not a firewall" statement, and the security log.
- **Integrations:** planned integrations, the matching plugins on this site and their mode. Nothing is labelled specialized unless an integration is implemented.
- **Database & Retention:** row count and size of the 7 tables, and the date range of the log. A notice says retention and cleanup come in phase 9 and that everything is kept.
- **Settings:**
  - IP tracking mode, user agent storage, extra masked fields, excluded events, the repeated-login threshold and window, and delete data on uninstall;
  - validated field by field, with invalid values keeping their current setting;
  - changes are logged as `system.settings_changed`, with status `warning` when uninstall deletion or excluded events change.
- **WooCommerce, Forms Monitoring, Email Monitoring and Email Alerts** exist as menu sections. Each states plainly which phase adds its functionality and what it shows until then.
- **Styling:** one stylesheet (`assets/css/admin.css`, WordPress admin colours) loaded only on these screens. Responsive below 782 px. No JavaScript and no external assets.

### Tests run
- `php -l` on every PHP file: no syntax errors.
- `test-phase5-admin.php`: **126/126 passed**. It covers:
  - filter sanitization, every filter, preset categories, date ranges in the site timezone, paging, batching and `distinct()` allow-listing;
  - SQL injection attempts (no match, no SQL error) and `%` searched literally;
  - overview figures and the chart;
  - CSV (BOM, header, formula guard, sensitive columns only with the capability) and JSON (valid, typed, decoded, empty result `[]`), plus export logging and refusal for a bad nonce or a missing capability;
  - the 14-section menu, with nothing granted to a user without capabilities;
  - every screen rendered with no PHP warnings or notices from plugin files, including the "planned phase" notices;
  - stored `<img onerror>` escaped in the list and the detail view;
  - IP and user agent hidden without `mdwl_view_sensitive_logs`;
  - object links (none for deleted objects), source and user labels;
  - plugin monitor list and all four tabs, and a plugin's source preset not replaceable by a request parameter;
  - settings validation, saving and logging (including no event when nothing changed), and handler refusals.
- Regression: Phase 1 **36/36**, Phase 2 **118/118**, Phase 3 **115/115**, Phase 4 **96/96**.
- Mutation checks, each caught:
  - output not escaped;
  - no CSV formula guard;
  - IP column without the sensitive capability;
  - search without `esc_like`;
  - a request filter overriding a screen preset;
  - export without the capability check;
  - settings without the capability check.
  The last two end the test run early (the unprotected handler reaches `exit`), which counts as caught.
- The first mutation run exposed two gaps in the tests:
  - the site had no editor account, so the "editor is refused" checks were silently skipped. The test now creates and deletes its own editor;
  - the preset check used a parameter that couldn't collide.
- **Real HTTP smoke test on the dev site:** a temporary session for the administrator was created, used and destroyed.
  - All 14 screens return 200 with their heading and stylesheet and no PHP error output; Apache's error log gained no lines.
  - The detail view works.
  - Export returns `text/csv` with an attachment header and `nosniff`.
  - A bad nonce gets 403, and a logged-out visitor is redirected to the login page.
  - The export wrote one genuine `system.logs_exported` entry to the site's log.
- Visual check in Chrome of Overview, All Activity Logs and Plugin Monitor. Fixed one display flaw it showed: an empty `<code>` for objects without an id.
- Site state is identical before and after all five suites.

### Performance
- The list runs one `SELECT … LIMIT 50` and one `COUNT(*)` with the filters, plus `DISTINCT` on indexed columns (capped at 200) for the dropdowns.
- The overview runs six aggregate queries at most once every five minutes.
- Export memory stays flat (batches of 500 rows, streamed).

### Security review
- Every screen checks its capability in `render()` as well as in the menu.
- Write actions (settings, export, scan, toggle) use admin-post with a nonce for that specific action plus a capability. No AJAX and no `nopriv` endpoints.
- All output is escaped. Stored values are treated as untrusted (escaping is mutation-tested). Settings input is validated against allow-lists and patterns.
- Export: CSV formula injection guard, `nosniff`, sensitive columns only with the capability, and every export recorded.
- Search terms are escaped for `LIKE`, and filters are prepared. Column and direction names come from allow-lists.

### Known limitations
- Search is a `LIKE` scan over description, username, object ID and event key. Fine for typical log sizes; very large logs may need a full-text index (phase 10 load tests).
- User and source dropdowns list at most 200 values (marked `ponytail:`).
- The overview chart applies today's timezone offset to all 14 days, so a DST change shifts at most one hour of events between two days.
- A plugin's "Last activity" is refreshed by scans, not live.
- Network-admin screens and the network-wide overview are phase 10. Each site's admin shows only that site's tables.
- Log deletion (`mdwl_delete_logs`), retention, alerts, email and form screens arrive in their phases and are labelled as such.

## Phase 4: WordPress Core Monitoring

### Done
- **Users and security** (`monitoring/class-user-monitor.php`):
  - registration (logged-out sign-up) and creation by another user;
  - profile updates (login, email, display name, nicename, URL);
  - deletion with reassignment, and removal from a site;
  - role changes and direct capability changes, detected by watching the `{prefix}capabilities` user meta, because `add_cap`/`remove_cap` fire no hooks;
  - password change and password reset, plus reset requests;
  - login, logout, and failed login with the reason;
  - repeated failed logins, counted per client IP: 5 within 15 minutes by default, configurable with `failed_login_threshold` and `failed_login_window`;
  - administrator created or deleted, and privilege escalation (gaining any of `manage_options`, `promote_users`, `edit_users`, `create_users`, `delete_users`, `activate_plugins`, `install_plugins`, `edit_plugins`, `edit_themes`, `unfiltered_upload` or `manage_network`, through a role or directly);
  - super admin granted or revoked;
  - REST authentication failures (one per request; the result passes through unchanged);
  - a warning when anyone can register into a privileged role (`users_can_register` plus a privileged `default_role`).
- **Posts, pages and other core content:** the generic monitor now also covers the core types `post`, `page`, `attachment`, `wp_block`, `wp_template`, `wp_template_part`, `wp_global_styles`, `wp_navigation` and `custom_css`, with the same events. New events:
  - `post.published` and `post.unpublished` for status transitions; other status changes are `post.updated` with the old and new status;
  - the featured image appears in `post.meta_updated` (`_thumbnail_id`).
  Revisions, menu items, changesets and oEmbed caches are not logged.
- **Media:** `media.uploaded`, `media.updated`, `media.trashed`, `media.restored`, `media.deleted` and `media.meta_updated`. `wp_insert_post()` returns early for attachments, before `wp_after_insert_post`, so these come from `add_attachment` and `attachment_updated`. Deletions come from `delete_attachment`, because `wp_delete_attachment()` fires no `before_delete_post`. Metadata generated at upload is part of the upload event and is not logged separately.
- **Taxonomies:** the core taxonomies `category`, `post_tag`, `nav_menu` (menus), `link_category` and `wp_pattern_category`: term create, edit and delete, and term assignment.
- **Comments** (`monitoring/class-comment-monitor.php`): create, edit, approve, unapprove, spam, trash, restore (from spam or trash) and permanent delete. Covers the types comment, pingback, trackback, review and note, extendable with the `mdwl_comment_types` filter. Internal types such as WooCommerce order notes are left to their integrations. The author name is stored; the author's email and IP and the comment text are not (text is stored as size and fingerprint).
- **Core settings:** 69 options mapped to their settings screen (general, writing, reading, discussion, media, permalinks, privacy, widgets), recorded in the `settings_group` meta, with `object_owner` = `core`.
  - `siteurl`, `home`, `admin_email`, `users_can_register` and `default_role` are logged with status `warning`.
  - Admin email addresses are partially redacted (`j***@example.com`).
  - Options whose name marks them as secret (e.g. `mailserver_pass`) are masked.
  - Unlisted core options (`cron`, `rewrite_rules` and similar) are ignored.
- **Customizer / theme modifications:** `theme.mods_updated`, from the `theme_mods_{stylesheet}` option, owned by `theme:<slug>`. Widget instances (`widget_*`) are logged under the widgets group.
- **Plugins and themes** (`monitoring/class-system-monitor.php`):
  - plugins: install, install failure, activate, deactivate, network activate and network deactivate, update with old and new version, update failure with the error message, and delete (the name is captured before the files go);
  - themes: install, install failure, switch (old and new), update, update failure and delete;
  - install and update outcomes come from `upgrader_install_package_result`, which fires once per package for single, bulk and automatic updates;
  - `core.updated` records the new WordPress version.
- **Privacy helper:** `MDWL_Privacy::redact_email()`.
- **Settings:** `failed_login_threshold` (5) and `failed_login_window` (15 minutes) added to the defaults.

### Bugs found and fixed
- **Secrets in scalar plugin options were not masked (Phase 3 code).** Scalar option values were wrapped under the key `value`, so the logger's key-based masking never saw the option name. A setting such as `myplugin_api_key` would have been stored in clear. Scalars, and options whose name is sensitive, are now keyed by the option name. A mutation check confirms the test catches it.
- **Test bootstrap removed the site's real cron event.** The `cron` option is shared with the real site. Phase 1 tests deactivation, which unschedules `mdwl_` events, and the bootstrap only cleaned up when the site had none to begin with. On a site where the plugin is active, this removed the real `mdwl_daily_reconcile` event. The bootstrap now records this plugin's exact cron entries before a test and restores them afterwards, and the removed event was rescheduled. (The plugin's admin page check would also have rescheduled it on the next admin page load.)
- Found while writing the tests:
  - attachments never reach `wp_after_insert_post`;
  - the "user registered in this request" guard suppressed a real password change made later in the same request. It was replaced by a narrow flag that only covers the insert itself.

### Tests run
- `php -l` on every PHP file: no syntax errors.
- `test-phase4-core.php`: **96/96 passed**. It runs real WordPress functions wherever possible:
  - `wp_insert_user`, `wp_update_user`, `set_role`, `add_cap`, `wp_delete_user`, `wp_authenticate` and `reset_password`;
  - post create, publish, trash and restore; attachments; terms and assignments; comment status changes;
  - `update_option`, `set_theme_mod`, and `activate_plugin`, `deactivate_plugins` and `delete_plugins` on a real fixture plugin;
  - upgrader install and update results, through the upgrader's own filters.
  The hooks fired directly are `wp_login` and `wp_logout` (the real functions send cookies), `retrieve_password` (to avoid building the email), `switch_theme`, `delete_theme` and `deleted_theme` (so the real site's theme is not switched), and `_core_updated_successfully`.
- Privacy checks: none of the test passwords (at creation, change, reset or failed login), password-like usernames, user, admin or commenter email addresses, commenter IP, comment text, post content or the mail server password appear anywhere in the log or log meta tables.
- Regression: Phase 1 **36/36**, Phase 2 **118/118**, Phase 3 **115/115**. Two Phase 3 checks were updated because they asserted that built-in types were *not yet* logged.
- Mutation checks, each caught by the suite:
  - no insert guard on password events: 2 failures;
  - old admin email not redacted: 1 (the check was strengthened after this mutation first got through);
  - password-like usernames stored: 1;
  - secret option not keyed by its name: 5.
- **Site state before and after a full run of all four suites is identical:** posts (281), post meta, users, user meta, terms, term relationships, comments, the option count, a hash of every option the tests touch, the real `mdwl` tables, options, cron event and capabilities. No leftover test users, posts, terms or plugin folders. Outgoing mail is blocked in the test process with core's `pre_wp_mail` filter, so no notification was sent.
- Note: during this phase the plugin was activated on the dev site from wp-admin (access log: 10:27:56 IST). Its own activation is the one entry in the real log. Tests write only to the `mdwltest_` tables.

### Performance
- An unmonitored option update (e.g. `cron`, `rewrite_rules`) costs about 0.65 µs in the option hook. Hooks that end up logging nothing cost less than 0.1 µs.
- A failed login adds one transient write for the repeated-failure counter. No core hook adds a query unless an event is logged.
- Detecting a role change costs one meta read, and only when the capabilities meta changes.

### Security review
- No new endpoints, forms or capabilities. Everything is hook-driven.
- REST authentication is observed only: the filter returns its input unchanged. Nothing blocks or alters a login.
- The client IP comes only from `REMOTE_ADDR` and is validated. Attempted usernames are sanitized. An unknown username that WordPress could never accept (strict `sanitize_user` changes it) is stored as `[not a valid username]`, and an unknown email address is partially redacted.
- Plugin data is read only from files that pass `validate_file()`. No plugin or theme code is included or executed.

### Known limitations
- The password-like username heuristic only catches strings containing characters a username cannot have. A password typed into the username field that looks like a valid username (e.g. `Summer2024`) is stored as typed.
- The repeated-failure window restarts with each failure, rather than sliding exactly (marked with a `ponytail:` comment). Clients behind one shared IP count together.
- Downloads that fail before WordPress has a package (network errors) fire no hook and are not logged. Core updates record only the new version.
- When an attachment is deleted, core strips it as the featured image from other posts with a bulk meta delete that names no post, so those removals are not logged per post. The `media.deleted` event is.
- Restoring a revision is logged as an ordinary `post.updated`, with no link to the revision.
- Super admin events, removal from a site and network activation are wired and network activation is tested by firing its hook, but nothing has run on a real multisite network yet (Phase 10).
- Customizer changes are visible only as `theme.mods_updated` and option diffs. Unsaved changesets are not logged.
- Menu items (`nav_menu_item`) are not logged individually, only menu terms. Changing menu contents shows up as term assignments.

## Phase 3: Automatic Plugin Discovery

### Done
- **Inventory** (`mdwl_plugins`): every installed plugin with header data, active and network-active flags, discovery date, last scan, last activity (taken from the logs during each scan, so no extra write per event), integration key and monitoring mode. Uninstalled plugins are kept as `removed`.
- **Passive discovery** (`mdwl_plugin_capabilities`), evidence only:
  - post types, taxonomies and registered settings: attributed from the call stack when they are registered;
  - REST namespaces and cron hooks: attributed from the file their callbacks are defined in, by reflection, without calling them;
  - capabilities: attributed when a plugin post type maps to them, otherwise unattributed.
  Nothing is inferred from names, and no plugin file is included or callback called.
- **Rescans:** plugin activate, deactivate, update and delete set a pending flag and mark the plugin `scanning`; the next admin page load (not AJAX) runs the scan. Daily WP-Cron reconciliation, a manual `admin-post.php?action=mdwl_scan_plugins` endpoint, and a 5-minute lock against concurrent scans. Stale detections are removed only for capability types that were fully visible in that scan and only for active plugins.
- **Monitoring modes:** all eight states, worked out by `mode_for()` (see EVENT-COVERAGE.md). A planned integration counts as Partial, never as Specialized.
- **Enable/disable per plugin:** `set_monitoring_enabled()` plus the `mdwl_toggle_plugin_monitoring` endpoint, both requiring `mdwl_manage_settings` and a nonce. The logger drops events attributed to a disabled plugin and the generic monitor skips objects it owns. The change itself is logged before monitoring is switched off. This plugin cannot be disabled.
- **Generic monitoring** (`MDWL_Generic_Monitor`) of plugin-owned posts, meta (grouped per post per request), terms, term assignments, registered settings and REST writes to plugin routes.
- **Attribution step 4** is now supplied: the plugin handling the current REST route, then the registered owner of the object. Every generic event also records `object_owner` in its meta, so who acted and what was changed stay separate.
- **Event registry:** registered event types, including the 14 generic ones, are saved to `mdwl_event_registry` on each scan.
- **Logger:** `log()` takes an attribution resolved earlier (used by the grouped meta events); new public helpers `resolve_source()`, `source_from_file()`, `source_from_callable()`, `slug_from_plugin_file()`.

### Bug found and fixed
- **String object IDs were stored as `0`.** `$wpdb->insert()` without formats applies core's `$wpdb->field_types`, which maps any column named `object_id` to `%d`. Every non-numeric object ID was affected (plugin files, option names, REST routes). Phase 2's test only used a numeric ID, so it didn't show. The logger now passes explicit formats for the log and meta inserts, and Phase 2 has a regression check.

### Test-run side effect, found and cleaned
- Generic monitoring tests create real posts, and posts are not covered by the test table prefix. The first version of the Phase 3 test left 35 fixture posts (`mdwlfx_item` type, 5 per run × 7 development runs) and one transient in the dev site's `wp_posts` / `wp_options`. They were identified by their test-only post type and removed: the site is back to 281 posts. The test's cleanup now removes all fixture posts, options and transients. Two further runs left nothing behind.

### Tests run
- `php -l` on every PHP file: no syntax errors.
- `test-phase3-discovery.php`: **115/115 passed**. It covers:
  - attribution helpers;
  - capture of post types, taxonomies, settings and REST namespaces by a real fixture plugin;
  - inventory fields, removed plugins, every detection type, core types and caps excluded, unattributed caps, pruning rules and registry sync;
  - all mode rules, rescan triggers and the scan lock;
  - the full post lifecycle, including trash/restore without duplicate events, auto-drafts and no-op saves;
  - meta grouping, masking, summarizing and ignored keys;
  - terms and term assignments, options (including ownership known only from the last scan);
  - REST writes (success, failure, GET and core routes ignored);
  - enable/disable with event suppression;
  - endpoint authorization (logged out, bad nonce, wrong action, editor) and no `nopriv` endpoints.
- Regression: Phase 1 **36/36**, Phase 2 **118/118** (one new check).
- Mutation check: removing the trash/restore guard makes 2 Phase 3 tests fail.
- Afterwards the real site has no `mdwl` tables, options, cron events or capabilities, no fixture posts, terms or folders, and still 281 posts.

### Performance
- Normal requests do no filesystem work. The capture hooks only record a call-stack lookup (~0.02 ms) for each post type, taxonomy or setting registration, and the REST snapshot is rebuilt at most every 12 hours.
- A full scan took about 720 ms on this machine. Most of that is MySQL's per-commit disk flush on each upsert (see Phase 2). Scans only run deferred, on cron or manually.
- Generic events write two rows (log and `object_owner` meta).

### Security review
- The new endpoints are `admin-post` only (no `nopriv`), require `mdwl_manage_settings` plus a nonce for that specific action, sanitize input, check the plugin against the inventory before acting, and redirect with `wp_safe_redirect`.
- All scanner SQL uses `$wpdb->prepare()`, except the `IN (...)` list of capability types, which comes from internal constants and is passed through `esc_sql`.
- Reflection is read-only. No plugin callback is called; the REST snapshot hooks into WordPress's own `rest_api_init` and doesn't trigger it.
- Generic REST events never store request bodies. Post content is stored as size and fingerprint only.

### Known limitations
- Multisite: the inventory is per site, as designed, but not yet exercised on a network (Phase 10).
- Theme- and mu-plugin-owned objects are attributed and monitored, but not listed in the plugin inventory (Theme Monitor in Phases 4–5).
- Not monitored by default, and listed as unsupported: internal post types and taxonomies (`show_ui` false), options used without `register_setting()`, custom tables, admin-ajax and admin-post actions.
- Cron hooks are inventoried but cron runs are not logged.
- A plugin that registers a post type only in admin requests can lose that detection in a cron scan and regain it in the next admin scan.
- The admin screens (plugin list, detail tabs, scan button and toggles) are Phase 5.

## Phase 2: Central Logger and Privacy

### Done
- `MDWL_Logger::log()` pipeline: filter raw event → validate → normalize → attribute source → mask → apply exclusions → deduplicate → insert row and meta → `mdwl_event_logged` action.
- Normalization: the event key is cleaned to `[a-z0-9_.-]`; category and action are derived from `category.action` or taken from the registry. The real `user_login` is used for existing users; an attempted username is sanitized. HTML is stripped from descriptions. Status is limited to a fixed list. Time is UTC; each row gets a request ID and blog ID. Long text is truncated, and before/after JSON is capped at 65 KB.
- Before/after: only changed fields are kept. The diff runs before masking, so a password change is still recorded, with both values masked.
- Masking (`MDWL_Privacy`): sensitive field names (substring and whole-word rules, camelCase aware, core's `pass1`/`pass2`), plus value patterns: Luhn-checked card numbers (last 4 kept), JWTs, Bearer/Basic credentials, phpass/bcrypt/argon2 hashes, Stripe, AWS, GitHub, Slack and Google keys, private key blocks, and secrets in URL query strings (password reset links). Serialized data is decoded with `allowed_classes => false` so no object is ever created, then masked; JSON strings are decoded and masked too. Masking also covers values added by `mdwl_pre_log_event` filters, and meta.
- Deduplication: within a request, an identical event returns the original log ID. Events can opt out with `dedupe => false`, for example security counters.
- Source attribution, strongest evidence first, with the evidence type stored in the new `source_method` column. See PROJECT.md.
- Settings with defaults: IP tracking (full, anonymized, off; REMOTE_ADDR only, with a `mdwl_client_ip` filter for trusted proxies), user agent on/off, extra masked keys, excluded event patterns.
- Failure safety: never throws, re-entrancy guard (anything triggered while logging is not itself logged), skips logging while the install back-off is set, records the last write error in a transient.
- Six `mdwl_*` capabilities, granted to administrators on activation and upgrade, removed on opt-in uninstall.
- Schema 1.1.0 (`source_method` column). The upgrade from 1.0.0 is tested.
- Public API for other plugins: `do_action( 'mdwl_log', … )` and `do_action( 'mdwl_register_event', … )`.
- Tests moved to a shared `tests/bootstrap.php` that also backs up and restores the roles option, and restores from a shutdown handler.

### Tests run
- `php -l` on every PHP file: no syntax errors.
- `test-phase2-logger.php`: **117/117 passed**. Covers sensitive and non-sensitive keys (including false-positive guards such as `post_author`, `compass_heading`, `passage`, `cc`), value masking, plain text left untouched (`Token expired`, `Basic plan`, 13-digit timestamps, non-Luhn numbers), serialized object safety, normalization, rejection of invalid events, diff and masked password change, size caps, meta, deduplication, exclusions, IP modes, user agent setting, every attribution step (including a real fixture file in `wp-content/plugins/`), public actions, filter drop and injection masking, the event-logged action, re-entrancy, DB failure with recovery, install back-off, capabilities, the 1.0.0→1.1.0 upgrade, and dbDelta idempotency after upgrade.
- `test-phase1-foundation.php` regression: **36/36 passed**, including a new check that opt-in uninstall removes capabilities.
- Mutation check: with masking of stored values turned off, 3 Phase 2 tests fail, so the suite does detect a masking regression.
- The real site was checked afterwards: no `mdwl` tables, options or capabilities left, and the fixture folder was removed.

### Performance
The pipeline itself costs under 1 ms per event (backtrace 0.02 ms, masking 0.05 ms, settings and transient lookups from cache). On this machine each event takes about 7 ms in total, because MySQL flushes every insert to disk (`innodb_flush_log_at_trx_commit=1`): a raw insert into the same table takes 6.8 ms. In one transaction the full pipeline takes 0.77 ms per event. If Phase 10 load tests show a problem, the fix is to buffer a request's events and write them in one multi-row insert at shutdown.

### Security review
- Still no UI, AJAX or REST endpoints.
- All writes use `$wpdb->insert()` (prepared). Unserializing never creates objects. Stored text is plain (tags stripped) and must be escaped when the Phase 5 UI displays it.
- The IP address comes from REMOTE_ADDR only. Forwarded headers are spoofable and are used only if a site opts in through the filter.
- `explicit` sources are self-declared by the calling code. That cannot be prevented, since any plugin can write to the database directly, so the admin UI must show `source_method` next to the source.
- Excluding events is a privileged setting: in Phase 5 it needs `mdwl_manage_settings`, and changes to it should themselves be logged.

### Known limitations
- Deduplication is per request only (see EVENT-COVERAGE.md).
- Masking is pattern-based. A secret with an innocent field name and no recognisable format is not detected. Masking errs towards over-masking, for example a `pin_code` postal field.
- Failed-login usernames that look like passwords: handled in Phase 4 for usernames that contain characters a username cannot have (see Phase 4 limitations).
- Request-context and object-ownership attribution have their hook (`mdwl_attribute_source`) but no provider until Phase 3.

## Phase 1: Foundation and Database

### Done
- Main plugin file with correct headers (ManpreetDev Web Logs · Manpreet Singh · `manpreetdev-web-logs` · 1.0.0 · GPL-2.0-or-later).
- Activation for single site and network-wide; new multisite sites are set up automatically while the plugin is network-active.
- 7 tables created with `dbDelta()` using the dynamic `$wpdb->prefix`. See `DATABASE-SCHEMA.md`.
- Schema versioning (`mdwl_db_version`) with automatic upgrade on `plugins_loaded`. Upgrades also run when the plugin files are updated without reactivation.
- Database-failure handling: no exception, version left unchanged, 1-hour back-off, admin notice for `manage_options` users.
- Deactivation unschedules only `mdwl_*` cron hooks and keeps all data.
- Uninstall keeps logs by default. Deletion happens only for sites where `delete_data_on_uninstall` is enabled.
- When a multisite site is deleted, its plugin tables are dropped along with it (`wpmu_drop_tables`).
- Documentation: PROJECT.md (including the implementation plan), DATABASE-SCHEMA.md, EVENT-COVERAGE.md, CHANGELOG.md, readme.txt.

### Tests run
- `php -l` on every PHP file: no syntax errors (PHP 8.4.22).
- `tests/integration/test-phase1-foundation.php` against WordPress 7.2 / MySQL 8.4: **35/35 passed**. It covers headers and branding, dynamic prefix, table creation, dbDelta idempotency, spec columns, unique constraints, utf8mb4 round-trip, upgrade from an older version, repair of a missing table, DB-failure path and back-off, recovery on reactivation, deactivation scope, default uninstall preservation, opt-in uninstall deletion (including a lookalike option that must survive), and multisite table-drop filter.
- After the test run the real database was checked: no leftover `mdwl` tables, options or cron events.

### Security review
- Phase 1 has no user input, forms, AJAX or REST endpoints.
- Every PHP file exits when loaded directly (`ABSPATH` guard). `uninstall.php` checks `WP_UNINSTALL_PLUGIN`.
- `DROP TABLE` uses only `$wpdb->prefix` plus constant table names. `SHOW TABLES` and option deletion use `$wpdb->prepare()` and `esc_like()`.
- The admin notice is gated by a capability check and its output is escaped.
- No external HTTP requests and no tracking.

### Known limitations / not yet verified
- PHP 7.4 compatibility comes from code review only. Only PHP 8.4 was available for linting.
- Multisite code paths (network activation, `wp_initialize_site`, per-site uninstall) are written but have **not been run on a multisite install**. Only the `wpmu_drop_tables` filter output is tested. Full multisite testing is scheduled for Phase 10.
- Network activation sets up all sites in one request. On very large networks a site this misses is set up on its first request through `maybe_upgrade()`.
- `Requires at least: 6.0` reflects the APIs the plugin relies on. Only WordPress 7.2 has been tested.
- WPCS/PHPCS and Plugin Check have not been run yet (planned for Phase 10; Plugin Check is available in `plugins/Backup/`).
- Note about the local site, not this plugin: its `active_plugins` option lists `manpreetdev-custom-fields-meta-boxes`, which is now in `plugins/Backup/`.
