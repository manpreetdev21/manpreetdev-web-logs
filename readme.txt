=== ManpreetDev Web Logs ===
Contributors: manpreetsingh
Tags: activity log, audit log, security, email log, woocommerce
Requires at least: 6.0
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.1.0
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Activity monitoring and audit logging for WordPress Core, plugins, themes, WooCommerce, forms and email.

== Description ==

ManpreetDev Web Logs records who did what, when, to which object, and with what result across your WordPress site.

**Development status:** this version records WordPress core activity: users, logins and security events, posts, pages, media, categories and tags, comments, settings, the Customizer, plugins, themes and core updates. It also covers plugin-owned content, settings and REST requests found by automatic plugin discovery, and WooCommerce: products, orders, payments, refunds, coupons, customers, reviews and store settings, with HPOS support. Every email sent through wp_mail() is recorded with an honest status. "Accepted by transport" is not proof of delivery. Contact Form 7 forms and submissions are covered without storing submitted values. Advanced Custom Fields field groups and field values are recorded. Integrations for WPForms, Gravity Forms, Elementor and WooCommerce Bookings are included but not yet tested with those plugins. Everything is browsable under Web Logs in wp-admin, with filters, a detail view and CSV/JSON export. Optional email alerts (off by default) cover administrator changes, role escalation, plugin deletion, theme switches, repeated failed logins, WooCommerce refunds and failed payments, email failures and logging errors. Alerts can be immediate or in a digest, with duplicate prevention and retries. Retention periods for the activity and email logs are separate, with automatic cleanup in batches. Each plugin's coverage is shown in an Integration Assistant (Fully Supported, Partially Supported, Generic Monitoring, Log Import Supported, Unsupported or Error). Failed Action Scheduler actions are recorded, and earlier failures can be imported with their original dates. Developers can add adapters for other plugins. On Multisite, every site keeps its own logs, and super administrators get a network overview. See EVENT-COVERAGE.md for exactly what is supported.

**Malware Scanner** (its own admin menu): on-demand and scheduled scans of WordPress, plugins, themes, uploads and chosen folders. It looks for known malware signatures and suspicious code, and checks core files and WordPress.org plugins against their official checksums. Scans run in small background batches and never on ordinary page views. Each finding has a report (severity, reason, line, masked snippet, recommendation) and explicit administrator actions: mark reviewed or false positive, trust, exclude, compare with or restore the official copy, quarantine (restorable) or delete. Nothing is ever changed, quarantined or deleted automatically. Optional email alerts cover new high-risk findings.

ManpreetDev Web Logs is an audit and monitoring tool. It is not a firewall or intrusion prevention system, and its scanner is not real-time antivirus: no scanner can guarantee to find all malware.

* Completely free. No license keys, subscriptions or paid services.
* No tracking. The only external requests fetch official checksums from WordPress.org during malware scans, and can be switched off.

== Installation ==

1. Upload the `manpreetdev-web-logs` folder to `/wp-content/plugins/`, or install it from the Plugins screen.
2. Activate it. On Multisite, activate it network-wide, or only on the sites that need it.
3. Open **Web Logs** in the admin menu. Logging starts at once; review **Web Logs → Settings** for IP address storage, exclusions and retention.

== Frequently Asked Questions ==

= Does it send data anywhere? =

Logs stay in your own database. There is no tracking and no paid add-on.

The one exception is the Malware Scanner's integrity check, which downloads official checksums from WordPress.org (api.wordpress.org and downloads.wordpress.org). It sends only your WordPress version and language, and the names and versions of your plugins. Your files and your site address are never sent. The "Restore official copy" action downloads that one file from WordPress.org, when an administrator clicks it. Turn off **Malware Scanner → Scanner Settings → Official checksums** to stop all of these requests; files are then reported as "not verified", never as clean.

= Is the Malware Scanner antivirus? =

No. It is an on-demand and scheduled file scanner, not real-time protection. It finds known signatures and suspicious code patterns and checks files against official checksums, so it can miss new or well-hidden malware and can flag unusual but harmless code. Review each finding before acting. Quarantine is the safer action: it can be undone.

= Does scanning slow my site down? =

Scans run in small background batches with a time limit, through WordPress scheduled tasks (or Action Scheduler when available), and never during ordinary page views. Unchanged files are not analyzed again.

= Who can see the logs? =

Administrators, through dedicated capabilities (`mdwl_view_logs`, `mdwl_view_sensitive_logs`, `mdwl_export_logs`, `mdwl_manage_settings`, `mdwl_manage_alerts`, `mdwl_delete_logs`) that can be given to other roles with any role editor.

= How does it work on Multisite? =

Each site has its own log tables, and a site's administrators see only that site's logs. Super administrators get **Network Admin → Web Logs**, a per-site overview with links to each site's logs. Actions taken in Network Admin, and sites being created or deleted, are recorded in the main site's log. A site's logs are removed together with the site when the site is deleted.

= Does it slow my site down? =

It adds no database queries to ordinary front-end page views. Each recorded event costs two inserts, and plugin scans run in the background, never on every page load.

= Which plugins are supported? =

Every plugin is covered by generic monitoring where WordPress APIs allow. WooCommerce, Contact Form 7 and Advanced Custom Fields have tested integrations; others are listed with their exact coverage under **Web Logs → Plugin Monitor** and **Integrations**.

== Privacy ==

ManpreetDev Web Logs stores its data in your own WordPress database, in tables named `{prefix}mdwl_*`. It never sends personal data to external services. The Malware Scanner's optional checksum requests to WordPress.org are described in the FAQ.

The Malware Scanner stores file paths, hashes, sizes and short masked snippets of suspicious code, never whole files. Quarantined files are moved into a protected folder in uploads (web access denied) until an administrator restores or deletes them. Scan history and resolved findings are removed after a configurable period (180 days by default); open findings, decisions, quarantined files and the action history are kept. On Multisite, only super administrators can scan, from the main site.

Failed logins store the attempted username. An unknown username that cannot be a valid username (it may be a mistyped password) is not stored, and unknown email addresses are partially redacted. Email addresses in user and settings changes are stored partially redacted (e.g. j***@example.com). For comments, only the author name is stored; the email address, IP address and comment text are not.

A log entry can include the acting user's ID and username, the IP address (stored in full, anonymized, or not at all, depending on a setting), the browser user agent (can be turned off), and before/after values of the fields that changed. Administrators can exclude event types from logging and add field names to mask. Passwords, reset tokens, API keys, OAuth tokens, payment secrets, card numbers, cookies and authentication headers are never stored.

The email log stores recipients, sender, subject, safe headers and attachment names for each email sent through wp_mail(). Email bodies are not stored unless the optional, masked preview is turned on.

Alert emails, if turned on, go only to the addresses an administrator enters. They contain the event description, user name, IP address (as stored) and a link to the entry. Alert history (recipients, subject, status, error) is kept for 90 days.

Retention: by default, activity and email log entries are kept until an administrator deletes them or chooses a retention period (30, 60, 90, 180 or 365 days, set separately for each log). Older entries are then deleted automatically every hour. Administrators with the delete capability can also delete entries manually. Every deletion is recorded.

Exports (activity log and email log) are available only to users with the export capability. IP addresses, user agents, email headers and body previews are included only for users allowed to see sensitive data, and every export is itself logged.

Imported records come only from a plugin's documented interface (today: failed Action Scheduler actions). They keep their original date and source, are labelled "Imported", go through the same masking and exclusions, and never trigger alerts. The plugin never reads other plugins' private tables or files, and never changes their logs. Tables and other storage named like logs are listed by name only.

On Multisite, logs are stored per site and are never shown to another site's administrators.

Deactivating the plugin never deletes data. Uninstalling keeps all logs unless an administrator enabled "delete all data on uninstall".

== Changelog ==

= 1.1.0 =
* Malware Scanner: signature and code analysis, official checksum integrity for core and WordPress.org plugins, a Malware Scanner menu with reports and explicit actions (review, false positive, trust, exclude, quarantine and restore, delete, compare with and restore the official copy), scheduled full scans and integrity checks, email alerts for new high-risk findings, and retention.
* Multisite: per-site logs and isolation, a network overview for super administrators, and site created/deleted events.
* No more "translation loading triggered too early" notice on WordPress 6.7+.
* Faster logging (2 queries per event) and a lighter Logs screen.
* Installation and FAQ sections in this readme.

= 1.0.0 =
* In development. Done so far: database foundation, the central logger with privacy masking, automatic plugin discovery, WordPress core monitoring, the admin dashboard with export, WooCommerce monitoring, email and Contact Form 7 monitoring, the ACF integration (WPForms, Gravity Forms, Elementor and WooCommerce Bookings integrations written, testing pending), email alerts, retention cleanup and email log export, third-party log detection and import (adapters, Action Scheduler, Integration Assistant), restyled admin screens.
