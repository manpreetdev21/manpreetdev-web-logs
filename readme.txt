=== ManpreetDev Web Logs ===
Contributors: manpreetsingh
Tags: activity log, audit log, security, email log, woocommerce
Requires at least: 6.0
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Activity monitoring and audit logging for WordPress Core, plugins, themes, WooCommerce, forms and email.

== Description ==

ManpreetDev Web Logs records who did what, when, to which object, and with what result across your WordPress site.

**Development status:** this version records WordPress core activity: users, logins and security events, posts, pages, media, categories and tags, comments, settings, the Customizer, plugins, themes and core updates. It also covers plugin-owned content, settings and REST requests found by automatic plugin discovery, and WooCommerce: products, orders, payments, refunds, coupons, customers, reviews and store settings, with HPOS support. Every email sent through wp_mail() is recorded with an honest status. "Accepted by transport" is not proof of delivery. Contact Form 7 forms and submissions are covered without storing submitted values. Advanced Custom Fields field groups and field values are recorded. Integrations for WPForms, Gravity Forms, Elementor and WooCommerce Bookings are included but not yet tested with those plugins. Everything is browsable under Web Logs in wp-admin, with filters, a detail view and CSV/JSON export. Optional email alerts (off by default) cover administrator changes, role escalation, plugin deletion, theme switches, repeated failed logins, WooCommerce refunds and failed payments, email failures and logging errors. Alerts can be immediate or in a digest, with duplicate prevention and retries. Retention periods for the activity and email logs are separate, with automatic cleanup in batches. Each plugin's coverage is shown in an Integration Assistant (Fully Supported, Partially Supported, Generic Monitoring, Log Import Supported, Unsupported or Error). Failed Action Scheduler actions are recorded, and earlier failures can be imported with their original dates. Developers can add adapters for other plugins. Multisite hardening comes in the last development phase. See EVENT-COVERAGE.md for exactly what is supported.

ManpreetDev Web Logs is an audit and monitoring tool. It is not a firewall, malware scanner or intrusion prevention system.

* Completely free. No license keys, subscriptions or paid services.
* No external communication and no tracking.

== Privacy ==

ManpreetDev Web Logs stores its data in your own WordPress database, in tables named `{prefix}mdwl_*`. It never sends data to external services.

Failed logins store the attempted username. An unknown username that cannot be a valid username (it may be a mistyped password) is not stored, and unknown email addresses are partially redacted. Email addresses in user and settings changes are stored partially redacted (e.g. j***@example.com). For comments, only the author name is stored; the email address, IP address and comment text are not.

A log entry can include the acting user's ID and username, the IP address (stored in full, anonymized, or not at all, depending on a setting), the browser user agent (can be turned off), and before/after values of the fields that changed. Administrators can exclude event types from logging and add field names to mask. Passwords, reset tokens, API keys, OAuth tokens, payment secrets, card numbers, cookies and authentication headers are never stored.

The email log stores recipients, sender, subject, safe headers and attachment names for each email sent through wp_mail(). Email bodies are not stored unless the optional, masked preview is turned on.

Alert emails, if turned on, go only to the addresses an administrator enters. They contain the event description, user name, IP address (as stored) and a link to the entry. Alert history (recipients, subject, status, error) is kept for 90 days.

Retention: by default, activity and email log entries are kept until an administrator deletes them or chooses a retention period (30, 60, 90, 180 or 365 days, set separately for each log). Older entries are then deleted automatically every hour. Administrators with the delete capability can also delete entries manually. Every deletion is recorded.

Exports (activity log and email log) are available only to users with the export capability. IP addresses, user agents, email headers and body previews are included only for users allowed to see sensitive data, and every export is itself logged.

Imported records come only from a plugin's documented interface (today: failed Action Scheduler actions). They keep their original date and source, are labelled "Imported", go through the same masking and exclusions, and never trigger alerts. The plugin never reads other plugins' private tables or files, and never changes their logs. Tables and other storage named like logs are listed by name only.

Deactivating the plugin never deletes data. Uninstalling keeps all logs unless an administrator enabled "delete all data on uninstall".

== Changelog ==

= 1.0.0 =
* In development. Done so far: database foundation, the central logger with privacy masking, automatic plugin discovery, WordPress core monitoring, the admin dashboard with export, WooCommerce monitoring, email and Contact Form 7 monitoring, the ACF integration (WPForms, Gravity Forms, Elementor and WooCommerce Bookings integrations written, testing pending), email alerts, retention cleanup and email log export, third-party log detection and import (adapters, Action Scheduler, Integration Assistant), restyled admin screens.
