# Event Coverage

What the plugin actually records. An event is marked ✅ only when it is implemented **and** covered by a passing test.

Legend: ✅ Supported · 🟡 Partial (with notes) · 🧪 Code written, not yet tested with the real plugin · ⏳ Planned (phase) · ❌ Unsupported (with reason)

**As of Phase 4 the plugin records WordPress core activity** (users, logins and security events, posts, pages, media, taxonomies, comments, core settings, the Customizer, plugins, themes and core updates) **and activity on objects owned by plugins** (custom post types, custom taxonomies, plugin-registered settings, REST writes to plugin routes), plus events sent through the developer API. **Phase 6 adds WooCommerce** (products, orders, payments, refunds, coupons, customers, reviews and store settings; HPOS and posts storage). **Phase 7 adds every `wp_mail()` email and Contact Form 7** (forms and submissions). **Phase 8 adds Advanced Custom Fields** (tested), and **WPForms, Gravity Forms, Elementor (with Elementor Pro forms) and WooCommerce Bookings**. Those four are written from their documentation and checked only against stand-in plugins (🧪) until they are tested with the real plugins. Everything recorded can be browsed, filtered and exported under **Web Logs** in wp-admin (Phase 5). **Phase 9 adds email alerts, retention cleanup and email log export.**

## Event processing pipeline (Phase 2)

| Capability | Status |
|---|---|
| `MDWL_Logger::log()` and the public `do_action( 'mdwl_log', $event )` | ✅ |
| Custom event registration (`mdwl_register_event`) | ✅ Saved to `mdwl_event_registry` on each plugin scan. |
| Validation and normalization (key, category/action, user, object, status, UTC time, request ID, blog ID) | ✅ |
| Before/after values: only changed fields kept, oversized values capped | ✅ |
| Masking: sensitive field names, card numbers (Luhn check), JWTs, bearer/basic credentials, password hashes, common API key formats, private keys, secrets in URL query strings, serialized and JSON data | ✅ Pattern-based. It can over-mask; it cannot recognise a secret with an innocent field name and no known format. |
| Deduplication of identical events | 🟡 Within one request only. A duplicate event sent by a second request is stored again. |
| Source attribution with evidence type (`source_method`) | ✅ All steps: explicit, registered, integration context, call stack, request (the plugin handling the current REST route, or the registered owner of the object), WP-CLI, fallback. |
| Configurable IP tracking (full, anonymized, off), user agent on/off, extra masked keys, excluded events | ✅ Stored settings only. The settings screen comes in Phase 5. |
| A failed log write never breaks the request; the error is recorded | ✅ |

## WordPress Core (Phase 4)

| Category | Events | Status |
|---|---|---|
| Users | `user.registered` (self sign-up), `user.created` (by another user), `user.updated` (login, email, display name, nicename, URL), `user.deleted` (with reassignment), `user.removed_from_site`, `user.role_changed`, `user.capabilities_changed`, `user.password_changed`, `user.login`, `user.logout` | ✅ Email addresses are stored partially redacted (`j***@example.com`); a change is flagged even when the redacted form stays the same. Passwords are never read. `user.removed_from_site` is tested on multisite and recorded in that site's log. |
| Security | `security.login_failed` (with reason, known or unknown user), `security.repeated_login_failures`, `security.password_reset_requested`, `security.password_reset`, `security.admin_created`, `security.admin_deleted`, `security.privilege_escalation`, `security.privileged_registration`, `security.rest_auth_failed` | ✅ Repeated failures: once per client IP when the threshold (5 in 15 minutes by default) is reached. Unknown usernames that cannot be valid usernames are not stored; unknown email addresses are redacted. |
| Security (multisite) | `security.super_admin_granted`, `security.super_admin_revoked` | ✅ Tested on a network (Phase 10). Recorded in the main site's log; a grant is a warning. |
| Posts / pages | `post.created`, `post.updated`, `post.published`, `post.unpublished`, `post.trashed`, `post.restored`, `post.deleted`, `post.meta_updated`, `post.terms_changed` for posts, pages, reusable blocks, templates, template parts, global styles, navigation and custom CSS | ✅ Logged fields: title, status (draft, pending, future, private and so on), slug, author, parent, excerpt and menu order; content as size and fingerprint only. The featured image appears as `_thumbnail_id` in `post.meta_updated`. |
| Revisions | Restoring a revision | 🟡 Logged as `post.updated` with the changed fields; no link to the revision. Revision posts themselves are not logged. |
| Media | `media.uploaded`, `media.updated` (title, caption = excerpt, description = content fingerprint, parent), `media.trashed`, `media.restored`, `media.deleted`, `media.meta_updated` (alt text, file and edit metadata) | ✅ Metadata generated at upload is part of the upload event. Featured-image references that core strips from other posts when an attachment is deleted are not logged per post. |
| Taxonomies | `term.created`, `term.updated`, `term.deleted`, `post.terms_changed` for categories, tags, menus, link categories and pattern categories | ✅ Term assignments are logged only when the set actually changes. Menu items are not logged individually. |
| Comments | `comment.created`, `comment.updated`, `comment.approved`, `comment.unapproved`, `comment.spammed`, `comment.trashed`, `comment.restored`, `comment.deleted` | ✅ Types: comment, pingback, trackback, review and note (filter `mdwl_comment_types`). The author name is stored; email, IP and text are not (text as fingerprint). |
| Plugins | `plugin.installed`, `plugin.install_failed`, `plugin.activated`, `plugin.deactivated`, `plugin.network_activated`, `plugin.network_deactivated`, `plugin.updated` (old and new version), `plugin.update_failed` (error message), `plugin.deleted` | ✅ Single, bulk and automatic updates. The object is the plugin file; the source is whoever acted (core, WP-CLI, or the plugin that called the API). A download failure before WordPress has a package fires no hook and is not logged. |
| Themes | `theme.installed`, `theme.install_failed`, `theme.switched` (old and new), `theme.updated`, `theme.update_failed`, `theme.deleted` | ✅ |
| Customizer | `theme.mods_updated` (field-level diff of `theme_mods_{theme}`) | ✅ Saved changes only. Unsaved Customizer changesets are not logged. |
| Settings | `option.added`, `option.updated`, `option.deleted` for 69 core settings, grouped by screen: general (including site/home URL, admin email, registration, default role, timezone, date and time formats), writing, reading, discussion, media, permalinks, privacy and widgets | ✅ Site/home URL, admin email, registration and default role changes are logged as `warning`. Admin emails are redacted; secret settings (e.g. `mailserver_pass`) are masked. |
| Core updates | `core.updated` | 🟡 New version only; the previous version is not reliably available at that hook. |
## Plugin discovery (Phase 3)

| Capability | Status |
|---|---|
| Plugin inventory: name, slug, file, version, author, active, network-active, discovery date, last scan, last activity, monitoring mode, integration key | ✅ Uninstalled plugins are kept and marked `removed`, so their history survives. |
| Post types and taxonomies, attributed from the call stack at `registered_post_type` / `registered_taxonomy` | ✅ Anything registered before this plugin loads (rare; WordPress warns about it) is stored as unattributed. |
| Registered settings, attributed from the call stack at `register_setting` | ✅ Only plugin-registered ones. Options a plugin uses without `register_setting()` are not discoverable. |
| REST namespaces, attributed from the file their route callbacks are defined in | ✅ Recorded during a normal REST request: at most every 12 hours, or when the set of active plugins changes. |
| Cron hooks, attributed from the file of the hooked callback | ✅ Hooks whose callbacks aren't attached in the scanning request are skipped, not guessed. |
| Custom capabilities | 🟡 Attributed when a plugin post type maps to them. All others are listed as unattributed (plugin_id 0), because WordPress does not record who added a capability. |
| Database tables, generic hooks | ❌ Not monitored. Tables named like logs are listed as *possible log storage* (Section 22), by name only. |
| Rescan after a plugin is activated, deactivated, updated or deleted | ✅ Deferred to the next admin page load, when the changed plugin's code is loaded. Daily WP-Cron reconciliation. Manual scan endpoint (admin-post, nonce and `mdwl_manage_settings`). |
| Enable/disable monitoring per plugin | ✅ Logic and endpoint done; the button comes in Phase 5. Events attributed to the plugin, and changes to objects it owns, are not logged. The change itself is always logged. This plugin cannot be disabled. |

### Monitoring modes

| Mode | Meaning |
|---|---|
| Discovered | Inactive and never seen active, so its registrations cannot be detected yet |
| Scanning | A rescan is pending after a lifecycle change |
| Generic Monitoring | At least one owned object type is covered by the generic monitor |
| Fully Supported | A tested integration is active: this plugin itself, WooCommerce (Phase 6), Contact Form 7 (Phase 7) and ACF (Phase 8) |
| Partially Supported | An integration not yet tested with the real plugin is active (WPForms, Gravity Forms, Elementor, WooCommerce Bookings), or generic coverage exists but misses important events |
| Log Import Supported | No live integration, but an adapter can import the plugin's existing logs. A plugin that also has live support keeps its live status and shows an extra "Log import supported" badge (WooCommerce, through Action Scheduler) |
| Unsupported | Nothing the generic monitor can cover was detected |
| Disabled | An administrator switched monitoring off |
| Error | One of the plugin's adapters reported an error in the last 24 hours, or its data could not be processed in the last scan |

## Third-party plugin logs (Section 22)

| Capability | Status |
|---|---|
| Adapter interface (`MDWL_Adapter`): plugin identification, live hooks, import, coverage report, documented log interfaces | ✅ Every built-in integration is described by an adapter. Others register through `mdwl_register_adapters`. |
| Adapter isolation | ✅ Callbacks wrapped by `guarded()`: an error is stored per adapter (`mdwl_adapter_errors`, masked), never thrown into the host plugin and never written to the activity log. The plugin shows **Error** for 24 hours. |
| Adapters cannot bypass the central pipeline | ✅ They record only through `MDWL_Logger` (masking, exclusions, per-plugin disable, attribution). The `import` marker can only be set by `MDWL_Logger::import()`. |
| Detecting a plugin's logging system | ✅ Documented interfaces of active adapters. 🟡 Post types, REST routes and database tables *named* like logs are listed as "possible log storage". They are found by name only (tables through `SHOW TABLES`, never reading a row), attributed only when the name starts with an installed plugin's slug, and never read or imported. |
| Live: Action Scheduler failed actions (`action_scheduler.action_failed`) | ✅ Tested with Action Scheduler 4.0.0 in WooCommerce. An error or a timeout is recorded with the hook, group and error (masked), attributed to the plugin whose callback is hooked, otherwise to the plugin bundling Action Scheduler. |
| Import: failed actions recorded before monitoring started | ✅ Through `as_get_scheduled_actions()` and `ActionScheduler::logger()->get_logs()` only. The import is limited to actions last changed before live monitoring started, so nothing is both captured and imported. |
| Import rules | ✅ The import runs in the background (WP-Cron), 100 records per batch, and can be resumed. Records keep their original time and source, are marked `source_method = import` and labelled **Imported** on the Logs screen. Re-imports are de-duplicated by `import_id`. Imports never queue alerts, and they leave the source data untouched. Each finished import is logged as `system.logs_imported`. |
| Import of other plugins' logs (WooCommerce `woocommerce_log`, form plugin entries, …) | ❌ No documented, stable read interface has been verified yet. Private tables are not read. |
| Completed, pending and canceled scheduled actions | ❌ Routine and high volume |

## Generic monitoring (Phase 3)

Applies to objects owned by plugins: non-built-in post types and taxonomies with an admin UI, plugin-registered settings, and plugin REST routes. The same monitor also handles the core objects listed above.

| Event | Status |
|---|---|
| `post.created` / `post.updated` / `post.trashed` / `post.restored` / `post.deleted` | ✅ Auto-drafts are skipped; auto-draft → publish counts as created. Saves that change nothing are not logged. Content is recorded as size and fingerprint, never as text. |
| `post.meta_updated` | ✅ One event per post per request, holding the first old and last new value of each key. Core bookkeeping keys (`_edit_lock` and similar) are ignored, values over 2 KB are summarized, and meta removed by a permanent delete is not logged separately. |
| `post.terms_changed` | ✅ Only when the set of terms actually changes |
| `term.created` / `term.updated` / `term.deleted` | ✅ |
| `option.added` / `option.updated` / `option.deleted` | ✅ For plugin-registered settings (and the core settings above), diffed field by field. Options whose name is sensitive are masked. |
| `rest.write` | ✅ POST/PUT/PATCH/DELETE to routes handled by plugin or theme code, with method and HTTP status. Request bodies are never stored. |
| Internal post types and taxonomies (`show_ui` false) | ❌ Not monitored by default: these are usually queues and caches, and would flood the log. They are reported as unsupported. |
| Plugin actions with no WordPress API trace (custom tables, admin-ajax, admin-post) | ❌ Need a dedicated integration |
| Hooks that exist but have no known meaning | ❌ Hooks are never interpreted just because they exist |

## WooCommerce (Phase 6)

Tested against WooCommerce 11.1.2, with both HPOS and posts storage. All events use category `woocommerce`. The source is WooCommerce, or the plugin that made the change through WooCommerce's API.

| Event | Status |
|---|---|
| `product_created` / `product_updated` / `product_trashed` / `product_restored` / `product_deleted` | ✅ Products and variations. Several saves in one request become one event. Admin auto-draft → publish counts as created. |
| `product_price_changed` | ✅ Regular and sale price |
| `product_stock_changed` | ✅ Quantity and stock status, through `wc_update_product_stock()` (orders, other plugins) or a product save |
| `product_status_changed` | ✅ |
| Categories, tags, brands, shipping classes, attribute terms (`term.*`, `post.terms_changed`) | ✅ Recorded under category `woocommerce` |
| `attribute_created` / `attribute_updated` / `attribute_deleted` | ✅ Global product attributes |
| `order_created` | ✅ When an order leaves checkout-draft or auto-draft. Abandoned draft carts are not logged. |
| `order_updated` / `order_customer_updated` | ✅ Customer, billing and shipping changes name the personal fields changed without storing their values. Country and state are kept. |
| `order_status_changed` / `order_cancelled` | ✅ WooCommerce's own status note becomes the event's `note` |
| `order_trashed` / `order_restored` / `order_deleted` | ✅ |
| `order_note_added` / `order_note_deleted` | ✅ Private and customer notes (note text kept, summarized) |
| `payment_initiated` | 🟡 Tested through the classic checkout hook. The Store API (block checkout) hook uses the same handler but is not exercised by the tests. |
| `payment_completed` | ✅ With the gateway and transaction ID |
| `payment_failed` | 🟡 When the order moves to *failed*, with the gateway's note as the reason. Errors a gateway shows only to the shopper are not visible. |
| `refund_created` / `refund_deleted` | ✅ Amount, reason, who refunded, through the gateway or manual |
| `refund_updated` | 🟡 Logged for a later save of an existing refund. Not tested: WooCommerce has no screen for editing refunds. |
| `coupon_created` / `coupon_updated` / `coupon_trashed` / `coupon_restored` / `coupon_deleted` | ✅ Email restrictions are named only |
| `customer_updated` | ✅ Changes through `WC_Customer`. Guest sessions are ignored, and new accounts are logged by the user monitor. |
| `review_created` / `_updated` / `_approved` / `_unapproved` / `_spammed` / `_trashed` / `_restored` / `_deleted` | ✅ |
| `settings_changed` / `tax_settings_changed` / `shipping_settings_changed` / `payment_gateway_settings_changed` | ✅ Field by field. Gateway changes are warnings. Secrets are masked and email addresses redacted. |
| `tax_rate_added` / `tax_rate_updated` / `tax_rate_deleted` | 🟡 Updates record new values only (WooCommerce does not pass the old ones) |
| `shipping_zone_created` / `_updated` / `_deleted`, `shipping_method_added` / `_deleted` / `_toggled` | 🟡 A deleted zone is identified by ID only |
| Order line items, fees and order meta, changed one by one | ❌ Seen through the total and item count only |
| Third-party meta on WooCommerce objects | ❌ Needs that plugin's own integration |
| Settings saved only through the React admin's REST options | ❌ Not a classic settings page |

## Email (Phase 7)

Every `wp_mail()` call is recorded in the email log (Email Monitoring screen), whichever plugin, theme or core code sent it. Delivery is never changed: every callback returns its input untouched, and a test checks that the transport receives exactly what the caller sent.

| Item | Status |
|---|---|
| Accepted by transport (`wp_mail_succeeded`) | ✅ Means the transport accepted the email without an error. It does **not** mean the email reached the inbox. |
| Failed (`wp_mail_failed`: SMTP errors, no valid recipient, invalid sender) | ✅ With the error message and code. Also an `email.failed` event in the activity log (status failure). |
| Handled by another plugin (`pre_wp_mail` returned a value) | ✅ `short_circuited`, or `failed` when that plugin returned false. Names the plugin when it is the only one filtering `pre_wp_mail`; otherwise lists all of them without guessing. |
| No result recorded | ✅ An attempt with no result by the end of the request (fatal error, exit) is written as `attempted` |
| Recipients (To, Cc, Bcc), sender, subject, safe headers, attachment names and count | ✅ Secret headers (Authorization, API keys, cookies) masked. Addresses in other headers, such as Reply-To, partially redacted. File names only, never paths or contents. |
| Body | ✅ Not stored by default. Optional preview setting: plain text, 300 characters at most, link query strings and long tokens masked, visible only with `mdwl_view_sensitive_logs`. |
| Source (who called `wp_mail()`) | ✅ Nearest plugin or theme in the call stack, else WordPress Core |
| Related object | ✅ Password reset, new user, password and email change emails → the user. WooCommerce emails → the order, product or customer, plus the email type. Contact Form 7 emails → the form. Others: none. |
| Nested email (a plugin sends mail from inside a mail hook) | ✅ Each email keeps its own result |
| Plugin monitoring switched off | ✅ Emails sent by that plugin are not recorded |
| Delivery confirmed | ⏳ Only through a provider integration (not built) |
| `wp_mail()` replaced by a plugin (pluggable function) | 🟡 Detected and shown on the Email screen. Emails it sends without WordPress's mail hooks are not recorded. |
| Mail sent by direct SMTP or external APIs that bypass `wp_mail()` | ❌ Needs a dedicated integration |

## Forms and integrations (Phases 7–8)

Contact Form 7 (tested with 6.2.6). Events use category `forms`. Submitted values are never stored: only field names.

| Event | Status |
|---|---|
| `forms.form_created` | ✅ Title, field names, mail recipient and sender (addresses partially redacted) |
| `forms.form_updated` | ✅ Field by field: title, locale, mail and mail (2) settings, messages, additional settings. The form template, mail body and messages are stored as a size and fingerprint, not as text. Saves that change nothing are not logged. |
| `forms.form_deleted` | ✅ Status warning |
| `forms.submission_sent` | ✅ Field names, and the email log entries it produced with their status. Marked when the form's settings turn sending off (`skip_mail`, demo mode). |
| `forms.submission_mail_failed` | ✅ Status failure, with the failed email linked |
| `forms.validation_failed` | ✅ Invalid field names (also for a missing required acceptance) |
| `forms.spam_blocked` | ✅ Spam-check agents only (e.g. `wpcf7`, `akismet`). Reasons are not stored because they can quote the submission. |
| `forms.submission_aborted` | ✅ Another plugin stopped the mail (`wpcf7_before_send_mail`) |
| Who changed a form | ✅ Contact Form 7, or the plugin that called its API |

**WPForms, Gravity Forms, Elementor Pro forms (Phase 8, 🧪).** These share the `forms.*` events above, plus `forms.form_trashed`, `forms.form_restored`, `forms.submission_rejected` (form-level error, e.g. "Invalid form.") and `forms.spam_stored` (kept as a spam entry). Only field labels (Elementor: field ids) are stored, never values. The submission event links the emails it sent and becomes `submission_mail_failed` when one failed.

| Plugin | Forms | Submissions | Status |
|---|---|---|---|
| WPForms (Lite and Pro) | Created, duplicated (`copy_of`), updated (title, every field as "Label · type · required", settings with addresses redacted), deleted | Sent; validation failure (field labels); form-level rejection (WPForms' message); spam blocked (check name, e.g. "Akismet"); spam stored | 🧪 From WPForms Lite trunk `class-process.php` and `class-form.php` |
| Gravity Forms | Created, saved (the form as saved: Gravity Forms gives no "before", so no field-by-field diff), duplicated, trashed, restored, deleted | Sent (labels of the fields that had a value); validation failure; spam stored | 🧪 From the Gravity Forms hook documentation |
| Elementor Pro forms | Part of the page they are on (see Elementor) | Sent; validation failure (field ids) | 🧪 From the Elementor Pro forms hook reference. A honeypot or reCAPTCHA rejection appears as a validation failure. |

## Advanced Custom Fields (Phase 8, tested with ACF PRO 6.8.10)

Events use category `acf` and appear under Content Activities. Field groups, ACF post types, ACF taxonomies and ACF options pages are no longer reported as generic posts.

| Event | Status |
|---|---|
| `acf.field_group_created` / `_updated` | ✅ One event per request, even when the group and its fields are saved separately. Every field (nested fields by path, e.g. `sessions.title`) as "Label · type · required · settings fingerprint"; location and other settings; active on or off. Saves that change nothing are not logged. |
| `acf.field_group_trashed` / `_restored` / `_deleted` | ✅ One event each; the group's own fields do not add events |
| `acf.post_type_*`, `acf.taxonomy_*`, `acf.options_page_*` | ✅ Created and updated tested for post types; the same code handles taxonomies and options pages |
| `acf.values_updated` | ✅ One event per object per request: posts, users, terms, comments and options pages. Field name → old and new value, field labels listed. Unchanged values are dropped, deletions included. Password fields masked. ACF's own `_name` reference meta is hidden from the generic post meta events. |
| Who changed it | ✅ ACF, or the plugin that called ACF's API (`update_field()`, `acf_update_field_group()`, ...) |
| Field settings other than label, type and required | 🟡 A change shows as a new settings fingerprint, not as the setting that changed |

## Elementor (Phase 8, 🧪)

| Event | Status |
|---|---|
| `elementor.document_saved` | 🧪 One event when a page, template or the site settings kit is saved in the editor: status, layout (size and fingerprint) and page settings, before and after. Autosaves and saves that change nothing are not logged. Elementor's own meta (`_elementor_data`, ...) is hidden from the generic post meta events. Built from Elementor's `core/base/document.php` (`elementor/document/before_save`, `after_save`). |

## WooCommerce Bookings (Phase 8, 🧪)

Events use category `bookings` and appear on the WooCommerce screen. Booking emails are related to the booking in the email log.

| Event | Status |
|---|---|
| `bookings.created` | 🧪 When a booking leaves the cart (or is created outside one): product, start, end, persons, customer, order, status. Bookings sitting in a cart are not logged. |
| `bookings.status_changed`, `bookings.updated` | 🧪 Before and after for each changed field (status `warning` when cancelled) |
| `bookings.trashed`, `bookings.deleted` | 🧪 |
| Availability rules and resources | ❌ No documented change hooks; resources are posts, so the generic monitor may cover them |

## Multisite (Phase 10, tested on a subdirectory network)

| Capability | Status |
|---|---|
| Site-specific logs | ✅ Each site has its own `{prefix}{site}_mdwl_*` tables. Every entry and email row stores `blog_id`. |
| Network and per-site activation | ✅ Network activation sets up every site. New sites are set up while Web Logs is network-active. Activation on a single site sets up only that site. |
| Isolation | ✅ Screens, entry details, exports and statistics read only the current site's tables. Capabilities are per site, so a site administrator cannot open another site's Web Logs. |
| Safe switching | ✅ Code that switches to a site without Web Logs writes nothing there (not one query). The per-request de-duplication and the discovery cache are kept per site. |
| Network-activated plugin discovery | ✅ Network-active plugins are shown as active and network-active in each site's inventory. Monitoring can be switched off per site. |
| `network.site_created`, `network.site_deleted` | ✅ Recorded in the main site's log, wherever they happen. A deleted site's Web Logs tables are dropped together with its other tables. |
| Network Admin → Web Logs | ✅ Super administrators only (`manage_network_options`). Per-site counts (entries, last 24 hours, failures, emails, last event) and links to each site's own Web Logs, 50 sites per page. Shows counts only, never entry text. |
| Actions in Network Admin | 🟡 Recorded in the main site's log: Network Admin runs in the main site's context. |
| Site archived, spammed, deactivated or made public | ❌ Not recorded yet |
| Network deactivation and uninstall | ✅ Scheduled jobs are cleared on every site and data is kept. Uninstall deletes only the data of sites that opted in. |

## Malware scanner (Section 23)

| Events | Status |
|---|---|
| `scanner.scan_started`, `scanner.scan_completed` (with counts), `scanner.scan_failed`, `scanner.scan_cancelled` | ✅ Section 23.1, tested |
| `scanner.settings_changed` (changed settings only, old and new values) | ✅ Section 23.1, tested |
| `scanner.threat_detected` (critical or high), `scanner.suspicious_file` (medium): one entry per file, for findings not seen before, with severity, threat, match type and count. Also raised by integrity findings (modified core file, changed configuration file) | ✅ Sections 23.2 and 23.3, tested |
| `scanner.threat_reviewed`, `scanner.false_positive`, `scanner.threat_reopened` (finding, path, administrator) | ✅ Section 23.4, tested |
| `scanner.file_trusted`, `scanner.trust_removed`, `scanner.file_excluded`, `scanner.exclusion_removed` (path or pattern, reason) | ✅ Section 23.4, tested |
| `scanner.file_quarantined`, `scanner.file_restored` (from quarantine or official copy), `scanner.file_deleted` (warning; path, sha256, size; never file content) | ✅ Section 23.4, tested |
| Scheduled scans: the same started/completed events with trigger "scheduled" and no user | ✅ Section 23.5, tested |
| Email alerts for `scanner.threat_detected` (on by default once alerts are enabled) and `scanner.suspicious_file` (off by default); never repeated for the same finding | ✅ Section 23.5, tested |

## Plugin's own actions (Phases 5, 9)

| Event | Status |
|---|---|
| `system.logs_exported` (log, format, row count, filters) | ✅ 5 (activity log), 9 (email log) |
| `system.settings_changed` (before/after; `warning` when uninstall deletion, excluded events or the body preview are turned on, or a retention period gets shorter) | ✅ 5, 9 |
| `system.plugin_scan`, `system.plugin_monitoring_changed` | ✅ 3 |
| `system.logs_cleaned` (automatic retention: rows removed per log and the periods applied) | ✅ 9. Logged only when something was removed. |
| `system.logs_deleted` (manual deletion: log, age, rows; `warning`, with the user) | ✅ 9 |
| `system.alert_settings_changed` (before/after; `warning` when alerts are turned off or recipients change) | ✅ 9 |
| `system.alert_failed` (an alert email given up after 3 attempts, with the error) | ✅ 9 |
| Alert emails sent by this plugin | ✅ 9. Never written to the email log and never alerted on, so a failing alert cannot start a loop. Their history is on the Email Alerts screen. |

## Email alerts (Phase 9)

Off by default. Nothing is sent until an administrator turns alerts on and adds recipients.

| Alert | Triggered by | Default | Status |
|---|---|---|---|
| Administrator account created or deleted | `security.admin_created`, `security.admin_deleted`, `security.super_admin_granted`, `security.super_admin_revoked` | Immediately | ✅ |
| Role escalation | `security.privilege_escalation`, `security.privileged_registration` | Immediately | ✅ |
| Plugin deleted | `plugin.deleted` | Immediately | ✅ |
| Theme switched | `theme.switched` | Immediately | ✅ |
| Repeated failed logins | `security.repeated_login_failures` (threshold in Settings) | Immediately | ✅ |
| WooCommerce refund | `woocommerce.refund_created` | Digest | ✅ |
| WooCommerce payment failed | `woocommerce.payment_failed` | Digest | ✅ |
| Email transport failures | `email.failed`, once N failures happen within M minutes (3 in 60 by default) | Digest | ✅ Alert emails themselves never count. |
| Activity log cannot record events | the logger's last write error, or the tables could not be created | Immediately (no digest) | ✅ A lasting database failure is reported at most once a day, sent directly because the queue table may not exist. |

| Feature | Status |
|---|---|
| Several recipients (up to 10), per-alert mode (off, immediately, digest), hourly or daily digest | ✅ |
| Duplicate prevention: the same alert (rule, event and object) at most once per throttle window (60 minutes by default) | ✅ |
| Templates for subject and message with placeholders; plain text | ✅ |
| Queue (`mdwl_alert_queue`): sent in the background by Action Scheduler when it is loaded (e.g. by WooCommerce), otherwise WP-Cron | ✅ Both paths tested. |
| Retries: 3 attempts, 5 and 30 minutes apart; then `failed` and `system.alert_failed` | ✅ |
| Each queued alert is claimed before sending, so two runs never send it twice; a stuck claim is released after 15 minutes | ✅ |
| Test email, notification history (last 50, with errors and retry times) | ✅ |
| "Sent" means accepted by the mail transport, not delivered | ✅ Stated on the screen. |

## Retention (Phase 9)

| Feature | Status |
|---|---|
| Activity log and email log retention, separately: 30, 60, 90, 180 or 365 days, or forever (default) | ✅ The default keeps everything; nothing is deleted until an administrator chooses a period. |
| Automatic cleanup every hour, oldest first, in batches of 1,000; at most 20 batches per log per run, the rest a minute later | ✅ 20,000 rows took about 1.2 s in the test. |
| Log details (`mdwl_log_meta`) deleted with their entries | ✅ |
| Alert history kept 90 days | ✅ Fixed, not configurable. |
| Manual deletion: activity or email log, older than 7–365 days or all, with a confirmation box (`mdwl_delete_logs` and a nonce) | ✅ Recorded, and the record of the deletion is kept. |
| Storage statistics: rows and size per table, entry counts and date ranges, last and next cleanup | ✅ |
