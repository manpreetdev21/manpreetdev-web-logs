# ManpreetDev Web Logs

Activity monitoring and audit logging for WordPress: who did what, when, to which object, and with what result. Covers WordPress Core, plugins, themes, WooCommerce, forms and email.

Free, GPL-2.0-or-later, no external services, no tracking.

- **Author:** Manpreet Singh
- **Slug / text domain:** `manpreetdev-web-logs`
- **Version:** 1.1.0 (in development, not yet published)

## Features

- **WordPress Core:** users, roles and privilege escalation, logins and failed logins, posts, pages, media, terms, comments, settings, the Customizer, plugins, themes and core updates.
- **Automatic plugin discovery:** each plugin's post types, taxonomies, settings, REST routes and scheduled tasks are found and monitored generically, with honest source attribution.
- **Integrations:**
  - tested: WooCommerce (HPOS and posts storage), Contact Form 7 and Advanced Custom Fields;
  - written but not yet tested with the real plugins: WPForms, Gravity Forms, Elementor and WooCommerce Bookings.
- **Third-party logs:** an adapter architecture, detection of plugins' own logging systems, import of existing logs (Action Scheduler failures) with their original dates, and an Integration Assistant for each plugin.
- **Email:** every `wp_mail()` call is recorded with an honest status. "Accepted by transport" is not reported as delivered.
- **Admin:** dashboard, filtered log views, detail view, CSV/JSON export, Plugin Monitor and Integrations screens.
- **Alerts:** optional email alerts, immediate or as a digest, with throttling, retries and history.
- **Retention:** separate periods for the activity and email logs, with batched cleanup and manual deletion.
- **Multisite:** per-site logs and isolation, a network overview for super administrators, and site creation and deletion events.
- **Privacy:**
  - passwords, tokens, keys, card numbers, cookies and auth headers are masked or never stored;
  - IP address storage is configurable;
  - exports, deletions and settings changes are recorded.

See [EVENT-COVERAGE.md](EVENT-COVERAGE.md) for exactly what is supported, partially supported or unsupported.

## Requirements

| | Declared | Tested |
|---|---|---|
| WordPress | 6.0+ | 7.2 (single site and Multisite) |
| PHP | 7.4+ | 8.4 (statically checked for 7.4 syntax) |
| MySQL / MariaDB | Not declared (uses standard SQL and InnoDB) | MySQL 8.4 |
| WooCommerce (optional) | — | 11.1.2 |

## Installation

1. Copy this folder to `wp-content/plugins/manpreetdev-web-logs`.
2. Activate it. On Multisite, activate it network-wide or on individual sites.
3. Open **Web Logs** in the admin menu and review **Settings** (IP storage, exclusions, retention).

Deactivating never deletes data. Uninstalling keeps the logs unless "delete all data on uninstall" is enabled for the site.

## Capabilities

| Capability | Allows |
|---|---|
| `mdwl_view_logs` | Viewing logs and monitoring screens |
| `mdwl_view_sensitive_logs` | Seeing IP addresses, user agents and email headers |
| `mdwl_export_logs` | CSV/JSON export |
| `mdwl_manage_settings` | Settings, plugin monitoring switches, scans and imports |
| `mdwl_manage_alerts` | Alert settings and test emails |
| `mdwl_delete_logs` | Manual deletion |

Administrators receive all of them on activation.

## For developers

```php
// Record an event (always masked, attributed and filtered by the central logger).
do_action( 'mdwl_log', array(
	'event_key'   => 'myplugin.invoice_sent',
	'object_type' => 'invoice',
	'object_id'   => '42',
	'description' => 'Invoice #42 sent',
) );

// Add an adapter for another plugin (live hooks, coverage, optional log import).
add_action( 'mdwl_register_adapters', function () {
	MDWL_Adapters::add( new My_Plugin_Web_Logs_Adapter() ); // extends MDWL_Adapter
} );
```

More filters and the adapter contract are in [PROJECT.md](PROJECT.md).

## Project structure

```text
admin/          Admin screens (dashboard, logs, plugin monitor, network overview)
assets/css/     Admin styles (no external fonts or assets)
discovery/      Plugin discovery, scanner, log-system detection
includes/       Bootstrap, database, logger, privacy, alerts, retention, export, adapters
integrations/   WooCommerce, forms, ACF, Elementor, Bookings, Action Scheduler
monitoring/     Core monitors: generic, users, comments, system, email
tests/          Integration, multisite and performance tests (not shipped)
```

## Tests

The tests are plain PHP scripts; no PHPUnit is needed.

- Phases 1–5 run against a local WordPress install.
- The rest run in a throwaway sandbox (`tests/sandbox.php`). The sandbox uses its own table prefix, and its tables are dropped afterwards.

```sh
php tests/integration/test-phase1-foundation.php

MDWL_SB_WP=/path/to/wordpress MDWL_SB_PLUGINS=/path/to/plugins MDWL_SB_TMP=/tmp/mdwl \
  MDWL_SB_ACTIVE=woocommerce/woocommerce.php php tests/integration/test-phase6-woocommerce.php

MDWL_SB_MULTISITE=1 MDWL_SB_ACTIVE=contact-form-7/wp-contact-form-7.php ... php tests/integration/test-phase10-multisite.php
... php tests/performance/test-phase10-performance.php
```

Fake credentials in tests are assembled at runtime, so no secret-shaped strings are committed.

## Documentation

- [PROJECT.md](PROJECT.md): architecture, plan and conventions.
- [IMPLEMENTATION-STATUS.md](IMPLEMENTATION-STATUS.md): what is done and tested, phase by phase.
- [EVENT-COVERAGE.md](EVENT-COVERAGE.md): every event and its support level.
- [DATABASE-SCHEMA.md](DATABASE-SCHEMA.md): tables and schema versions.
- [CHANGELOG.md](CHANGELOG.md): changes.
- [readme.txt](readme.txt): the WordPress.org readme.

## License

GPL-2.0-or-later. See <https://www.gnu.org/licenses/gpl-2.0.html>.
