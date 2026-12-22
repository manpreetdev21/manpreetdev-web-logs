<?php
/**
 * Phase 5 integration checks: log query and filters, CSV/JSON export, admin
 * menu and capabilities, every section screen, the detail view (escaping,
 * sensitive fields), the plugin monitor, and settings validation.
 *
 * Screens are rendered in-process with output buffering. PHP warnings and
 * notices raised from this plugin's files fail the test. wp_die() is turned
 * into an exception so refusals can be asserted.
 *
 * Run: php tests/integration/test-phase5-admin.php [path/to/wp-load.php]
 *
 * @package ManpreetDevWebLogs
 */

// phpcs:disable

require dirname( __DIR__ ) . '/bootstrap.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once MDWL_PATH . 'admin/class-logs-table.php';
require_once MDWL_PATH . 'admin/class-email-table.php';
require_once MDWL_PATH . 'admin/class-plugin-monitor-page.php';

global $wpdb;
add_filter( 'pre_wp_mail', '__return_false' );

class MDWL_Test_Die extends Exception {}
add_filter( 'wp_die_handler', function () {
	return function ( $message ) {
		throw new MDWL_Test_Die( is_string( $message ) ? $message : 'die' );
	};
} );
function dies( $fn ) {
	try {
		$fn();
	} catch ( MDWL_Test_Die $e ) {
		return true;
	}
	return false;
}

$GLOBALS['mdwl_php_errors'] = array();
set_error_handler( function ( $no, $str, $file, $line ) {
	if ( false !== strpos( str_replace( '\\', '/', $file ), 'manpreetdev-web-logs/' ) && false === strpos( $file, 'tests' ) ) {
		$GLOBALS['mdwl_php_errors'][] = "$str @ " . basename( $file ) . ":$line";
	}
	return false;
} );
/** Render a callable to a string, failing on PHP warnings from plugin files. */
function capture( $fn ) {
	$GLOBALS['mdwl_php_errors'] = array();
	ob_start();
	try {
		$fn();
	} finally {
		$out = ob_get_clean();
	}
	return $out;
}
function no_php_errors( $label ) {
	check( $label . ': no PHP warnings or notices', ! $GLOBALS['mdwl_php_errors'] );
	if ( $GLOBALS['mdwl_php_errors'] ) {
		echo '    ' . implode( "\n    ", array_slice( $GLOBALS['mdwl_php_errors'], 0, 5 ) ) . "\n";
	}
}
function page( $slug, $extra = array() ) {
	$_GET = array_merge( array( 'page' => $slug ), $extra );
	$_REQUEST = $_GET;
	return capture( array( 'MDWL_Admin', 'render' ) );
}

$created_posts = array();
$editor_id     = 0;
$GLOBALS['mdwl_cleanup'][] = function () use ( &$created_posts, &$editor_id ) {
	foreach ( $created_posts as $id ) {
		wp_delete_post( $id, true );
	}
	if ( $editor_id ) {
		require_once ABSPATH . 'wp-admin/includes/user.php';
		wp_delete_user( $editor_id );
	}
};

MDWL_Activator::activate( false );
MDWL_Plugin_Scanner::scan();

$admins = get_users( array( 'role' => 'administrator', 'number' => 1 ) );
$admin  = $admins[0];
wp_set_current_user( $admin->ID );
set_current_screen( 'toplevel_page_mdwl-overview' );
$_SERVER['REMOTE_ADDR'] = '198.51.100.23';
$logs_t = MDWL_Database::table( 'logs' );

// ================================================================ Seed.
$wpdb->query( "DELETE FROM $logs_t" );
$seed = function ( $key, $desc, $extra = array() ) {
	return MDWL_Logger::log( array_merge( array( 'event_key' => $key, 'description' => $desc, 'dedupe' => false ), $extra ) );
};
$id_xss = $seed( 'post.updated', 'Payload post', array( 'object_type' => 'post', 'object_id' => 999999, 'old_values' => array( 'post_title' => '<img src=x onerror=alert(1)>' ), 'new_values' => array( 'post_title' => 'Safe' ), 'meta' => array( 'object_owner' => 'core' ) ) );
$id_fail = $seed( 'security.login_failed', 'Failed login for "bob"', array( 'status' => 'failure', 'user_id' => 0, 'username' => 'bob' ) );
$id_csv  = $seed( 'plugin.activated', '=HYPERLINK("http://evil.example","click")', array( 'object_type' => 'plugin', 'object_id' => 'x/x.php', 'source' => 'core' ) );
$id_warn = $seed( 'user.role_changed', 'Role of "alice" changed', array( 'status' => 'warning', 'object_type' => 'user', 'object_id' => $admin->ID ) );
$id_src  = $seed( 'rest.write', 'POST /fx/v1/items', array( 'source' => 'plugin:mdwl-fx-src' ) );
$id_self = $seed( 'system.plugin_scan', 'Seeded self event', array( 'source' => 'plugin:manpreetdev-web-logs' ) );
for ( $i = 0; $i < 60; $i++ ) {
	$seed( 'comment.created', "Bulk comment $i", array( 'object_type' => 'comment', 'object_id' => $i ) );
}
$id_old = $seed( 'term.created', 'Old term event' );
$wpdb->update( $logs_t, array( 'created_at' => '2020-01-15 10:00:00' ), array( 'id' => $id_old ) );
$total = (int) $wpdb->get_var( "SELECT COUNT(*) FROM $logs_t" );
check( 'seed: 67 events stored', 67 === $total );

// ================================================================ Log query.
$f = MDWL_Log_Query::sanitize_filters( array( 'date_from' => '2026-13-45', 'user_id' => '1 OR 1=1', 'status' => 'pwned', 'category' => "users' --", 'evil' => 'x', 's' => 'Bulk', 'request_id' => 'ABC-123<script>' ) );
check( 'sanitize: invalid date, user id and status dropped; unknown keys dropped', ! isset( $f['date_from'], $f['user_id'], $f['status'], $f['evil'] ) );
check( 'sanitize: category reduced to safe characters', 'users--' === $f['category'] );
check( 'sanitize: request id stripped of tags, reduced to hex and dashes', 'abc-123' === $f['request_id'] );
check( 'filter: category', 60 === MDWL_Log_Query::count( array( 'category' => 'comments' ) ) );
check( 'filter: preset categories (IN)', 61 === MDWL_Log_Query::count( array( 'categories' => array( 'comments', 'security' ) ) ) );
check( 'filter: status', 1 === MDWL_Log_Query::count( array( 'status' => 'failure' ) ) && 1 === MDWL_Log_Query::count( array( 'status' => 'warning' ) ) );
check( 'filter: user id 0 (visitor)', 1 === MDWL_Log_Query::count( array( 'user_id' => 0 ) ) );
check( 'filter: source', 1 === MDWL_Log_Query::count( array( 'source' => 'plugin:mdwl-fx-src' ) ) );
check( 'filter: event key', 1 === MDWL_Log_Query::count( array( 'event_key' => 'user.role_changed' ) ) );
check( 'filter: action', 1 === MDWL_Log_Query::count( array( 'event_action' => 'role_changed' ) ) );
check( 'filter: search in description', 60 === MDWL_Log_Query::count( array( 's' => 'Bulk comment' ) ) );
check( 'filter: date range (site timezone)', 1 === MDWL_Log_Query::count( array( 'date_from' => '2020-01-01', 'date_to' => '2020-01-31' ) ) && 66 === MDWL_Log_Query::count( array( 'date_from' => current_time( 'Y-m-d' ) ) ) );
$wpdb->last_error = '';
$inj = MDWL_Log_Query::count( MDWL_Log_Query::sanitize_filters( array( 's' => "' OR 1=1 -- ", 'source' => "x' OR '1'='1" ) ) );
check( 'SQL injection attempts match nothing and raise no SQL error', 0 === $inj && '' === $wpdb->last_error );
check( 'search treats % and _ literally', 0 === MDWL_Log_Query::count( array( 's' => '%' ) ) );
$p1 = MDWL_Log_Query::rows( array( 'category' => 'comments' ), 50, 1 );
$p2 = MDWL_Log_Query::rows( array( 'category' => 'comments' ), 50, 2 );
check( 'paging: 50 + 10, newest first, no overlap', 50 === count( $p1 ) && 10 === count( $p2 ) && (int) $p1[0]['id'] > (int) $p1[49]['id'] && ! array_intersect( wp_list_pluck( $p1, 'id' ), wp_list_pluck( $p2, 'id' ) ) );
$b1 = MDWL_Log_Query::batch( array(), 0, 40 );
$b2 = MDWL_Log_Query::batch( array(), (int) end( $b1 )['id'], 40 );
check( 'batching by id covers everything once', 40 === count( $b1 ) && 27 === count( $b2 ) );
check( 'distinct: only allow-listed columns', array() === MDWL_Log_Query::distinct( 'description' ) && in_array( 'comments', MDWL_Log_Query::distinct( 'event_category' ), true ) );
check( 'get and meta', 'Payload post' === MDWL_Log_Query::get( $id_xss )['description'] && is_array( MDWL_Log_Query::meta( $id_xss ) ) );

delete_transient( 'mdwl_overview' );
$ov = MDWL_Log_Query::overview();
check( 'overview: totals', 67 === $ov['total'] && 66 === $ov['today'] );
check( 'overview: success / failure / warning over 30 days', 1 === $ov['failure_30d'] && 1 === $ov['warning_30d'] && 64 === $ov['success_30d'] );
check( 'overview: failed logins today', 1 === $ov['failed_logins'] );
check( 'overview: active users today', 1 === $ov['active_users'] );
$last = end( $ov['daily'] );
check( 'overview: 14 days, today last, failures counted', 14 === count( $ov['daily'] ) && current_time( 'Y-m-d' ) === key( $ov['daily'] ) && 66 === $last['total'] && 1 === $last['failed'] );
check( 'overview: cached', is_array( get_transient( 'mdwl_overview' ) ) );

// ================================================================ Export.
$fh = fopen( 'php://memory', 'w+' );
$n  = MDWL_Exporter::write( $fh, 'csv', array(), false );
rewind( $fh );
$csv = stream_get_contents( $fh );
fclose( $fh );
$lines = array_map( function ( $l ) { return str_getcsv( $l, ',', '"', '' ); }, array_filter( explode( "\n", trim( substr( $csv, 3 ) ) ) ) );
check( 'csv: BOM, header and one row per event', "\xEF\xBB\xBF" === substr( $csv, 0, 3 ) && 67 === $n && MDWL_Exporter::COLUMNS === $lines[0] );
check( 'csv: no IP / user agent without the sensitive capability', false === strpos( $csv, '198.51.100.23' ) && ! in_array( 'ip_address', $lines[0], true ) );
check( 'csv: formula cells neutralised', false !== strpos( $csv, "'=HYPERLINK" ) );
check( 'csv cell helper', "'=1+1" === MDWL_Exporter::csv_cell( '=1+1' ) && "'@SUM(A1)" === MDWL_Exporter::csv_cell( '@SUM(A1)' ) && "'-2" === MDWL_Exporter::csv_cell( '-2' ) && 'plain' === MDWL_Exporter::csv_cell( 'plain' ) && '' === MDWL_Exporter::csv_cell( '' ) );
$fh = fopen( 'php://memory', 'w+' );
MDWL_Exporter::write( $fh, 'csv', array( 'status' => 'failure' ), true );
rewind( $fh );
$csv2 = stream_get_contents( $fh );
fclose( $fh );
check( 'csv: sensitive columns with the capability; filters applied', false !== strpos( $csv2, '198.51.100.23' ) && 2 === count( array_filter( explode( "\n", trim( $csv2 ) ) ) ) );
$fh = fopen( 'php://memory', 'w+' );
$n  = MDWL_Exporter::write( $fh, 'json', array( 'event_key' => 'post.updated' ), false );
rewind( $fh );
$json = json_decode( stream_get_contents( $fh ), true );
fclose( $fh );
check( 'json: valid, values decoded, ids typed, UTC time', 1 === $n && is_array( $json ) && 1 === count( $json ) && '<img src=x onerror=alert(1)>' === $json[0]['old_values']['post_title'] && is_int( $json[0]['id'] ) && 'Z' === substr( $json[0]['created_at'], -1 ) && ! isset( $json[0]['ip_address'] ) );
$fh = fopen( 'php://memory', 'w+' );
MDWL_Exporter::write( $fh, 'json', array( 'event_key' => 'nothing.matches' ), false );
rewind( $fh );
check( 'json: empty result is an empty array', array() === json_decode( stream_get_contents( $fh ), true ) );
fclose( $fh );
check( 'export filters include the screen preset', array( 'users' ) === MDWL_Exporter::request_filters( array( 'section' => 'mdwl-users', 'status' => 'success' ) )['categories'] );
$m = (int) $wpdb->get_var( "SELECT MAX(id) FROM $logs_t" );
MDWL_Exporter::log_export( 'csv', array( 'status' => 'failure' ), 1 );
$e = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $logs_t WHERE id > %d AND event_key = 'system.logs_exported'", $m ), ARRAY_A );
check( 'export is itself logged with format, count and filters', $e && 'plugin:manpreetdev-web-logs' === $e['source'] && 'failure' === json_decode( $e['new_values'], true )['filters']['status'] );
$wpdb->delete( $logs_t, array( 'event_key' => 'system.logs_exported' ) );

$_REQUEST = array( '_wpnonce' => 'bad', 'format' => 'csv' );
check( 'export refused with a bad nonce', dies( array( 'MDWL_Exporter', 'handle_request' ) ) );
$editor_id = wp_insert_user( array( 'user_login' => 'mdwlt_editor_' . wp_rand( 1000, 9999 ), 'user_pass' => wp_generate_password(), 'user_email' => 'mdwlt_editor_' . wp_rand( 1000, 9999 ) . '@example.com', 'role' => 'editor' ) );
$editors   = array( get_userdata( $editor_id ) );
check( 'setup: test editor created', $editor_id && ! is_wp_error( $editor_id ) );
if ( $editors ) {
	wp_set_current_user( $editors[0]->ID );
	$_REQUEST = array( '_wpnonce' => wp_create_nonce( MDWL_Exporter::ACTION ), 'format' => 'csv' );
	check( 'export refused without mdwl_export_logs, even with a nonce', dies( array( 'MDWL_Exporter', 'handle_request' ) ) );
	wp_set_current_user( $admin->ID );
}

// ================================================================ Menu.
$sections = MDWL_Admin::sections();
$titles   = array( 'Overview', 'All Activity Logs', 'User Activities', 'Content Activities', 'Plugin Monitor', 'Theme Monitor', 'WooCommerce', 'Forms Monitoring', 'Email Monitoring', 'Security Monitoring', 'Integrations', 'Email Alerts', 'Database & Retention', 'Settings' );
check( 'menu: the 14 sections of the specification, in order', $titles === array_values( wp_list_pluck( $sections, 'title' ) ) );
$GLOBALS['menu'] = $GLOBALS['submenu'] = array();
$GLOBALS['admin_page_hooks'] = $GLOBALS['_registered_pages'] = $GLOBALS['_parent_pages'] = array();
MDWL_Admin::register_menu();
check( 'menu: top level "Web Logs" with 14 submenu items for an administrator', 'Web Logs' === $GLOBALS['menu'][81][0] && 14 === count( $GLOBALS['submenu']['mdwl-overview'] ) );
if ( $editors ) {
	wp_set_current_user( $editors[0]->ID );
	$GLOBALS['menu'] = $GLOBALS['submenu'] = array();
	MDWL_Admin::register_menu();
	// add_menu_page() always adds the top item; wp-admin/includes/menu.php hides it when the user lacks its capability.
	check( 'menu: no submenu items for a user without the capabilities; top item gated by mdwl_view_logs', empty( $GLOBALS['submenu']['mdwl-overview'] ) && MDWL_Permissions::VIEW_LOGS === $GLOBALS['menu'][81][1] );
	check( 'screen refused to a user without the capability', dies( function () { page( 'mdwl-logs' ); } ) );
	wp_set_current_user( $admin->ID );
}
check( 'unknown page refused', dies( function () { page( 'mdwl-nope' ); } ) );

// ================================================================ Screens.
foreach ( $sections as $slug => $s ) {
	$html = page( $slug );
	check( "screen $slug renders its title", false !== strpos( $html, '<h1 class="wp-heading-inline">' . esc_html( $s['title'] ) . '</h1> <span class="mdwl-brand">Web Logs</span>' ) );
	no_php_errors( "screen $slug" );
	if ( ! empty( $s['phase'] ) ) {
		check( "screen $slug states its planned phase", false !== strpos( $html, 'Planned for development phase ' . $s['phase'] ) );
	}
}

$html = page( 'mdwl-overview' );
check( 'overview: figures, chart and panels', false !== strpos( $html, 'Total recorded activities' ) && 14 === substr_count( $html, 'class="mdwl-bar"' ) && false !== strpos( $html, 'Recent security events' ) && false !== strpos( $html, 'Failed login for' ) );
check( 'overview: WooCommerce panel says WooCommerce is not active; email panel no longer "planned"', false !== strpos( $html, 'WooCommerce is not active on this site.' ) && false === strpos( $html, 'development phase 7' ) );

$html = page( 'mdwl-logs' );
check( 'all logs: item count matches the query, paginated', false !== strpos( $html, MDWL_Log_Query::count( array() ) . ' items' ) && false !== strpos( $html, 'paged=2' ) );
check( 'all logs: IP column for administrators', false !== strpos( $html, '198.51.100.23' ) );
check( 'all logs: stored payload escaped in the list', false === strpos( $html, '<img src=x' ) );
check( 'all logs: export links carry a nonce and the screen', false !== strpos( $html, 'action=' . MDWL_Exporter::ACTION ) && false !== strpos( $html, '_wpnonce=' ) && false !== strpos( $html, 'format=json' ) );
check( 'all logs: filter controls', false !== strpos( $html, 'name="date_from"' ) && false !== strpos( $html, 'name="user_id"' ) && false !== strpos( $html, 'name="category"' ) && false !== strpos( $html, 'name="event_action"' ) && false !== strpos( $html, 'name="source"' ) && false !== strpos( $html, 'name="status"' ) && false !== strpos( $html, 'name="s"' ) );

$html = page( 'mdwl-logs', array( 'status' => 'failure' ) );
check( 'list filter from the request', false !== strpos( $html, '1 item' ) && false !== strpos( $html, 'Failed login for' ) && false === strpos( $html, 'Bulk comment' ) );
$html = page( 'mdwl-users' );
check( 'User Activities shows only user events', false !== strpos( $html, 'Role of' ) && false === strpos( $html, 'Bulk comment' ) && false === strpos( $html, 'Failed login for' ) );
$html = page( 'mdwl-users', array( 'category' => 'comments' ) );
check( 'a screen preset cannot be widened by request filters', false === strpos( $html, 'Bulk comment' ) );
$html = page( 'mdwl-content' );
check( 'Content Activities includes comments', false !== strpos( $html, 'Bulk comment' ) );
$html = page( 'mdwl-security' );
check( 'Security Monitoring: figures, disclaimer and security events only', false !== strpos( $html, 'Failed logins (24 hours)' ) && false !== strpos( $html, 'not a firewall' ) && false !== strpos( $html, 'Failed login for' ) && false === strpos( $html, 'Role of' ) );
$html = page( 'mdwl-themes' );
check( 'Theme Monitor lists installed themes with the active one', false !== strpos( $html, esc_html( wp_get_theme()->get( 'Name' ) ) ) && false !== strpos( $html, 'Active' ) );
$html = page( 'mdwl-database' );
check( 'Database & Retention shows storage of every table', count( MDWL_Database::TABLES ) === substr_count( $html, '<code>' . $wpdb->prefix . 'mdwl_' ) && false !== strpos( $html, 'activity log entries' ) );
$html = page( 'mdwl-integrations' );
check( 'Integrations: WooCommerce, Contact Form 7 and ACF specialized, the untested ones marked so, none planned', false !== strpos( $html, 'WooCommerce' ) && 3 <= substr_count( $html, 'Fully supported (tested)' ) && 4 === substr_count( $html, 'Integration added, not yet tested with this plugin' ) && false === strpos( $html, 'Planned (phase' ) );

// Detail view.
$html = page( 'mdwl-logs', array( 'log' => $id_xss ) );
no_php_errors( 'detail' );
check( 'detail: before / after table', false !== strpos( $html, 'mdwl-diff' ) && false !== strpos( $html, 'Safe' ) );
check( 'detail: stored HTML is escaped, never rendered', false === strpos( $html, '<img src=x' ) && false !== strpos( $html, '&lt;img src=x onerror=alert(1)&gt;' ) );
check( 'detail: IP and user agent for a user with the sensitive capability', false !== strpos( $html, '198.51.100.23' ) && false !== strpos( $html, 'User agent' ) );
check( 'detail: source explained', false !== strpos( $html, 'How this was determined' ) );
check( 'detail: event meta shown', false !== strpos( $html, 'Additional details' ) && false !== strpos( $html, '<code>object_owner</code>' ) );
$deny = function ( $caps ) { $caps[ MDWL_Permissions::VIEW_SENSITIVE_LOGS ] = false; return $caps; };
add_filter( 'user_has_cap', $deny );
$html  = page( 'mdwl-logs', array( 'log' => $id_xss ) );
$list  = page( 'mdwl-logs' );
remove_filter( 'user_has_cap', $deny );
check( 'without mdwl_view_sensitive_logs: no IP or user agent in detail or list', false === strpos( $html, '198.51.100.23' ) && false === strpos( $html, 'User agent' ) && false === strpos( $list, '198.51.100.23' ) );
$html = page( 'mdwl-logs', array( 'log' => 99999999 ) );
check( 'detail: missing entry handled', false !== strpos( $html, 'does not exist' ) );

// Object links and labels.
$pid = wp_insert_post( array( 'post_title' => 'Linked P5', 'post_status' => 'draft' ) );
$created_posts[] = $pid;
check( 'object link to an existing post', false !== strpos( MDWL_Admin::object_html( 'post', (string) $pid ), 'post.php?post=' . $pid ) );
check( 'no link for a deleted object', false === strpos( MDWL_Admin::object_html( 'post', '999999' ), '<a ' ) );
check( 'object html escapes ids', false === strpos( MDWL_Admin::object_html( 'option', '<b>x</b>' ), '<b>' ) );
check( 'source labels', 'WordPress Core' === MDWL_Admin::source_label( 'core' ) && 'ManpreetDev Web Logs' === MDWL_Admin::source_label( 'plugin:manpreetdev-web-logs' ) && 'mdwl-fx-src' === MDWL_Admin::source_label( 'plugin:mdwl-fx-src' ) );
check( 'user html: visitor attempt, deleted user', false !== strpos( MDWL_Admin::user_html( 0, 'bob' ), 'not logged in' ) && false !== strpos( MDWL_Admin::user_html( 987654, 'gone' ), 'deleted user' ) );

// Plugin monitor.
$html = page( 'mdwl-plugins' );
check( 'plugin monitor: inventory with this plugin always on', false !== strpos( $html, 'ManpreetDev Web Logs' ) && false !== strpos( $html, 'Always on' ) );
check( 'plugin monitor: scan form with nonce', false !== strpos( $html, 'value="mdwl_scan_plugins"' ) && false !== strpos( $html, 'name="_wpnonce"' ) );
$self_id = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM ' . MDWL_Database::table( 'plugins' ) . ' WHERE plugin_file = %s', MDWL_BASENAME ) );
foreach ( array( 'overview', 'detected', 'activity', 'settings' ) as $tab ) {
	$html = page( 'mdwl-plugins', array( 'plugin_id' => $self_id, 'tab' => $tab ) );
	check( "plugin detail tab $tab", false !== strpos( $html, 'nav-tab-active' ) && false !== strpos( $html, 'Detected Functionality' ) );
	no_php_errors( "plugin detail tab $tab" );
}
$html = page( 'mdwl-plugins', array( 'plugin_id' => $self_id, 'tab' => 'detected' ) );
check( 'detected tab lists this plugin\'s capabilities', false !== strpos( $html, 'mdwl_view_logs' ) );
$html = page( 'mdwl-plugins', array( 'plugin_id' => $self_id, 'tab' => 'activity', 'source' => 'core' ) );
check( 'activity tab: the plugin source cannot be replaced by a request filter', false !== strpos( $html, 'Seeded self event' ) && false === strpos( $html, 'HYPERLINK' ) );
$html = page( 'mdwl-plugins', array( 'plugin_id' => 99999 ) );
check( 'plugin detail: unknown id handled', false !== strpos( $html, 'not in the inventory' ) );

// ================================================================ Settings.
$cur = MDWL_Plugin::settings();
$san = MDWL_Admin::sanitize_settings( array( 'ip_tracking' => 'everything', 'mask_keys' => "My-Secret\nbad key!<x>\n\nmy-secret", 'excluded_events' => "comment.*\n<script>", 'failed_login_threshold' => '1000', 'failed_login_window' => 'abc' ), $cur );
check( 'settings: invalid IP mode keeps the current value', $cur['ip_tracking'] === $san['ip_tracking'] );
check( 'settings: field lists cleaned and de-duplicated', array( 'my-secret', 'badkeyx' ) === $san['mask_keys'] && array( 'comment.*', 'script' ) === $san['excluded_events'] );
check( 'settings: numbers clamped or kept', 100 === $san['failed_login_threshold'] && $cur['failed_login_window'] === $san['failed_login_window'] );
check( 'settings: unchecked boxes are off', false === $san['store_user_agent'] && false === $san['delete_data_on_uninstall'] );
$m   = (int) $wpdb->get_var( "SELECT MAX(id) FROM $logs_t" );
$new = MDWL_Admin::save_settings( array( 'ip_tracking' => 'anonymized', 'store_user_agent' => '1', 'delete_data_on_uninstall' => '1', 'failed_login_threshold' => 7, 'failed_login_window' => 30 ) );
$e   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $logs_t WHERE id > %d AND event_key = 'system.settings_changed'", $m ), ARRAY_A );
check( 'settings saved', 'anonymized' === MDWL_Plugin::setting( 'ip_tracking' ) && 7 === MDWL_Plugin::setting( 'failed_login_threshold' ) && true === MDWL_Plugin::setting( 'delete_data_on_uninstall' ) );
check( 'settings change logged as warning when uninstall deletion is switched on', $e && 'warning' === $e['status'] && false !== strpos( $e['new_values'], 'anonymized' ) );
$m = (int) $wpdb->get_var( "SELECT MAX(id) FROM $logs_t" );
MDWL_Admin::save_settings( array( 'ip_tracking' => 'anonymized', 'store_user_agent' => '1', 'delete_data_on_uninstall' => '1', 'failed_login_threshold' => 7, 'failed_login_window' => 30 ) );
check( 'unchanged settings are not logged', 0 === (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $logs_t WHERE id > %d", $m ) ) );
$html = page( 'mdwl-settings' );
check( 'settings form: nonce, action and current values', false !== strpos( $html, 'value="' . MDWL_Admin::SETTINGS_ACTION . '"' ) && false !== strpos( $html, 'name="_wpnonce"' ) && preg_match( '/value="anonymized"\s+checked/', $html ) && false !== strpos( $html, 'value="7"' ) );
$_POST = $_REQUEST = array( '_wpnonce' => 'bad', 'ip_tracking' => 'off' );
check( 'settings handler refuses a bad nonce', dies( array( 'MDWL_Admin', 'handle_settings' ) ) && 'anonymized' === MDWL_Plugin::setting( 'ip_tracking' ) );
if ( $editors ) {
	wp_set_current_user( $editors[0]->ID );
	$_POST = $_REQUEST = array( '_wpnonce' => wp_create_nonce( MDWL_Admin::SETTINGS_ACTION ), 'ip_tracking' => 'off' );
	check( 'settings handler refuses a user without mdwl_manage_settings', dies( array( 'MDWL_Admin', 'handle_settings' ) ) && 'anonymized' === MDWL_Plugin::setting( 'ip_tracking' ) );
	wp_set_current_user( $admin->ID );
}
$_GET = $_POST = $_REQUEST = array();

mdwl_test_finish();
