<?php
/**
 * Phase 10 multisite checks: network activation and new sites, site-specific
 * logs and blog_id, isolation between sites (data, screens, capabilities),
 * safe switching (sites without Web Logs, per-site caches and de-duplication),
 * network-activated plugin discovery and per-site disabling, network overview,
 * site lifecycle events, network deactivation and per-site uninstall.
 *
 * Runs in a throwaway subdirectory network (tests/sandbox.php with MDWL_SB_MULTISITE=1):
 *
 *   MDWL_SB_MULTISITE=1 MDWL_SB_ACTIVE=contact-form-7/wp-contact-form-7.php MDWL_SB_WP=... MDWL_SB_PLUGINS=... MDWL_SB_TMP=... \
 *     php tests/integration/test-phase10-multisite.php
 *
 * @package ManpreetDevWebLogs
 */

// phpcs:disable

require dirname( __DIR__ ) . '/sandbox.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once MDWL_PATH . 'admin/class-logs-table.php';
require_once MDWL_PATH . 'admin/class-email-table.php';
require_once MDWL_PATH . 'admin/class-plugin-monitor-page.php';
require_once ABSPATH . WPINC . '/PHPMailer/PHPMailer.php';
require_once ABSPATH . WPINC . '/PHPMailer/SMTP.php';
require_once ABSPATH . WPINC . '/PHPMailer/Exception.php';
require_once ABSPATH . WPINC . '/class-wp-phpmailer.php';

global $wpdb, $phpmailer;

class MDWL_Test_Mailer extends WP_PHPMailer {
	public function postSend() {
		return true;
	}
}
$phpmailer = new MDWL_Test_Mailer( true );

class MDWL_Test_Die extends Exception {}
add_filter( 'wp_die_handler', function () {
	return function ( $message ) {
		throw new MDWL_Test_Die( is_string( $message ) ? $message : 'die' );
	};
} );
$GLOBALS['mdwl_php_errors'] = array();
set_error_handler( function ( $no, $str, $file, $line ) {
	$f = str_replace( '\\', '/', $file );
	if ( false !== strpos( $f, '/manpreetdev-web-logs/' ) && false === strpos( $f, '/tests/' ) ) {
		$GLOBALS['mdwl_php_errors'][] = "$str @ " . basename( $file ) . ":$line";
	}
	return false;
} );
/** Output of a callable, or 'die' when it refuses. */
function capture( $fn ) {
	ob_start();
	try {
		$fn();
	} catch ( MDWL_Test_Die $e ) {
		ob_end_clean();
		return 'die';
	}
	return ob_get_clean();
}
function page( $slug, $extra = array() ) {
	$_GET     = array_merge( array( 'page' => $slug ), $extra );
	$_REQUEST = $_GET;
	return capture( array( 'MDWL_Admin', 'render' ) );
}
/** Run code on a site and come back. */
function on_site( $id, $fn ) {
	switch_to_blog( $id );
	try {
		return $fn();
	} finally {
		restore_current_blog();
	}
}
$table_exists = function ( $table ) use ( $wpdb ) {
	return $table === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );
};
$rows_like = function ( $text ) use ( $wpdb ) {
	return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . MDWL_Database::table( 'logs' ) . ' WHERE description LIKE %s', '%' . $wpdb->esc_like( $text ) . '%' ) );
};

check( 'sandbox is a network with Web Logs network-active', is_multisite() && is_plugin_active_for_network( MDWL_BASENAME ) );
$super = get_user_by( 'login', 'sbadmin' );
wp_set_current_user( $super->ID );
check( 'sbadmin is a super administrator', is_super_admin( $super->ID ) );

// ================================================================ Activation and new sites.
MDWL_Activator::activate( true );
check( 'network activation: main site has its tables and schema version', $table_exists( $wpdb->prefix . 'mdwl_logs' ) && get_option( MDWL_Database::VERSION_OPTION ) );
$s2 = wp_insert_site( array( 'domain' => 'mdwl-sandbox.test', 'path' => '/two/', 'title' => 'Site Two', 'user_id' => $super->ID ) );
check( 'new site while network-active: tables created', ! is_wp_error( $s2 ) && on_site( $s2, function () use ( $table_exists, $wpdb ) {
	return $table_exists( $wpdb->prefix . 'mdwl_logs' ) && $table_exists( $wpdb->prefix . 'mdwl_email_logs' ) && 0 === strpos( $wpdb->prefix, 'mdwlsb_' . get_current_blog_id() . '_' );
} ) );
check( 'new site: administrators get the Web Logs capabilities', on_site( $s2, function () {
	$role = get_role( 'administrator' );
	return $role && $role->has_cap( 'mdwl_view_logs' ) && $role->has_cap( 'mdwl_manage_settings' );
} ) );
$created = $wpdb->get_row( "SELECT * FROM {$wpdb->prefix}mdwl_logs WHERE event_key = 'network.site_created' ORDER BY id DESC LIMIT 1", ARRAY_A );
check( 'site creation recorded in the main site\'s log', $created && (string) $s2 === $created['object_id'] && 1 === (int) $created['blog_id'] && false !== strpos( $created['description'], '/two/' ) );

// A site where Web Logs is not set up: created while it was not network-active.
$active = get_site_option( 'active_sitewide_plugins' );
update_site_option( 'active_sitewide_plugins', array_diff_key( $active, array( MDWL_BASENAME => 1 ) ) );
$s3 = wp_insert_site( array( 'domain' => 'mdwl-sandbox.test', 'path' => '/three/', 'title' => 'Site Three', 'user_id' => $super->ID ) );
update_site_option( 'active_sitewide_plugins', $active );
check( 'site created while not network-active: no tables', on_site( $s3, function () use ( $table_exists, $wpdb ) {
	return ! $table_exists( $wpdb->prefix . 'mdwl_logs' ) && ! get_option( MDWL_Database::VERSION_OPTION );
} ) );

// ================================================================ Site-specific logs.
$GLOBALS['mdwl_php_errors'] = array();
$id1 = MDWL_Logger::log( array( 'event_key' => 'test.ms', 'object_type' => 'thing', 'object_id' => '1', 'description' => 'SITE1-SECRET entry' ) );
$id2 = on_site( $s2, function () {
	return MDWL_Logger::log( array( 'event_key' => 'test.ms', 'object_type' => 'thing', 'object_id' => '1', 'description' => 'SITE2-ONLY entry' ) );
} );
check( 'each site logs into its own table with its blog_id', $id1 && $id2
	&& 1 === (int) $wpdb->get_var( $wpdb->prepare( "SELECT blog_id FROM {$wpdb->prefix}mdwl_logs WHERE id = %d", $id1 ) )
	&& (int) $s2 === (int) on_site( $s2, function () use ( $wpdb, $id2 ) { return $wpdb->get_var( $wpdb->prepare( "SELECT blog_id FROM {$wpdb->prefix}mdwl_logs WHERE id = %d", $id2 ) ); } ) );
check( 'no entry crosses sites', 1 === $rows_like( 'SITE1-SECRET' ) && 0 === $rows_like( 'SITE2-ONLY' )
	&& on_site( $s2, function () use ( $rows_like ) { return 0 === $rows_like( 'SITE1-SECRET' ) && 1 === $rows_like( 'SITE2-ONLY' ); } ) );
$same = array( 'event_key' => 'test.same', 'object_type' => 'thing', 'object_id' => '9', 'description' => 'identical event' );
$a    = MDWL_Logger::log( $same );
$b    = on_site( $s2, function () use ( $same ) { return MDWL_Logger::log( $same ); } );
check( 'de-duplication is per site: the same event on two sites is stored on both', $a && $b && 1 === $rows_like( 'identical event' ) && on_site( $s2, function () use ( $rows_like ) { return 1 === $rows_like( 'identical event' ); } ) );

// Safe switching to a site without Web Logs: not one query may touch its (missing) Web Logs tables.
$touched = 0;
add_filter( 'query', function ( $q ) use ( &$touched, $s3 ) {
	$touched += false !== strpos( $q, 'mdwlsb_' . $s3 . '_mdwl_' ) ? 1 : 0;
	return $q;
} );
$r3 = on_site( $s3, function () {
	return MDWL_Logger::log( array( 'event_key' => 'test.ms', 'description' => 'SITE3 entry' ) );
} );
check( 'switching to a site without Web Logs: nothing written, no error', false === $r3 && ! get_transient( MDWL_Logger::ERROR_TRANSIENT ) && ! on_site( $s3, function () { return get_transient( MDWL_Logger::ERROR_TRANSIENT ); } ) && ! $GLOBALS['mdwl_php_errors'] );
$sent3 = on_site( $s3, function () { return wp_mail( 'x@example.com', 'site three mail', 'body' ); } );
$sent2 = on_site( $s2, function () { return wp_mail( 'x@example.com', 'site two mail', 'body' ); } );
check( 'email on a site without Web Logs: delivered untouched, not logged, no error', $sent3 && ! $GLOBALS['mdwl_php_errors'] && ! on_site( $s3, function () { return get_transient( MDWL_Logger::ERROR_TRANSIENT ); } ) );
check( 'no query touched the missing tables of the site without Web Logs', 0 === $touched );
check( 'email on site two: logged in site two\'s email log only', on_site( $s2, function () use ( $wpdb ) {
	return 1 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}mdwl_email_logs WHERE subject = 'site two mail' AND blog_id = " . (int) get_current_blog_id() );
} ) && 0 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}mdwl_email_logs WHERE subject LIKE 'site %'" ) );
check( 'restore_current_blog leaves us on the main site', 1 === get_current_blog_id() );

// Per-site discovery data is not carried across a switch.
MDWL_Plugin_Scanner::scan();
on_site( $s2, array( 'MDWL_Plugin_Scanner', 'scan' ) );
$cf7_1 = (int) $wpdb->get_var( "SELECT id FROM {$wpdb->prefix}mdwl_plugins WHERE plugin_slug = 'contact-form-7'" );
$wpdb->insert( MDWL_Database::table( 'plugin_capabilities' ), array( 'plugin_id' => $cf7_1, 'capability_type' => 'option', 'capability_key' => 'mdwl_ms_option', 'capability_label' => 'x', 'detection_method' => 'registration_hook', 'monitoring_status' => 'generic', 'last_verified_at' => current_time( 'mysql', true ), 'created_at' => current_time( 'mysql', true ) ) );
MDWL_Discovery::reset_known_options();
check( 'option owner known on the site that registered it', 'plugin:contact-form-7' === MDWL_Discovery::owner_of( 'option', 'mdwl_ms_option' ) );
check( 'option owner not carried to another site', '' === on_site( $s2, function () { return MDWL_Discovery::owner_of( 'option', 'mdwl_ms_option' ); } ) );
check( 'and known again after switching back', 'plugin:contact-form-7' === MDWL_Discovery::owner_of( 'option', 'mdwl_ms_option' ) );

// Network-activated plugin discovery and per-site monitoring.
$cf7_2 = on_site( $s2, function () use ( $wpdb ) { return $wpdb->get_row( "SELECT * FROM {$wpdb->prefix}mdwl_plugins WHERE plugin_slug = 'contact-form-7'", ARRAY_A ); } );
check( 'subsite inventory: network-activated plugin is active and network-active', $cf7_2 && 1 === (int) $cf7_2['is_active'] && 1 === (int) $cf7_2['is_network_active'] );
on_site( $s2, function () { update_option( MDWL_Discovery::DISABLED_OPTION, array( 'contact-form-7' ) ); } );
$cf_event = array( 'event_key' => 'test.cf7', 'description' => 'from cf7', 'source' => 'plugin:contact-form-7', 'dedupe' => false );
check( 'disabling a plugin on one site does not disable it on another', false === on_site( $s2, function () use ( $cf_event ) { return MDWL_Logger::log( $cf_event ); } ) && false !== MDWL_Logger::log( $cf_event ) );

// ================================================================ Capabilities and screens.
$site2_admin = wpmu_create_user( 'site2admin', wp_generate_password(), 'site2admin@example.com' );
add_user_to_blog( $s2, $site2_admin, 'administrator' );
check( 'site administrator: Web Logs capabilities on their site only', on_site( $s2, function () use ( $site2_admin ) { return user_can( $site2_admin, 'mdwl_view_logs' ); } ) && ! user_can( $site2_admin, 'mdwl_view_logs' ) );
wp_set_current_user( $site2_admin );
check( 'site administrator cannot open another site\'s Web Logs', 'die' === page( 'mdwl-logs' ) );
$html2 = on_site( $s2, function () { wp_set_current_user( get_current_user_id() ); return page( 'mdwl-logs' ); } );
check( 'site administrator sees their own site\'s entries, not the main site\'s', false !== strpos( $html2, 'SITE2-ONLY' ) && false === strpos( $html2, 'SITE1-SECRET' ) );
$detail = on_site( $s2, function () use ( $id1 ) { return page( 'mdwl-logs', array( 'log' => $id1 ) ); } );
check( 'a main-site entry ID opened on site two shows site two\'s data only', 'die' !== $detail && false === strpos( $detail, 'SITE1-SECRET' ) );
check( 'network overview refused to a site administrator', 'die' === capture( array( 'MDWL_Network_Page', 'render' ) ) );
wp_set_current_user( $super->ID );

// ================================================================ Network overview.
$GLOBALS['mdwl_php_errors'] = array();
$net = capture( array( 'MDWL_Network_Page', 'render' ) );
check( 'network overview: every site listed', false !== strpos( $net, 'MDWL Sandbox' ) && false !== strpos( $net, 'Site Two' ) && false !== strpos( $net, 'Site Three' ) );
check( 'network overview: site without Web Logs marked, others linked to their own Web Logs', false !== strpos( $net, 'Not active on this site' ) && false !== strpos( $net, '/two/wp-admin/admin.php?page=mdwl-overview' ) );
check( 'network overview: counts only, no entry text', false === strpos( $net, 'SITE1-SECRET' ) && false === strpos( $net, 'SITE2-ONLY' ) );
check( 'network overview: back on the main site, no PHP errors', 1 === get_current_blog_id() && ! $GLOBALS['mdwl_php_errors'] );
$stats2 = on_site( $s2, array( 'MDWL_Network_Page', 'site_stats' ) );
check( 'site statistics count that site\'s entries and emails', $stats2 && $stats2['total'] === (int) on_site( $s2, function () use ( $wpdb ) { return $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}mdwl_logs" ); } ) && 1 === $stats2['emails'] );

// ================================================================ Network user events.
$member = wpmu_create_user( 'mdwl_member', 'Member-pass-123', 'member@example.test' );
add_user_to_blog( $s2, $member, 'editor' );
remove_user_from_blog( $member, $s2 );
$count_on = function ( $site, $key ) use ( $wpdb ) {
	return (int) on_site( $site, function () use ( $wpdb, $key ) { return $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}mdwl_logs WHERE event_key = %s", $key ) ); } );
};
check( 'user removed from a site: recorded in that site\'s log only', 1 === $count_on( $s2, 'user.removed_from_site' ) && 0 === $count_on( 1, 'user.removed_from_site' ) );
grant_super_admin( $member );
revoke_super_admin( $member );
$sa = $wpdb->get_col( "SELECT event_key, status FROM {$wpdb->prefix}mdwl_logs WHERE event_key IN ('security.super_admin_granted','security.super_admin_revoked') ORDER BY id", 1 );
check( 'super admin granted (warning) and revoked: recorded in the main site\'s log', 2 === count( $sa ) && 'warning' === $sa[0] && 0 === $count_on( $s2, 'security.super_admin_granted' ) );
check( 'network user events store no password', 0 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}mdwl_logs l JOIN {$wpdb->prefix}mdwl_log_meta m ON m.log_id = l.id WHERE m.meta_value LIKE '%Member-pass-123%'" ) );

// ================================================================ Malware scanner (Section 23.5).
wp_set_current_user( $super->ID );
check( 'scanner: a super administrator may scan from the main site only', MDWL_Scanner::can() && ! on_site( $s2, array( 'MDWL_Scanner', 'can' ) ) );
wp_set_current_user( $site2_admin );
$refused = on_site( $s2, function () { return MDWL_Threats::set_status( 1, 'reviewed' ); } );
check( 'scanner: a site administrator is refused, on their own site too', ! on_site( $s2, array( 'MDWL_Scanner', 'can' ) ) && is_wp_error( $refused ) && ! MDWL_Scanner::can() );
wp_set_current_user( 0 );
$jobs_on = function ( $site ) use ( $wpdb ) {
	return (int) on_site( $site, function () use ( $wpdb ) { return $wpdb->get_var( 'SELECT COUNT(*) FROM ' . MDWL_Database::table( 'scan_jobs' ) ); } );
};
foreach ( array( 1, $s2 ) as $site ) {
	on_site( $site, function () {
		update_option( MDWL_Scanner::SETTINGS, array_merge( MDWL_Scanner::settings(), array( 'schedule_integrity' => 'daily' ) ), false );
		delete_option( MDWL_Scanner::SCHEDULE_STATE );
	} );
}
$before = array( $jobs_on( 1 ), $jobs_on( $s2 ) );
on_site( $s2, array( 'MDWL_Scanner', 'hourly' ) );
MDWL_Scanner::hourly();
check( 'scheduled scans run from the main site only', $before[0] + 1 === $jobs_on( 1 ) && $before[1] === $jobs_on( $s2 ) );
foreach ( $wpdb->get_col( 'SELECT id FROM ' . MDWL_Database::table( 'scan_jobs' ) . " WHERE status IN ('queued','running')" ) as $jid ) {
	MDWL_Scanner::cancel( (int) $jid );
}
wp_set_current_user( $super->ID );

// ================================================================ Site deletion, deactivation, uninstall.
$s4 = on_site( $s2, function () use ( $super ) { return wp_insert_site( array( 'domain' => 'mdwl-sandbox.test', 'path' => '/four/', 'title' => 'Site Four', 'user_id' => $super->ID ) ); } );
check( 'site created from another site\'s context: recorded in the main site\'s log, not there', 1 === (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}mdwl_logs WHERE event_key = 'network.site_created' AND object_id = %s", (string) $s4 ) ) && 0 === (int) on_site( $s2, function () use ( $wpdb ) { return $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}mdwl_logs WHERE event_key = 'network.site_created'" ); } ) );
$p4 = 'mdwlsb_' . $s4 . '_mdwl_logs';
wp_delete_site( $s4 );
$deleted = $wpdb->get_row( "SELECT * FROM {$wpdb->prefix}mdwl_logs WHERE event_key = 'network.site_deleted' ORDER BY id DESC LIMIT 1", ARRAY_A );
check( 'site deletion recorded in the main site\'s log', $deleted && (string) $s4 === $deleted['object_id'] && 'warning' === $deleted['status'] );
check( 'a deleted site\'s Web Logs tables go with its other tables', ! $table_exists( $p4 ) );

MDWL_Deactivator::deactivate( true );
$crons = function () {
	$n = 0;
	foreach ( (array) _get_cron_array() as $events ) {
		foreach ( array_keys( (array) $events ) as $hook ) {
			$n += 0 === strpos( $hook, 'mdwl_' ) ? 1 : 0;
		}
	}
	return $n;
};
check( 'network deactivation: scheduled jobs cleared on every site', 0 === $crons() && 0 === on_site( $s2, $crons ) );
check( 'network deactivation: every site keeps its data', 1 === $rows_like( 'SITE1-SECRET' ) && on_site( $s2, function () use ( $rows_like ) { return 1 === $rows_like( 'SITE2-ONLY' ); } ) );

// Uninstall: only the site that opted in loses its data.
on_site( $s2, function () {
	update_option( MDWL_Database::SETTINGS_OPTION, array_merge( MDWL_Plugin::settings(), array( 'delete_data_on_uninstall' => true ) ) );
} );
define( 'WP_UNINSTALL_PLUGIN', MDWL_BASENAME );
include MDWL_PATH . 'uninstall.php';
check( 'uninstall: the site that opted in is cleaned', on_site( $s2, function () use ( $table_exists, $wpdb ) { return ! $table_exists( $wpdb->prefix . 'mdwl_logs' ) && ! get_option( MDWL_Database::VERSION_OPTION ); } ) );
check( 'uninstall: the main site keeps its logs (default)', $table_exists( $wpdb->prefix . 'mdwl_logs' ) && 1 === $rows_like( 'SITE1-SECRET' ) );
check( 'uninstall: a site without Web Logs is untouched and raises no error', ! $GLOBALS['mdwl_php_errors'] );

check( 'no PHP notices or warnings from plugin code', ! $GLOBALS['mdwl_php_errors'] || print_r( $GLOBALS['mdwl_php_errors'], true ) && false );
mdwl_test_finish();
