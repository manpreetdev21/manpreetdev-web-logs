<?php
/**
 * Shared test bootstrap: boots the local WordPress install and isolates tests from real data.
 *
 * - Plugin tables use a throwaway prefix ({prefix}mdwltest_) and are dropped at the end.
 * - mdwl_* options and the roles option (capabilities) are backed up and restored.
 * - Restoration also runs from a shutdown handler, so a fatal error still cleans up.
 *
 * Usage in a test file:
 *   require dirname( __DIR__ ) . '/bootstrap.php';
 *   check( 'label', $condition );
 *   mdwl_test_finish();
 *
 * @package ManpreetDevWebLogs
 */

// phpcs:disable

if ( PHP_SAPI !== 'cli' ) {
	exit( 1 );
}

$wp_load = isset( $argv[1] ) ? $argv[1] : dirname( __DIR__, 4 ) . '/wp-load.php';
if ( ! file_exists( $wp_load ) ) {
	fwrite( STDERR, "wp-load.php not found: $wp_load\n" );
	exit( 1 );
}
$_SERVER['HTTP_HOST'] = isset( $_SERVER['HTTP_HOST'] ) ? $_SERVER['HTTP_HOST'] : 'localhost';
define( 'WP_USE_THEMES', false );
require $wp_load;
require_once ABSPATH . 'wp-admin/includes/plugin.php';
require_once ABSPATH . 'wp-admin/includes/upgrade.php';
require_once dirname( __DIR__ ) . '/manpreetdev-web-logs.php';

$GLOBALS['mdwl_failures'] = 0;
function check( $label, $ok ) {
	echo ( $ok ? 'PASS ' : 'FAIL ' ) . $label . "\n";
	if ( ! $ok ) {
		$GLOBALS['mdwl_failures']++;
	}
}

global $wpdb;
$wpdb->suppress_errors( true );
$GLOBALS['mdwl_real_prefix'] = $wpdb->prefix;
$GLOBALS['mdwl_cleanup']     = array(); // Extra callbacks tests register.

$mdwl_like     = array( 'mdwl\_%', '\_transient%mdwl\_%' );
$mdwl_role_key = wp_roles()->role_key;
$mdwl_backup   = $wpdb->get_results( $wpdb->prepare( "SELECT option_name, option_value, autoload FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $mdwl_like[0], $mdwl_like[1] ), ARRAY_A );
// The cron option is shared with the real site: remember this plugin's own events exactly, to put them back.
$mdwl_cron = array();
foreach ( _get_cron_array() as $ts => $hooks ) {
	foreach ( $hooks as $hook => $events ) {
		if ( 0 === strpos( $hook, 'mdwl_' ) ) {
			foreach ( $events as $event ) {
				$mdwl_cron[] = array( $ts, $hook, $event['schedule'], $event['args'] );
			}
		}
	}
}
$mdwl_roles    = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $mdwl_role_key ) );

function mdwl_test_clear_options() {
	global $wpdb, $mdwl_like;
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $mdwl_like[0], $mdwl_like[1] ) );
	wp_cache_flush();
}

function mdwl_test_restore() {
	static $done = false;
	if ( $done ) {
		return;
	}
	$done = true;
	global $wpdb, $mdwl_backup, $mdwl_roles, $mdwl_role_key, $mdwl_cron;
	foreach ( $GLOBALS['mdwl_cleanup'] as $cb ) {
		$cb();
	}
	MDWL_Deactivator::clear_scheduled_events(); // Drop whatever tests scheduled or removed, then restore the site's own.
	foreach ( $mdwl_cron as $c ) {
		false === $c[2] ? wp_schedule_single_event( $c[0], $c[1], $c[3] ) : wp_schedule_event( $c[0], $c[2], $c[1], $c[3] );
	}
	$wpdb->prefix = $GLOBALS['mdwl_real_prefix'] . 'mdwltest_';
	MDWL_Database::drop_tables();
	$wpdb->prefix = $GLOBALS['mdwl_real_prefix'];
	mdwl_test_clear_options();
	foreach ( $mdwl_backup as $row ) {
		$wpdb->insert( $wpdb->options, $row );
	}
	if ( null !== $mdwl_roles ) {
		$wpdb->update( $wpdb->options, array( 'option_value' => $mdwl_roles ), array( 'option_name' => $mdwl_role_key ) );
	}
	wp_cache_flush();
	wp_roles()->for_site();
}
register_shutdown_function( 'mdwl_test_restore' );

function mdwl_test_finish() {
	mdwl_test_restore();
	$f = $GLOBALS['mdwl_failures'];
	echo $f ? "\n$f FAILED\n" : "\nALL PASSED\n";
	exit( $f ? 1 : 0 );
}

mdwl_test_clear_options();
$wpdb->prefix = $GLOBALS['mdwl_real_prefix'] . 'mdwltest_';
MDWL_Database::drop_tables();
