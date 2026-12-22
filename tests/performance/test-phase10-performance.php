<?php
/**
 * Phase 10 performance checks, in the throwaway WordPress of tests/sandbox.php:
 *
 * - queries Web Logs adds to an ordinary front-end request (a second process boots the sandbox again);
 * - high-volume logging: time and queries per event;
 * - a 200,000-entry log: list, filters, overview, detail and export batches use indexes and stay fast;
 * - retention cleanup of a large table works in bounded batches.
 *
 *   MDWL_SB_ACTIVE=contact-form-7/wp-contact-form-7.php MDWL_SB_WP=... MDWL_SB_PLUGINS=... MDWL_SB_TMP=... \
 *     php tests/performance/test-phase10-performance.php
 *
 * Thresholds are generous regression guards for a local MySQL; measured numbers are printed.
 *
 * @package ManpreetDevWebLogs
 */

// phpcs:disable

require dirname( __DIR__ ) . '/sandbox.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once MDWL_PATH . 'admin/class-logs-table.php';
require_once MDWL_PATH . 'admin/class-email-table.php';
require_once MDWL_PATH . 'admin/class-plugin-monitor-page.php';

global $wpdb;
MDWL_Activator::activate( false );
MDWL_Plugin_Scanner::scan();
wp_set_current_user( get_user_by( 'login', 'sbadmin' )->ID );
$logs = MDWL_Database::table( 'logs' );
$meta = MDWL_Database::table( 'log_meta' );
$ms   = function ( $t0 ) { return round( ( hrtime( true ) - $t0 ) / 1e6, 1 ); };
$note = function ( $text ) { echo "    $text\n"; };

// ================================================================ Front-end request overhead.
$probe = function () {
	putenv( 'MDWL_SB_REUSE=1' );
	putenv( 'MDWL_SB_SAVEQUERIES=1' );
	exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( __DIR__ . '/boot-probe.php' ) . ' 2>&1', $out );
	putenv( 'MDWL_SB_REUSE' );
	putenv( 'MDWL_SB_SAVEQUERIES' );
	foreach ( array_reverse( $out ) as $line ) {
		if ( 0 === strpos( $line, '{' ) ) {
			return json_decode( $line, true );
		}
	}
	echo implode( "\n", array_slice( $out, -5 ) ) . "\n";
	return null;
};
$probe(); // First boot after activation may do one-time work.
$p = $probe();
check( 'front-end probe ran', is_array( $p ) );
if ( $p ) {
	$note( sprintf( 'front-end request: %d queries in total, %d by Web Logs', $p['total'], count( $p['mdwl'] ) ) );
	foreach ( $p['mdwl'] as $q ) {
		$note( '  ' . substr( preg_replace( '/\s+/', ' ', $q ), 0, 140 ) );
	}
	check( 'front-end request: Web Logs adds at most 1 query', count( $p['mdwl'] ) <= 1 );
	check( 'no translations before after_setup_theme (WordPress 6.7+ "triggered too early" notice)', 0 === $p['early'] );
}

// ================================================================ High-volume logging.
$n  = 5000;
$q0 = $wpdb->num_queries;
$t0 = hrtime( true );
for ( $i = 0; $i < $n; $i++ ) {
	MDWL_Logger::log(
		array(
			'event_key'   => 'perf.event_' . ( $i % 20 ),
			'object_type' => 'perf',
			'object_id'   => (string) $i,
			'description' => "Performance event $i",
			'old_values'  => array( 'title' => "old $i" ),
			'new_values'  => array( 'title' => "new $i" ),
			'meta'        => array( 'run' => 'perf', 'n' => $i ),
			'dedupe'      => false,
		)
	);
}
$per   = $ms( $t0 ) / $n;
$per_q = ( $wpdb->num_queries - $q0 ) / $n;
$note( sprintf( 'logging: %d events, %.2f ms and %.2f queries per event', $n, $per, $per_q ) );
check( 'high volume: every event stored', $n === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $logs WHERE object_type = 'perf'" ) );
check( 'high volume: 2 queries per event (the entry and all its metadata)', abs( $per_q - 2 ) < 0.01 );
check( 'high volume: under 50 ms per event (local MySQL commits every insert to disk)', $per < 50 );
$mem = memory_get_peak_usage( true ) / 1048576;
$note( sprintf( 'peak memory: %.1f MB', $mem ) );
check( 'high volume: per-request de-duplication memory stays bounded', $mem < 256 );

// ================================================================ 200,000 entries.
$wpdb->query( "INSERT INTO $logs (event_key, event_category, event_action, status, user_id, username, object_type, object_id, description, source, source_method, ip_address, request_id, blog_id, created_at)
	SELECT event_key, event_category, event_action, status, user_id, username, object_type, object_id, description, source, source_method, ip_address, request_id, blog_id, created_at FROM $logs" );
while ( ( $total = (int) $wpdb->get_var( "SELECT COUNT(*) FROM $logs" ) ) < 200000 ) {
	$wpdb->query( "INSERT INTO $logs (event_key, event_category, event_action, status, user_id, username, object_type, object_id, description, source, source_method, ip_address, request_id, blog_id, created_at)
		SELECT event_key, event_category, event_action, IF(RAND() < 0.05, 'failure', status), FLOOR(RAND() * 50), username, object_type, object_id, description, source, source_method, ip_address, request_id, blog_id,
		DATE_SUB(UTC_TIMESTAMP(), INTERVAL FLOOR(RAND() * 400 * 86400) SECOND) FROM $logs LIMIT " . min( 200000 - $total, $total ) );
}
$wpdb->query( "ANALYZE TABLE $logs" );
$note( "log table grown to $total entries" );

$explain = function ( $sql ) use ( $wpdb ) {
	$plan = $wpdb->get_results( 'EXPLAIN ' . $sql, ARRAY_A );
	return $plan ? $plan[0] : array();
};
$cases = array(
	'no filter (first page)'     => array(),
	'event type'                 => array( 'event_key' => 'perf.event_3' ),
	'user'                       => array( 'user_id' => 7 ),
	'last 7 days'                => array( 'date_from' => gmdate( 'Y-m-d', time() - 7 * DAY_IN_SECONDS ) ),
	'category + last 30 days'    => array( 'category' => 'perf', 'date_from' => gmdate( 'Y-m-d', time() - 30 * DAY_IN_SECONDS ) ),
	'object'                     => array( 'object_type' => 'perf', 'object_id' => '42' ),
	'status failure'             => array( 'status' => 'failure' ),
	'text search'                => array( 's' => 'event 4242' ),
);
foreach ( $cases as $label => $f ) {
	$f  = MDWL_Log_Query::sanitize_filters( $f );
	$t0 = hrtime( true );
	$rows = MDWL_Log_Query::rows( $f, 50, 1 );
	$cnt  = MDWL_Log_Query::count( $f );
	$t    = $ms( $t0 );
	$sql  = "SELECT * FROM $logs" . MDWL_Log_Query::where( $f ) . ' ORDER BY id DESC LIMIT 50';
	$plan = $explain( $sql );
	$note( sprintf( '%-26s %7.1f ms  %6d matches  key=%s rows≈%s', $label, $t, $cnt, isset( $plan['key'] ) ? $plan['key'] : '?', isset( $plan['rows'] ) ? $plan['rows'] : '?' ) );
	$limit = 's' === key( array_filter( $f ) ) || isset( $f['status'] ) && 'failure' === $f['status'] ? 2000 : 500;
	check( "list query ($label) under {$limit} ms", $t < $limit );
}

$t0 = hrtime( true );
$ov = MDWL_Log_Query::overview();
$t  = $ms( $t0 );
$note( "overview data: $t ms" );
check( 'overview data under 2000 ms on 200,000 entries', $t < 2000 && is_array( $ov ) );

$_GET = $_REQUEST = array( 'page' => 'mdwl-logs' );
$q0   = $wpdb->num_queries;
$t0   = hrtime( true );
ob_start();
MDWL_Admin::render();
$html = ob_get_clean();
$t    = $ms( $t0 );
$note( sprintf( 'Logs screen: %.1f ms, %d queries', $t, $wpdb->num_queries - $q0 ) );
check( 'Logs screen renders in under 3000 ms with at most 15 queries (50 distinct users, most deleted)', $t < 3000 && $wpdb->num_queries - $q0 <= 15 && false !== strpos( $html, 'Performance event' ) );

$t0    = hrtime( true );
$after = 0;
$seen  = 0;
for ( $i = 0; $i < 10; $i++ ) {
	$batch = MDWL_Log_Query::batch( array(), $after, 500 );
	if ( ! $batch ) {
		break;
	}
	$seen += count( $batch );
	$last  = end( $batch );
	$after = (int) $last['id'];
}
$t = $ms( $t0 );
$note( sprintf( 'export: 10 batches of 500 in %.1f ms', $t ) );
check( 'export batches walk the table by ID, under 3000 ms for 5,000 rows', 5000 === $seen && $t < 3000 );

// ================================================================ Retention on a large table.
$cut = gmdate( 'Y-m-d H:i:s', time() - 90 * DAY_IN_SECONDS );
$old = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $logs WHERE created_at < %s", $cut ) );
$t0  = hrtime( true );
list( $deleted, $more ) = MDWL_Log_Cleanup::purge( 'activity', $cut, 5 );
$t = $ms( $t0 );
$note( sprintf( 'cleanup: %d of %d old entries deleted in 5 batches, %.1f ms', $deleted, $old, $t ) );
check( 'cleanup deletes in bounded batches and reports more work', 5 * MDWL_Log_Cleanup::BATCH === $deleted && $more );
check( 'cleanup batch under 1000 ms on average', $t / 5 < 1000 );
check( 'cleanup leaves no orphaned metadata', 0 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $meta m LEFT JOIN $logs l ON l.id = m.log_id WHERE l.id IS NULL" ) );

mdwl_test_finish();
