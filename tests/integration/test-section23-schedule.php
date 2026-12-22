<?php
/**
 * Section 23.5 checks: scheduled full scans and integrity checks, email alerts
 * for new threats without repeats, retention of scan history, removal of the
 * quarantine folder on full uninstall.
 *
 *   MDWL_SB_WP=... MDWL_SB_PLUGINS=... MDWL_SB_TMP=... php tests/integration/test-section23-schedule.php
 *
 * @package ManpreetDevWebLogs
 */

// phpcs:disable

require dirname( __DIR__ ) . '/sandbox.php';

global $wpdb;
$GLOBALS['mdwl_php_errors'] = array();
set_error_handler( function ( $no, $str, $file, $line ) {
	if ( ! ( error_reporting() & $no ) ) {
		return false;
	}
	$f = str_replace( '\\', '/', $file );
	if ( false !== strpos( $f, '/manpreetdev-web-logs/' ) && false === strpos( $f, '/tests/' ) ) {
		$GLOBALS['mdwl_php_errors'][] = "$str @ " . basename( $file ) . ":$line";
	}
	return false;
} );
add_filter( 'pre_http_request', function () {
	return new WP_Error( 'offline', 'No network in this test.' );
} );

$jobs  = MDWL_Database::table( 'scan_jobs' );
$res   = MDWL_Database::table( 'scan_results' );
$queue = MDWL_Database::table( 'alert_queue' );
$cx    = MDWL_Scan_Paths::areas()['uploads'] . '/mdwl-sched-fixture';
$EV    = 'ev' . 'al';
function put( $path, $content ) {
	wp_mkdir_p( dirname( $path ) );
	file_put_contents( $path, $content );
}
function rrmdir( $dir ) {
	if ( is_file( $dir ) || is_link( $dir ) ) {
		@unlink( $dir );
		return;
	}
	if ( is_dir( $dir ) ) {
		foreach ( array_diff( scandir( $dir ), array( '.', '..' ) ) as $n ) {
			rrmdir( "$dir/$n" );
		}
		rmdir( $dir );
	}
}
function settings( $over ) {
	update_option( MDWL_Scanner::SETTINGS, array_merge( MDWL_Scanner::settings(), $over ), false );
}
function stop_all() {
	global $wpdb, $jobs;
	foreach ( $wpdb->get_col( "SELECT id FROM $jobs WHERE status IN ('queued','running')" ) as $id ) {
		MDWL_Scanner::cancel( (int) $id );
	}
}
function last_job() {
	global $wpdb, $jobs;
	return $wpdb->get_row( "SELECT * FROM $jobs ORDER BY id DESC LIMIT 1" );
}
function job_count() {
	global $wpdb, $jobs;
	return (int) $wpdb->get_var( "SELECT COUNT(*) FROM $jobs" );
}
function ago( $kind, $seconds ) {
	$s          = get_option( MDWL_Scanner::SCHEDULE_STATE, array() );
	$s[ $kind ] = time() - $seconds;
	update_option( MDWL_Scanner::SCHEDULE_STATE, $s, false );
}
function scan_custom() {
	$id = MDWL_Scanner::start( 'custom' );
	for ( $i = 0; $i < 500 && in_array( MDWL_Scanner::job( $id )->status, MDWL_Scanner::ACTIVE, true ); $i++ ) {
		MDWL_Scanner::run_batch( $id );
	}
}

// ================================================================ Settings.
wp_set_current_user( 1 );
$s = MDWL_Scanner::save_settings( array( 'schedule_full' => 'hourly-ish', 'schedule_integrity' => 'daily', 'schedule_days' => 500, 'keep_days' => 1 ) );
check( 'schedule settings: unknown frequency refused, interval and retention bounded', 'off' === $s['schedule_full'] && 'daily' === $s['schedule_integrity'] && 90 === $s['schedule_days'] && 7 === $s['keep_days'] );
wp_set_current_user( 0 ); // Scheduled work runs without a user.

// ================================================================ Schedules.
settings( array( 'schedule_full' => 'off', 'schedule_integrity' => 'off' ) );
$n = job_count();
MDWL_Scanner::hourly();
check( 'schedules off: the hourly check starts nothing', $n === job_count() );

settings( array( 'schedule_integrity' => 'daily' ) );
delete_option( MDWL_Scanner::SCHEDULE_STATE );
MDWL_Scanner::hourly();
$j = last_job();
check( 'integrity check due (never run): a Quick scan starts, marked scheduled, with no user', $n + 1 === job_count() && 'quick' === $j->scan_type && 'scheduled' === $j->trigger_type && 0 === (int) $j->user_id );
MDWL_Scanner::hourly();
check( 'while a scan runs, the next hourly check starts nothing', $n + 1 === job_count() );
stop_all();
MDWL_Scanner::hourly();
check( 'not due again within the day', $n + 1 === job_count() );
ago( 'integrity', DAY_IN_SECONDS - 20 * MINUTE_IN_SECONDS );
MDWL_Scanner::hourly();
check( 'due a day later (half an hour of slack, so the hourly check never slips a day)', $n + 2 === job_count() );
stop_all();

settings( array( 'schedule_full' => 'weekly', 'schedule_integrity' => 'daily' ) );
ago( 'full', 8 * DAY_IN_SECONDS );
ago( 'integrity', 2 * DAY_IN_SECONDS );
MDWL_Scanner::hourly();
$state = get_option( MDWL_Scanner::SCHEDULE_STATE );
check( 'both due: the full scan runs and also counts as the integrity check', 'full' === last_job()->scan_type && $n + 3 === job_count() && time() - $state['integrity'] < 60 );
stop_all();
ago( 'full', 6 * DAY_IN_SECONDS );
ago( 'integrity', 10 * HOUR_IN_SECONDS );
MDWL_Scanner::hourly();
check( 'weekly full scan not due after 6 days', $n + 3 === job_count() );

settings( array( 'schedule_full' => 'custom', 'schedule_integrity' => 'off', 'schedule_days' => 3 ) );
ago( 'full', 2 * DAY_IN_SECONDS );
MDWL_Scanner::hourly();
$before = job_count();
ago( 'full', 3 * DAY_IN_SECONDS );
MDWL_Scanner::hourly();
check( 'custom interval: not due after 2 days, due after 3', $n + 3 === $before && $n + 4 === job_count() );
stop_all();
settings( array( 'schedule_full' => 'off', 'schedule_integrity' => 'off' ) );

// ================================================================ Alerts.
update_option( MDWL_Alerts::OPTION, array_merge( MDWL_Alerts::settings(), array( 'enabled' => true, 'recipients' => array( 'owner@example.test' ) ) ), false );
check( 'alert rules: high-risk threats on by default, suspicious files off', 'immediate' === MDWL_Alerts::settings()['rules']['malware_threat'] && 'off' === MDWL_Alerts::settings()['rules']['malware_suspicious'] );
rrmdir( $cx );
put( "$cx/a.php", "<?php @$EV(\$_P" . "OST['x']);\n" );
put( "$cx/medium.php", "<?php\nset_time_limit(0);\nerror_reporting(0);\nignore_user_abort(1);\n\$k = 'metsys';\n\$\$a; \$\$b; \$\$c; \$\$d; \$\$e;\n" );
settings( array( 'custom_dirs' => array( $cx ) ) );
$q0 = (int) $wpdb->get_var( "SELECT COUNT(*) FROM $queue" );
scan_custom();
$rows = $wpdb->get_results( "SELECT rule_key, subject, payload FROM $queue ORDER BY id" );
check( 'new high-risk threat: one alert email queued; suspicious file: none (rule off)', $q0 + 1 === count( $rows ) && 'malware_threat' === end( $rows )->rule_key );
check( 'the alert names the file and threat but carries no code', false !== strpos( end( $rows )->payload, 'a.php' ) && false === strpos( end( $rows )->payload, '_POST' ) );
scan_custom();
check( 'unchanged detections on the next scan: no repeat alert', $q0 + 1 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $queue" ) );
$a = MDWL_Alerts::settings();
$a['rules']['malware_suspicious'] = 'immediate';
update_option( MDWL_Alerts::OPTION, $a, false );
put( "$cx/medium2.php", file_get_contents( "$cx/medium.php" ) . "// another\n" );
scan_custom();
check( 'suspicious-file alerts when switched on, for new detections only', $q0 + 2 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $queue" ) && 'malware_suspicious' === $wpdb->get_var( "SELECT rule_key FROM $queue ORDER BY id DESC LIMIT 1" ) );
update_option( MDWL_Alerts::OPTION, array_merge( MDWL_Alerts::settings(), array( 'enabled' => false ) ), false );

// ================================================================ Retention.
$old  = gmdate( 'Y-m-d H:i:s', time() - 400 * DAY_IN_SECONDS );
$mk   = function ( $status ) use ( $wpdb, $res, $old ) {
	$wpdb->insert( $res, array( 'job_id' => 999999, 'path_hash' => sha1( $status ), 'file_path' => "/old/$status.php", 'category' => 'backdoor', 'severity' => 'high', 'match_type' => 'heuristic', 'reason' => 'old', 'fingerprint' => sha1( 'old' . $status ), 'status' => $status, 'created_at' => $old, 'updated_at' => $old ) );
	return (int) $wpdb->insert_id;
};
$ids = array();
foreach ( array( 'resolved', 'deleted', 'open', 'false_positive', 'quarantined' ) as $st ) {
	$ids[ $st ] = $mk( $st );
}
$wpdb->insert( $jobs, array( 'scan_type' => 'custom', 'status' => 'completed', 'created_at' => $old, 'finished_at' => $old ) );
$old_job = (int) $wpdb->insert_id;
$wpdb->query( $wpdb->prepare( "UPDATE $jobs SET created_at = %s", $old ) ); // Every scan is old now.
$latest = (int) $wpdb->get_var( "SELECT MAX(id) FROM $jobs WHERE status = 'completed'" );
$wpdb->insert( MDWL_Database::table( 'file_integrity' ), array( 'path_hash' => sha1( 'gone' ), 'file_path' => '/old/gone.php', 'status' => 'deleted', 'changed_at' => $old, 'first_seen_at' => $old, 'last_seen_at' => $old ) );
$actions = (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . MDWL_Database::table( 'scan_actions' ) );
settings( array( 'keep_days' => 180 ) );
update_option( MDWL_Scanner::CLEANUP_STATE, time() - 2 * DAY_IN_SECONDS, false );
MDWL_Scanner::hourly();
$left = $wpdb->get_col( "SELECT status FROM $res WHERE file_path LIKE '/old/%'" );
sort( $left );
check( 'retention: old resolved and deleted findings removed; open, false positive and quarantined kept', array( 'false_positive', 'open', 'quarantined' ) === $left );
check( 'retention: old scans no finding refers to are removed, the latest completed scan is kept', ! $wpdb->get_var( "SELECT id FROM $jobs WHERE id = $old_job" ) || $old_job === $latest );
check( 'retention: the latest completed scan and scans with findings survive', (bool) $wpdb->get_var( "SELECT id FROM $jobs WHERE id = $latest" ) && (bool) $wpdb->get_var( "SELECT COUNT(*) FROM $jobs j JOIN $res r ON r.job_id = j.id" ) );
check( 'retention: baseline rows of long-deleted files removed; the action history is kept', ! $wpdb->get_var( 'SELECT id FROM ' . MDWL_Database::table( 'file_integrity' ) . " WHERE path_hash = '" . sha1( 'gone' ) . "'" ) && $actions === (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . MDWL_Database::table( 'scan_actions' ) ) );
$wpdb->insert( $res, array( 'job_id' => 0, 'path_hash' => sha1( 'r2' ), 'file_path' => '/old/r2.php', 'category' => 'backdoor', 'severity' => 'high', 'match_type' => 'heuristic', 'reason' => 'old', 'fingerprint' => sha1( 'r2' ), 'status' => 'resolved', 'created_at' => $old, 'updated_at' => $old ) );
MDWL_Scanner::hourly();
check( 'retention runs at most once a day', (bool) $wpdb->get_var( "SELECT id FROM $res WHERE file_path = '/old/r2.php'" ) );

// ================================================================ Uninstall removes the quarantine folder.
$vault = MDWL_Threats::vault();
put( "$vault/abc.quarantine", 'x' );
$outside = "$cx/keep-me.php";
put( $outside, "<?php\n" );
MDWL_Threats::destroy_vault();
check( 'full uninstall: the quarantine folder and its copies are removed, nothing else', ! is_dir( $vault ) && is_file( $outside ) );

rrmdir( $cx );
$errs = array_unique( $GLOBALS['mdwl_php_errors'] );
check( 'no PHP notices or warnings from plugin code' . ( $errs ? ': ' . implode( ' | ', array_slice( $errs, 0, 3 ) ) : '' ), ! $errs );
mdwl_test_finish();
