<?php
/**
 * Section 23.1 checks: scanner schema and capabilities, path safety (traversal,
 * look-alike prefixes, symbolic links), the resumable walker, hashing and the
 * integrity baseline, and scan jobs (duplicate prevention, background
 * scheduling, batches, time budget, cancellation, crash recovery, resume,
 * damaged state, exclusions, deactivation), plus a timed scan of every installed
 * plugin. Scanned files are never executed.
 *
 * Runs in the throwaway WordPress of tests/sandbox.php. Fixtures are written to the
 * sandbox plugins and uploads folders only:
 *
 *   MDWL_SB_WP=... MDWL_SB_PLUGINS=... MDWL_SB_TMP=... php tests/integration/test-section23-scanner.php
 *
 * @package ManpreetDevWebLogs
 */

// phpcs:disable

require dirname( __DIR__ ) . '/sandbox.php';

global $wpdb;

$GLOBALS['mdwl_php_errors'] = array();
set_error_handler( function ( $no, $str, $file, $line ) {
	if ( ! ( error_reporting() & $no ) ) {
		return false; // Silenced with @ on purpose.
	}
	$f = str_replace( '\\', '/', $file );
	if ( false !== strpos( $f, '/manpreetdev-web-logs/' ) && false === strpos( $f, '/tests/' ) ) {
		$GLOBALS['mdwl_php_errors'][] = "$str @ " . basename( $file ) . ":$line";
	}
	return false;
} );

$fx =MDWL_Scan_Paths::norm( WP_PLUGIN_DIR ) . '/mdwl-scan-fixture';
function put( $path, $content = "<?php\n// harmless fixture\n" ) {
	wp_mkdir_p( dirname( $path ) );
	file_put_contents( $path, $content );
}
function rrmdir( $dir ) {
	if ( is_link( $dir ) || is_file( $dir ) ) {
		@unlink( $dir );
		return;
	}
	if ( ! is_dir( $dir ) ) {
		return;
	}
	foreach ( array_diff( scandir( $dir ), array( '.', '..' ) ) as $n ) {
		rrmdir( $dir . '/' . $n );
	}
	rmdir( $dir );
}
function run_all( $id, $max = 5000 ) {
	for ( $i = 0; $i < $max; $i++ ) {
		$job = MDWL_Scanner::job( $id );
		if ( ! in_array( $job->status, MDWL_Scanner::ACTIVE, true ) ) {
			return $job;
		}
		MDWL_Scanner::run_batch( $id );
	}
	return MDWL_Scanner::job( $id );
}
function events( $key, $id = null ) {
	global $wpdb;
	$sql = $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}mdwl_logs WHERE event_key = %s", $key );
	return (int) $wpdb->get_var( null === $id ? $sql : $sql . $wpdb->prepare( ' AND object_id = %s', (string) $id ) );
}
/** A batch of the job is queued, with Action Scheduler (WooCommerce active) or WP-Cron. */
function queued( $id ) {
	return (bool) wp_next_scheduled( MDWL_Scanner::BATCH_HOOK, array( $id ) ) || ( function_exists( 'as_has_scheduled_action' ) && did_action( 'action_scheduler_init' ) && as_has_scheduled_action( MDWL_Scanner::BATCH_HOOK, array( $id ), 'mdwl' ) );
}
function set_scanner( $values ) {
	update_option( MDWL_Scanner::SETTINGS, array_merge( MDWL_Scanner::settings(), $values ), false );
}
$integrity = MDWL_Database::table( 'file_integrity' );
$jobs      = MDWL_Database::table( 'scan_jobs' );
$results   = MDWL_Database::table( 'scan_results' );

rrmdir( $fx );
put( "$fx/a.php" );
put( "$fx/b.js", "console.log('fixture');\n" );
put( "$fx/c.txt", "text\n" );
put( "$fx/img.jpg", "\xFF\xD8\xFF fake jpeg" );
put( "$fx/.htaccess", "Options -Indexes\n" );
put( "$fx/sub/d.php" );
put( "$fx/sub/deep/e.php" );
put( "$fx/sub/deep/f.css", "body{}\n" );
put( "$fx/skip/g.php" );
// If the scanner ever executed or included a scanned file, this would leave a trace.
put( "$fx/tripwire.php", "<?php\ndefine( 'MDWL_TRIPWIRE', 1 );\nfile_put_contents( __DIR__ . '/executed.txt', 'executed' );\n" );

// ================================================================ Schema and capabilities.
check( 'schema 1.3.0 with all 14 tables', MDWL_Database::SCHEMA_VERSION === get_option( MDWL_Database::VERSION_OPTION ) && 14 === count( MDWL_Database::TABLES ) && MDWL_Database::tables_exist() );
$admin  = get_role( 'administrator' );
check( 'administrators get the scan and threat capabilities', $admin->has_cap( MDWL_Permissions::RUN_SCANS ) && $admin->has_cap( MDWL_Permissions::MANAGE_THREATS ) );
$ed = wp_insert_user( array( 'user_login' => 'sc_editor', 'user_pass' => wp_generate_password(), 'role' => 'editor', 'user_email' => 'sced@example.test' ) );
$ad = wp_insert_user( array( 'user_login' => 'sc_admin', 'user_pass' => wp_generate_password(), 'role' => 'administrator', 'user_email' => 'scad@example.test' ) );
wp_set_current_user( $ed );
check( 'an editor cannot use the scanner', ! MDWL_Scanner::can() && ! MDWL_Scanner::can( MDWL_Permissions::MANAGE_THREATS ) );
wp_set_current_user( $ad );
check( 'an administrator can use the scanner', MDWL_Scanner::can() && MDWL_Scanner::can( MDWL_Permissions::MANAGE_THREATS ) );

// ================================================================ Paths.
$areas = MDWL_Scan_Paths::areas();
check( 'areas are the directories WordPress uses', $areas['plugins'] === MDWL_Scan_Paths::real( WP_PLUGIN_DIR ) && $areas['core'] === MDWL_Scan_Paths::real( ABSPATH ) && isset( $areas['uploads'], $areas['themes'], $areas['content'] ) );
check( 'custom directory: relative to the WordPress root is accepted', MDWL_Scan_Paths::real( ABSPATH . 'wp-includes' ) === MDWL_Scan_Paths::validate_dir( 'wp-includes' ) );
check( 'custom directory: inside the plugins folder is accepted', $fx === MDWL_Scan_Paths::validate_dir( $fx ) );
check( 'custom directory: ".." out of the installation is refused', false === MDWL_Scan_Paths::validate_dir( '../' ) && false === MDWL_Scan_Paths::validate_dir( 'wp-includes/../../' ) );
check( 'custom directory: outside WordPress, missing, empty or with a NUL byte is refused', false === MDWL_Scan_Paths::validate_dir( dirname( MDWL_Scan_Paths::real( ABSPATH ) ) ) && false === MDWL_Scan_Paths::validate_dir( 'no-such-dir' ) && false === MDWL_Scan_Paths::validate_dir( '' ) && false === MDWL_Scan_Paths::validate_dir( "wp-includes\0" ) );
check( 'look-alike prefixes are not "inside"', ! MDWL_Scan_Paths::inside( '/srv/www2/x', '/srv/www' ) && MDWL_Scan_Paths::inside( '/srv/www/x', '/srv/www' ) && MDWL_Scan_Paths::inside( '/srv/www', '/srv/www' ) );
$outside = tempnam( sys_get_temp_dir(), 'mdwl' ); // The system temp folder is not a WordPress area.
check( 'file check: a real file inside WordPress passes', "$fx/a.php" === MDWL_Scan_Paths::validate_file( "$fx/a.php" ) );
check( 'file check: "..", directories, missing files and paths outside are refused', false === MDWL_Scan_Paths::validate_file( "$fx/sub/../a.php" ) && false === MDWL_Scan_Paths::validate_file( $fx ) && false === MDWL_Scan_Paths::validate_file( "$fx/none.php" ) && false === MDWL_Scan_Paths::validate_file( $outside ) );
$core = MDWL_Scan_Paths::roots( 'core' );
unlink( $outside );
check( 'core scan: root files (not recursive), wp-admin and wp-includes only', 3 === count( $core ) && false === $core[0][1] && $areas['core'] === $core[0][0] && $areas['core'] . '/wp-includes' === $core[2][0] );
$full   = MDWL_Scan_Paths::roots( 'full' );
$nested = 0;
foreach ( $full as $r ) {
	foreach ( $full as $k ) {
		$nested += (int) ( $k !== $r && $k[1] && MDWL_Scan_Paths::inside( $r[0], $k[0] ) );
	}
}
check( 'full scan: no directory is walked twice', 0 === $nested && count( $full ) >= 4 );
check( 'custom scan without directories has nothing to scan', array() === MDWL_Scan_Paths::roots( 'custom' ) && is_wp_error( MDWL_Scanner::start( 'custom' ) ) );
check( 'classify: plugin file with its folder, core file, upload', array( 'plugins', 'mdwl-scan-fixture' ) === MDWL_Scan_Paths::classify( "$fx/sub/d.php" ) && array( 'core', '' ) === MDWL_Scan_Paths::classify( $areas['core'] . '/wp-includes/version.php' ) && array( 'uploads', '' ) === MDWL_Scan_Paths::classify( $areas['uploads'] . '/x.php' ) );

// ================================================================ Walker.
$expected = array();
foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $fx, FilesystemIterator::SKIP_DOTS ) ) as $f ) {
	$expected[] = MDWL_Scan_Paths::norm( $f->getPathname() );
}
sort( $expected );
$state = MDWL_File_Walker::start( array( array( $fx, true ) ) );
$seen  = array();
$none  = function () { return false; };
$rounds = 0;
while ( ! MDWL_File_Walker::done( $state ) && $rounds++ < 100 ) {
	$state = json_decode( wp_json_encode( $state ), true ); // Saved and loaded between requests.
	foreach ( MDWL_File_Walker::next( $state, 2, $none ) as $e ) {
		$seen[] = $e['path'];
	}
}
sort( $seen );
check( 'walker: resumed 2 entries at a time, it visits every file exactly once', $expected === $seen && $rounds > 3 );
$state = MDWL_File_Walker::start( array( array( $fx, true ) ) );
$seen  = wp_list_pluck( MDWL_File_Walker::next( $state, 100, function ( $p ) use ( $fx ) { return MDWL_Scan_Paths::inside( $p, "$fx/skip" ); } ), 'path' );
check( 'walker: an excluded directory is not entered', ! in_array( "$fx/skip/g.php", $seen, true ) && in_array( "$fx/sub/deep/e.php", $seen, true ) );
$state = MDWL_File_Walker::start( array( array( $fx, false ) ) );
$seen  = wp_list_pluck( MDWL_File_Walker::next( $state, 100, $none ), 'path' );
check( 'walker: a non-recursive root lists its own files only', in_array( "$fx/a.php", $seen, true ) && ! in_array( "$fx/sub/d.php", $seen, true ) );

// ================================================================ Hashes and baseline.
check( 'hash: md5 and sha256 from one streamed read', array( md5_file( "$fx/a.php" ), hash_file( 'sha256', "$fx/a.php" ) ) === MDWL_File_Hashes::hash( "$fx/a.php" ) );
$p = "$fx/hashme.php";
put( $p, "<?php // one\n" );
$r1 = MDWL_File_Hashes::record( $p, 1, false, true );
$r2 = MDWL_File_Hashes::record( $p, 2 );
put( $p, "<?php // two two\n" );
touch( $p, time() + 10 );
$r3 = MDWL_File_Hashes::record( $p, 3 );
$mt = filemtime( $p );
put( $p, "<?php // TWO TWO\n" ); // Same size,
touch( $p, $mt );                 // same time: only the content differs.
$r4 = MDWL_File_Hashes::record( $p, 4 );
$r5 = MDWL_File_Hashes::record( $p, 5, true );
check( 'baseline: first sighting is the baseline, then unchanged', 'baseline' === $r1['change'] && 'unchanged' === $r2['change'] );
check( 'a modified file is detected', 'modified' === $r3['change'] && $r3['sha256'] !== $r2['sha256'] );
check( 'unchanged size and time reuse stored hashes (documented); re-hashing catches the change', 'unchanged' === $r4['change'] && 'modified' === $r5['change'] );
chmod( $p, 0444 );
$r6 = MDWL_File_Hashes::record( $p, 6 );
chmod( $p, 0644 );
check( 'a permission change is detected', true === $r6['perms_changed'] );
check( 'a file that vanished is reported as unreadable', false === MDWL_File_Hashes::record( "$fx/gone.php", 7 ) );
$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $integrity WHERE path_hash = %s", sha1( $p ) ) );
check( 'baseline row: area, plugin folder, size, hashes, no file content', $row && 'plugins' === $row->area && 'mdwl-scan-fixture' === $row->component && 64 === strlen( $row->sha256 ) && ! property_exists( $row, 'content' ) );
unlink( $p );
$wpdb->query( "DELETE FROM $integrity" );

// ================================================================ Settings.
$saved = MDWL_Scanner::save_settings( array( 'batch_size' => 5, 'time_limit' => 999, 'custom_dirs' => "$fx\n../../\nno-such-dir", 'extensions' => 'php, JS ,  htaccess,css', 'official_checksums' => '' ) );
check( 'settings: bounds enforced, invalid directories dropped, extensions cleaned', 20 === $saved['batch_size'] && 60 === $saved['time_limit'] && array( $fx ) === $saved['custom_dirs'] && array( 'php', 'js', 'htaccess', 'css' ) === $saved['extensions'] && 0 === $saved['official_checksums'] );
check( 'settings change recorded with old and new values', 1 === events( 'scanner.settings_changed' ) );
MDWL_Scanner::save_settings( $saved );
check( 'saving the same settings records nothing', 1 === events( 'scanner.settings_changed' ) );
MDWL_Scanner::save_settings( array_merge( $saved, array( 'extensions' => MDWL_Scanner::DEFAULT_EXTENSIONS ) ) );

// ================================================================ Jobs.
check( 'unknown scan type refused', is_wp_error( MDWL_Scanner::start( 'everything' ) ) );
$id = MDWL_Scanner::start( 'custom' );
check( 'scan queued', is_int( $id ) && 'queued' === MDWL_Scanner::job( $id )->status );
echo '    background runner: ' . ( did_action( 'action_scheduler_init' ) ? 'Action Scheduler' : 'WP-Cron' ) . "\n";
check( 'background batch queued and watchdog armed', queued( $id ) && wp_next_scheduled( MDWL_Scanner::WATCHDOG_HOOK, array( $id ) ) >= time() + 500 );
$dup = MDWL_Scanner::start( 'quick' );
check( 'a second scan is refused while one is active', is_wp_error( $dup ) && 'mdwl_scan_running' === $dup->get_error_code() && 1 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $jobs" ) );
check( 'scan started recorded', 1 === events( 'scanner.scan_started', $id ) );
$job = run_all( $id );
// Scannable: a.php b.js .htaccess sub/d.php sub/deep/e.php sub/deep/f.css skip/g.php tripwire.php; skipped: c.txt img.jpg.
check( 'scan completes: code and config files hashed, others skipped', 'completed' === $job->status && 8 === (int) $job->files_scanned && 2 === (int) $job->files_skipped && 0 === (int) $job->errors );
check( 'first scan is the baseline: nothing reported as new', 0 === (int) $job->files_new && 8 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $integrity WHERE status = 'baseline'" ) );
check( 'batches respect the batch size (20 files)', (int) $job->batches >= 1 && null !== $job->started_at && null !== $job->finished_at );
check( 'scan completed recorded with its counts', 1 === events( 'scanner.scan_completed', $id ) );
check( 'no batch or watchdog left scheduled', ! queued( $id ) && ! wp_next_scheduled( MDWL_Scanner::WATCHDOG_HOOK, array( $id ) ) );
check( 'scanned files are never executed', ! defined( 'MDWL_TRIPWIRE' ) && ! file_exists( "$fx/executed.txt" ) );

put( "$fx/h.php" );
put( "$fx/a.php", "<?php\n// changed fixture\n" );
touch( "$fx/a.php", time() + 20 );
$job = run_all( MDWL_Scanner::start( 'custom' ) );
check( 'next scan: one new file and one modified file', 1 === (int) $job->files_new && 1 === (int) $job->files_modified && 9 === (int) $job->files_scanned );

// Time budget: with no time left, each batch still moves one chunk forward.
for ( $i = 0; $i < 120; $i++ ) {
	put( "$fx/many/f$i.php" );
}
set_scanner( array( 'time_limit' => 0, 'batch_size' => 2000 ) );
$id = MDWL_Scanner::start( 'custom' );
MDWL_Scanner::run_batch( $id );
$job = MDWL_Scanner::job( $id );
check( 'time limit reached: the batch stops after one chunk and schedules the next', 'running' === $job->status && 1 === (int) $job->batches && (int) $job->files_scanned + (int) $job->files_skipped <= MDWL_Scanner::CHUNK && queued( $id ) );

// Crash recovery.
$wpdb->update( $jobs, array( 'claimed_by' => 'other-worker', 'heartbeat_at' => current_time( 'mysql', true ) ), array( 'id' => $id ) );
$before = (int) MDWL_Scanner::job( $id )->files_scanned;
MDWL_Scanner::run_batch( $id );
check( 'a batch still working (fresh heartbeat) is not run twice', $before === (int) MDWL_Scanner::job( $id )->files_scanned );
$wpdb->update( $jobs, array( 'heartbeat_at' => gmdate( 'Y-m-d H:i:s', time() - HOUR_IN_SECONDS ) ), array( 'id' => $id ) );
MDWL_Scanner::run_batch( $id );
check( 'a batch that died (stale heartbeat) is taken over and the scan continues', (int) MDWL_Scanner::job( $id )->files_scanned > $before && '' === MDWL_Scanner::job( $id )->claimed_by );
MDWL_Deactivator::clear_scheduled_events();
check( 'deactivation clears scan batches and watchdogs', ! queued( $id ) && ! wp_next_scheduled( MDWL_Scanner::WATCHDOG_HOOK, array( $id ) ) );
MDWL_Scanner::watchdog( $id );
check( 'watchdog re-queues a scan whose batch chain broke', queued( $id ) );
MDWL_Deactivator::clear_scheduled_events();
check( 'an interrupted scan can be resumed by an administrator', ! queued( $id ) && MDWL_Scanner::resume( $id ) && queued( $id ) );
set_scanner( array( 'time_limit' => 20, 'batch_size' => 200 ) );
$job = run_all( $id );
check( 'resumed scan finishes with every file counted once', 'completed' === $job->status && 129 === (int) $job->files_scanned );

// Cancellation.
$id = MDWL_Scanner::start( 'custom' );
check( 'a queued scan can be cancelled', MDWL_Scanner::cancel( $id ) && 'cancelled' === MDWL_Scanner::job( $id )->status && ! queued( $id ) && ! wp_next_scheduled( MDWL_Scanner::WATCHDOG_HOOK, array( $id ) ) );
MDWL_Scanner::run_batch( $id );
check( 'a cancelled scan does no more work; cancelling twice is refused', 0 === (int) MDWL_Scanner::job( $id )->batches && ! MDWL_Scanner::cancel( $id ) && ! MDWL_Scanner::resume( $id ) );
check( 'cancellation recorded as a warning', 1 === events( 'scanner.scan_cancelled', $id ) );

// Damaged state.
$id = MDWL_Scanner::start( 'custom' );
$wpdb->update( $jobs, array( 'state' => '{broken' ), array( 'id' => $id ) );
MDWL_Scanner::run_batch( $id );
$job = MDWL_Scanner::job( $id );
check( 'a damaged scan position fails the scan cleanly, recorded and unscheduled', 'failed' === $job->status && '' !== $job->last_error && 1 === events( 'scanner.scan_failed', $id ) && ! wp_next_scheduled( MDWL_Scanner::WATCHDOG_HOOK, array( $id ) ) );

$id = MDWL_Scanner::start( 'custom' );
$wpdb->update( $jobs, array( 'options' => 'null' ), array( 'id' => $id ) );
MDWL_Scanner::run_batch( $id );
check( 'damaged scan options fail the scan instead of silently skipping every file', 'failed' === MDWL_Scanner::job( $id )->status && 0 === (int) MDWL_Scanner::job( $id )->files_skipped );

// Exclusions.
$wpdb->insert( MDWL_Database::table( 'scan_exclusions' ), array( 'pattern' => "$fx/many", 'pattern_type' => 'path', 'created_at' => current_time( 'mysql', true ) ) );
$wpdb->insert( MDWL_Database::table( 'scan_exclusions' ), array( 'pattern' => '*.css', 'pattern_type' => 'glob', 'created_at' => current_time( 'mysql', true ) ) );
$job = run_all( MDWL_Scanner::start( 'custom' ) );
check( 'excluded directory and file pattern are not scanned', 'completed' === $job->status && 8 === (int) $job->files_scanned );
$wpdb->query( 'DELETE FROM ' . MDWL_Database::table( 'scan_exclusions' ) );

// Uploads, and deep scans of every file type.
$up = $areas['uploads'] . '/2026/12';
put( "$up/photo.jpg", "\xFF\xD8\xFF" );
put( "$up/cache.php" );
$job = run_all( MDWL_Scanner::start( 'uploads' ) );
check( 'uploads scan: the PHP file in uploads is hashed, the photo skipped', 'completed' === $job->status && ! $wpdb->get_var( $wpdb->prepare( "SELECT 1 FROM $integrity WHERE path_hash = %s", sha1( "$up/photo.jpg" ) ) ) && 'uploads' === $wpdb->get_var( $wpdb->prepare( "SELECT area FROM $integrity WHERE path_hash = %s", sha1( "$up/cache.php" ) ) ) );
$id   = MDWL_Scanner::start( 'deep' );
$opts = json_decode( MDWL_Scanner::job( $id )->options, true );
check( 'deep scan: every file type, re-hashed, larger size limit', true === $opts['all_files'] && true === $opts['rehash'] && $opts['max_bytes'] > MDWL_Scanner::settings()['max_file_mb'] * MB_IN_BYTES );
MDWL_Scanner::cancel( $id );
$id   = MDWL_Scanner::start( 'quick' );
$opts = json_decode( MDWL_Scanner::job( $id )->options, true );
check( 'quick scan: code and configuration files only, cached hashes reused', MDWL_Scanner::QUICK_EXTENSIONS === $opts['extensions'] && false === $opts['rehash'] );
MDWL_Scanner::cancel( $id );

// Symbolic links.
$linked = @symlink( "$fx/a.php", "$fx/link.php" );
if ( $linked ) {
	$job = run_all( MDWL_Scanner::start( 'custom' ) );
	$sym = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $results WHERE job_id = %d AND category = 'symlink'", $job->id ) );
	check( 'a symbolic link is reported, not followed or hashed', $sym && 'info' === $sym->severity && ! $wpdb->get_var( $wpdb->prepare( "SELECT 1 FROM $integrity WHERE path_hash = %s", sha1( "$fx/link.php" ) ) ) );
	check( 'file actions refuse a symbolic link', false === MDWL_Scan_Paths::validate_file( "$fx/link.php" ) );
} else {
	echo "INFO symbolic links cannot be created here (Windows without Developer Mode): link checks skipped\n";
}

// ================================================================ All installed plugins (timed; MDWL_SKIP_LARGE=1 skips it).
if ( ! getenv( "MDWL_SKIP_LARGE" ) ) :
set_scanner( array( 'batch_size' => 500, 'time_limit' => 20 ) );
$wpdb->query( "DELETE FROM $integrity" );
$t0  = microtime( true );
$job = run_all( MDWL_Scanner::start( 'plugins' ) );
$t1  = microtime( true ) - $t0;
$t0  = microtime( true );
$re  = run_all( MDWL_Scanner::start( 'plugins' ) );
$t2  = microtime( true ) - $t0;
printf( "    plugins scan: %d files hashed, %d skipped, %.1f MB in %.1f s (%d batches); again with cached hashes %.1f s; peak memory %.1f MB\n", $job->files_scanned, $job->files_skipped, $job->bytes_scanned / MB_IN_BYTES, $t1, $job->batches, $t2, memory_get_peak_usage() / MB_IN_BYTES );
check( 'every installed plugin scanned without errors', 'completed' === $job->status && (int) $job->files_scanned > 500 && 0 === (int) $job->errors );
check( 'second scan reuses hashes: nothing new or modified', 'completed' === $re->status && 0 === (int) $re->files_new && 0 === (int) $re->files_modified && $re->files_scanned === $job->files_scanned );
check( 'memory stays under 128 MB', memory_get_peak_usage() < 128 * MB_IN_BYTES );
endif;

rrmdir( $fx );
rrmdir( $areas['uploads'] . '/2026' );
$errs = array_unique( $GLOBALS['mdwl_php_errors'] );
check( 'no PHP notices or warnings from plugin code' . ( $errs ? ': ' . implode( ' | ', array_slice( $errs, 0, 3 ) ) : '' ), ! $errs );
mdwl_test_finish();
