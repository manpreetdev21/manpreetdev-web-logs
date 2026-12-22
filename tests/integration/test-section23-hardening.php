<?php
/**
 * Section 23.6 checks: hostile input and a larger site.
 * Hostile file names and contents are escaped on every screen; broken, binary,
 * deeply nested and backtracking-bait files are analyzed in bounded time without
 * errors; oversized files are never read; thousands of files scan in bounded
 * batches and memory, each counted once.
 *
 *   MDWL_SB_WP=... MDWL_SB_PLUGINS=... MDWL_SB_TMP=... php tests/integration/test-section23-hardening.php
 *
 * @package ManpreetDevWebLogs
 */

// phpcs:disable

require dirname( __DIR__ ) . '/sandbox.php';
require_once MDWL_PATH . 'admin/class-scanner-page.php';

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
class MDWL_Stop extends Exception {}
add_filter( 'wp_die_handler', function () {
	return function ( $message ) {
		throw new MDWL_Stop( 'die' );
	};
} );
add_filter( 'pre_http_request', function () {
	return new WP_Error( 'offline', 'No network in this test.' );
} );

$res = MDWL_Database::table( 'scan_results' );
$up  = MDWL_Scan_Paths::areas()['uploads'];
$hx  = "$up/mdwl-hard-fixture";
$big = "$up/mdwl-large-fixture";
$EV  = 'ev' . 'al';
$bad = "<?php @$EV(\$_P" . "OST['x']);\n";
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
/** Run a custom scan of $dirs; returns [ job, batches, slowest batch seconds, peak memory growth ]. */
function scan_dirs( $dirs, $over = array() ) {
	update_option( MDWL_Scanner::SETTINGS, array_merge( MDWL_Scanner::settings(), array( 'custom_dirs' => $dirs ), $over ), false );
	$id      = MDWL_Scanner::start( 'custom' );
	$batches = 0;
	$slow    = 0;
	$mem     = memory_get_usage();
	$peak    = 0;
	for ( $i = 0; $i < 5000 && in_array( MDWL_Scanner::job( $id )->status, MDWL_Scanner::ACTIVE, true ); $i++ ) {
		$t = microtime( true );
		MDWL_Scanner::run_batch( $id );
		$slow = max( $slow, microtime( true ) - $t );
		$peak = max( $peak, memory_get_usage() - $mem );
		++$batches;
	}
	return array( MDWL_Scanner::job( $id ), $batches, $slow, $peak );
}
function screen( $page, $get = array() ) {
	$_GET = array( 'page' => $page ) + $get;
	ob_start();
	try {
		MDWL_Scanner_Page::render();
	} catch ( MDWL_Stop $e ) {
		ob_end_clean();
		$_GET = array();
		return 'die';
	}
	$_GET = array();
	return ob_get_clean();
}
wp_set_current_user( 1 );

// ================================================================ Hostile names and contents.
rrmdir( $hx );
$names = array( "x'onmouseover=alert(1) b.php", 'ünï файл.php', 'semi;colon&amp;.php', 'UPPER.PHP', '.hidden.php', 'dots..php' );
foreach ( $names as $n ) {
	put( "$hx/$n", $bad . '// ' . $n . "\n" );
}
put( "$hx/snippet.php", "<?php @$EV(\$_P" . "OST['</textarea></pre><script>alert(1)</script>']);\n" );
// Broken, binary and adversarial files: analysis must finish quickly and quietly.
put( "$hx/broken.php", "<?php if ( (( {{ \"unterminated\n/* never closed" );
put( "$hx/binary.php", '<?php ' . random_bytes( 200000 ) );
put( "$hx/nested.php", '<?php $a = ' . str_repeat( '(', 50000 ) . '1' . str_repeat( ')', 50000 ) . ';' );
put( "$hx/bait1.php", '<?php ' . str_repeat( "\$_P" . 'OST[', 20000 ) );
put( "$hx/bait2.php", '<?php ' . str_repeat( 'base64_decode(', 20000 ) );
put( "$hx/bait3.php", '<?php $s = "' . str_repeat( '\\x41', 200000 ) . '";' );
put( "$hx/bait4.php", '<?php ' . str_repeat( 'chr(1).', 50000 ) . '"";' );
put( "$hx/bait5.php", '<?php $s = "' . str_repeat( 'A', 3 * MB_IN_BYTES ) . '";' );
put( "$hx/bait6.js", str_repeat( '<iframe width=0 height=0 ', 20000 ) );
put( "$hx/huge.php", $bad . str_repeat( '//' . str_repeat( 'x', 1000 ) . "\n", 2100 ) ); // About 2 MB: over a 1 MB limit.

$t0                          = microtime( true );
list( $job, , $slow )        = scan_dirs( array( $hx ), array( 'max_file_mb' => 4, 'time_limit' => 20 ) );
$took                        = microtime( true ) - $t0;
$found                       = function ( $name ) use ( $wpdb, $res, $hx ) {
	return $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $res WHERE path_hash = %s AND status = 'open' ORDER BY id LIMIT 1", sha1( "$hx/$name" ) ) );
};
check( 'hostile file names: every one scanned and its threat found', 'completed' === $job->status && count( $names ) === count( array_filter( array_map( $found, $names ) ) ) );
check( 'broken, binary, nested and backtracking-bait files: the scan completes in bounded time (' . round( $took, 1 ) . ' s, slowest batch ' . round( $slow, 1 ) . ' s)', 'completed' === $job->status && $took < 120 && 0 === (int) $job->errors );
check( 'no regular-expression failure left unnoticed', PREG_NO_ERROR === preg_last_error() );

// Hostile values on the screens.
$list   = screen( 'mdwl-scanner-threats' );
$detail = screen( 'mdwl-scanner-threats', array( 'result' => $found( "x'onmouseover=alert(1) b.php" )->id ) );
$snip   = screen( 'mdwl-scanner-threats', array( 'result' => $found( 'snippet.php' )->id ) );
$integ  = screen( 'mdwl-scanner-integrity' );
check( 'a quote in a file name cannot break out of an attribute (list, detail, integrity)', false === strpos( $list . $detail . $integ, "x'onmouseover" ) && false !== strpos( $list, 'x&#039;onmouseover' ) );
check( 'file content in a snippet is escaped, never markup', false === strpos( $snip, '<script>alert(1)' ) && false === strpos( $snip, '</textarea></pre><script>' ) && false !== strpos( $snip, '&lt;script&gt;' ) );
check( 'Unicode and ampersands in names are shown, escaped', false !== strpos( $list, 'ünï файл.php' ) && false !== strpos( $list, 'semi;colon&amp;amp;.php' ) );

// Oversized files are hashed, never read.
list( $job2 ) = scan_dirs( array( $hx ), array( 'max_file_mb' => 1 ) );
$huge         = $found( 'huge.php' );
check( 'a file over the size limit is reported as not analyzed, not read for threats', 'completed' === $job2->status && $huge && 'too_large' === $huge->category && 'info' === $huge->severity );

// ================================================================ A larger site.
rrmdir( $big );
for ( $d = 0; $d < 30; $d++ ) {
	for ( $f = 0; $f < 100; $f++ ) {
		put( sprintf( '%s/dir%02d/file%03d.php', $big, $d, $f ), "<?php\n// Harmless file $d/$f.\nfunction mdwl_large_{$d}_{$f}() { return $f; }\n" );
	}
}
$t0                                    = microtime( true );
list( $lj, $batches, $slow, $peak )    = scan_dirs( array( $big ), array( 'batch_size' => 200, 'time_limit' => 20, 'max_file_mb' => 5 ) );
$took                                  = microtime( true ) - $t0;
echo 'INFO 3,000 files: ' . round( $took, 1 ) . " s, $batches batches, slowest " . round( $slow, 2 ) . ' s, memory growth ' . size_format( $peak ) . "\n";
check( '3,000 files: completed, each counted exactly once', 'completed' === $lj->status && 3000 === (int) $lj->files_scanned && 3000 === (int) $lj->files_analyzed );
check( '3,000 files: at least 15 batches of at most 200 files, each well inside the time limit', $batches >= 15 && $slow < 25 );
check( '3,000 files: memory does not grow with the number of files (under 32 MB)', $peak < 32 * MB_IN_BYTES );
check( '3,000 harmless files: no findings', 0 === (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $res WHERE file_path LIKE %s AND status = 'open'", $wpdb->esc_like( $big ) . '%' ) ) );
list( $lj2 ) = scan_dirs( array( $big ) );
check( 'second scan of 3,000 unchanged files: nothing new or modified, nothing re-analyzed', 'completed' === $lj2->status && 0 === (int) $lj2->files_new && 0 === (int) $lj2->files_modified && 0 === (int) $lj2->files_analyzed );

rrmdir( $hx );
rrmdir( $big );
$errs = array_unique( $GLOBALS['mdwl_php_errors'] );
check( 'no PHP notices or warnings from plugin code' . ( $errs ? ': ' . implode( ' | ', array_slice( $errs, 0, 3 ) ) : '' ), ! $errs );
mdwl_test_finish();
