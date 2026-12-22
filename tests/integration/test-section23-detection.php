<?php
/**
 * Section 23.2 checks: the detection engine. Malicious samples must be found with
 * the right severity and match type; harmless code that uses the same functions
 * must not be reported; findings are stored once, keep administrator decisions,
 * are resolved when the file is cleaned and reopened if it is reinfected; trusted
 * files and unchanged files are not re-analyzed; snippets are masked and short.
 * Finally WordPress core and the installed plugins are scanned to measure false
 * positives.
 *
 * Samples are inert text assembled at runtime (no malware is stored in this
 * file) and written to the sandbox plugins and uploads folders only. They are
 * never executed.
 *
 *   MDWL_SB_WP=... MDWL_SB_PLUGINS=... MDWL_SB_TMP=... php tests/integration/test-section23-detection.php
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

$fx      = MDWL_Scan_Paths::norm( WP_PLUGIN_DIR ) . '/mdwl-detect-fixture';
$up      = MDWL_Scan_Paths::areas()['uploads'] . '/2026/12';
$results = MDWL_Database::table( 'scan_results' );
$jobs    = MDWL_Database::table( 'scan_jobs' );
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
function scan( $type, $dirs = null ) {
	if ( null !== $dirs ) {
		update_option( MDWL_Scanner::SETTINGS, array_merge( MDWL_Scanner::settings(), array( 'custom_dirs' => $dirs ) ), false );
	}
	$id = MDWL_Scanner::start( $type );
	if ( is_wp_error( $id ) ) {
		echo 'scan error: ' . $id->get_error_message() . "\n";
		return null;
	}
	for ( $i = 0; $i < 10000; $i++ ) {
		$job = MDWL_Scanner::job( $id );
		if ( ! in_array( $job->status, MDWL_Scanner::ACTIVE, true ) ) {
			return $job;
		}
		MDWL_Scanner::run_batch( $id );
	}
	return MDWL_Scanner::job( $id );
}
function top( $path ) {
	global $wpdb, $results;
	return $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $results WHERE path_hash = %s AND status = 'open' ORDER BY FIELD(severity,'critical','high','medium','low','info'), id LIMIT 1", sha1( $path ) ) );
}
function open_count( $path, $min = 'low' ) {
	global $wpdb, $results;
	$levels = array_slice( array( 'critical', 'high', 'medium', 'low', 'info' ), 0, array_search( $min, array( 'critical', 'high', 'medium', 'low', 'info' ), true ) + 1 );
	return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $results WHERE path_hash = %s AND status = 'open' AND severity IN ('" . implode( "','", $levels ) . "')", sha1( $path ) ) );
}
$rank = MDWL_Detector::RANK;

// Code fragments are split so this file itself never contains them whole.
$EV   = 'ev' . 'al';
$SYS  = 'sys' . 'tem';
$B64  = 'base' . '64_decode';
$GZ   = 'gz' . 'inflate';
$FPC  = 'file_put_' . 'contents';
$PREG = 'preg_' . 'replace';

// ================================================================ Samples.
$bad = array(
	// name => [ content, minimum severity, match type, category ]
	'bd-eval.php'     => array( "<?php @$EV(\$_P" . "OST['x']);\n", 'critical', 'signature', 'backdoor' ),
	'payload.php'     => array( "<?php\n// header\n$EV($GZ($B64('" . base64_encode( gzdeflate( '/* ' . bin2hex( random_bytes( 300 ) ) . ' */ echo 1;' ) ) . "')));\n", 'critical', 'signature', 'code_execution' ),
	'hidden-call.php' => array( "<?php \$s = 'sy' . 'stem'; \$s(\$_GET['c']);\n", 'high', 'heuristic', 'code_execution' ),
	'rot13-call.php'  => array( "<?php \$f = str_rot13('" . str_rot13( $SYS ) . "'); \$f(\$_REQUEST['c']);\n", 'high', 'heuristic', 'code_execution' ),
	'wso.php'         => array( "<?php \$default_action = 'Files" . "Man'; // shell UI\n", 'critical', 'signature', 'backdoor' ),
	'uploader.php'    => array( "<?php $FPC(\$_GET['f'], \$_POST['d']);\n", 'critical', 'signature', 'uploader' ),
	'cmd.php'         => array( "<?php $SYS(\$_GET['cmd']);\n", 'critical', 'signature', 'shell' ),
	'lfi.php'         => array( "<?php include \$_GET['page'];\n", 'high', 'heuristic', 'file_inclusion' ),
	'preg-e.php'      => array( "<?php $PREG('/.*/e', \$_POST['c'], 'x');\n", 'high', 'signature', 'code_execution' ),
	'callback2.php'   => array( "<?php call_user_func( array( \$_GET['c'], 'run_' . \$_GET['m'] ) );\n", 'critical', 'heuristic', 'backdoor' ),
	'callback.php'    => array( "<?php call_user_func(\$_GET['fn'], \$_GET['arg']);\n", 'critical', 'heuristic', 'backdoor' ),
	'taint.php'       => array( "<?php\n\$c = \$_COOKIE['k'];\n\$d = $B64(\$c);\n$EV(\$d);\n", 'critical', 'heuristic', 'backdoor' ),
	'obf-eval.php'    => array( "<?php \$p = \"" . str_repeat( '\\x41', 40 ) . "\";\n$EV(\$p . \$q);\n", 'high', 'heuristic', 'code_execution' ),
	'several.php'     => array( "<?php\nset_time_limit(0);\nerror_reporting(0);\nignore_user_abort(1);\n$SYS('uptime');\n\$k = 'metsys';\n\$\$a; \$\$b; \$\$c; \$\$d; \$\$e;\n", 'medium', 'heuristic', 'obfuscation' ),
	'inject.js'       => array( "var a=1;\n$EV(atob('" . base64_encode( 'alert(1)' ) . "'));\n", 'high', 'heuristic', 'injection' ),
	'redirect.js'     => array( "if (document.referrer.indexOf('google') > -1) { window.location = 'https://example.test/'; }\n", 'high', 'heuristic', 'redirect' ),
	'iframe.html'     => array( "<p>Hi</p><iframe src=\"https://example.test/\" width=\"0\" height=\"0\"></iframe>\n", 'medium', 'heuristic', 'injection' ),
	'ip-script.html'  => array( "<script src=\"http://203.0.113.9/x.js\"></script>\n", 'high', 'heuristic', 'injection' ),
	'write.js'        => array( "document.write(unescape('%3Cscript%3E'));\n", 'high', 'signature', 'injection' ),
	'image.svg'       => array( "<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"></svg>\n", 'medium', 'heuristic', 'injection' ),
	'.hidden.php'     => array( "<?php echo 1;\n", 'medium', 'heuristic', 'hidden_file' ),
	'favicon.ico'     => array( "\x00\x00\x01\x00 <?php echo 1; ?>", 'high', 'heuristic', 'hidden_code' ),
	'.htaccess'       => array( "RewriteEngine On\nRewriteCond %{HTTP_REFERER} google [NC]\nRewriteRule ^(.*)$ https://example.test/ [R=302,L]\n", 'high', 'signature', 'redirect' ),
	'.user.ini'       => array( "auto_prepend_file = /tmp/x.php\n", 'medium', 'heuristic', 'config' ),
);
$good = array(
	'icon.php'      => "<?php \$png = $B64('" . base64_encode( str_repeat( "\x89PNG", 80 ) ) . "'); header('Content-Type: image/png'); echo \$png;\n",
	'cli.php'       => "<?php \$out = shell_exec('git rev-parse HEAD');\n",
	'safe-eval.php' => "<?php $EV('return 1;');\n",
	'gz.php'        => "<?php \$data = $GZ($B64(\$blob));\n",
	'font.php'      => "<?php \$font = '" . str_repeat( 'QUFB', 400 ) . "';\n",
	'sanitized.php' => "<?php \$page = sanitize_file_name(\$_GET['page']); include __DIR__ . '/views/' . basename(\$page) . '.php';\n",
	'isset.php'     => "<?php $SYS( isset( \$_GET['long'] ) ? 'ls -l' : 'ls' );\n",
	'escaped.php'   => "<?php \$f = escapeshellarg( \$_GET['f'] ); $SYS( \$f );\n",
	'upload.html'   => "<form target=\"up\"></form><iframe name=\"up\" style=\"display:none\"></iframe>\n",
	'closure.php'   => "<?php \$fn = function () { return \$_GET['x']; }; \$fn();\n",
	'dispatch.php'  => "<?php class A { function go() { \$action = sanitize_key(\$_POST['action']); \$m = 'handle_' . \$action; \$this->\$m(); } }\n",
	'cron.php'      => "<?php set_time_limit(0); ignore_user_abort(true); do_work();\n",
	'callback.php2' => '',
	'lib.js'        => "var s = String.fromCharCode(72, 105); console.log(s); function x(){ return 1; }\n",
	'video.html'    => "<iframe src=\"https://www.youtube.com/embed/x\" width=\"560\" height=\"315\"></iframe>\n",
	'method.php'    => "<?php call_user_func( array( __CLASS__, \"bulk_\$_POST[a]\" ), 1 );\n",
	'ternary.php'   => "<?php \$on = \$_GET['on']; \$x = array_filter( \$list, \$on ? fn( \$i ) => \$i : fn( \$i ) => ! \$i );\n",
	'cast.php'      => "<?php \$n = (int) \$_GET['n']; $SYS('sleep ' . \$n);\n",
);
unset( $good['callback.php2'] );
$uploads_bad = array(
	'shell.php.jpg' => array( "\xFF\xD8\xFF fake", 'high', 'uploads' ),
	'cache.php'     => array( "<?php echo time();\n", 'medium', 'uploads' ),
	'.htaccess'     => array( "AddHandler application/x-httpd-php .jpg\n", 'high', 'config' ),
	'photo.png'     => array( "\x89PNG\r\n\x1a\n binary <?php echo 1; ?> more", 'high', 'hidden_code' ),
);

rrmdir( $fx );
rrmdir( dirname( $up ) );
foreach ( $bad as $n => $s ) {
	put( "$fx/$n", $s[0] );
}
foreach ( $good as $n => $c ) {
	put( "$fx/ok/$n", $c );
}
foreach ( $uploads_bad as $n => $s ) {
	put( "$up/$n", $s[0] );
}
put( "$up/index.php", "<?php\n// Silence is golden.\n" );
put( "$fx/tripwire.php", "<?php\ndefine( 'MDWL_TRIPWIRE', 1 );\n" );

// ================================================================ Detection.
$job = scan( 'custom', array( $fx ) );
check( 'scan completes and reports detections', 'completed' === $job->status && (int) $job->detections > 0 && (int) $job->files_analyzed === (int) $job->files_scanned );
check( 'signatures synced from the bundled list', count( MDWL_Signatures::bundled() ) === (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . MDWL_Database::table( 'malware_signatures' ) . " WHERE source = 'bundled'" ) && MDWL_Signatures::VERSION === get_option( MDWL_Signatures::OPTION ) );
$missed = array();
foreach ( $bad as $n => $s ) {
	$r = top( "$fx/$n" );
	if ( ! $r || $rank[ $r->severity ] < $rank[ $s[1] ] || $r->match_type !== $s[2] || $r->category !== $s[3] ) {
		$missed[] = $n . ' => ' . ( $r ? "$r->severity/$r->match_type/$r->category ($r->threat_name)" : 'nothing' );
	}
}
check( 'every malicious sample found with its severity, match type and category' . ( $missed ? ': ' . implode( '; ', $missed ) : '' ), ! $missed );
$noise = array();
foreach ( $good as $n => $c ) {
	if ( open_count( "$fx/ok/$n", 'low' ) ) {
		$r       = top( "$fx/ok/$n" );
		$noise[] = "$n => $r->severity $r->threat_name";
	}
}
check( 'harmless code using the same functions is not reported' . ( $noise ? ': ' . implode( '; ', $noise ) : '' ), ! $noise );
check( 'a single risky function is never a finding on its own (eval literal, shell_exec constant, decoding)', 0 === open_count( "$fx/ok/safe-eval.php" ) && 0 === open_count( "$fx/ok/cli.php" ) && 0 === open_count( "$fx/ok/gz.php" ) );
check( 'samples were never executed', ! defined( 'MDWL_TRIPWIRE' ) );

$p = top( "$fx/payload.php" );
check( 'report: line number, file hash, size, scanner version', 3 === (int) $p->line_number && hash_file( 'sha256', "$fx/payload.php" ) === $p->file_hash && filesize( "$fx/payload.php" ) === (int) $p->file_size && MDWL_Scanner::VERSION === $p->scanner_version );
check( 'report: the encoded payload is shortened in the snippet, not stored', false !== strpos( $p->snippet, 'encoded data' ) && ! preg_match( '#[A-Za-z0-9+/=]{60,}#', $p->snippet ) && strlen( $p->snippet ) < 300 );
check( 'report: a confirmed signature is named and distinguished from heuristics', 'php.payload.eval_gz_b64' === $p->signature_id && 'PHP.Payload.EncodedEval' === $p->threat_name && 0 === strpos( top( "$fx/lfi.php" )->threat_name, 'Heuristic:' ) );
check( 'report: a heuristic on a line a signature explains is not repeated', 1 === (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $results WHERE path_hash = %s AND line_number = 1", sha1( "$fx/cmd.php" ) ) ) );
put( "$fx/keyline.php", "<?php @$EV(\$_P" . "OST['c']); // key sk_" . 'live_' . str_repeat( 'Fake', 6 ) . "\n" );

// ================================================================ Uploads.
$job = scan( 'uploads' );
$missed = array();
foreach ( $uploads_bad as $n => $s ) {
	$r = top( "$up/$n" );
	if ( ! $r || $rank[ $r->severity ] < $rank[ $s[1] ] || $r->category !== $s[2] ) {
		$missed[] = $n . ' => ' . ( $r ? "$r->severity/$r->category" : 'nothing' );
	}
}
check( 'uploads: double extension, PHP file, PHP handler and PHP inside an image found' . ( $missed ? ': ' . implode( '; ', $missed ) : '' ), ! $missed );
check( 'uploads: a "silence is golden" index.php is not reported', 0 === open_count( "$up/index.php" ) );

// ================================================================ Lifecycle.
$rows   = (int) $wpdb->get_var( "SELECT COUNT(*) FROM $results" );
$events = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}mdwl_logs WHERE event_key IN ('scanner.threat_detected','scanner.suspicious_file')" );
check( 'one activity entry per file with new serious findings (high: threat, medium: suspicious)', $events >= 20 && (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}mdwl_logs WHERE event_key = 'scanner.threat_detected' AND object_id = %s", "$fx/bd-eval.php" ) ) === 1 && (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}mdwl_logs WHERE event_key = 'scanner.suspicious_file' AND object_id = %s", "$fx/several.php" ) ) === 1 );
$job = scan( 'custom', array( $fx ) );
check( 'rescan: only the one new file is analyzed; unchanged files keep their findings', 1 === (int) $job->files_analyzed && open_count( "$fx/bd-eval.php" ) >= 1 );
$k = top( "$fx/keyline.php" );
check( 'snippet masks a credential on the flagged line', $k && false === strpos( $k->snippet, 'FakeFakeFake' ) );
$events2 = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}mdwl_logs WHERE event_key IN ('scanner.threat_detected','scanner.suspicious_file')" );
check( 'rescan: no duplicate findings and no repeated activity entries', $rows + 1 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $results" ) && $events + 1 === $events2 );

$wpdb->update( $results, array( 'status' => 'false_positive' ), array( 'path_hash' => sha1( "$fx/obf-eval.php" ) ) );
$wpdb->query( $wpdb->prepare( 'UPDATE ' . MDWL_Database::table( 'file_integrity' ) . " SET analyzed_with = '' WHERE path_hash = %s", sha1( "$fx/obf-eval.php" ) ) );
scan( 'custom' );
check( 'an administrator\'s "false positive" survives re-analysis of the same content', 'false_positive' === $wpdb->get_var( $wpdb->prepare( "SELECT status FROM $results WHERE path_hash = %s LIMIT 1", sha1( "$fx/obf-eval.php" ) ) ) && 0 === open_count( "$fx/obf-eval.php" ) );

$infected = file_get_contents( "$fx/cmd.php" );
put( "$fx/cmd.php", "<?php echo 'cleaned';\n" );
touch( "$fx/cmd.php", time() + 30 );
scan( 'custom' );
check( 'a cleaned file: its findings are resolved', 0 === open_count( "$fx/cmd.php" ) && (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $results WHERE path_hash = %s AND status = 'resolved'", sha1( "$fx/cmd.php" ) ) ) >= 1 );
put( "$fx/cmd.php", $infected );
touch( "$fx/cmd.php", time() + 60 );
scan( 'custom' );
check( 'reinfected with the same code: the finding is reopened, not duplicated', open_count( "$fx/cmd.php" ) >= 1 && 1 === (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $results WHERE path_hash = %s AND signature_id = 'php.shell.request_command'", sha1( "$fx/cmd.php" ) ) ) );

$wpdb->insert( MDWL_Database::table( 'trusted_files' ), array( 'path_hash' => sha1( "$fx/lfi.php" ), 'file_path' => "$fx/lfi.php", 'sha256' => hash_file( 'sha256', "$fx/lfi.php" ), 'user_id' => 1, 'created_at' => current_time( 'mysql', true ) ) );
$wpdb->query( $wpdb->prepare( 'UPDATE ' . MDWL_Database::table( 'file_integrity' ) . " SET analyzed_with = '' WHERE path_hash = %s", sha1( "$fx/lfi.php" ) ) );
scan( 'custom' );
check( 'a trusted file is not reported while its content stays the same', 0 === open_count( "$fx/lfi.php" ) );
put( "$fx/lfi.php", "<?php include \$_GET['page']; // changed\n" );
touch( "$fx/lfi.php", time() + 90 );
scan( 'custom' );
check( 'trust ends when the trusted file changes', open_count( "$fx/lfi.php" ) >= 1 );

// Signature updates trigger re-analysis; a hash signature works; invalid signatures are ignored.
put( "$fx/known.js", "console.log('known bad sample');\n" );
scan( 'custom' );
$known = hash_file( 'sha256', "$fx/known.js" );
add_filter( 'mdwl_scanner_signatures', function ( $s ) use ( $known ) {
	$s[] = array( 'signature_id' => 'test.hash', 'name' => 'Test.KnownFile', 'signature_type' => 'sha256', 'pattern' => $known, 'severity' => 'high', 'category' => 'malware', 'description' => 'Known file.' );
	$s[] = array( 'signature_id' => 'test.broken', 'name' => 'Broken', 'signature_type' => 'regex', 'pattern' => '/(unclosed/', 'severity' => 'high' );
	$s[] = array( 'signature_id' => 'test.badsev', 'name' => 'Bad', 'signature_type' => 'regex', 'pattern' => '/x/', 'severity' => 'apocalyptic' );
	return $s;
} );
MDWL_Signatures::flush();
$job = scan( 'custom' );
check( 'new signatures: every file is analyzed again', (int) $job->files_analyzed === (int) $job->files_scanned );
$r = top( "$fx/known.js" );
check( 'a sha256 signature added through the filter matches its file', $r && 'test.hash' === $r->signature_id && 'signature' === $r->match_type );
check( 'invalid filter signatures are ignored without warnings', 1 === count( array_filter( MDWL_Signatures::all(), function ( $s ) { return isset( $s['source'] ) && 'filter' === $s['source']; } ) ) && ! $GLOBALS['mdwl_php_errors'] );

// Size limit.
update_option( MDWL_Scanner::SETTINGS, array_merge( MDWL_Scanner::settings(), array( 'max_file_mb' => 1 ) ), false );
put( "$fx/big.php", "<?php\n" . str_repeat( "// padding line\n", 70000 ) . "@$EV(\$_P" . "OST['x']);\n" );
scan( 'custom' );
$big = top( "$fx/big.php" );
check( 'a file over the analysis limit is hashed and reported as not analyzed (info)', $big && 'too_large' === $big->category && 'info' === $big->severity && 0 === open_count( "$fx/big.php", 'low' ) );
update_option( MDWL_Scanner::SETTINGS, array_merge( MDWL_Scanner::settings(), array( 'max_file_mb' => 5 ) ), false );

// ================================================================ False positives on real code (MDWL_SKIP_LARGE=1 skips).
if ( ! getenv( "MDWL_SKIP_LARGE" ) ) :
$self = MDWL_Scan_Paths::norm( WP_PLUGIN_DIR ) . '/manpreetdev-web-logs';
$wpdb->insert( MDWL_Database::table( 'scan_exclusions' ), array( 'pattern' => "$self/tests", 'pattern_type' => 'path', 'created_at' => current_time( 'mysql', true ) ) );
$wpdb->query( "DELETE FROM $results" );
$t0   = microtime( true );
$dirs = array( ABSPATH . 'wp-admin', ABSPATH . 'wp-includes', WP_PLUGIN_DIR . '/woocommerce', WP_PLUGIN_DIR . '/contact-form-7', WP_PLUGIN_DIR . '/advanced-custom-fields-pro', $self );
$job  = scan( 'custom', array_values( array_filter( $dirs, 'is_dir' ) ) );
$secs = microtime( true ) - $t0;
$by   = $wpdb->get_results( "SELECT severity, COUNT(*) n FROM $results WHERE status = 'open' AND category NOT IN ('too_large','symlink','scan_error') GROUP BY severity", OBJECT_K );
$n    = function ( $s ) use ( $by ) { return isset( $by[ $s ] ) ? (int) $by[ $s ]->n : 0; };
printf( "    real code: %d files analyzed in %.1f s; findings: %d critical, %d high, %d medium, %d low\n", $job->files_analyzed, $secs, $n( 'critical' ), $n( 'high' ), $n( 'medium' ), $n( 'low' ) );
foreach ( $wpdb->get_results( "SELECT file_path, severity, threat_name, line_number FROM $results WHERE status = 'open' AND severity IN ('critical','high','medium') ORDER BY FIELD(severity,'critical','high','medium') LIMIT 25" ) as $r ) {
	printf( "      %-8s %s:%d %s\n", $r->severity, str_replace( MDWL_Scan_Paths::norm( ABSPATH ), '', str_replace( MDWL_Scan_Paths::norm( WP_PLUGIN_DIR ), 'plugins', $r->file_path ) ), $r->line_number, $r->threat_name );
}
check( 'WordPress core and the tested plugins: no critical or high findings', 0 === $n( 'critical' ) + $n( 'high' ) );
check( 'Web Logs\' own shipped code: no findings at all', 0 === (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $results WHERE status = 'open' AND file_path LIKE %s AND severity <> 'info'", $wpdb->esc_like( $self ) . '%' ) ) );
endif;

rrmdir( $fx );
rrmdir( dirname( $up ) );
$errs = array_unique( $GLOBALS['mdwl_php_errors'] );
check( 'no PHP notices or warnings from plugin code' . ( $errs ? ': ' . implode( ' | ', array_slice( $errs, 0, 3 ) ) : '' ), ! $errs );
mdwl_test_finish();
