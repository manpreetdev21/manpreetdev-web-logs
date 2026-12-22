<?php
/**
 * Section 23.4 checks: the Malware Scanner screens and threat actions.
 * Capabilities, nonces and confirmations on every request; review, false
 * positive, trust, exclusion, quarantine and restore, delete, the official copy
 * (compare and restore); protected files; activity log entries with the acting
 * administrator; every screen renders without PHP notices.
 *
 * Redirects and wp_die() are turned into exceptions so the real admin-post
 * handler can run here. HTTP is faked. Samples are inert text built at runtime.
 *
 *   MDWL_SB_WP=... MDWL_SB_PLUGINS=... MDWL_SB_TMP=... php tests/integration/test-section23-threats.php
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
add_filter( 'wp_redirect', function ( $to ) {
	throw new MDWL_Stop( 'redirect:' . $to );
} );
add_filter( 'wp_die_handler', function () {
	return function ( $message ) {
		throw new MDWL_Stop( 'die:' . ( is_wp_error( $message ) ? $message->get_error_message() : wp_strip_all_tags( (string) $message ) ) );
	};
} );
$GLOBALS['fake'] = array();
add_filter( 'pre_http_request', function ( $pre, $args, $url ) {
	foreach ( $GLOBALS['fake'] as $part => $body ) {
		if ( false !== strpos( $url, $part ) ) {
			return array( 'headers' => array(), 'body' => is_array( $body ) ? wp_json_encode( $body ) : $body, 'response' => array( 'code' => 200, 'message' => '' ), 'cookies' => array(), 'filename' => null );
		}
	}
	return $pre;
}, 10, 3 );

$res   = MDWL_Database::table( 'scan_results' );
$acts  = MDWL_Database::table( 'scan_actions' );
$cx    = MDWL_Scan_Paths::areas()['uploads'] . '/mdwl-threat-fixture';
$abs   = trailingslashit( MDWL_Scan_Paths::norm( ABSPATH ) );
$EV    = 'ev' . 'al';
$bad   = "<?php @$EV(\$_P" . "OST['x']);\n";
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
function scan( $type ) {
	$id = MDWL_Scanner::start( $type );
	if ( is_wp_error( $id ) ) {
		echo 'scan error: ' . $id->get_error_message() . "\n";
		return null;
	}
	for ( $i = 0; $i < 5000 && in_array( MDWL_Scanner::job( $id )->status, MDWL_Scanner::ACTIVE, true ); $i++ ) {
		MDWL_Scanner::run_batch( $id );
	}
	return MDWL_Scanner::job( $id );
}
function finding( $path ) {
	global $wpdb, $res;
	return $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $res WHERE path_hash = %s ORDER BY id LIMIT 1", sha1( $path ) ) );
}
function events( $key ) {
	global $wpdb;
	return $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}mdwl_logs WHERE event_key = %s ORDER BY id", $key ) );
}
/** Run the admin-post handler; returns [ 'redirect'|'die', target or message, notice ]. */
function post( $fields, $nonce = true ) {
	$_POST = $_REQUEST = $fields + array( 'action' => MDWL_Scanner_Page::ACTION );
	if ( $nonce ) {
		$_POST['_wpnonce'] = $_REQUEST['_wpnonce'] = wp_create_nonce( MDWL_Scanner_Page::ACTION . '_' . $fields['do'] );
	}
	$_SERVER['REQUEST_METHOD'] = 'POST';
	try {
		MDWL_Scanner_Page::handle();
		$out = array( 'none', '' );
	} catch ( MDWL_Stop $e ) {
		$out = explode( ':', $e->getMessage(), 2 );
	}
	$key   = 'mdwl_scanner_notice_' . get_current_user_id();
	$out[] = get_transient( $key );
	delete_transient( $key );
	$_POST = $_REQUEST = array();
	return $out;
}
function screen( $page, $get = array() ) {
	$_GET = array( 'page' => $page ) + $get;
	ob_start();
	try {
		MDWL_Scanner_Page::render();
	} catch ( MDWL_Stop $e ) {
		ob_end_clean();
		$_GET = array();
		return $e->getMessage();
	}
	$_GET = array();
	return ob_get_clean();
}

rrmdir( $cx );
foreach ( array( 'a', 'b', 'c', 'd', 'e', 'f' ) as $n ) {
	put( "$cx/$n.php", $bad . "// $n\n" );
}
put( "$cx/clean.php", "<?php echo 1;\n" );
$ed = wp_insert_user( array( 'user_login' => 'th_editor', 'user_pass' => wp_generate_password(), 'role' => 'editor', 'user_email' => 'thed@example.test' ) );
$ad = wp_insert_user( array( 'user_login' => 'th_admin', 'user_pass' => wp_generate_password(), 'role' => 'administrator', 'user_email' => 'thad@example.test' ) );
wp_set_current_user( $ad );
update_option( MDWL_Scanner::SETTINGS, array_merge( MDWL_Scanner::settings(), array( 'custom_dirs' => array( $cx ) ) ), false );

// ================================================================ Starting a scan through the screen.
$r = post( array( 'do' => 'start', 'type' => 'custom' ), false );
check( 'a request without a nonce is refused', 'die' === $r[0] && ! MDWL_Scanner::active_job() );
$r = post( array( 'do' => 'start', 'type' => 'custom' ) );
$job = MDWL_Scanner::active_job();
check( 'Start New Scan: starts a background scan and comes back with a notice', $job && 'custom' === $job->scan_type && 'redirect' === $r[0] && false !== strpos( $r[1], 'page=mdwl-scanner-scan' ) && 'success' === $r[2][0] );
$html = screen( 'mdwl-scanner-scan' );
check( 'progress panel while it runs, with cancel and no second start', false !== strpos( $html, 'id="mdwl-scan-progress"' ) && false !== strpos( $html, 'value="cancel"' ) && false !== strpos( $html, ' disabled>' ) && false !== strpos( $html, MDWL_Scanner_Page::AJAX ) );

// Progress polling runs the next batch.
define( 'DOING_AJAX', true );
add_filter( 'wp_die_ajax_handler', function () {
	return function ( $message ) {
		throw new MDWL_Stop( 'die:ajax' );
	};
} );
$_REQUEST['_ajax_nonce'] = wp_create_nonce( MDWL_Scanner_Page::AJAX );
ob_start();
try {
	MDWL_Scanner_Page::ajax_status();
} catch ( MDWL_Stop $e ) {
}
$json = json_decode( ob_get_clean(), true );
check( 'progress request: answers with counters and moves the scan forward', ! empty( $json['success'] ) && isset( $json['data']['phase'], $json['data']['files_scanned'] ) && (int) MDWL_Scanner::job( $job->id )->batches >= 1 );
wp_set_current_user( $ed );
$_REQUEST['_ajax_nonce'] = wp_create_nonce( MDWL_Scanner_Page::AJAX ); // A valid nonce: the capability check must refuse.
ob_start();
try {
	MDWL_Scanner_Page::ajax_status();
} catch ( MDWL_Stop $e ) {
}
$json = json_decode( ob_get_clean(), true );
check( 'progress request: refused for an editor', isset( $json['success'] ) && false === $json['success'] );
wp_set_current_user( $ad );
$_REQUEST = array();
for ( $i = 0; $i < 100 && in_array( MDWL_Scanner::job( $job->id )->status, MDWL_Scanner::ACTIVE, true ); $i++ ) {
	MDWL_Scanner::run_batch( $job->id );
}
$fa = finding( "$cx/a.php" );
check( 'setup: the samples are detected', $fa && 'open' === $fa->status && 6 === (int) $wpdb->get_var( "SELECT COUNT(DISTINCT path_hash) FROM $res WHERE status = 'open' AND severity = 'critical'" ) );

// ================================================================ Screens.
$names = array();
foreach ( MDWL_Scanner_Page::sections() as $slug => $s ) {
	$html = screen( $slug );
	if ( false === strpos( $html, 'class="wrap mdwl"' ) || false !== strpos( $html, 'die:' ) ) {
		$names[] = $slug;
	}
}
check( 'all 8 Malware Scanner screens render for an administrator' . ( $names ? ': ' . implode( ', ', $names ) : '' ), ! $names );
$detail = screen( 'mdwl-scanner-threats', array( 'result' => $fa->id ) );
check( 'detection report: path, signature, severity, reason, line, masked snippet, hash, size, scanner version, recommended action', false !== strpos( $detail, 'php.backdoor.request_eval' ) && false !== strpos( $detail, 'mdwl-badge-failure' ) && false !== strpos( $detail, esc_html( $fa->reason ) ) && false !== strpos( $detail, $fa->file_hash ) && false !== strpos( $detail, 'mdwl-snippet' ) && false !== strpos( $detail, 'Signature match' ) && false !== strpos( $detail, 'Quarantine the file' ) );
check( 'detection report: action forms carry nonces; destructive ones need a ticked box', false !== strpos( $detail, 'name="_wpnonce"' ) && 2 === substr_count( $detail, 'name="confirm" value="1" required' ) );
$list = screen( 'mdwl-scanner-threats', array( 'severity' => 'high' ) );
check( 'Detected Threats list: filtered by severity, shows the samples', 6 === substr_count( $list, 'Backdoor' ) || 6 <= substr_count( $list, 'PHP.Backdoor' ) );
$overview = screen( 'mdwl-scanner' );
check( 'Security Overview: statistics and the not-real-time notice', false !== strpos( $overview, 'mdwl-cards' ) && false !== strpos( $overview, 'not real-time antivirus' ) );
wp_set_current_user( $ed );
$denied = array();
foreach ( MDWL_Scanner_Page::sections() as $slug => $s ) {
	if ( 0 !== strpos( screen( $slug ), 'die:' ) ) {
		$denied[] = $slug;
	}
}
check( 'an editor gets none of the screens' . ( $denied ? ': ' . implode( ', ', $denied ) : '' ), ! $denied );

// ================================================================ Permissions on actions.
$before = md5_file( "$cx/a.php" );
$r      = post( array( 'do' => 'delete', 'result' => $fa->id, 'confirm' => 1 ) );
$direct = array( MDWL_Threats::delete( $fa->id ), MDWL_Threats::quarantine( $fa->id ), MDWL_Threats::trust( $fa->id ), MDWL_Threats::set_status( $fa->id, 'false_positive' ), MDWL_Threats::exclude( "$cx/a.php" ) );
check( 'an editor can do nothing: screen request and direct calls refused, file untouched', 'die' === $r[0] && 5 === count( array_filter( $direct, 'is_wp_error' ) ) && md5_file( "$cx/a.php" ) === $before && 'open' === finding( "$cx/a.php" )->status );
wp_set_current_user( $ad );

// ================================================================ Review and false positive.
$r = post( array( 'do' => 'reviewed', 'result' => $fa->id ) );
check( 'mark as reviewed: status, history row and activity entry with the administrator', 'reviewed' === finding( "$cx/a.php" )->status && 1 === count( events( 'scanner.threat_reviewed' ) ) && (int) events( 'scanner.threat_reviewed' )[0]->user_id === $ad && 1 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $acts WHERE action = 'reviewed'" ) );
post( array( 'do' => 'false_positive', 'result' => $fa->id ) );
scan( 'custom' );
check( 'false positive: logged, and kept by the next scan', 'false_positive' === finding( "$cx/a.php" )->status && 1 === count( events( 'scanner.false_positive' ) ) );
post( array( 'do' => 'reopen', 'result' => $fa->id ) );
check( 'reopen', 'open' === finding( "$cx/a.php" )->status && 1 === count( events( 'scanner.threat_reopened' ) ) );

// ================================================================ Trust.
$fb = finding( "$cx/b.php" );
post( array( 'do' => 'trust', 'result' => $fb->id, 'reason' => 'Mine <b>really</b>' ) );
$t = $wpdb->get_row( "SELECT * FROM " . MDWL_Database::table( 'trusted_files' ) . " WHERE path_hash = '" . sha1( "$cx/b.php" ) . "'" );
check( 'trust: exact content recorded, reason cleaned, finding resolved, logged', $t && hash_file( 'sha256', "$cx/b.php" ) === $t->sha256 && 'Mine really' === $t->reason && 'resolved' === finding( "$cx/b.php" )->status && 1 === count( events( 'scanner.file_trusted' ) ) );
scan( 'custom' );
check( 'trusted: not reported by the next scan', 'resolved' === finding( "$cx/b.php" )->status );
post( array( 'do' => 'untrust', 'trusted' => $t->id ) );
scan( 'custom' );
check( 'trust removed: the next scan reports the file again', 'open' === finding( "$cx/b.php" )->status && 1 === count( events( 'scanner.trust_removed' ) ) );

// ================================================================ Exclusions.
$fc = finding( "$cx/c.php" );
post( array( 'do' => 'exclude', 'result' => $fc->id, 'reason' => 'test' ) );
$scanned = (int) scan( 'custom' )->files_scanned;
check( 'exclude from a detection: findings marked excluded, file no longer scanned, logged', 'excluded' === finding( "$cx/c.php" )->status && 6 === $scanned && 1 === count( events( 'scanner.file_excluded' ) ) );
$r1 = post( array( 'do' => 'exclude', 'pattern' => $cx . '/../../../../outside', 'pattern_type' => 'path' ) );
$r2 = post( array( 'do' => 'exclude', 'pattern' => '*', 'pattern_type' => 'glob' ) );
$r3 = post( array( 'do' => 'exclude', 'pattern' => '*.log', 'pattern_type' => 'glob' ) );
check( 'exclusions: paths outside WordPress and catch-all patterns refused; *.log accepted', 'error' === $r1[2][0] && 'error' === $r2[2][0] && 'success' === $r3[2][0] );
$x = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM ' . MDWL_Database::table( 'scan_exclusions' ) . ' WHERE pattern = %s', "$cx/c.php" ) );
post( array( 'do' => 'unexclude', 'exclusion' => $x ) );
scan( 'custom' );
check( 'exclusion removed: scanned and reported again', 'open' === finding( "$cx/c.php" )->status && 1 === count( events( 'scanner.exclusion_removed' ) ) );

// ================================================================ Quarantine and restore.
$fd = finding( "$cx/d.php" );
$hd = hash_file( 'sha256', "$cx/d.php" );
$r  = post( array( 'do' => 'quarantine', 'result' => $fd->id ) );
check( 'quarantine without the confirmation box: nothing happens', 'error' === $r[2][0] && is_file( "$cx/d.php" ) );
post( array( 'do' => 'quarantine', 'result' => $fd->id, 'confirm' => 1 ) );
$qa    = $wpdb->get_row( "SELECT * FROM $acts WHERE action = 'quarantine' ORDER BY id DESC LIMIT 1" );
$qd    = json_decode( $qa->details, true );
$vault = MDWL_Threats::vault();
check( 'quarantine: file moved out, stored unchanged without an executable extension, finding quarantined, logged as warning', ! file_exists( "$cx/d.php" ) && preg_match( '/^[A-Za-z0-9]+\.quarantine$/', $qd['stored'] ) && hash_file( 'sha256', "$vault/{$qd['stored']}" ) === $hd && 'quarantined' === finding( "$cx/d.php" )->status && 'warning' === events( 'scanner.file_quarantined' )[0]->status );
check( 'quarantine folder is protected (deny rules and an index file) and its key is random', is_file( "$vault/.htaccess" ) && false !== strpos( file_get_contents( "$vault/.htaccess" ), 'Require all denied' ) && is_file( "$vault/web.config" ) && is_file( "$vault/index.php" ) && 16 === strlen( get_option( MDWL_Threats::VAULT_KEY ) ) );
$ext = MDWL_Scanner::settings()['extensions'];
update_option( MDWL_Scanner::SETTINGS, array_merge( MDWL_Scanner::settings(), array( 'extensions' => array_merge( $ext, array( 'quarantine' ) ) ) ), false );
scan( 'uploads' ); // Would read the stored copy if the quarantine folder were not excluded.
update_option( MDWL_Scanner::SETTINGS, array_merge( MDWL_Scanner::settings(), array( 'extensions' => $ext ) ), false );
check( 'scans never report the quarantined copy', 0 === (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $res WHERE file_path LIKE %s", $wpdb->esc_like( $vault ) . '%' ) ) );
check( 'detection page offers restore from quarantine', false !== strpos( screen( 'mdwl-scanner-threats', array( 'result' => $fd->id ) ), 'value="restore"' ) );
put( "$cx/d.php", "<?php // someone else's file\n" );
$r = post( array( 'do' => 'restore', 'action_id' => $qa->id, 'confirm' => 1 ) );
check( 'restore refuses to overwrite a file that now exists', 'error' === $r[2][0] && "<?php // someone else's file\n" === file_get_contents( "$cx/d.php" ) );
unlink( "$cx/d.php" );
file_put_contents( "$vault/{$qd['stored']}", 'tampered' );
$r = post( array( 'do' => 'restore', 'action_id' => $qa->id, 'confirm' => 1 ) );
check( 'restore refuses a quarantined copy that was changed', 'error' === $r[2][0] && ! file_exists( "$cx/d.php" ) );
put( "$vault/{$qd['stored']}", $bad . "// d\n" );
$r = post( array( 'do' => 'restore', 'action_id' => $qa->id, 'confirm' => 1 ) );
check( 'restore: the file is back unchanged, finding open, logged; a second restore is refused', 'success' === $r[2][0] && hash_file( 'sha256', "$cx/d.php" ) === $hd && 'open' === finding( "$cx/d.php" )->status && 1 === count( events( 'scanner.file_restored' ) ) && is_wp_error( MDWL_Threats::restore( $qa->id ) ) );

// ================================================================ Delete.
$fe = finding( "$cx/e.php" );
$he = hash_file( 'sha256', "$cx/e.php" );
post( array( 'do' => 'delete', 'result' => $fe->id ) );
check( 'delete without the confirmation box: nothing happens', is_file( "$cx/e.php" ) );
post( array( 'do' => 'delete', 'result' => $fe->id, 'confirm' => 1 ) );
$da = json_decode( $wpdb->get_var( "SELECT details FROM $acts WHERE action = 'delete'" ), true );
check( 'delete: file gone, its hash and size kept in the history, finding marked deleted, logged as warning', ! file_exists( "$cx/e.php" ) && $he === $da['sha256'] && 'deleted' === finding( "$cx/e.php" )->status && 'warning' === events( 'scanner.file_deleted' )[0]->status );
put( "$cx/e.php", $bad . "// e\n" );
scan( 'custom' );
check( 'the same malware coming back is reopened', 'open' === finding( "$cx/e.php" )->status );

// ================================================================ Protected and unsafe paths.
$now = current_time( 'mysql', true );
$mkres = function ( $path, $category = 'backdoor' ) use ( $wpdb, $res, $now ) {
	$wpdb->insert( $res, array( 'job_id' => 0, 'path_hash' => sha1( $path ), 'file_path' => $path, 'area' => 'core', 'category' => $category, 'severity' => 'high', 'match_type' => 'integrity', 'reason' => 'test', 'fingerprint' => sha1( $path . wp_rand() ), 'status' => 'open', 'created_at' => $now, 'updated_at' => $now ) );
	return (int) $wpdb->insert_id;
};
// Only disposable files: a wp-config.php copy in the sandbox uploads, the sandbox copy of
// this plugin, and a temporary file outside WordPress. The real site is never a target.
$cfg     = "$cx/wp-config.php";
put( $cfg, "<?php // sandbox copy\n" );
$self    = MDWL_Scan_Paths::real( MDWL_PATH ) . '/manpreetdev-web-logs.php';
$trav    = "$cx/../mdwl-threat-fixture/f.php";
$outside = MDWL_Scan_Paths::norm( tempnam( sys_get_temp_dir(), 'mdwl' ) );
$guard   = array( MDWL_Threats::quarantine( $mkres( $cfg ) ), MDWL_Threats::delete( $mkres( $cfg ) ), MDWL_Threats::delete( $mkres( $self ) ), MDWL_Threats::delete( $mkres( $trav ) ), MDWL_Threats::quarantine( $mkres( $outside ) ) );
check( 'wp-config.php, Web Logs\' own files, ".." paths and files outside WordPress are never moved or deleted', 5 === count( array_filter( $guard, 'is_wp_error' ) ) && is_file( $cfg ) && is_file( $self ) && is_file( "$cx/f.php" ) && is_file( $outside ) );
@unlink( $outside );

// ================================================================ Official copy (a plugin file in the sandbox).
$pd   = MDWL_Scan_Paths::norm( WP_PLUGIN_DIR ) . '/mdwl-off-fixture';
$orig = "<?php\nfunction mdwl_off() { return 1; }\n";
rrmdir( $pd );
put( "$pd/mdwl-off-fixture.php", "<?php\n/**\n * Plugin Name: MDWL Official Fixture\n * Version: 2.0.0\n */\n" );
put( "$pd/lib.php", "<?php\nfunction mdwl_off() { return 2; } // changed\n" );
$GLOBALS['fake']['plugin-checksums/mdwl-off-fixture/2.0.0.json'] = array( 'files' => array( 'lib.php' => array( 'md5' => md5( $orig ), 'sha256' => hash( 'sha256', $orig ) ) ) );
$GLOBALS['fake']['plugins.svn.wordpress.org/mdwl-off-fixture/tags/2.0.0/lib.php'] = $orig;
$off  = $mkres( "$pd/lib.php", 'plugin_modified' );
$diff = MDWL_Threats::compare( $off );
check( 'compare with the official copy: a readable diff of the change' . ( is_wp_error( $diff ) ? ': ' . $diff->get_error_message() : '' ), is_string( $diff ) && false !== strpos( $diff, '<table class=' ) && false !== strpos( $diff, 'mdwl_off' ) && false !== strpos( $diff, 'changed' ) );
$GLOBALS['fake']['plugins.svn.wordpress.org/mdwl-off-fixture/tags/2.0.0/lib.php'] = "<?php // not the release\n";
$r = MDWL_Threats::restore_official( $off );
check( 'an "official" copy that does not match the official checksum is never written', is_wp_error( $r ) && false !== strpos( file_get_contents( "$pd/lib.php" ), 'changed' ) );
$GLOBALS['fake']['plugins.svn.wordpress.org/mdwl-off-fixture/tags/2.0.0/lib.php'] = $orig;
$r = post( array( 'do' => 'restore_official', 'result' => $off, 'confirm' => 1 ) );
$q = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $acts WHERE action = 'quarantine' AND file_path = %s", "$pd/lib.php" ) );
check( 'restore official copy: verified file written, the modified one quarantined first (restorable), logged', 'success' === $r[2][0] && file_get_contents( "$pd/lib.php" ) === $orig && $q && false !== strpos( file_get_contents( MDWL_Threats::vault() . '/' . json_decode( $q->details, true )['stored'] ), 'changed' ) && 'resolved' === $wpdb->get_var( "SELECT status FROM $res WHERE id = $off" ) );
update_option( MDWL_Scanner::SETTINGS, array_merge( MDWL_Scanner::settings(), array( 'official_checksums' => 0 ) ), false );
check( 'official copies are not fetched when official checksums are turned off', is_wp_error( MDWL_Threats::official( $off ) ) );
update_option( MDWL_Scanner::SETTINGS, array_merge( MDWL_Scanner::settings(), array( 'official_checksums' => 1 ) ), false );
$core = $mkres( $abs . 'wp-includes/version.php', 'core_modified' ); // Only compared (read), never restored.
global $wp_version;
$GLOBALS['fake']['core/checksums'] = array( 'checksums' => array( 'wp-includes/version.php' => md5_file( $abs . 'wp-includes/version.php' ) ) );
$GLOBALS['fake'][ 'core.svn.wordpress.org/tags/' . $wp_version . '/wp-includes/version.php' ] = file_get_contents( $abs . 'wp-includes/version.php' );
$diff = MDWL_Threats::compare( $core );
check( 'core file compare uses the tagged release of this version (core is only read)', is_string( $diff ) && false !== strpos( $diff, 'No differences' ) );
rrmdir( $pd );

// ================================================================ Settings through the screen.
$r = post( array( 'do' => 'settings', 'mdwl_scanner' => array( 'batch_size' => 99999, 'time_limit' => 30, 'max_file_mb' => 5, 'extensions' => 'php, js', 'custom_dirs' => "$cx\n../../../etc", 'official_checksums' => '1' ) ) );
$s = MDWL_Scanner::settings();
check( 'settings screen: values bounded, outside folders dropped, change logged', 2000 === $s['batch_size'] && array( 'php', 'js' ) === $s['extensions'] && array( $cx ) === $s['custom_dirs'] && 'success' === $r[2][0] );
wp_set_current_user( $ed );
$r = post( array( 'do' => 'settings', 'mdwl_scanner' => array( 'batch_size' => 50 ) ) );
wp_set_current_user( $ad );
check( 'settings: refused for an editor', 'die' === $r[0] && 2000 === MDWL_Scanner::settings()['batch_size'] );

rrmdir( $cx );
rrmdir( MDWL_Threats::vault() );
$errs = array_unique( $GLOBALS['mdwl_php_errors'] );
check( 'no PHP notices or warnings from plugin code' . ( $errs ? ': ' . implode( ' | ', array_slice( $errs, 0, 3 ) ) : '' ), ! $errs );
mdwl_test_finish();
