<?php
/**
 * Section 23.3 checks: core and plugin integrity against official checksums,
 * "could not verify" when none are available, trusted files, deleted files,
 * sensitive configuration files, and what is sent to WordPress.org.
 *
 * HTTP is faked: the sandbox blocks external requests, and checksum responses are
 * built from the files on disk, then altered. WordPress core is only read.
 *
 *   MDWL_SB_WP=... MDWL_SB_PLUGINS=... MDWL_SB_TMP=... php tests/integration/test-section23-integrity.php
 *
 * @package ManpreetDevWebLogs
 */

// phpcs:disable

require dirname( __DIR__ ) . '/sandbox.php';

global $wpdb, $wp_version;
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

$results  = MDWL_Database::table( 'scan_results' );
$integ    = MDWL_Database::table( 'file_integrity' );
$abs      = trailingslashit( MDWL_Scan_Paths::norm( ABSPATH ) );
$plugdir  = trailingslashit( MDWL_Scan_Paths::norm( WP_PLUGIN_DIR ) );
$fx       = $plugdir . 'mdwl-int-fixture';
$cx       = MDWL_Scan_Paths::areas()['uploads'] . '/mdwl-int-custom';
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
function scan( $type ) {
	$id = MDWL_Scanner::start( $type );
	if ( is_wp_error( $id ) ) {
		echo 'scan error: ' . $id->get_error_message() . "\n";
		return null;
	}
	for ( $i = 0; $i < 20000; $i++ ) {
		$job = MDWL_Scanner::job( $id );
		if ( ! in_array( $job->status, MDWL_Scanner::ACTIVE, true ) ) {
			return $job;
		}
		MDWL_Scanner::run_batch( $id );
	}
	return MDWL_Scanner::job( $id );
}
function summary( $job ) {
	return MDWL_Scanner::integrity_summary( $job );
}
function forget_sums() {
	global $wpdb;
	$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '\\_transient%mdwl\\_sums\\_%'" );
	wp_cache_flush(); // The options cache still holds them.
}
function open_integrity( $where = '1=1' ) {
	global $wpdb, $results;
	return $wpdb->get_results( "SELECT file_path, category, severity, status FROM $results WHERE match_type = 'integrity' AND status = 'open' AND $where ORDER BY file_path", OBJECT_K );
}
function status_of( $path, $category ) {
	global $wpdb, $results;
	return $wpdb->get_var( $wpdb->prepare( "SELECT status FROM $results WHERE path_hash = %s AND category = %s ORDER BY id DESC LIMIT 1", sha1( $path ), $category ) );
}

// Fake WordPress.org: URL fragment => response body (array), null (404) or 'error'.
$GLOBALS['fake'] = array();
$GLOBALS['reqs'] = array();
add_filter( 'pre_http_request', function ( $pre, $args, $url ) {
	$GLOBALS['reqs'][] = array( $url, isset( $args['user-agent'] ) ? $args['user-agent'] : '', isset( $args['body'] ) ? $args['body'] : null );
	foreach ( $GLOBALS['fake'] as $part => $body ) {
		if ( false !== strpos( $url, $part ) ) {
			if ( 'error' === $body ) {
				return new WP_Error( 'http_request_failed', 'Fake outage' );
			}
			return array( 'headers' => array(), 'body' => null === $body ? 'Not found' : wp_json_encode( $body ), 'response' => array( 'code' => null === $body ? 404 : 200, 'message' => '' ), 'cookies' => array(), 'filename' => null );
		}
	}
	return $pre;
}, 10, 3 );

// ================================================================ Core.
$job = scan( 'core' );
check( 'core scan completes; checksums unavailable (sandbox offline) is reported as not verified, never clean', 'completed' === $job->status && 'unverified' === summary( $job )['core'] && 'open' === status_of( $abs . 'wp-includes/version.php', 'unverified' ) );
check( 'a failed checksum request is not cached: the next scan asks again', count( array_filter( $GLOBALS['reqs'], function ( $r ) { return false !== strpos( $r[0], 'core/checksums' ); } ) ) === 1 && false === get_transient( 'mdwl_sums_' . md5( MDWL_Integrity::CORE_API . '?' . http_build_query( array( 'version' => $wp_version, 'locale' => 'en_US' ) ) ) ) );

// Official checksums built from the real files, then altered.
$sums = array();
foreach ( $wpdb->get_results( "SELECT file_path, md5 FROM $integ WHERE area = 'core' AND status <> 'deleted'" ) as $r ) {
	$rel = substr( $r->file_path, strlen( $abs ) );
	if ( preg_match( '#^wp-(?:admin|includes)/#', $rel ) ) {
		$sums[ $rel ] = $r->md5;
	}
}
$modified   = 'wp-includes/version.php';
$unexpected = 'wp-admin/about.php';
$correct    = $sums;
$sums[ $modified ]                    = str_repeat( 'a', 32 );
$sums['wp-includes/mdwl-gone.php']    = str_repeat( 'b', 32 );
$sums['wp-content/plugins/gone.php']  = str_repeat( 'c', 32 );
unset( $sums[ $unexpected ] );
$GLOBALS['fake']['core/checksums'] = array( 'checksums' => $sums );
$GLOBALS['reqs']                   = array();
$job   = scan( 'core' );
$found = open_integrity( "area = 'core'" );
check( 'core verified against the official checksums', 'verified' === summary( $job )['core'] );
check( 'modified core PHP file: high', isset( $found[ $abs . $modified ] ) && 'core_modified' === $found[ $abs . $modified ]->category && 'high' === $found[ $abs . $modified ]->severity );
check( 'missing core PHP file: medium', isset( $found[ $abs . 'wp-includes/mdwl-gone.php' ] ) && 'core_missing' === $found[ $abs . 'wp-includes/mdwl-gone.php' ]->category && 'medium' === $found[ $abs . 'wp-includes/mdwl-gone.php' ]->severity );
check( 'PHP file in a core folder but not in WordPress: unexpected, medium', isset( $found[ $abs . $unexpected ] ) && 'core_unexpected' === $found[ $abs . $unexpected ]->category && 'medium' === $found[ $abs . $unexpected ]->severity );
check( 'nothing else reported; wp-content entries ignored; the earlier "not verified" is resolved' . ' [' . implode( ', ', array_map( function ( $r ) { return "$r->category $r->file_path"; }, $found ) ) . '; unverified: ' . status_of( $abs . 'wp-includes/version.php', 'unverified' ) . ']', 3 === count( $found ) && null === status_of( $abs . 'wp-content/plugins/gone.php', 'core_missing' ) && 'resolved' === status_of( $abs . 'wp-includes/version.php', 'unverified' ) );
check( 'one "high-risk threat" activity entry for the modified core file', 1 === (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}mdwl_logs WHERE event_key = 'scanner.threat_detected' AND object_id = %s", $abs . $modified ) ) );
$req = $GLOBALS['reqs'][0];
check( 'only the version and locale are sent; no site address in the request', 1 === count( $GLOBALS['reqs'] ) && MDWL_Integrity::CORE_API . '?version=' . rawurlencode( $wp_version ) . '&locale=en_US' === $req[0] && false === strpos( $req[1], 'mdwl-sandbox.test' ) && null === $req[2] );
check( 'core files were only read: version.php unchanged on disk', md5_file( $abs . $modified ) === $correct[ $modified ] );

$GLOBALS['reqs'] = array();
scan( 'core' );
check( 'checksums are cached: a rescan sends no request', ! $GLOBALS['reqs'] );
check( 'a rescan keeps the same findings, without duplicates', 3 === count( open_integrity( "area = 'core'" ) ) && 3 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $results WHERE match_type = 'integrity' AND area = 'core' AND category <> 'unverified'" ) );

$wpdb->insert( MDWL_Database::table( 'trusted_files' ), array( 'path_hash' => sha1( $abs . $modified ), 'file_path' => $abs . $modified, 'sha256' => hash_file( 'sha256', $abs . $modified ), 'user_id' => 1, 'created_at' => current_time( 'mysql', true ) ) );
scan( 'core' );
check( 'a core modification approved as trusted is no longer reported', ! isset( open_integrity( "area = 'core'" )[ $abs . $modified ] ) && 'resolved' === status_of( $abs . $modified, 'core_modified' ) );

forget_sums();
$GLOBALS['fake']['core/checksums'] = array( 'checksums' => $correct );
scan( 'core' );
check( 'when the files match again, every core finding is resolved [' . implode( ', ', array_keys( open_integrity( "area = 'core'" ) ) ) . ']', ! open_integrity( "area = 'core'" ) );

forget_sums();
$GLOBALS['fake']['core/checksums'] = array( 'checksums' => false );
$job = scan( 'core' );
check( 'no checksums for this version: not verified (info), never clean [' . wp_json_encode( summary( $job ) ) . ' ' . status_of( $abs . 'wp-includes/version.php', 'unverified' ) . ']', 'unverified' === summary( $job )['core'] && 'open' === status_of( $abs . 'wp-includes/version.php', 'unverified' ) );

forget_sums();
settings( array( 'official_checksums' => 0 ) );
$GLOBALS['reqs'] = array();
$job = scan( 'core' );
check( 'official checksums switched off: no request at all, reported as disabled', ! $GLOBALS['reqs'] && 'disabled' === summary( $job )['core'] );
settings( array( 'official_checksums' => 1 ) );

// ================================================================ Plugins.
$files = array(
	'mdwl-int-fixture.php' => "<?php\n/**\n * Plugin Name: MDWL Integrity Fixture\n * Version: 1.2.3\n */\n",
	'inc/a.php'            => "<?php\nfunction mdwl_int_a() { return 1; }\n",
	'assets/b.js'          => "console.log(1);\n",
	'readme.txt'           => "=== Fixture ===\n",
);
rrmdir( $fx );
$official = array();
foreach ( $files as $rel => $c ) {
	put( "$fx/$rel", $c );
	$official[ $rel ] = array( 'md5' => md5( $c ), 'sha256' => hash( 'sha256', $c ) );
}
$official['inc/a.php']['md5'] = array( str_repeat( 'd', 32 ), md5( $files['inc/a.php'] ) ); // Several valid hashes.
$GLOBALS['fake']['plugin-checksums/mdwl-int-fixture/1.2.3.json'] = array( 'files' => $official );
$GLOBALS['fake']['plugin-checksums/contact-form-7/']           = null; // 404.
$GLOBALS['fake']['plugin-checksums/woocommerce/']              = 'error';
$GLOBALS['reqs'] = array();
$job = scan( 'plugins' );
$sum = summary( $job );
check( 'plugin matching its official release: verified with no findings', 'completed' === $job->status && 'verified' === MDWL_Integrity_Test::plugin_status( $job, 'mdwl-int-fixture' ) && ! open_integrity( $wpdb->prepare( 'file_path LIKE %s', $wpdb->esc_like( $fx ) . '%' ) ) );
check( 'plugins without official checksums (404, outage, premium) are "could not verify", not clean', 'unverified' === MDWL_Integrity_Test::plugin_status( $job, 'contact-form-7' ) && 'unverified' === MDWL_Integrity_Test::plugin_status( $job, 'woocommerce' ) && 'unverified' === MDWL_Integrity_Test::plugin_status( $job, 'advanced-custom-fields-pro' ) && isset( $sum['plugins']['verified'] ) );
$plugin_urls = array_filter( array_column( $GLOBALS['reqs'], 0 ), function ( $u ) { return false !== strpos( $u, 'plugin-checksums' ); } );
check( 'only plugin slugs and versions are sent', $plugin_urls && ! array_filter( $plugin_urls, function ( $u ) { return ! preg_match( '#^https://downloads\.wordpress\.org/plugin-checksums/[a-z0-9-]+/[0-9A-Za-z.\-+]+\.json$#', $u ); } ) );

put( "$fx/inc/a.php", "<?php\nfunction mdwl_int_a() { return 2; }\n" );
touch( "$fx/inc/a.php", time() + 30 );
unlink( "$fx/assets/b.js" );
put( "$fx/inc/extra.php", "<?php\n// added\n" );
put( "$fx/assets/notes.txt", "notes\n" );
$job   = scan( 'plugins' );
$found = open_integrity( $wpdb->prepare( 'file_path LIKE %s', $wpdb->esc_like( $fx ) . '%' ) );
check( 'modified plugin PHP file: medium', isset( $found["$fx/inc/a.php"] ) && 'plugin_modified' === $found["$fx/inc/a.php"]->category && 'medium' === $found["$fx/inc/a.php"]->severity );
check( 'missing plugin file: low', isset( $found["$fx/assets/b.js"] ) && 'plugin_missing' === $found["$fx/assets/b.js"]->category && 'low' === $found["$fx/assets/b.js"]->severity );
check( 'PHP file not in the official release: unexpected, medium; extra non-executable files are not reported', isset( $found["$fx/inc/extra.php"] ) && 'plugin_unexpected' === $found["$fx/inc/extra.php"]->category && ! isset( $found["$fx/assets/notes.txt"] ) && 3 === count( $found ) );
check( 'the deleted file is marked deleted in the baseline and counted', 'deleted' === $wpdb->get_var( $wpdb->prepare( "SELECT status FROM $integ WHERE path_hash = %s", sha1( "$fx/assets/b.js" ) ) ) && 1 === (int) $job->files_deleted );

put( "$fx/inc/a.php", $files['inc/a.php'] );
touch( "$fx/inc/a.php", time() + 60 );
put( "$fx/assets/b.js", $files['assets/b.js'] );
unlink( "$fx/inc/extra.php" );
scan( 'plugins' );
check( 'plugin restored to its release: findings resolved', ! open_integrity( $wpdb->prepare( 'file_path LIKE %s', $wpdb->esc_like( $fx ) . '%' ) ) );

// ================================================================ Integrity phase across batches.
settings( array( 'batch_size' => 20 ) );
forget_sums();
$job = scan( 'plugins' );
settings( array( 'batch_size' => 200 ) );
require_once ABSPATH . 'wp-admin/includes/plugin.php';
check( 'small batches: integrity checks resume across batches and every plugin is checked once', 'completed' === $job->status && array_sum( summary( $job )['plugins'] ) === count( get_plugins() ) );

// ================================================================ Deleted and sensitive files (custom directory).
rrmdir( $cx );
unlink( "$fx/assets/b.js" ); // Deleted, but outside the custom scans below.
put( "$cx/keep.php", "<?php echo 1;\n" );
put( "$cx/doomed.php", "<?php include \$_GET['p'];\n" );
settings( array( 'custom_dirs' => array( $cx ) ) );
scan( 'custom' );
check( 'setup: the suspicious file has an open finding', 'open' === status_of( "$cx/doomed.php", 'file_inclusion' ) );
unlink( "$cx/doomed.php" );
put( "$cx/.htaccess", "Options -Indexes\n" );
$job = scan( 'custom' );
check( 'deleted file: marked deleted, counted, and its findings resolved', 1 === (int) $job->files_deleted && 'deleted' === $wpdb->get_var( $wpdb->prepare( "SELECT status FROM $integ WHERE path_hash = %s", sha1( "$cx/doomed.php" ) ) ) && 'resolved' === status_of( "$cx/doomed.php", 'file_inclusion' ) );
check( 'a deleted file outside the scanned roots is not marked deleted', 'deleted' !== $wpdb->get_var( $wpdb->prepare( "SELECT status FROM $integ WHERE path_hash = %s", sha1( "$fx/assets/b.js" ) ) ) );
check( 'new configuration file (.htaccess): medium finding', 'open' === status_of( "$cx/.htaccess", 'sensitive_changed' ) && 'medium' === $wpdb->get_var( $wpdb->prepare( "SELECT severity FROM $results WHERE path_hash = %s AND category = 'sensitive_changed'", sha1( "$cx/.htaccess" ) ) ) );
put( "$cx/.htaccess", "Options -Indexes\nRedirect 301 / https://example.test/\n" );
touch( "$cx/.htaccess", time() + 30 );
scan( 'custom' );
check( 'changed configuration file: a new finding for the new content', 2 === (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $results WHERE path_hash = %s AND category = 'sensitive_changed'", sha1( "$cx/.htaccess" ) ) ) );
scan( 'custom' );
check( 'unchanged configuration file: nothing new on the next scan', 2 === (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $results WHERE path_hash = %s AND category = 'sensitive_changed'", sha1( "$cx/.htaccess" ) ) ) );
unlink( "$cx/.htaccess" );
scan( 'custom' );
check( 'deleted configuration file: reported', 1 === (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $results WHERE path_hash = %s AND threat_name = 'Integrity: configuration file deleted'", sha1( "$cx/.htaccess" ) ) ) );

// ================================================================ Themes and wp-config.php location.
$job = scan( 'themes' );
check( 'themes: WordPress.org has no theme checksums, so "could not verify"', 'unverified' === summary( $job )['themes'] );
$oc = MDWL_Scan_Paths::norm( getenv( "MDWL_SB_TMP" ) ) . '/oc';
rrmdir( $oc );
put( "$oc/wp/index.php", '' );
put( "$oc/wp-config.php", "<?php\n" );
$a = MDWL_Integrity::outside_config( "$oc/wp/" );
put( "$oc/wp-settings.php", "<?php\n" );
$b = MDWL_Integrity::outside_config( "$oc/wp/" );
unlink( "$oc/wp-settings.php" );
put( "$oc/wp/wp-config.php", "<?php\n" );
$c = MDWL_Integrity::outside_config( "$oc/wp/" );
check( 'wp-config.php one level up is monitored only where WordPress itself would load it', "$oc/wp-config.php" === $a && null === $b && null === $c );
rrmdir( $oc );

check( 'completed scan event carries the integrity outcome and deleted count', (bool) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}mdwl_logs WHERE event_key = 'scanner.scan_completed' AND new_values LIKE '%\"integrity\"%' AND new_values LIKE '%files_deleted%'" ) );

rrmdir( $fx );
rrmdir( $cx );
$errs = array_unique( $GLOBALS['mdwl_php_errors'] );
check( 'no PHP notices or warnings from plugin code' . ( $errs ? ': ' . implode( ' | ', array_slice( $errs, 0, 3 ) ) : '' ), ! $errs );
mdwl_test_finish();

class MDWL_Integrity_Test {
	public static function plugin_status( $job, $slug ) {
		$state = json_decode( (string) $job->state, true );
		return isset( $state['checks']['summary']['plugins'][ $slug ] ) ? $state['checks']['summary']['plugins'][ $slug ] : null;
	}
}
