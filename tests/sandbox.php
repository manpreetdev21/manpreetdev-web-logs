<?php
/**
 * Throwaway WordPress for tests that need other plugins (WooCommerce, Contact Form 7).
 *
 * Boots an existing WordPress install's code and database server with its own
 * table prefix (mdwlsb_), its own plugins directory and its own uploads folder,
 * so the real site's tables, options, plugins and files are never touched.
 * Each run installs a fresh site; every mdwlsb_ table is dropped at the end.
 *
 * Environment:
 *   MDWL_SB_WP       WordPress root (with wp-config.php).
 *   MDWL_SB_PLUGINS  Plugins directory containing manpreetdev-web-logs/ and the plugins to activate.
 *   MDWL_SB_ACTIVE   Comma-separated plugin files to activate besides this one
 *                    (default woocommerce/woocommerce.php).
 *   MDWL_SB_TMP      Writable folder for uploads and WooCommerce logs.
 *   MDWL_SB_HPOS     yes (custom order tables, default) or no (posts storage).
 *   MDWL_SB_MULTISITE  1 to install a subdirectory network; plugins are then network-activated.
 *   MDWL_SB_SAVEQUERIES 1 to record every query (performance tests).
 *   MDWL_SB_REUSE    1 to boot the sandbox a running test installed (a second request): no install, no cleanup.
 *
 * In a test:  require dirname( __DIR__ ) . '/sandbox.php';  then check() and mdwl_test_finish().
 *
 * @package ManpreetDevWebLogs
 */

// phpcs:disable

if ( PHP_SAPI !== 'cli' ) {
	exit( 1 );
}
foreach ( array( 'MDWL_SB_WP', 'MDWL_SB_PLUGINS', 'MDWL_SB_TMP' ) as $mdwl_sb_var ) {
	if ( ! getenv( $mdwl_sb_var ) || ! is_dir( getenv( $mdwl_sb_var ) ) ) {
		fwrite( STDERR, "Set $mdwl_sb_var to an existing directory.\n" );
		exit( 1 );
	}
}
$mdwl_sb_step       = isset( $argv[1] ) && realpath( $argv[0] ) === realpath( __FILE__ ) ? $argv[1] : '';
$mdwl_sb_installing = 'install' === $mdwl_sb_step;

// A fresh site for every test run, installed in its own process (plugins do not load while installing),
// then booted once so WooCommerce installs its tables before the test starts.
if ( '' === $mdwl_sb_step && ! getenv( 'MDWL_SB_REUSE' ) ) {
	foreach ( array( 'install', 'warm' ) as $mdwl_sb_s ) {
		exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( __FILE__ ) . ' ' . $mdwl_sb_s . ' 2>&1', $mdwl_sb_out, $mdwl_sb_code );
		if ( 0 !== $mdwl_sb_code ) {
			fwrite( STDERR, "Sandbox $mdwl_sb_s failed:\n" . implode( "\n", $mdwl_sb_out ) . "\n" );
			exit( 1 );
		}
	}
}

$mdwl_sb_tmp = rtrim( str_replace( '\\', '/', getenv( 'MDWL_SB_TMP' ) ), '/' );
$mdwl_sb_cfg = file_get_contents( rtrim( getenv( 'MDWL_SB_WP' ), '/\\' ) . '/wp-config.php' );
$mdwl_sb_cfg = preg_replace( "/require_once\s+ABSPATH\s*\.\s*'wp-settings\.php'\s*;/", '', $mdwl_sb_cfg, 1, $mdwl_sb_n );
if ( 1 !== $mdwl_sb_n ) {
	fwrite( STDERR, "wp-config.php: wp-settings.php include not found.\n" );
	exit( 1 );
}
$_SERVER['HTTP_HOST'] = 'mdwl-sandbox.test';
define( 'ABSPATH', rtrim( str_replace( '\\', '/', getenv( 'MDWL_SB_WP' ) ), '/' ) . '/' );
define( 'WP_PLUGIN_DIR', rtrim( str_replace( '\\', '/', getenv( 'MDWL_SB_PLUGINS' ) ), '/' ) );
define( 'WP_PLUGIN_URL', 'http://mdwl-sandbox.test/plugins' );
define( 'WC_LOG_DIR', $mdwl_sb_tmp . '/wc-logs/' );
define( 'DISABLE_WP_CRON', true );
define( 'WP_HTTP_BLOCK_EXTERNAL', true ); // No calls home from the sandbox.
define( 'WP_USE_THEMES', false );
if ( $mdwl_sb_installing ) {
	define( 'WP_INSTALLING', true );
} elseif ( getenv( 'MDWL_SB_MULTISITE' ) ) {
	define( 'MULTISITE', true );
	define( 'SUBDOMAIN_INSTALL', false );
	define( 'DOMAIN_CURRENT_SITE', 'mdwl-sandbox.test' );
	define( 'PATH_CURRENT_SITE', '/' );
	define( 'SITE_ID_CURRENT_SITE', 1 );
	define( 'BLOG_ID_CURRENT_SITE', 1 );
	$_SERVER['REQUEST_URI'] = '/';
	$_SERVER['REMOTE_ADDR'] = '127.0.0.1'; // Core's signup code reads it.
}
if ( getenv( 'MDWL_SB_SAVEQUERIES' ) ) {
	define( 'SAVEQUERIES', true );
}
eval( '?>' . $mdwl_sb_cfg ); // phpcs:ignore Squiz.PHP.Eval -- the site's own wp-config.php, minus booting.
unset( $mdwl_sb_cfg );
$table_prefix = 'mdwlsb_';
require ABSPATH . 'wp-settings.php';

global $wpdb;

/** Drop every sandbox table. */
function mdwl_sb_drop() {
	global $wpdb;
	if ( 'mdwlsb_' !== $wpdb->base_prefix ) {
		return; // Never anything else.
	}
	foreach ( (array) $wpdb->get_col( "SHOW TABLES LIKE 'mdwlsb\\_%'" ) as $t ) {
		$wpdb->query( "DROP TABLE IF EXISTS `$t`" );
	}
}

if ( $mdwl_sb_installing ) {
	require_once ABSPATH . 'wp-admin/includes/upgrade.php';
	$wpdb->suppress_errors( true );
	mdwl_sb_drop();
	wp_cache_flush();
	add_filter( 'pre_wp_mail', '__return_false' );
	wp_install( 'MDWL Sandbox', 'sbadmin', 'sbadmin@example.test', false, '', wp_generate_password( 24 ) );
	update_option( 'siteurl', 'http://mdwl-sandbox.test' );
	update_option( 'home', 'http://mdwl-sandbox.test' );
	update_option( 'upload_path', realpath( getenv( 'MDWL_SB_TMP' ) ) . DIRECTORY_SEPARATOR . 'uploads' ); // Native separators: WordPress only treats C:\\ paths as absolute.
	$mdwl_sb_active   = array_filter( array_map( 'trim', explode( ',', getenv( 'MDWL_SB_ACTIVE' ) ? getenv( 'MDWL_SB_ACTIVE' ) : 'woocommerce/woocommerce.php' ) ) );
	$mdwl_sb_active[] = 'manpreetdev-web-logs/manpreetdev-web-logs.php';
	if ( getenv( 'MDWL_SB_MULTISITE' ) ) {
		require_once ABSPATH . 'wp-admin/includes/network.php';
		foreach ( $wpdb->tables( 'ms_global' ) as $mdwl_sb_t => $mdwl_sb_pt ) {
			$wpdb->$mdwl_sb_t = $mdwl_sb_pt;
		}
		install_network();
		$mdwl_sb_r = populate_network( 1, 'mdwl-sandbox.test', 'sbadmin@example.test', 'MDWL Network', '/', false );
		if ( is_wp_error( $mdwl_sb_r ) ) {
			fwrite( STDERR, $mdwl_sb_r->get_error_message() . "\n" );
			exit( 1 );
		}
		$wpdb->insert( $wpdb->sitemeta, array( 'site_id' => 1, 'meta_key' => 'active_sitewide_plugins', 'meta_value' => serialize( array_fill_keys( array_values( $mdwl_sb_active ), time() ) ) ) );
		update_option( 'active_plugins', array() );
	} else {
		update_option( 'active_plugins', array_values( $mdwl_sb_active ) );
	}
	update_option( 'woocommerce_custom_orders_table_enabled', 'no' === getenv( 'MDWL_SB_HPOS' ) ? 'no' : 'yes' );
	update_option( 'woocommerce_custom_orders_table_data_sync_enabled', 'no' );
	echo "sandbox installed\n";
	exit( 0 );
}

if ( 'warm' === $mdwl_sb_step ) {
	exit( ! defined( 'WC_VERSION' ) || get_option( 'woocommerce_version' ) === WC_VERSION ? 0 : 1 ); // WooCommerce installs itself on first boot.
}

if ( ! getenv( 'MDWL_SB_REUSE' ) ) {
	register_shutdown_function( 'mdwl_sb_drop' ); // Runs after WordPress's own shutdown hooks.
}

$GLOBALS['mdwl_failures'] = 0;
function check( $label, $ok ) {
	echo ( $ok ? 'PASS ' : 'FAIL ' ) . $label . "\n";
	if ( ! $ok ) {
		$GLOBALS['mdwl_failures']++;
	}
}
function mdwl_test_finish() {
	$f = $GLOBALS['mdwl_failures'];
	echo $f ? "\n$f FAILED\n" : "\nALL PASSED\n";
	exit( $f ? 1 : 0 );
}
