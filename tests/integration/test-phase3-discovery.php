<?php
/**
 * Phase 3 integration checks: plugin inventory, passive registration
 * discovery, monitoring modes, rescans, enable/disable, generic monitoring.
 *
 * A temporary fixture plugin (wp-content/plugins/mdwl-fixture-shop/) with a
 * real plugin header registers a post type, taxonomy, setting, REST routes,
 * a cron hook and capabilities. It is treated as active through a filter on
 * active_plugins (the real option is never written) and removed afterwards.
 *
 * Run: php tests/integration/test-phase3-discovery.php [path/to/wp-load.php]
 *
 * @package ManpreetDevWebLogs
 */

// phpcs:disable

require dirname( __DIR__ ) . '/bootstrap.php';

global $wpdb;
$M = MDWL_Privacy::MASK;

// ---------------------------------------------------------------- Fixture plugin.
$fx_dir  = WP_PLUGIN_DIR . '/mdwl-fixture-shop';
$fx_file = 'mdwl-fixture-shop/mdwl-fixture-shop.php';
$GLOBALS['mdwl_cleanup'][] = function () use ( $fx_dir, $wpdb ) {
	wp_unschedule_hook( 'mdwlfx_cron_hook' );
	// Posts live in the real wp_posts table (only plugin tables use the test prefix): remove every fixture post.
	$ids = array_map( 'intval', $wpdb->get_col( "SELECT ID FROM {$wpdb->posts} WHERE post_type IN ('mdwlfx_item','mdwlfx_queue')" ) );
	if ( $ids ) {
		$in = implode( ',', $ids );
		$wpdb->query( "DELETE FROM {$wpdb->postmeta} WHERE post_id IN ($in)" );
		$wpdb->query( "DELETE FROM {$wpdb->term_relationships} WHERE object_id IN ($in)" );
		$wpdb->query( "DELETE FROM {$wpdb->posts} WHERE ID IN ($in)" );
	}
	$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE 'mdwlfx\\_%' OR option_name LIKE '\\_transient\\_mdwlfx\\_%' OR option_name LIKE '\\_transient\\_timeout\\_mdwlfx\\_%'" );
	@unlink( $fx_dir . '/mdwl-fixture-shop.php' );
	@rmdir( $fx_dir );
	wp_cache_flush();
};
wp_mkdir_p( $fx_dir );
file_put_contents( $fx_dir . '/mdwl-fixture-shop.php', <<<'FIXTURE'
<?php
/**
 * Plugin Name: MDWL Fixture Shop
 * Version: 2.3.4
 * Author: Test Author
 */
function mdwlfx_register() {
	register_post_type( 'mdwlfx_item', array( 'label' => 'Items', 'labels' => array( 'singular_name' => 'Item' ), 'public' => true, 'show_ui' => true, 'capability_type' => 'mdwlfx_item', 'map_meta_cap' => true ) );
	register_post_type( 'mdwlfx_queue', array( 'label' => 'Queue', 'public' => false, 'show_ui' => false ) );
	register_taxonomy( 'mdwlfx_genre', 'mdwlfx_item', array( 'label' => 'Genres', 'labels' => array( 'singular_name' => 'Genre' ), 'show_ui' => true ) );
	register_setting( 'mdwlfx_group', 'mdwlfx_options' );
	add_action( 'rest_api_init', 'mdwlfx_routes' );
	add_action( 'mdwlfx_cron_hook', 'mdwlfx_cron_cb' );
}
function mdwlfx_routes() {
	register_rest_route( 'mdwl-fx/v1', '/items', array( 'methods' => 'GET,POST', 'callback' => 'mdwlfx_rest_items', 'permission_callback' => '__return_true' ) );
	register_rest_route( 'mdwl-fx/v1', '/fail', array( 'methods' => 'POST', 'callback' => 'mdwlfx_rest_fail', 'permission_callback' => '__return_true' ) );
}
function mdwlfx_rest_items( $request ) {
	if ( 'POST' === $request->get_method() ) {
		$id = wp_insert_post( array( 'post_type' => 'mdwlfx_item', 'post_title' => 'From REST', 'post_status' => 'publish' ) );
		return new WP_REST_Response( array( 'id' => $id ), 201 );
	}
	return array();
}
function mdwlfx_rest_fail() { return new WP_Error( 'bad', 'Bad', array( 'status' => 400 ) ); }
function mdwlfx_cron_cb() {}
function mdwlfx_create_item( $title ) {
	return wp_insert_post( array( 'post_type' => 'mdwlfx_item', 'post_title' => $title, 'post_status' => 'publish' ) );
}
FIXTURE
);
require $fx_dir . '/mdwl-fixture-shop.php';
$active_filter = function ( $plugins ) use ( $fx_file ) {
	return array_values( array_unique( array_merge( (array) $plugins, array( $fx_file, MDWL_BASENAME ) ) ) );
};
add_filter( 'option_active_plugins', $active_filter );
wp_cache_delete( 'plugins', 'plugins' );

MDWL_Activator::activate( false );
check( 'activate: rescan flagged', '1' === (string) get_option( MDWL_Discovery::PENDING_OPTION ) );
check( 'activate: daily reconcile scheduled', false !== wp_next_scheduled( MDWL_Discovery::CRON_HOOK ) );

mdwlfx_register(); // Registrations happen with fixture code on the call stack.
wp_schedule_single_event( time() + 3600, 'mdwlfx_cron_hook' );
get_role( 'administrator' )->add_cap( 'edit_mdwlfx_items' );
get_role( 'administrator' )->add_cap( 'mdwlfx_unknown_cap' );

// ---------------------------------------------------------------- Attribution helpers.
check( 'source_from_file: plugin dir', 'plugin:mdwl-fixture-shop' === MDWL_Logger::source_from_file( $fx_dir . '/mdwl-fixture-shop.php' ) );
check( 'source_from_file: single-file plugin', 'plugin:hello' === MDWL_Logger::source_from_file( WP_PLUGIN_DIR . '/hello.php' ) );
check( 'source_from_file: theme', 0 === strpos( MDWL_Logger::source_from_file( get_theme_root() . '/x/functions.php' ), 'theme:x' ) );
check( 'source_from_file: core', 'core' === MDWL_Logger::source_from_file( ABSPATH . 'wp-includes/post.php' ) );
check( 'source_from_file: outside WordPress', 'unknown' === MDWL_Logger::source_from_file( '/tmp/elsewhere.php' ) );
check( 'source_from_callable: function', 'plugin:mdwl-fixture-shop' === MDWL_Logger::source_from_callable( 'mdwlfx_cron_cb' ) );
check( 'source_from_callable: core method', 'core' === MDWL_Logger::source_from_callable( array( 'WP_Post', 'get_instance' ) ) );
check( 'source_from_callable: internal function has no file', '' === MDWL_Logger::source_from_callable( 'strlen' ) );
check( 'source_from_callable: bogus callable', '' === MDWL_Logger::source_from_callable( array( 'NoSuchClass', 'x' ) ) );

// ---------------------------------------------------------------- Passive capture.
$cap = MDWL_Discovery::captured();
check( 'capture: post type owner from call stack', 'plugin:mdwl-fixture-shop' === $cap['post_type']['mdwlfx_item'] );
check( 'capture: taxonomy owner', 'plugin:mdwl-fixture-shop' === $cap['taxonomy']['mdwlfx_genre'] );
check( 'capture: registered setting owner', 'plugin:mdwl-fixture-shop' === $cap['option']['mdwlfx_options'] );
check( 'capture: built-in post types not captured', ! isset( $cap['post_type']['post'] ) );
check( 'owner_of: post type', 'plugin:mdwl-fixture-shop' === MDWL_Discovery::owner_of( 'mdwlfx_item' ) );
check( 'owner_of: core type is unowned', '' === MDWL_Discovery::owner_of( 'post' ) );

rest_get_server(); // Fires rest_api_init → snapshot at PHP_INT_MAX.
$snap = get_option( MDWL_Discovery::REST_SNAPSHOT_OPTION );
check( 'rest snapshot: plugin namespace attributed', isset( $snap['namespaces']['mdwl-fx/v1'] ) && 'plugin:mdwl-fixture-shop' === $snap['namespaces']['mdwl-fx/v1'] );
check( 'rest snapshot: core namespaces excluded', ! isset( $snap['namespaces']['wp/v2'] ) );

// ---------------------------------------------------------------- Scan.
MDWL_Logger::log( array( 'event_key' => 'fx.activity', 'source' => 'plugin:mdwl-fixture-shop' ) );
$now  = current_time( 'mysql', true );
$pt   = MDWL_Database::table( 'plugins' );
$ct   = MDWL_Database::table( 'plugin_capabilities' );
$wpdb->insert( $pt, array( 'plugin_file' => 'gone/gone.php', 'plugin_slug' => 'gone', 'plugin_name' => 'Gone', 'is_active' => 0, 'monitoring_mode' => 'generic', 'created_at' => $now, 'updated_at' => $now ) );
$gone_id = (int) $wpdb->insert_id;
$wpdb->insert( $ct, array( 'plugin_id' => $gone_id, 'capability_type' => 'post_type', 'capability_key' => 'gone_type', 'last_verified_at' => '2020-01-01 00:00:00', 'created_at' => $now ) );

set_transient( MDWL_Plugin_Scanner::LOCK_TRANSIENT, 1, 60 );
check( 'scan: refuses while locked', false === MDWL_Plugin_Scanner::scan() );
delete_transient( MDWL_Plugin_Scanner::LOCK_TRANSIENT );

$t0      = microtime( true );
$summary = MDWL_Plugin_Scanner::scan();
printf( "INFO scan took %.0f ms\n", ( microtime( true ) - $t0 ) * 1000 );
check( 'scan: returns summary', is_array( $summary ) && empty( $summary['error'] ) );
check( 'scan: pending flag cleared', false === get_option( MDWL_Discovery::PENDING_OPTION ) );
check( 'scan: last scan stored', is_array( get_option( MDWL_Plugin_Scanner::LAST_SCAN_OPTION ) ) );
check( 'scan: lock released', false === get_transient( MDWL_Plugin_Scanner::LOCK_TRANSIENT ) );

$fx = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $pt WHERE plugin_file = %s", $fx_file ) );
check( 'inventory: fixture discovered', null !== $fx );
check( 'inventory: name, version, author from header', $fx && 'MDWL Fixture Shop' === $fx->plugin_name && '2.3.4' === $fx->plugin_version && 'Test Author' === $fx->plugin_author );
check( 'inventory: slug', $fx && 'mdwl-fixture-shop' === $fx->plugin_slug );
check( 'inventory: active flag', $fx && '1' === $fx->is_active );
check( 'inventory: discovery date and scan date set', $fx && $fx->created_at && $fx->last_scanned_at );
check( 'inventory: last activity from logs', $fx && null !== $fx->last_activity_at );
check( 'inventory: mode generic', $fx && 'generic' === $fx->monitoring_mode );
$self = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $pt WHERE plugin_file = %s", MDWL_BASENAME ) );
check( 'inventory: this plugin is specialized (self)', $self && 'specialized' === $self->monitoring_mode && 'self' === $self->integration_key );
$gone = $wpdb->get_row( "SELECT * FROM $pt WHERE id = $gone_id" );
check( 'inventory: uninstalled plugin kept and marked removed', 'removed' === $gone->discovery_status && '0' === $gone->is_active );
check( 'capabilities: inactive/removed plugin detections kept', 1 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $ct WHERE plugin_id = $gone_id" ) );

$caps = $wpdb->get_results( $wpdb->prepare( "SELECT capability_type, capability_key, detection_method, monitoring_status FROM $ct WHERE plugin_id = %d", $fx->id ), ARRAY_A );
$has  = function ( $type, $key, $status, $method = null ) use ( $caps ) {
	foreach ( $caps as $c ) {
		if ( $c['capability_type'] === $type && $c['capability_key'] === $key && $c['monitoring_status'] === $status && ( null === $method || $c['detection_method'] === $method ) ) {
			return true;
		}
	}
	return false;
};
check( 'detect: post type with UI → generic', $has( 'post_type', 'mdwlfx_item', 'generic', 'registration_hook' ) );
check( 'detect: internal post type → unsupported', $has( 'post_type', 'mdwlfx_queue', 'unsupported' ) );
check( 'detect: taxonomy → generic', $has( 'taxonomy', 'mdwlfx_genre', 'generic' ) );
check( 'detect: registered setting → generic', $has( 'option', 'mdwlfx_options', 'generic' ) );
check( 'detect: REST namespace → generic', $has( 'rest_namespace', 'mdwl-fx/v1', 'generic', 'rest_route_callback' ) );
check( 'detect: cron hook via callback file → unsupported', $has( 'cron_hook', 'mdwlfx_cron_hook', 'unsupported', 'hook_callback' ) );
check( 'detect: capability via post type caps', $has( 'capability', 'edit_mdwlfx_items', 'unsupported', 'post_type_capabilities' ) );
check( 'detect: unknown custom capability → unattributed (plugin 0)', 1 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $ct WHERE plugin_id = 0 AND capability_key = 'mdwlfx_unknown_cap'" ) );
check( 'detect: core capabilities ignored', 0 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $ct WHERE capability_key = 'edit_posts'" ) );
check( 'detect: core post types not inventoried', 0 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $ct WHERE capability_key IN ('post','page')" ) );

// Stale detection for an active plugin is pruned on the next scan.
$wpdb->insert( $ct, array( 'plugin_id' => $fx->id, 'capability_type' => 'post_type', 'capability_key' => 'retired_type', 'last_verified_at' => '2020-01-01 00:00:00', 'created_at' => $now ) );
$wpdb->insert( $ct, array( 'plugin_id' => $fx->id, 'capability_type' => 'option', 'capability_key' => 'mdwlfx_persisted', 'monitoring_status' => 'generic', 'last_verified_at' => '2020-01-01 00:00:00', 'created_at' => $now ) );
sleep( 1 );
MDWL_Plugin_Scanner::scan();
check( 'prune: stale post type of active plugin removed', 0 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $ct WHERE capability_key = 'retired_type'" ) );
check( 'prune: option detections kept when settings were not observable (no admin_init)', 1 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $ct WHERE capability_key = 'mdwlfx_persisted'" ) );

$reg = $wpdb->get_row( "SELECT * FROM " . MDWL_Database::table( 'event_registry' ) . " WHERE event_key = 'post.created'" );
check( 'registry: generic events synced with category', $reg && 'content' === $reg->event_category && 'supported' === $reg->support_level );

// ---------------------------------------------------------------- Mode rules.
check( 'mode: disabled wins', 'disabled' === MDWL_Plugin_Scanner::mode_for( false, true, 'woocommerce', true, 5, 5 ) );
check( 'mode: implemented integration → specialized', 'specialized' === MDWL_Plugin_Scanner::mode_for( true, true, 'woocommerce', true, 0, 0 ) );
check( 'mode: planned integration + generic → partial', 'partial' === MDWL_Plugin_Scanner::mode_for( true, true, 'woocommerce', false, 3, 5 ) );
check( 'mode: generic only → generic', 'generic' === MDWL_Plugin_Scanner::mode_for( true, true, '', false, 1, 1 ) );
check( 'mode: active, nothing monitorable → unsupported', 'unsupported' === MDWL_Plugin_Scanner::mode_for( true, true, '', false, 0, 0 ) );
check( 'mode: inactive, never seen → discovered', 'discovered' === MDWL_Plugin_Scanner::mode_for( true, false, '', false, 0, 0 ) );
check( 'mode: integration for inactive plugin is not specialized', 'discovered' === MDWL_Plugin_Scanner::mode_for( true, false, 'woocommerce', true, 0, 0 ) );

// ---------------------------------------------------------------- Rescan triggers.
MDWL_Discovery::flag_rescan( $fx_file );
check( 'rescan: lifecycle flags pending', '1' === (string) get_option( MDWL_Discovery::PENDING_OPTION ) );
check( 'rescan: plugin shown as scanning', 'scanning' === $wpdb->get_var( $wpdb->prepare( "SELECT monitoring_mode FROM $pt WHERE plugin_file = %s", $fx_file ) ) );
MDWL_Plugin_Scanner::scan();
check( 'rescan: mode recomputed after scan', 'generic' === $wpdb->get_var( $wpdb->prepare( "SELECT monitoring_mode FROM $pt WHERE plugin_file = %s", $fx_file ) ) );
delete_option( MDWL_Discovery::PENDING_OPTION );
MDWL_Discovery::flag_rescan_after_upgrade( null, array( 'type' => 'theme', 'themes' => array( 'x' ) ) );
check( 'rescan: theme upgrade ignored', false === get_option( MDWL_Discovery::PENDING_OPTION ) );
MDWL_Discovery::flag_rescan_after_upgrade( null, array( 'type' => 'plugin', 'action' => 'update', 'plugins' => array( $fx_file ) ) );
check( 'rescan: plugin upgrade flags pending', '1' === (string) get_option( MDWL_Discovery::PENDING_OPTION ) );
check( 'hooks: lifecycle actions registered', false !== has_action( 'activated_plugin', array( 'MDWL_Discovery', 'flag_rescan' ) ) && false !== has_action( 'deleted_plugin', array( 'MDWL_Discovery', 'flag_rescan' ) ) && false !== has_action( MDWL_Discovery::CRON_HOOK, array( 'MDWL_Plugin_Scanner', 'scan' ) ) );
MDWL_Plugin_Scanner::scan();

// ---------------------------------------------------------------- Generic monitor: posts.
function events( $key, $since_id ) {
	global $wpdb;
	return $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . MDWL_Database::table( 'logs' ) . ' WHERE event_key = %s AND id > %d ORDER BY id', $key, $since_id ), ARRAY_A );
}
function max_id() {
	global $wpdb;
	return (int) $wpdb->get_var( 'SELECT COALESCE(MAX(id),0) FROM ' . MDWL_Database::table( 'logs' ) );
}
function log_meta( $log_id, $key ) {
	global $wpdb;
	return $wpdb->get_var( $wpdb->prepare( 'SELECT meta_value FROM ' . MDWL_Database::table( 'log_meta' ) . ' WHERE log_id = %d AND meta_key = %s', $log_id, $key ) );
}

$m  = max_id();
$id = wp_insert_post( array( 'post_type' => 'mdwlfx_item', 'post_title' => 'Blue Lamp', 'post_status' => 'publish', 'post_content' => 'Secret recipe text' ) );
$e  = events( 'post.created', $m );
check( 'post.created logged once', 1 === count( $e ) );
check( 'post.created: object type is the post type', 'mdwlfx_item' === $e[0]['object_type'] && (string) $id === $e[0]['object_id'] );
check( 'post.created: category content', 'content' === $e[0]['event_category'] );
check( 'post.created: core UI path attributed to owner via ownership', 'plugin:mdwl-fixture-shop' === $e[0]['source'] && 'request' === $e[0]['source_method'] );
check( 'post.created: object owner recorded', 'plugin:mdwl-fixture-shop' === log_meta( $e[0]['id'], 'object_owner' ) );
check( 'post.created: content stored as size + fingerprint only', false === strpos( $e[0]['new_values'], 'Secret recipe' ) && false !== strpos( $e[0]['new_values'], '18 bytes' ) );

$m = max_id();
mdwlfx_create_item( 'Made by plugin' );
$e = events( 'post.created', $m );
check( 'post.created by plugin code: call_stack attribution', 1 === count( $e ) && 'call_stack' === $e[0]['source_method'] && 'plugin:mdwl-fixture-shop' === $e[0]['source'] );

$m = max_id();
wp_update_post( array( 'ID' => $id, 'post_title' => 'Red Lamp' ) );
$e = events( 'post.updated', $m );
$o = json_decode( $e[0]['old_values'], true );
$n = json_decode( $e[0]['new_values'], true );
check( 'post.updated: only title in diff', 1 === count( $e ) && array( 'post_title' => 'Blue Lamp' ) === $o && array( 'post_title' => 'Red Lamp' ) === $n );
$m = max_id();
wp_update_post( array( 'ID' => $id ) );
check( 'post.updated: no-op save not logged', 0 === count( events( 'post.updated', $m ) ) );

$m     = max_id();
$draft = wp_insert_post( array( 'post_type' => 'mdwlfx_item', 'post_title' => 'Auto', 'post_status' => 'auto-draft' ) );
check( 'auto-draft not logged', 0 === count( events( 'post.created', $m ) ) );
wp_update_post( array( 'ID' => $draft, 'post_status' => 'publish', 'post_title' => 'Now real' ) );
check( 'auto-draft → publish logged as created', 1 === count( events( 'post.created', $m ) ) && 0 === count( events( 'post.updated', $m ) ) );

$m = max_id();
wp_trash_post( $id );
check( 'trash: post.trashed only (no post.updated)', 1 === count( events( 'post.trashed', $m ) ) && 0 === count( events( 'post.updated', $m ) ) );
wp_untrash_post( $id );
check( 'untrash: post.restored only', 1 === count( events( 'post.restored', $m ) ) && 0 === count( events( 'post.updated', $m ) ) );
update_post_meta( $id, 'colour', 'red' );
$m = max_id();
wp_delete_post( $id, true );
MDWL_Generic_Monitor::flush_meta();
check( 'delete: post.deleted logged with old values', 1 === count( events( 'post.deleted', $m ) ) && null !== events( 'post.deleted', $m )[0]['old_values'] );
check( 'delete: meta removal during delete not logged', 0 === count( events( 'post.meta_updated', $m ) ) );

$m = max_id();
$core_post = wp_insert_post( array( 'post_type' => 'post', 'post_title' => 'Core post', 'post_status' => 'publish' ) );
$queue     = wp_insert_post( array( 'post_type' => 'mdwlfx_queue', 'post_title' => 'Job', 'post_status' => 'publish' ) );
$e = events( 'post.created', $m );
check( 'core post type logged as core object (Phase 4); internal plugin type (show_ui false) not', 1 === count( $e ) && 'post' === $e[0]['object_type'] && 'core' === log_meta( $e[0]['id'], 'object_owner' ) );
wp_delete_post( $core_post, true );
wp_delete_post( $queue, true );

// ---------------------------------------------------------------- Generic monitor: meta.
$item = wp_insert_post( array( 'post_type' => 'mdwlfx_item', 'post_title' => 'Meta item', 'post_status' => 'publish' ) );
add_post_meta( $item, 'price', '10' );
MDWL_Generic_Monitor::flush_meta();
$m = max_id();
update_post_meta( $item, 'price', '12' );
update_post_meta( $item, 'price', '15' );
update_post_meta( $item, 'size', 'L' );
update_post_meta( $item, 'api_key', 'sk_' . 'live_abcdefghijklmnop' ); // Fake key built at runtime.
update_post_meta( $item, 'blob', str_repeat( 'z', 5000 ) );
update_post_meta( $item, '_edit_lock', time() . ':1' );
delete_post_meta( $item, 'size' );
MDWL_Generic_Monitor::flush_meta();
$e = events( 'post.meta_updated', $m );
$o = json_decode( $e[0]['old_values'], true );
$n = json_decode( $e[0]['new_values'], true );
check( 'meta: grouped into one event per post', 1 === count( $e ) );
check( 'meta: first old and last new value kept', '10' === $o['price'] && '15' === $n['price'] );
check( 'meta: added then deleted in same request is not reported as a change', ! isset( $o['size'] ) && ! isset( $n['size'] ) );
check( 'meta: sensitive value masked', $M === $n['api_key'] );
check( 'meta: large value summarized', 0 === strpos( $n['blob'], '[5000 bytes' ) );
check( 'meta: bookkeeping keys ignored', ! isset( $n['_edit_lock'] ) );
check( 'meta: attribution captured at change time', 'request' === $e[0]['source_method'] && 'plugin:mdwl-fixture-shop' === $e[0]['source'] );

// ---------------------------------------------------------------- Generic monitor: terms.
$m    = max_id();
$term = wp_insert_term( 'Jazz', 'mdwlfx_genre' );
check( 'term.created', 1 === count( events( 'term.created', $m ) ) && 'taxonomy' === events( 'term.created', $m )[0]['event_category'] );
wp_update_term( $term['term_id'], 'mdwlfx_genre', array( 'name' => 'Free Jazz' ) );
$e = events( 'term.updated', $m );
check( 'term.updated: diff of name', 1 === count( $e ) && 'Jazz' === json_decode( $e[0]['old_values'], true )['name'] && 'Free Jazz' === json_decode( $e[0]['new_values'], true )['name'] );
wp_set_object_terms( $item, array( (int) $term['term_id'] ), 'mdwlfx_genre' );
$e = events( 'post.terms_changed', $m );
check( 'terms_changed: names recorded', 1 === count( $e ) && array( 'mdwlfx_genre' => array( 'Free Jazz' ) ) === json_decode( $e[0]['new_values'], true ) );
wp_set_object_terms( $item, array( (int) $term['term_id'] ), 'mdwlfx_genre' );
check( 'terms_changed: same set again not logged', 1 === count( events( 'post.terms_changed', $m ) ) );
wp_delete_term( $term['term_id'], 'mdwlfx_genre' );
check( 'term.deleted', 1 === count( events( 'term.deleted', $m ) ) );
$m   = max_id();
$cat = wp_insert_term( 'Core Cat ' . wp_rand(), 'category' );
$e = events( 'term.created', $m );
check( 'core taxonomy logged as core object (Phase 4)', 1 === count( $e ) && 'category' === $e[0]['object_type'] && 'core' === log_meta( $e[0]['id'], 'object_owner' ) );
wp_delete_term( $cat['term_id'], 'category' );

// ---------------------------------------------------------------- Generic monitor: options.
$m = max_id();
add_option( 'mdwlfx_options', array( 'mode' => 'test', 'secret_key' => 'abc123' ) );
update_option( 'mdwlfx_options', array( 'mode' => 'live', 'secret_key' => 'xyz789' ) );
$e = events( 'option.updated', $m );
check( 'option.added for registered plugin setting', 1 === count( events( 'option.added', $m ) ) );
check( 'option.updated: per-field diff', 1 === count( $e ) && 'test' === json_decode( $e[0]['old_values'], true )['mode'] );
check( 'option.updated: secrets masked', false === strpos( $e[0]['old_values'] . $e[0]['new_values'], 'xyz789' ) );
check( 'option.updated: object owner recorded', 'plugin:mdwl-fixture-shop' === log_meta( $e[0]['id'], 'object_owner' ) );
$before = max_id();
update_option( 'mdwlfx_unregistered', 'x' );
set_transient( 'mdwlfx_cache', 'x', 60 );
check( 'unregistered option and transients not logged', max_id() === $before );
delete_option( 'mdwlfx_options' );
$e = events( 'option.deleted', $m );
check( 'option.deleted with old value', 1 === count( $e ) && 'live' === json_decode( $e[0]['old_values'], true )['mode'] );
MDWL_Discovery::reset_known_options();
update_option( 'mdwlfx_persisted', 'v1' );
$e = events( 'option.added', $m );
check( 'option owned per last scan (not registered this request) is logged', 2 === count( $e ) && 'mdwlfx_persisted' === $e[1]['object_id'] );

// ---------------------------------------------------------------- Generic monitor: REST writes.
$m = max_id();
rest_do_request( new WP_REST_Request( 'POST', '/mdwl-fx/v1/items' ) );
rest_do_request( new WP_REST_Request( 'POST', '/mdwl-fx/v1/fail' ) );
rest_do_request( new WP_REST_Request( 'GET', '/mdwl-fx/v1/items' ) );
rest_do_request( new WP_REST_Request( 'POST', '/wp/v2/posts' ) );
$e = events( 'rest.write', $m );
check( 'rest.write: plugin POSTs logged, GET and core routes not', 2 === count( $e ) );
check( 'rest.write: success with status code', 'success' === $e[0]['status'] && '201' === log_meta( $e[0]['id'], 'http_status' ) && 'plugin:mdwl-fixture-shop' === $e[0]['source'] );
check( 'rest.write: failure status', 'failure' === $e[1]['status'] && '400' === log_meta( $e[1]['id'], 'http_status' ) );
$c = events( 'post.created', $m );
check( 'post created inside a plugin REST handler attributed to that plugin', 1 === count( $c ) && 'plugin:mdwl-fixture-shop' === $c[0]['source'] );

// ---------------------------------------------------------------- Enable / disable monitoring.
check( 'toggle: refuses this plugin', false === MDWL_Plugin_Scanner::set_monitoring_enabled( MDWL_BASENAME, false ) );
check( 'toggle: refuses unknown plugin', false === MDWL_Plugin_Scanner::set_monitoring_enabled( 'nope/nope.php', false ) );
$m = max_id();
check( 'toggle: disable fixture', true === MDWL_Plugin_Scanner::set_monitoring_enabled( $fx_file, false ) );
check( 'toggle: change itself logged', 1 === count( events( 'system.plugin_monitoring_changed', $m ) ) );
check( 'toggle: mode disabled', 'disabled' === $wpdb->get_var( $wpdb->prepare( "SELECT monitoring_mode FROM $pt WHERE plugin_file = %s", $fx_file ) ) );
check( 'toggle: disabled list updated', in_array( 'mdwl-fixture-shop', (array) get_option( MDWL_Discovery::DISABLED_OPTION ), true ) );
$m = max_id();
mdwlfx_create_item( 'Hidden' );
wp_insert_post( array( 'post_type' => 'mdwlfx_item', 'post_title' => 'Hidden 2', 'post_status' => 'publish' ) );
MDWL_Logger::log( array( 'event_key' => 'fx.explicit', 'source' => 'plugin:mdwl-fixture-shop' ) );
check( 'disabled: no events for the plugin or its objects', max_id() === $m );
MDWL_Plugin_Scanner::set_monitoring_enabled( $fx_file, true );
check( 'toggle: re-enabled → generic again', 'generic' === $wpdb->get_var( $wpdb->prepare( "SELECT monitoring_mode FROM $pt WHERE plugin_file = %s", $fx_file ) ) );

// ---------------------------------------------------------------- Admin endpoint authorization.
$admins  = get_users( array( 'role' => 'administrator', 'number' => 1 ) );
$editors = get_users( array( 'role' => 'editor', 'number' => 1 ) );
wp_set_current_user( 0 );
$_REQUEST['_wpnonce'] = wp_create_nonce( 'mdwl_scan_plugins' );
check( 'authorize: logged-out user refused', false === MDWL_Plugin_Scanner::authorize( 'mdwl_scan_plugins' ) );
if ( $admins ) {
	wp_set_current_user( $admins[0]->ID );
	$_REQUEST['_wpnonce'] = wp_create_nonce( 'mdwl_scan_plugins' );
	check( 'authorize: admin with valid nonce allowed', true === MDWL_Plugin_Scanner::authorize( 'mdwl_scan_plugins' ) );
	$_REQUEST['_wpnonce'] = 'bad';
	check( 'authorize: admin with bad nonce refused', false === MDWL_Plugin_Scanner::authorize( 'mdwl_scan_plugins' ) );
	$_REQUEST['_wpnonce'] = wp_create_nonce( 'mdwl_toggle_plugin_monitoring' );
	check( 'authorize: nonce for another action refused', false === MDWL_Plugin_Scanner::authorize( 'mdwl_scan_plugins' ) );
}
if ( $editors ) {
	wp_set_current_user( $editors[0]->ID );
	$_REQUEST['_wpnonce'] = wp_create_nonce( 'mdwl_scan_plugins' );
	check( 'authorize: editor refused even with nonce', false === MDWL_Plugin_Scanner::authorize( 'mdwl_scan_plugins' ) );
}
wp_set_current_user( 0 );
check( 'hooks: admin-post endpoints registered', false !== has_action( 'admin_post_mdwl_scan_plugins' ) && false !== has_action( 'admin_post_mdwl_toggle_plugin_monitoring' ) );
check( 'hooks: no nopriv endpoints', false === has_action( 'admin_post_nopriv_mdwl_scan_plugins' ) );

wp_delete_post( $item, true );
mdwl_test_finish();
