<?php
/**
 * Phase 1 integration checks: headers, schema, versioning, lifecycle.
 *
 * Run: php tests/integration/test-phase1-foundation.php [path/to/wp-load.php]
 *
 * @package ManpreetDevWebLogs
 */

// phpcs:disable

require dirname( __DIR__ ) . '/bootstrap.php';
$real_prefix = $GLOBALS['mdwl_real_prefix'];

// 1. Plugin headers and branding.
$data = get_plugin_data( MDWL_FILE, false, false );
check( 'header: name', 'ManpreetDev Web Logs' === $data['Name'] );
check( 'header: author', 'Manpreet Singh' === $data['Author'] );
check( 'header: text domain', 'manpreetdev-web-logs' === $data['TextDomain'] );
check( 'header: version matches constant', MDWL_VERSION === $data['Version'] );
check( 'header: license', 'GPL-2.0-or-later' === get_file_data( MDWL_FILE, array( 'l' => 'License' ) )['l'] );
check( 'basename', 'manpreetdev-web-logs/manpreetdev-web-logs.php' === MDWL_BASENAME );

// 2. Table names follow the dynamic prefix.
$wpdb->prefix = $real_prefix . 'mdwltest_';
check( 'table() uses $wpdb->prefix', $real_prefix . 'mdwltest_mdwl_logs' === MDWL_Database::table( 'logs' ) );

// 3. Activation creates all tables, settings and schema version.
MDWL_Database::drop_tables();
MDWL_Activator::activate( false );
check( 'activate: all 7 tables exist', MDWL_Database::tables_exist() );
check( 'activate: schema version stored', MDWL_Database::SCHEMA_VERSION === get_option( MDWL_Database::VERSION_OPTION ) );
$settings = get_option( MDWL_Database::SETTINGS_OPTION );
check( 'activate: uninstall deletion off by default', is_array( $settings ) && false === $settings['delete_data_on_uninstall'] );

// 4. Schema matches what dbDelta expects: a second run changes nothing.
$changes = dbDelta( MDWL_Database::schema(), false );
check( 'dbDelta idempotent (no pending changes)', array() === $changes );
if ( $changes ) {
	print_r( $changes );
}

// 5. Expected columns and unique keys.
$cols = $wpdb->get_col( 'SHOW COLUMNS FROM ' . MDWL_Database::table( 'logs' ) );
$want = array( 'id', 'event_key', 'event_category', 'event_action', 'object_type', 'object_id', 'user_id', 'username', 'description', 'old_values', 'new_values', 'source', 'status', 'ip_address', 'user_agent', 'request_id', 'blog_id', 'created_at' );
check( 'logs: all spec columns present', array() === array_diff( $want, $cols ) );
$now = current_time( 'mysql', true );
$t   = MDWL_Database::table( 'plugins' );
$wpdb->insert( $t, array( 'plugin_file' => 'a/a.php', 'plugin_slug' => 'a', 'created_at' => $now, 'updated_at' => $now ) );
check( 'plugins: duplicate plugin_file rejected', false === $wpdb->insert( $t, array( 'plugin_file' => 'a/a.php', 'plugin_slug' => 'a', 'created_at' => $now, 'updated_at' => $now ) ) );
$wpdb->insert( MDWL_Database::table( 'logs' ), array( 'event_key' => 'test.utf8', 'event_category' => 'test', 'event_action' => 'utf8', 'description' => 'ਪੰਜਾਬੀ ✓ 😀', 'created_at' => $now ) );
check( 'logs: utf8mb4 round-trip', 'ਪੰਜਾਬੀ ✓ 😀' === $wpdb->get_var( 'SELECT description FROM ' . MDWL_Database::table( 'logs' ) . " WHERE event_key = 'test.utf8'" ) );

// 6. maybe_upgrade is a no-op when current, and re-installs when behind.
check( 'maybe_upgrade: current returns true', true === MDWL_Database::maybe_upgrade() );
update_option( MDWL_Database::VERSION_OPTION, '0.0.1' );
$wpdb->query( 'DROP TABLE ' . MDWL_Database::table( 'email_logs' ) );
check( 'maybe_upgrade: older version repairs tables', MDWL_Database::maybe_upgrade() && MDWL_Database::tables_exist() );
check( 'maybe_upgrade: version bumped', MDWL_Database::SCHEMA_VERSION === get_option( MDWL_Database::VERSION_OPTION ) );

// 7. Database failure does not throw, does not bump version, backs off.
$wpdb->prefix = $real_prefix . 'bad prefix_';
update_option( MDWL_Database::VERSION_OPTION, '0.0.1' );
$threw = false;
try {
	$result = MDWL_Database::maybe_upgrade();
} catch ( Throwable $e ) {
	$threw = true;
}
check( 'db failure: no exception', ! $threw );
check( 'db failure: returns false', isset( $result ) && false === $result );
check( 'db failure: version not bumped', '0.0.1' === get_option( MDWL_Database::VERSION_OPTION ) );
check( 'db failure: back-off transient set', (bool) get_transient( MDWL_Database::FAILED_TRANSIENT ) );
check( 'db failure: retry skipped while backing off', false === MDWL_Database::maybe_upgrade() );
$wpdb->prefix = $real_prefix . 'mdwltest_';
MDWL_Activator::activate_site();
check( 'activation clears back-off and recovers', MDWL_Database::SCHEMA_VERSION === get_option( MDWL_Database::VERSION_OPTION ) && ! get_transient( MDWL_Database::FAILED_TRANSIENT ) );

// 8. Deactivation clears only mdwl_ cron hooks and keeps data.
wp_schedule_single_event( time() + 3600, 'mdwl_test_event' );
wp_schedule_single_event( time() + 3600, 'other_plugin_test_event' );
MDWL_Deactivator::deactivate( false );
check( 'deactivate: mdwl_ cron cleared', false === wp_next_scheduled( 'mdwl_test_event' ) );
check( 'deactivate: other cron untouched', false !== wp_next_scheduled( 'other_plugin_test_event' ) );
wp_unschedule_hook( 'other_plugin_test_event' );
check( 'deactivate: tables kept', MDWL_Database::tables_exist() );
check( 'deactivate: settings kept', false !== get_option( MDWL_Database::SETTINGS_OPTION ) );

// 9. Uninstall preserves data by default.
check( 'uninstall default: reports nothing deleted', false === MDWL_Database::uninstall_site() );
check( 'uninstall default: tables kept', MDWL_Database::tables_exist() );

// 10. Uninstall with opt-in deletes tables and mdwl_ options only.
update_option( 'mdwlx_not_ours', 'keep' ); // Prefix lookalike must survive.
update_option( MDWL_Database::SETTINGS_OPTION, array( 'delete_data_on_uninstall' => true ) );
check( 'uninstall opt-in: reports deleted', true === MDWL_Database::uninstall_site() );
$left = 0;
foreach ( MDWL_Database::TABLES as $name ) {
	$left += (int) ( MDWL_Database::table( $name ) === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( MDWL_Database::table( $name ) ) ) ) );
}
check( 'uninstall opt-in: all tables dropped', 0 === $left );
wp_cache_flush();
check( 'uninstall opt-in: options deleted', false === get_option( MDWL_Database::SETTINGS_OPTION ) && false === get_option( MDWL_Database::VERSION_OPTION ) );
check( 'uninstall opt-in: capabilities removed', ! get_role( 'administrator' )->has_cap( 'mdwl_view_logs' ) );
check( 'uninstall opt-in: lookalike option kept', 'keep' === get_option( 'mdwlx_not_ours' ) );
delete_option( 'mdwlx_not_ours' );

// 11. Multisite: deleting a site drops its plugin tables too.
$dropped = MDWL_Activator::drop_site_tables( array( 'core_table' ) );
check( 'wpmu_drop_tables adds every plugin table', count( MDWL_Database::TABLES ) + 1 === count( $dropped ) && in_array( MDWL_Database::table( 'logs' ), $dropped, true ) );
check( 'hooks registered', false !== has_action( 'plugins_loaded', array( 'MDWL_Database', 'maybe_upgrade' ) ) && false !== has_filter( 'wpmu_drop_tables', array( 'MDWL_Activator', 'drop_site_tables' ) ) );

mdwl_test_finish();
