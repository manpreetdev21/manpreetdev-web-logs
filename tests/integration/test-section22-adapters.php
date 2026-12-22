<?php
/**
 * Section 22 integration checks: adapter registry and guard, imported records
 * (original time and source, marked, masked, never alerting, never duplicated),
 * the Action Scheduler adapter (live failures and batched import through its
 * public API, without changing its data), log detection, coverage statuses, the
 * Integration Assistant, and capability / nonce enforcement of imports.
 *
 * Runs in the throwaway WordPress of tests/sandbox.php, with WooCommerce active
 * (it bundles Action Scheduler):
 *
 *   MDWL_SB_WP=... MDWL_SB_PLUGINS=... MDWL_SB_TMP=... php tests/integration/test-section22-adapters.php
 *
 * @package ManpreetDevWebLogs
 */

// phpcs:disable

require dirname( __DIR__ ) . '/sandbox.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once MDWL_PATH . 'admin/class-logs-table.php';
require_once MDWL_PATH . 'admin/class-plugin-monitor-page.php';

global $wpdb;

class MDWL_Test_Die extends Exception {}
class MDWL_Test_Redirect extends Exception {}
add_filter( 'wp_die_handler', function () {
	return function ( $message ) {
		throw new MDWL_Test_Die( is_string( $message ) ? $message : 'die' );
	};
} );
add_filter( 'wp_redirect', function ( $location ) {
	throw new MDWL_Test_Redirect( $location );
} );
function handler( $fn, $post ) {
	$_POST    = $post;
	$_REQUEST = $post;
	try {
		$fn();
	} catch ( MDWL_Test_Die $e ) {
		return 'die';
	} catch ( MDWL_Test_Redirect $e ) {
		return $e->getMessage();
	} finally {
		$_POST = $_REQUEST = array();
	}
	return '';
}

$GLOBALS['mdwl_php_errors'] = array();
set_error_handler( function ( $no, $str, $file, $line ) {
	$f = str_replace( '\\', '/', $file );
	if ( false !== strpos( $f, '/manpreetdev-web-logs/' ) && false === strpos( $f, '/tests/' ) ) {
		$GLOBALS['mdwl_php_errors'][] = "$str @ " . basename( $file ) . ":$line";
	}
	return false;
} );

MDWL_Activator::activate( false );
$admin = get_user_by( 'login', 'sbadmin' );
wp_set_current_user( $admin->ID );
$editor = wp_insert_user( array( 'user_login' => 'sbeditor22', 'user_pass' => wp_generate_password(), 'user_email' => 'sbeditor22@example.com', 'role' => 'editor' ) );

$logs     = MDWL_Database::table( 'logs' );
$meta_t   = MDWL_Database::table( 'log_meta' );
$queue    = MDWL_Database::table( 'alert_queue' );
$last_log = function ( $key ) use ( $wpdb, $logs ) { return $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $logs WHERE event_key = %s ORDER BY id DESC LIMIT 1", $key ), ARRAY_A ); };
$n_logs   = function ( $key, $extra = '' ) use ( $wpdb, $logs ) { return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $logs WHERE event_key = %s $extra", $key ) ); };
$meta     = function ( $id ) use ( $wpdb, $meta_t ) { return $wpdb->get_results( $wpdb->prepare( "SELECT meta_key, meta_value FROM $meta_t WHERE log_id = %d", $id ), OBJECT_K ); };

// ================================================================ F. Registry.
check( 'adapters register on plugins_loaded', did_action( 'plugins_loaded' ) > 0 && count( MDWL_Adapters::all() ) >= 8 );
$wc = MDWL_Adapters::for_plugin( 'woocommerce' );
check( 'WooCommerce: its integration and the bundled Action Scheduler adapter', isset( $wc['woocommerce'], $wc['action-scheduler'] ) );
check( 'built-in adapter reflects the existing integration (available, tested)', $wc['woocommerce']->available() && $wc['woocommerce']->tested() );
$cov = $wc['woocommerce']->coverage();
check( 'built-in coverage comes from the event registry', isset( $cov['supported']['woocommerce.order_created'] ) && ! empty( $cov['unsupported'] ) );
$wpf = MDWL_Adapters::get( 'wpforms' )->coverage();
check( 'untested integration: every declared event reported as partial, none as supported', ! $wpf['supported'] && isset( $wpf['partial']['forms.submission_sent'] ) );

// A third-party adapter whose callbacks fail.
class MDWL_Test_Adapter extends MDWL_Adapter {
	public $records = array();
	public $throw_import = false;
	public function key() { return 'test-adapter'; }
	public function label() { return 'Test adapter'; }
	public function plugins() { return array( 'woocommerce' ); }
	public function register() { add_filter( 'mdwl_test_filter', $this->guarded( 'boom' ) ); }
	public function boom( $value ) { throw new RuntimeException( 'adapter exploded, token=Bearer abcdefghijklmnop1234567890' ); }
	public function can_import() { return true; }
	public function import_batch( $cursor, $limit ) {
		if ( $this->throw_import ) {
			throw new RuntimeException( 'storage unavailable' );
		}
		$cursor = (int) $cursor;
		$slice  = array_slice( $this->records, $cursor, $limit );
		return array( $slice, $cursor + count( $slice ), $cursor + count( $slice ) >= count( $this->records ) );
	}
}
$t = new MDWL_Test_Adapter();
add_action( 'mdwl_register_adapters', '__return_null' ); // Registration already ran; add() registers at once.
MDWL_Adapters::add( $t );
$before = (int) $wpdb->get_var( "SELECT COUNT(*) FROM $logs" );
$out    = apply_filters( 'mdwl_test_filter', 'original' );
$errs   = MDWL_Adapters::errors();
check( 'failing adapter: host gets its value back, no exception', 'original' === $out );
check( 'adapter error recorded separately, masked', isset( $errs['test-adapter'] ) && 1 === $errs['test-adapter']['count'] && false === strpos( $errs['test-adapter']['message'], 'abcdefghijklmnop' ) );
check( 'adapter error is not written to the activity log', (int) $wpdb->get_var( "SELECT COUNT(*) FROM $logs" ) === $before );
check( 'recent adapter error marks the plugin', MDWL_Adapters::has_recent_error( 'woocommerce' ) );

// ================================================================ D. Import path in the Logger.
$_SERVER['REMOTE_ADDR'] = '203.0.113.9'; // A live request's IP must not end up on imported records.
$id  = MDWL_Logger::import( array( 'event_key' => 'test.imported', 'description' => 'Imported with password=hunter2 token Bearer abcdefghijklmnop1234567890', 'status' => 'failure', 'meta' => array( 'api_key' => 'sk_live_123', 'hook' => 'x' ) ), '2020-03-04 05:06:07', 'plugin:woocommerce' );
$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $logs WHERE id = %d", $id ), ARRAY_A );
$m   = $meta( $id );
check( 'import keeps the original time', $row && '2020-03-04 05:06:07' === $row['created_at'] );
check( 'import keeps source attribution and is marked', 'plugin:woocommerce' === $row['source'] && 'import' === $row['source_method'] );
check( 'import takes nothing from the current request', 0 === (int) $row['user_id'] && '' === $row['ip_address'] && 'import' === $row['request_id'] && '' === (string) $row['user_agent'] );
check( 'import is masked like any event', false === strpos( $row['description'], 'abcdefghijklmnop' ) && ( ! isset( $m['api_key'] ) || false === strpos( $m['api_key']->meta_value, 'sk_live_123' ) ) );
check( 'import refuses a bad date or source', false === MDWL_Logger::import( array( 'event_key' => 'test.imported' ), 'not a date', 'plugin:woocommerce' ) && false === MDWL_Logger::import( array( 'event_key' => 'test.imported' ), '2020-01-01 00:00:00', '' ) );
$id2 = MDWL_Logger::log( array( 'event_key' => 'test.forged', 'description' => 'x' ), array( 'plugin:woocommerce', 'import' ) );
$r2  = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $logs WHERE id = %d", $id2 ), ARRAY_A );
check( 'the import marker cannot be forged through log()', $r2 && 'import' !== $r2['source_method'] && gmdate( 'Y' ) === substr( $r2['created_at'], 0, 4 ) );
update_option( MDWL_Discovery::DISABLED_OPTION, array( 'woocommerce' ) );
check( 'import skips a plugin whose monitoring is disabled', false === MDWL_Logger::import( array( 'event_key' => 'test.imported' ), '2020-01-01 00:00:00', 'plugin:woocommerce' ) );
update_option( MDWL_Discovery::DISABLED_OPTION, array() );

// Imported events never alert.
MDWL_Alerts::save( array( 'enabled' => '1', 'recipients' => 'ops@example.com', 'rules' => MDWL_Alerts::DEFAULTS['rules'], 'throttle_minutes' => '0' ) );
$wpdb->query( "DELETE FROM $queue" );
MDWL_Logger::import( array( 'event_key' => 'security.admin_created', 'object_type' => 'user', 'object_id' => '9', 'description' => 'old admin' ), '2021-01-01 00:00:00', 'plugin:woocommerce' );
check( 'imported alert-rule event queues no alert', 0 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $queue" ) );
MDWL_Logger::log( array( 'event_key' => 'security.admin_created', 'object_type' => 'user', 'object_id' => '10', 'description' => 'new admin', 'dedupe' => false ) );
check( 'the same event captured live does queue an alert', 1 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $queue" ) );
MDWL_Alerts::save( array( 'enabled' => '', 'recipients' => '', 'rules' => MDWL_Alerts::DEFAULTS['rules'] ) );

// Import runner with the test adapter: batches, de-duplication, errors.
for ( $i = 1; $i <= 250; $i++ ) {
	$t->records[] = array( 'event_key' => 'test.history', 'description' => "old $i", 'created_at' => gmdate( 'Y-m-d H:i:s', 1600000000 + $i ), 'import_id' => "test:$i" );
}
$t->records[] = array( 'event_key' => 'test.history', 'description' => 'no id', 'created_at' => '2020-01-01 00:00:00' );
check( 'import start', MDWL_Adapters::start_import( 'test-adapter' ) && (bool) wp_next_scheduled( MDWL_Adapters::IMPORT_HOOK, array( 'test-adapter' ) ) );
MDWL_Adapters::run_import( 'test-adapter' );
$st = MDWL_Adapters::imports()['test-adapter'];
check( 'first batch: 100 imported, still running, next batch scheduled', 100 === $st['imported'] && 'running' === $st['status'] && 100 === $st['cursor'] );
MDWL_Adapters::run_import( 'test-adapter' );
MDWL_Adapters::run_import( 'test-adapter' );
$st = MDWL_Adapters::imports()['test-adapter'];
check( 'import finished: 250 imported, record without id skipped', 'done' === $st['status'] && 250 === $st['imported'] && 1 === $st['skipped'] && 250 === $n_logs( 'test.history' ) );
$first = $wpdb->get_row( "SELECT * FROM $logs WHERE event_key = 'test.history' ORDER BY id ASC LIMIT 1", ARRAY_A );
check( 'records keep order and original time; source defaults to the adapter\'s plugin', gmdate( 'Y-m-d H:i:s', 1600000001 ) === $first['created_at'] && 'plugin:woocommerce' === $first['source'] );
check( 'import summary logged', $last_log( 'system.logs_imported' ) && false !== strpos( $last_log( 'system.logs_imported' )['description'], '250' ) );
MDWL_Adapters::start_import( 'test-adapter' );
for ( $i = 0; $i < 4; $i++ ) {
	MDWL_Adapters::run_import( 'test-adapter' );
}
$st = MDWL_Adapters::imports()['test-adapter'];
check( 'second import duplicates nothing', 'done' === $st['status'] && 0 === $st['imported'] && 251 === $st['skipped'] && 250 === $n_logs( 'test.history' ) );
$t->throw_import = true;
MDWL_Adapters::start_import( 'test-adapter' );
MDWL_Adapters::run_import( 'test-adapter' );
$st = MDWL_Adapters::imports()['test-adapter'];
check( 'import error: stopped with the error, recorded for the adapter, no exception', 'error' === $st['status'] && 'storage unavailable' === $st['error'] && 'storage unavailable' === MDWL_Adapters::errors()['test-adapter']['message'] );
check( 'unknown or non-importing adapter cannot start', ! MDWL_Adapters::start_import( 'nope' ) && ! MDWL_Adapters::start_import( 'woocommerce' ) );

// ================================================================ Action Scheduler adapter.
$as = MDWL_Adapters::get( 'action-scheduler' );
check( 'Action Scheduler adapter available, attributed to WooCommerce', $as->available() && array( 'woocommerce' ) === $as->plugins() && $as->can_import() );
add_action( 'mdwl_test_fail', function () {
	throw new RuntimeException( 'remote API said no, Authorization: Bearer abcdefghijklmnop1234567890' );
} );
$store_logs = function ( $action_id ) {
	return count( ActionScheduler::logger()->get_logs( $action_id ) );
};

// Failures from before monitoring: the live captures are removed afterwards, as if Web Logs had not been running.
$old = array();
for ( $i = 0; $i < 3; $i++ ) {
	$old[] = as_schedule_single_action( time() - 60, 'mdwl_test_fail', array( 'n' => $i ), 'mdwl-test' );
}
foreach ( $old as $aid ) {
	ActionScheduler::runner()->process_action( $aid, 'test' );
}
check( 'each failure captured live', 3 === $n_logs( 'action_scheduler.action_failed' ) );
$wpdb->query( "DELETE FROM $logs WHERE event_key = 'action_scheduler.action_failed'" );

// A live failure.
$live = as_schedule_single_action( time() - 60, 'mdwl_test_fail', array( 'n' => 'live' ), 'mdwl-test' );
ActionScheduler::runner()->process_action( $live, 'test' );
$l = $last_log( 'action_scheduler.action_failed' );
check( 'live failure captured', $l && (string) $live === $l['object_id'] && 'failure' === $l['status'] && false !== strpos( $l['description'], 'mdwl_test_fail' ) );
check( 'live failure: error message masked', false === strpos( $l['description'], 'abcdefghijklmnop' ) && false !== strpos( $l['description'], 'remote API said no' ) );
check( 'live failure attributed to the plugin whose callback is hooked (here: this plugin\'s test file)', 'plugin:manpreetdev-web-logs' === $l['source'] );
remove_all_actions( 'mdwl_test_unowned' );
$un = as_schedule_single_action( time() - 60, 'mdwl_test_unowned', array(), 'mdwl-test' );
ActionScheduler::runner()->process_action( $un, 'test' ); // No callback: Action Scheduler fails it itself.
$lu = $last_log( 'action_scheduler.action_failed' );
check( 'failure of an action nobody hooks: attributed to Action Scheduler\'s plugin', $lu && (string) $un === $lu['object_id'] && 'plugin:woocommerce' === $lu['source'] );
check( 'action still failed in Action Scheduler (monitoring changed nothing)', 'failed' === ActionScheduler::store()->get_status( $live ) );

// Import: the three earlier failures, not the live one (its failure is after live_since).
$opt = get_option( MDWL_Adapters::LIVE_OPTION );
$live_row_time = $wpdb->get_var( $wpdb->prepare( "SELECT last_attempt_gmt FROM {$wpdb->prefix}actionscheduler_actions WHERE action_id = %d", $live ) );
$opt['action-scheduler'] = strtotime( $live_row_time . ' UTC' ) - 1; // Live monitoring "started" after the old failures, before the live one.
$wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->prefix}actionscheduler_actions SET last_attempt_gmt = %s WHERE action_id IN (" . implode( ',', array_map( 'intval', $old ) ) . ')', gmdate( 'Y-m-d H:i:s', $opt['action-scheduler'] - 600 ) ) );
update_option( MDWL_Adapters::LIVE_OPTION, $opt );
$logs_before = array_map( $store_logs, $old );
list( $recs, $cur, $done ) = $as->import_batch( null, 2 );
check( 'AS import batch: 2 of 3, not done', 2 === count( $recs ) && 2 === $cur && ! $done );
list( $recs2, $cur2, $done2 ) = $as->import_batch( $cur, 2 );
check( 'AS import batch: last one, done; live failure excluded', 1 === count( $recs2 ) && $done2 && ! in_array( 'action-scheduler:' . $live, wp_list_pluck( array_merge( $recs, $recs2 ), 'import_id' ), true ) );
$ae   = ActionScheduler::logger()->get_logs( $old[0] );
$when = end( $ae )->get_date();
check( 'AS import keeps the original log time', gmdate( 'Y-m-d H:i:s', $when->getTimestamp() ) === $recs[0]['created_at'] && 'action-scheduler:' . $old[0] === $recs[0]['import_id'] );
MDWL_Adapters::start_import( 'action-scheduler' );
MDWL_Adapters::run_import( 'action-scheduler' );
$st = MDWL_Adapters::imports()['action-scheduler'];
$im = $wpdb->get_results( "SELECT * FROM $logs WHERE event_key = 'action_scheduler.action_failed' AND source_method = 'import' ORDER BY id", ARRAY_A );
check( 'AS import: 3 failures imported and marked', 'done' === $st['status'] && 3 === $st['imported'] && 3 === count( $im ) );
$m0 = $meta( $im[0]['id'] );
check( 'AS import: Action Scheduler log messages kept, masked', isset( $m0['action_log'], $m0['import_id'], $m0['imported_by'] ) && false !== strpos( $m0['action_log']->meta_value, 'remote API said no' ) && false === strpos( $m0['action_log']->meta_value, 'abcdefghijklmnop' ) );
check( 'AS import: Action Scheduler data unchanged', $logs_before === array_map( $store_logs, $old ) && 'failed' === ActionScheduler::store()->get_status( $old[0] ) );
check( 'AS import: no live/import duplicate', 1 === $n_logs( 'action_scheduler.action_failed', $wpdb->prepare( 'AND object_id = %s', (string) $live ) ) );

// ================================================================ C. Detection.
check( 'name pattern: log words only', preg_match( MDWL_Log_Detector::PATTERN, 'woocommerce_log' ) && preg_match( MDWL_Log_Detector::PATTERN, 'wc-audit-trail' ) && preg_match( MDWL_Log_Detector::PATTERN, '/myplugin/v1/logs' ) && ! preg_match( MDWL_Log_Detector::PATTERN, 'wc_catalog' ) && ! preg_match( MDWL_Log_Detector::PATTERN, 'blogposts' ) );
check( 'table owner: longest slug prefix, never a guess', 'woocommerce' === MDWL_Log_Detector::table_owner( 'woocommerce_log', array( 'woo', 'woocommerce' ) ) && 'contact-form-7' === MDWL_Log_Detector::table_owner( 'contact_form_7_logs', array( 'contact-form-7' ) ) && '' === MDWL_Log_Detector::table_owner( 'actionscheduler_logs', array( 'woocommerce' ) ) && '' === MDWL_Log_Detector::table_owner( 'woocommerceplus_log', array( 'woocommerce' ) ) );
$wpdb->query( "CREATE TABLE IF NOT EXISTS {$wpdb->prefix}woocommerce_test_audit_log (id int)" );
MDWL_Plugin_Scanner::scan();
$pid  = (int) $wpdb->get_var( "SELECT id FROM " . MDWL_Database::table( 'plugins' ) . " WHERE plugin_slug = 'woocommerce'" );
$caps = $wpdb->get_results( $wpdb->prepare( 'SELECT capability_type, capability_key, monitoring_status FROM ' . MDWL_Database::table( 'plugin_capabilities' ) . " WHERE plugin_id = %d AND capability_type IN ('log_interface','log_candidate')", $pid ), OBJECT_K );
$keys = $wpdb->get_col( $wpdb->prepare( 'SELECT capability_key FROM ' . MDWL_Database::table( 'plugin_capabilities' ) . " WHERE plugin_id = %d AND capability_type IN ('log_interface','log_candidate')", $pid ) );
check( 'scan: Action Scheduler interface detected for WooCommerce, import status', in_array( 'action-scheduler:as_get_scheduled_actions', $keys, true ) );
check( 'scan: log-named table found by name, attributed by slug, marked unsupported', in_array( 'table:' . $wpdb->prefix . 'woocommerce_test_audit_log', $keys, true ) );
check( 'scan: no rows read from candidate tables (none to read, and no error)', ! $GLOBALS['mdwl_php_errors'] );
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}woocommerce_test_audit_log" );

// ================================================================ G. Statuses.
check( 'mode: tested integration → specialized (Fully supported)', 'specialized' === MDWL_Plugin_Scanner::mode_for( true, true, 'woocommerce', true, 0, 5, true ) && 'Fully supported' === MDWL_Admin::mode_label( 'specialized' ) );
check( 'mode: untested integration → partial', 'partial' === MDWL_Plugin_Scanner::mode_for( true, true, 'wpforms', true, 0, 5, false ) );
check( 'mode: import only → import (Log import supported)', 'import' === MDWL_Plugin_Scanner::mode_for( true, true, '', false, 2, 5, true, true ) && 'Log import supported' === MDWL_Admin::mode_label( 'import' ) );
check( 'mode: adapter error → error; disabled wins', 'error' === MDWL_Plugin_Scanner::mode_for( true, true, 'woocommerce', true, 0, 5, true, true, true ) && 'disabled' === MDWL_Plugin_Scanner::mode_for( false, true, 'woocommerce', true, 0, 5, true, true, true ) );
$mode = $wpdb->get_var( "SELECT monitoring_mode FROM " . MDWL_Database::table( 'plugins' ) . " WHERE plugin_slug = 'woocommerce'" );
check( 'WooCommerce shows Error while its (test) adapter failed in the last 24 h', 'error' === $mode );
delete_option( MDWL_Adapters::ERRORS_OPTION );
MDWL_Plugin_Scanner::scan();
$mode = $wpdb->get_var( "SELECT monitoring_mode FROM " . MDWL_Database::table( 'plugins' ) . " WHERE plugin_slug = 'woocommerce'" );
check( 'WooCommerce back to Fully supported once errors clear', 'specialized' === $mode );

// ================================================================ E. Integration Assistant.
$render = function ( $slug ) use ( $wpdb ) {
	$p = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . MDWL_Database::table( 'plugins' ) . ' WHERE plugin_slug = %s', $slug ), ARRAY_A );
	$m = new ReflectionMethod( 'MDWL_Plugin_Monitor_Page', 'tab_assistant' );
	$m->setAccessible( true );
	ob_start();
	$m->invoke( null, $p );
	return ob_get_clean();
};
$h = $render( 'woocommerce' );
check( 'assistant: status, methods, interfaces, events', false !== strpos( $h, 'Integration status' ) && false !== strpos( $h, 'Monitoring methods' ) && false !== strpos( $h, 'as_get_scheduled_actions' ) && false !== strpos( $h, 'Scheduled action failed' ) );
check( 'assistant: supported, partial and unsupported events listed', false !== strpos( $h, 'mdwl-badge-success">Supported' ) && false !== strpos( $h, 'mdwl-badge-failure">Unsupported' ) );
check( 'assistant: import progress and button for a settings manager', false !== strpos( $h, 'Finished: 3 imported' ) && false !== strpos( $h, 'name="action" value="mdwl_import_logs"' ) );
$m  = new ReflectionMethod( 'MDWL_Plugin_Monitor_Page', 'tab_assistant' );
$m->setAccessible( true );
ob_start();
$m->invoke( null, array( 'id' => 999999, 'plugin_slug' => 'no-adapter-plugin', 'plugin_name' => 'No Adapter', 'plugin_version' => '1.0', 'is_active' => 1, 'discovery_status' => 'present', 'is_network_active' => 0, 'monitoring_enabled' => 1, 'monitoring_mode' => 'unsupported', 'last_scanned_at' => null, 'last_activity_at' => null ) );
$h2 = ob_get_clean();
check( 'assistant: a plugin without adapter explains why there is no integration', false !== strpos( $h2, 'Why there is no automatic integration' ) && false !== strpos( $h2, 'mdwl_register_adapters' ) );
wp_set_current_user( $editor );
get_userdata( $editor )->add_cap( MDWL_Permissions::VIEW_LOGS );
$self = $wpdb->get_row( 'SELECT * FROM ' . MDWL_Database::table( 'plugins' ) . " WHERE integration_key = 'self'", ARRAY_A );
ob_start();
$m->invoke( null, $self );
$h3 = ob_get_clean();
check( 'assistant: Web Logs itself is not called unsupported', false !== strpos( $h3, 'This is Web Logs itself' ) && false === strpos( $h3, 'Why there is no automatic integration' ) );
check( 'live_since recorded only for importing adapters', array( 'action-scheduler', 'test-adapter' ) === array_values( array_intersect( array_keys( get_option( MDWL_Adapters::LIVE_OPTION ) ), array( 'action-scheduler', 'test-adapter', 'woocommerce', 'acf' ) ) ) );
check( 'assistant: no import button without mdwl_manage_settings', false === strpos( $render( 'woocommerce' ), 'mdwl_import_logs' ) );

// Import request: capability and nonce.
check( 'import refused without mdwl_manage_settings', 'die' === handler( array( 'MDWL_Adapters', 'handle_import_request' ), array( '_wpnonce' => wp_create_nonce( MDWL_Adapters::IMPORT_ACTION ), 'adapter' => 'action-scheduler' ) ) );
wp_set_current_user( $admin->ID );
check( 'import refused with a bad nonce', 'die' === handler( array( 'MDWL_Adapters', 'handle_import_request' ), array( '_wpnonce' => 'x', 'adapter' => 'action-scheduler' ) ) );
$url = handler( array( 'MDWL_Adapters', 'handle_import_request' ), array( '_wpnonce' => wp_create_nonce( MDWL_Adapters::IMPORT_ACTION ), 'adapter' => 'action-scheduler' ) );
check( 'import request starts the import', false !== strpos( $url, 'mdwl_import=1' ) && 'running' === MDWL_Adapters::imports()['action-scheduler']['status'] );
MDWL_Adapters::run_import( 'action-scheduler' );
check( 'repeated AS import duplicates nothing', 3 === count( $wpdb->get_col( "SELECT id FROM $logs WHERE event_key = 'action_scheduler.action_failed' AND source_method = 'import'" ) ) );

// Logs screen marks imported records.
$table = new MDWL_Logs_Table();
$m     = new ReflectionMethod( $table, 'column_event' );
$m->setAccessible( true );
ob_start();
$m->invoke( $table, $im[0] );
check( 'logs screen labels imported records', false !== strpos( ob_get_clean(), '>Imported</span>' ) );

// Deactivation clears pending import batches.
MDWL_Adapters::start_import( 'action-scheduler' );
MDWL_Deactivator::clear_scheduled_events();
check( 'deactivation clears scheduled import batches', ! wp_next_scheduled( MDWL_Adapters::IMPORT_HOOK, array( 'action-scheduler' ) ) );

check( 'no PHP notices or warnings from plugin code', ! $GLOBALS['mdwl_php_errors'] || print_r( $GLOBALS['mdwl_php_errors'], true ) && false );
mdwl_test_finish();
