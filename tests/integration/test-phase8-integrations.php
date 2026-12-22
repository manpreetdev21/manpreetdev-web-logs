<?php
/**
 * Phase 8 integration checks.
 *
 * Part 1, Advanced Custom Fields: against the real ACF PRO plugin.
 * Part 2, WPForms, Gravity Forms, Elementor (and Pro forms), WooCommerce Bookings:
 * SIMULATED. Those plugins are not installed here, so small stand-in plugins fire the
 * hooks exactly as their documentation describes. This proves the integration code runs
 * and keeps values private; it does NOT prove the real plugins behave as documented.
 *
 *   MDWL_SB_WP=... MDWL_SB_PLUGINS=... MDWL_SB_TMP=... \
 *   MDWL_SB_ACTIVE=advanced-custom-fields-pro/acf.php \
 *   php tests/integration/test-phase8-integrations.php
 *
 * @package ManpreetDevWebLogs
 */

// phpcs:disable

require dirname( __DIR__ ) . '/sandbox.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once MDWL_PATH . 'admin/class-logs-table.php';
require_once MDWL_PATH . 'admin/class-email-table.php';
require_once MDWL_PATH . 'admin/class-plugin-monitor-page.php';
require_once ABSPATH . WPINC . '/PHPMailer/PHPMailer.php';
require_once ABSPATH . WPINC . '/PHPMailer/SMTP.php';
require_once ABSPATH . WPINC . '/PHPMailer/Exception.php';
require_once ABSPATH . WPINC . '/class-wp-phpmailer.php';

global $wpdb, $phpmailer;

/** Stub transport: nothing is sent. */
class MDWL_Test_Mailer extends WP_PHPMailer {
	public static $mode = 'ok';
	public function postSend() {
		if ( 'fail' === self::$mode ) {
			throw new PHPMailer\PHPMailer\Exception( 'SMTP Error: Could not connect to SMTP host.' );
		}
		return true;
	}
}
$phpmailer = new MDWL_Test_Mailer( true );

$GLOBALS['mdwl_php_errors'] = array();
set_error_handler( function ( $no, $str, $file, $line ) {
	$f = str_replace( '\\', '/', $file );
	if ( false !== strpos( $f, '/manpreetdev-web-logs/' ) && false === strpos( $f, '/tests/' ) ) {
		$GLOBALS['mdwl_php_errors'][] = "$str @ " . basename( $file ) . ":$line";
	}
	return false;
} );

MDWL_Activator::activate( false );
MDWL_Plugin_Scanner::scan();
$admin = get_user_by( 'login', 'sbadmin' );
wp_set_current_user( $admin->ID );
$logs   = MDWL_Database::table( 'logs' );
$meta   = MDWL_Database::table( 'log_meta' );
$emails = MDWL_Database::table( 'email_logs' );

$mark   = function () use ( $wpdb, $logs ) { return (int) $wpdb->get_var( "SELECT COALESCE(MAX(id),0) FROM $logs" ); };
$emark  = function () use ( $wpdb, $emails ) { return (int) $wpdb->get_var( "SELECT COALESCE(MAX(id),0) FROM $emails" ); };
$since  = function ( $m, $key = null ) use ( $wpdb, $logs, $meta ) {
	$sql  = $key ? $wpdb->prepare( "SELECT * FROM $logs WHERE id > %d AND event_key = %s ORDER BY id", $m, $key ) : $wpdb->prepare( "SELECT * FROM $logs WHERE id > %d ORDER BY id", $m );
	$rows = $wpdb->get_results( $sql, ARRAY_A );
	foreach ( $rows as &$r ) {
		$r['old']  = json_decode( (string) $r['old_values'], true );
		$r['new']  = json_decode( (string) $r['new_values'], true );
		$r['meta'] = wp_list_pluck( $wpdb->get_results( $wpdb->prepare( "SELECT meta_key, meta_value FROM $meta WHERE log_id = %d", $r['id'] ) ), 'meta_value', 'meta_key' );
	}
	return $rows;
};
$esince = function ( $m ) use ( $wpdb, $emails ) {
	return $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $emails WHERE id > %d ORDER BY id", $m ), ARRAY_A );
};
$keys   = function ( $rows ) { return array_column( $rows, 'event_key' ); };
$stored = function ( $needle ) use ( $wpdb, $logs, $meta, $emails ) {
	$like = '%' . $wpdb->esc_like( $needle ) . '%';
	return (bool) $wpdb->get_var( $wpdb->prepare( "SELECT 1 FROM $logs WHERE CONCAT_WS(' ', description, old_values, new_values, object_id) LIKE %s LIMIT 1", $like ) )
		|| (bool) $wpdb->get_var( $wpdb->prepare( "SELECT 1 FROM $meta WHERE meta_value LIKE %s LIMIT 1", $like ) )
		|| (bool) $wpdb->get_var( $wpdb->prepare( "SELECT 1 FROM $emails WHERE CONCAT_WS(' ', recipients, sender, subject, headers, attachments, error_message, body_preview, details) LIKE %s LIMIT 1", $like ) );
};
$render = function ( $page, $get = array() ) {
	$_GET = array_merge( array( 'page' => $page ), $get );
	set_current_screen( 'toplevel_page_mdwl-overview' );
	ob_start();
	MDWL_Admin::render();
	return ob_get_clean();
};
/** End of request: the shutdown writers. */
$flush = function () {
	MDWL_Generic_Monitor::flush_meta();
	MDWL_ACF::flush();
};
/** A new request: forget per-request state of an integration. */
$reset = function ( $class, $prop, $value = array() ) {
	$r = new ReflectionProperty( $class, $prop );
	$r->setAccessible( true );
	$r->setValue( null, $value );
};
/** Write a stand-in plugin file and load it. */
$plugins = array();
$fixture = function ( $slug, $code ) use ( &$plugins ) {
	$dir = WP_PLUGIN_DIR . '/' . $slug;
	@mkdir( $dir );
	file_put_contents( "$dir/$slug.php", $code );
	require "$dir/$slug.php";
	$plugins[] = $dir;
};

// ==================================================================================
// Part 1: Advanced Custom Fields (real ACF PRO).
// ==================================================================================
$acf_src = MDWL_Logger::source_of( 'ACF' );
check( 'ACF PRO loaded; source from its folder', defined( 'ACF_VERSION' ) && 'plugin:advanced-custom-fields-pro' === $acf_src );
check( 'ACF structures are not watched by the generic monitor', ! MDWL_Generic_Monitor::watches_post_type( 'acf-field-group' ) && ! MDWL_Generic_Monitor::watches_post_type( 'acf-field' ) );

$fixture( 'mdwl-fx-acf', "<?php\n/* Plugin Name: MDWL FX ACF */\nfunction mdwl_fx_acf_set( \$k, \$v, \$id ) { return update_field( \$k, \$v, \$id ); }\nfunction mdwl_fx_acf_group( \$g ) { return acf_update_field_group( \$g ); }\n" );

// Field group created with its fields, in one request.
$m = $mark();
$g = acf_update_field_group( array( 'key' => 'group_mdwl_event', 'title' => 'Event details', 'location' => array( array( array( 'param' => 'post_type', 'operator' => '==', 'value' => 'post' ) ) ) ) );
$gid = (int) $g['ID'];
acf_update_field( array( 'key' => 'field_mdwl_venue', 'label' => 'Venue', 'name' => 'venue', 'type' => 'text', 'parent' => $gid ) );
acf_update_field( array( 'key' => 'field_mdwl_code', 'label' => 'Door code', 'name' => 'door_code', 'type' => 'password', 'parent' => $gid ) );
acf_update_field( array( 'key' => 'field_mdwl_tmp', 'label' => 'Notes', 'name' => 'notes', 'type' => 'textarea', 'parent' => $gid ) );
acf_update_field( array( 'key' => 'field_mdwl_rows', 'label' => 'Sessions', 'name' => 'sessions', 'type' => 'repeater', 'parent' => $gid ) );
acf_update_field( array( 'key' => 'field_mdwl_rows_title', 'label' => 'Session title', 'name' => 'title', 'type' => 'text', 'parent' => acf_get_field( 'field_mdwl_rows' )['ID'] ) );
$flush();
$r = $since( $m );
check( 'field group created: one event with every field (nested by path), nothing from the generic monitor',
	array( 'acf.field_group_created' ) === $keys( $r )
	&& 'Event details' === $r[0]['new']['title'] && 'acf-field-group' === $r[0]['object_type'] && (string) $gid === $r[0]['object_id']
	&& 0 === strpos( $r[0]['new']['field.venue'], 'Venue · text · settings ' ) && 0 === strpos( $r[0]['new']['field.sessions.title'], 'Session title · text' )
	&& false !== strpos( wp_json_encode( $r[0]['new']['setting.location'] ), 'post_type' ) );
check( 'field group created: source ACF PRO (call stack), owner recorded', $acf_src === $r[0]['source'] && 'call_stack' === $r[0]['source_method'] && $acf_src === $r[0]['meta']['object_owner'] );

// Updated: title, a field changed, one added, one removed.
$m = $mark();
$g['title'] = 'Event info';
acf_update_field_group( $g );
acf_update_field( array_merge( acf_get_field( 'field_mdwl_venue' ), array( 'label' => 'Venue name', 'required' => 1 ) ) );
acf_update_field( array( 'key' => 'field_mdwl_cap', 'label' => 'Capacity', 'name' => 'capacity', 'type' => 'number', 'parent' => $gid ) );
acf_delete_field( 'field_mdwl_tmp' );
$flush();
$r = $since( $m );
check( 'field group updated: one event; title, changed, added and removed fields',
	array( 'acf.field_group_updated' ) === $keys( $r )
	&& 'Event details' === $r[0]['old']['title'] && 'Event info' === $r[0]['new']['title']
	&& 0 === strpos( $r[0]['new']['field.venue'], 'Venue name · text · required' )
	&& 0 === strpos( $r[0]['new']['field.capacity'], 'Capacity · number' ) && ! isset( $r[0]['old']['field.capacity'] )
	&& isset( $r[0]['old']['field.notes'] ) && ! isset( $r[0]['new']['field.notes'] ) );

$m = $mark();
acf_update_field_group( $g );
$flush();
check( 'field group saved without changes: no event', ! $since( $m ) );

$m = $mark();
acf_update_internal_post_type_active_status( $gid, false );
$flush();
$r = $since( $m );
check( 'field group deactivated: active yes → no', array( 'acf.field_group_updated' ) === $keys( $r ) && 'yes' === $r[0]['old']['active'] && 'no' === $r[0]['new']['active'] );
acf_update_internal_post_type_active_status( $gid, true );
$flush();

$m = $mark();
mdwl_fx_acf_group( array_merge( $g, array( 'title' => 'Event info (fx)' ) ) );
$flush();
$r = $since( $m );
check( 'field group changed by another plugin through ACF: attributed to that plugin', array( 'acf.field_group_updated' ) === $keys( $r ) && 'plugin:mdwl-fx-acf' === $r[0]['source'] );

// Values.
$pid = wp_insert_post( array( 'post_title' => 'Launch party', 'post_status' => 'publish', 'post_type' => 'post' ) );
$flush();
$m = $mark();
update_field( 'field_mdwl_venue', 'Hall A', $pid );
update_field( 'field_mdwl_cap', 120, $pid );
update_field( 'field_mdwl_code', '4321-secret', $pid );
$flush();
$r = $since( $m );
check( 'values saved: one event on the post, field labels listed, no generic meta event',
	array( 'acf.values_updated' ) === $keys( $r ) && 'post' === $r[0]['object_type'] && (string) $pid === $r[0]['object_id']
	&& 'Hall A' === $r[0]['new']['venue'] && '120' === (string) $r[0]['new']['capacity'] && ! isset( $r[0]['new']['_venue'] )
	&& false !== strpos( $r[0]['meta']['fields'], 'Venue name' ) && $acf_src === $r[0]['source'] );
check( 'password field: masked, the value stored nowhere', '[masked]' === $r[0]['new']['door_code'] && ! $stored( '4321-secret' ) );

$m = $mark();
update_field( 'field_mdwl_venue', 'Hall A', $pid );
update_field( 'field_mdwl_cap', '120', $pid );
$flush();
check( 'values saved unchanged: no event', ! $since( $m ) );

$m = $mark();
mdwl_fx_acf_set( 'field_mdwl_venue', 'Hall B', $pid );
$flush();
$r = $since( $m );
check( 'value set by another plugin through ACF: attributed to that plugin, old and new kept', 1 === count( $r ) && 'plugin:mdwl-fx-acf' === $r[0]['source'] && 'Hall A' === $r[0]['old']['venue'] && 'Hall B' === $r[0]['new']['venue'] );

$m = $mark();
delete_field( 'field_mdwl_venue', $pid );
$flush();
$r = $since( $m );
check( 'value deleted: logged by ACF, not as generic meta', array( 'acf.values_updated' ) === $keys( $r ) && 'Hall B' === $r[0]['old']['venue'] && null === $r[0]['new']['venue'] );

$m = $mark();
update_field( 'field_mdwl_venue', 'Main hall', 'option' );
update_field( 'field_mdwl_venue', 'Room 2', 'user_' . $admin->ID );
$flush();
$r = $since( $m );
check( 'options and user values: one event each, on the options and the user', array( 'acf.values_updated', 'acf.values_updated' ) === $keys( $r ) && 'acf_options' === $r[0]['object_type'] && 'options' === $r[0]['object_id'] && 'user' === $r[1]['object_type'] && (string) $admin->ID === $r[1]['object_id'] );

// Monitoring switched off for ACF.
MDWL_Plugin_Scanner::set_monitoring_enabled( 'advanced-custom-fields-pro/acf.php', false );
$m = $mark();
mdwl_fx_acf_set( 'field_mdwl_venue', 'Off hall', $pid ); // Another plugin going through ACF (first, so it would be the source).
mdwl_fx_acf_group( array_merge( $g, array( 'title' => 'Renamed while off', 'menu_order' => 3 ) ) );
update_field( 'field_mdwl_venue', 'Off hall 2', $pid );
acf_update_field_group( array_merge( $g, array( 'title' => 'Renamed while off' ) ) );
$flush();
check( 'ACF monitoring disabled: no structure or value events, whoever makes the change', ! array_filter( $keys( $since( $m ) ), function ( $k ) { return 0 === strpos( $k, 'acf.' ) || 0 === strpos( $k, 'post.' ); } ) );
MDWL_Plugin_Scanner::set_monitoring_enabled( 'advanced-custom-fields-pro/acf.php', true );

// ACF post type.
$m = $mark();
acf_update_post_type( array( 'key' => 'post_type_mdwl', 'title' => 'Venues', 'post_type' => 'mdwl_venue' ) );
$flush();
$r = $since( $m );
check( 'ACF post type created', array( 'acf.post_type_created' ) === $keys( $r ) && 'Venues' === $r[0]['new']['title'] && 'mdwl_venue' === $r[0]['new']['setting.post_type'] );

// Trash, restore, delete.
$m = $mark();
acf_trash_field_group( $gid );
$flush();
check( 'field group trashed: one event (its fields are part of it)', array( 'acf.field_group_trashed' ) === $keys( $since( $m ) ) );
$m = $mark();
acf_untrash_field_group( $gid );
$flush();
check( 'field group restored: one event', array( 'acf.field_group_restored' ) === $keys( $since( $m ) ) );
$m = $mark();
acf_delete_field_group( $gid );
$flush();
$r = $since( $m );
check( 'field group deleted: one warning event with its title', array( 'acf.field_group_deleted' ) === $keys( $r ) && 'warning' === $r[0]['status'] && 'Renamed while off' === $r[0]['old']['title'] );

// ==================================================================================
// Part 2: SIMULATED plugins (stand-ins firing the documented hooks).
// ==================================================================================

// ---------------------------------------------------------------- WPForms.
$fixture( 'wpforms-lite', <<<'FX'
<?php
/* Plugin Name: WPForms Lite (MDWL stand-in) */
class MDWL_Fx_WPForms_Process { public $errors = array(); public $spam_reason = ''; public $form_data = array(); }
class MDWL_Fx_WPForms { public $process; public function __construct() { $this->process = new MDWL_Fx_WPForms_Process(); } public function obj( $n ) { return 'process' === $n ? $this->process : null; } }
function wpforms() { static $w = null; return $w ? $w : ( $w = new MDWL_Fx_WPForms() ); }
register_post_type( 'wpforms', array( 'public' => false, 'show_ui' => false ) );
function mdwl_fx_wpf( $fn, ...$args ) { return $fn( ...$args ); } // WPForms code calling WordPress or firing its hooks.
function mdwl_fx_wpforms_notify( $subject ) { return wp_mail( 'owner@example.test', $subject, 'Jane Visitor wrote: hello' ); }
FX );
MDWL_WPForms::maybe_hook();
$wpf = 'plugin:wpforms-lite';
$fd  = array(
	'fields'   => array(
		1 => array( 'id' => 1, 'type' => 'name', 'label' => 'Name', 'required' => '1' ),
		2 => array( 'id' => 2, 'type' => 'email', 'label' => 'Email' ),
		3 => array( 'id' => 3, 'type' => 'textarea', 'label' => 'Message' ),
	),
	'settings' => array( 'form_title' => 'Contact us', 'notifications' => array( 1 => array( 'email' => 'owner@example.test', 'subject' => 'New entry' ) ) ),
);
$m   = $mark();
$wid = mdwl_fx_wpf( 'wp_insert_post', array( 'post_type' => 'wpforms', 'post_status' => 'publish', 'post_title' => 'Contact us', 'post_content' => wp_slash( wp_json_encode( $fd ) ) ) );
mdwl_fx_wpf( 'do_action', 'wpforms_create_form', $wid, array(), array() );
$r = $since( $m );
check( '[simulated] WPForms form created: fields, settings with addresses redacted, source WPForms', array( 'forms.form_created' ) === $keys( $r ) && 'Name · name · required' === $r[0]['new']['field.1'] && 'wpforms' === $r[0]['object_type'] && $wpf === $r[0]['source'] && ! $stored( 'owner@example.test' ) );

$reset( 'MDWL_WPForms', 'new' ); // Next request.
$m = $mark();
$fd['fields'][3]['label'] = 'Your message';
mdwl_fx_wpf( 'wp_update_post', array( 'ID' => $wid, 'post_title' => 'Contact', 'post_content' => wp_slash( wp_json_encode( $fd ) ) ) );
mdwl_fx_wpf( 'do_action', 'wpforms_save_form', $wid, array() );
$r = $since( $m );
check( '[simulated] WPForms form updated: title and field label diff', array( 'forms.form_updated' ) === $keys( $r ) && 'Contact us' === $r[0]['old']['title'] && 'Your message · textarea' === $r[0]['new']['field.3'] && ! isset( $r[0]['new']['field.1'] ) );

$process = wpforms()->obj( 'process' );
$data    = array_merge( $fd, array( 'id' => $wid ) );
$wsubmit = function ( $errors, $spam, $complete ) use ( $process, $data ) {
	$process->errors      = $errors;
	$process->spam_reason = $spam;
	$process->form_data   = $data;
	apply_filters( 'wpforms_process_before_form_data', $data, array() );
	if ( $complete ) {
		do_action( 'wpforms_process_entry_saved', array(), array(), $data, 0, 0 );
		mdwl_fx_wpforms_notify( 'New entry: Contact' );
		do_action( 'wpforms_process_complete', array( 1 => array( 'name' => 'Name', 'value' => 'Jane Visitor' ), 2 => array( 'name' => 'Email', 'value' => 'jane@visitor.test' ) ), array(), $data, 0 );
	}
	do_action( 'wpforms_process_after', array(), 0, $data );
	MDWL_WPForms::finish(); // shutdown
};
$m  = $mark();
$em = $emark();
$wsubmit( array(), '', true );
$r = $since( $m );
$e = $esince( $em );
check( '[simulated] WPForms submission: one event with field labels and its email (related to the form)', array( 'forms.submission_sent' ) === $keys( $r ) && 'Name, Email' === $r[0]['meta']['fields_submitted'] && 1 === count( $e ) && $e[0]['id'] . ': accepted' === $r[0]['meta']['emails'] && 'wpforms' === $e[0]['related_object_type'] && (string) $wid === $e[0]['related_object_id'] );
check( '[simulated] WPForms submission: submitted values stored nowhere', ! $stored( 'Jane Visitor' ) && ! $stored( 'jane@visitor.test' ) );
$m = $mark();
$wsubmit( array( $wid => array( 1 => 'This field is required.' ) ), '', false );
$r = $since( $m );
check( '[simulated] WPForms validation failure: field label, once', array( 'forms.validation_failed' ) === $keys( $r ) && 'Name' === $r[0]['meta']['invalid_fields'] );
$m = $mark();
$wsubmit( array(), 'Honeypot V2', false );
$r = $since( $m );
check( '[simulated] WPForms silent spam: blocked, check name kept', array( 'forms.spam_blocked' ) === $keys( $r ) && 'Honeypot V2' === $r[0]['meta']['spam_checks'] );
$m = $mark();
$wsubmit( array( $wid => array( 'header' => 'Invalid form.' ) ), '', false );
$r = $since( $m );
check( '[simulated] WPForms form-level error: rejected with WPForms\' message', array( 'forms.submission_rejected' ) === $keys( $r ) && 'Invalid form.' === $r[0]['meta']['reason'] );
$m = $mark();
$wsubmit( array(), '', false );
check( '[simulated] WPForms: no error and no result claims nothing', ! $since( $m ) );
$m = $mark();
mdwl_fx_wpf( 'wp_delete_post', $wid, true );
mdwl_fx_wpf( 'do_action', 'wpforms_delete_form', array( $wid ) );
$r = $since( $m );
check( '[simulated] WPForms form deleted', array( 'forms.form_deleted' ) === $keys( $r ) && 'Contact' === $r[0]['old']['title'] );

// ---------------------------------------------------------------- Gravity Forms.
$fixture( 'gravityforms', <<<'FX'
<?php
/* Plugin Name: Gravity Forms (MDWL stand-in) */
class GFForms {}
class GFAPI { public static $forms = array(); public static function get_form( $id ) { return isset( self::$forms[ $id ] ) ? self::$forms[ $id ] : false; } }
function mdwl_fx_gf( $hook, ...$args ) { do_action( $hook, ...$args ); } // Gravity Forms firing its own hooks.
function mdwl_fx_gf_notify() { return wp_mail( 'sales@example.test', 'New quote request', 'Acme Ltd asked for a quote' ); }
FX );
MDWL_Gravity_Forms::maybe_hook();
$gff  = 'plugin:gravityforms';
$form = array(
	'id'            => 7,
	'title'         => 'Quote request',
	'fields'        => array( (object) array( 'id' => 1, 'label' => 'Company', 'type' => 'text', 'isRequired' => true ), (object) array( 'id' => 2, 'label' => 'Address', 'type' => 'address' ), (object) array( 'id' => 3, 'label' => 'Phone', 'type' => 'phone' ) ),
	'notifications' => array( array() ),
	'confirmations' => array( array(), array() ),
);
GFAPI::$forms[7] = $form;
$m = $mark();
mdwl_fx_gf( 'gform_after_save_form', $form, true );
mdwl_fx_gf( 'gform_after_save_form', $form, false );
$r = $since( $m );
check( '[simulated] Gravity Forms form created and saved', array( 'forms.form_created', 'forms.form_updated' ) === $keys( $r ) && 'Company · text · required' === $r[0]['new']['field.1'] && 2 === (int) $r[0]['new']['confirmations'] && 'gf_form' === $r[0]['object_type'] && $gff === $r[0]['source'] );
$m       = $mark();
$invalid = $form;
$invalid['fields'] = array( (object) array( 'id' => 1, 'label' => 'Company', 'failed_validation' => true ), (object) array( 'id' => 2, 'label' => 'Address' ) );
$res     = array( 'is_valid' => false, 'form' => $invalid );
check( '[simulated] Gravity Forms validation: result returned unchanged', $res === apply_filters( 'gform_validation', $res, 'form-submit' ) );
$r = $since( $m );
check( '[simulated] Gravity Forms validation failure: invalid field labels', array( 'forms.validation_failed' ) === $keys( $r ) && 'Company' === $r[0]['meta']['invalid_fields'] );
$gsubmit = function ( $status, $mail ) use ( $form ) {
	$entry = array( 'id' => 31, 'status' => $status, 'form_id' => 7, '1' => 'Acme Ltd', '2.1' => '1 High Street', '2.3' => '', '3' => '' );
	do_action( 'gform_entry_created', $entry, $form );
	if ( $mail ) {
		mdwl_fx_gf_notify();
	}
	do_action( 'gform_after_submission', $entry, $form );
};
$m  = $mark();
$em = $emark();
$gsubmit( 'active', true );
$r = $since( $m );
$e = $esince( $em );
check( '[simulated] Gravity Forms submission: filled fields only (labels), email linked and related', array( 'forms.submission_sent' ) === $keys( $r ) && 'Company, Address' === $r[0]['meta']['fields_submitted'] && 1 === count( $e ) && 'gf_form' === $e[0]['related_object_type'] && '7' === $e[0]['related_object_id'] );
MDWL_Test_Mailer::$mode = 'fail';
$m = $mark();
$gsubmit( 'active', true );
MDWL_Test_Mailer::$mode = 'ok';
check( '[simulated] Gravity Forms submission whose email failed: failure event', array( 'forms.submission_mail_failed' ) === array_values( array_diff( $keys( $since( $m ) ), array( 'email.failed' ) ) ) );
$m = $mark();
$gsubmit( 'spam', false );
check( '[simulated] Gravity Forms spam entry: stored as spam', array( 'forms.spam_stored' ) === $keys( $since( $m ) ) );
check( '[simulated] Gravity Forms: entry values stored nowhere', ! $stored( 'Acme Ltd' ) && ! $stored( 'High Street' ) );
$m = $mark();
mdwl_fx_gf( 'gform_post_form_trashed', 7 );
mdwl_fx_gf( 'gform_post_form_restored', 7 );
mdwl_fx_gf( 'gform_post_form_duplicated', 7, 8 );
mdwl_fx_gf( 'gform_before_delete_form', 7 );
$r = $since( $m );
check( '[simulated] Gravity Forms trash, restore, duplicate, delete (source Gravity Forms)', array( 'forms.form_trashed', 'forms.form_restored', 'forms.form_created', 'forms.form_deleted' ) === $keys( $r ) && array( $gff ) === array_values( array_unique( array_column( $r, 'source' ) ) ) );

// ---------------------------------------------------------------- Elementor and Elementor Pro.
$fixture( 'elementor', <<<'FX'
<?php
/* Plugin Name: Elementor (MDWL stand-in) */
namespace Elementor;
class Plugin {}
class Fx_Document {
	public $id; public $auto; public $name;
	public function __construct( $id, $name = 'wp-page', $auto = false ) { $this->id = $id; $this->name = $name; $this->auto = $auto; }
	public function get_main_id() { return $this->id; }
	public function is_autosave() { return $this->auto; }
	public function get_name() { return $this->name; }
	public function save( $data ) {
		do_action( 'elementor/document/before_save', $this, $data );
		update_post_meta( $this->id, '_elementor_data', wp_slash( wp_json_encode( $data['elements'] ) ) );
		update_post_meta( $this->id, '_elementor_page_settings', $data['settings'] );
		update_post_meta( $this->id, '_elementor_edit_mode', 'builder' );
		update_post_meta( $this->id, '_elementor_version', '4.4.4' );
		do_action( 'elementor/document/after_save', $this, $data );
	}
}
FX );
$fixture( 'elementor-pro', <<<'FX'
<?php
/* Plugin Name: Elementor Pro (MDWL stand-in) */
namespace ElementorPro;
class Plugin {}
class Fx_Record {
	public $s; public $f;
	public function __construct( $s, $f ) { $this->s = $s; $this->f = $f; }
	public function get_form_settings( $k ) { return isset( $this->s[ $k ] ) ? $this->s[ $k ] : null; }
	public function get( $k ) { return 'fields' === $k ? $this->f : null; }
}
class Fx_Handler { public $errors = array(); }
function fx_submit( $record, $handler ) {
	do_action( 'elementor_pro/forms/validation', $record, $handler );
	if ( $handler->errors ) {
		return;
	}
	do_action( 'elementor_pro/forms/process', $record, $handler );
	wp_mail( 'owner@example.test', 'New message from website', 'Sam Visitor subscribed' );
	do_action( 'elementor_pro/forms/new_record', $record, $handler );
}
FX );
MDWL_Elementor::maybe_hook();
$page = wp_insert_post( array( 'post_title' => 'Home', 'post_status' => 'publish', 'post_type' => 'page' ) );
$flush();
$doc = new \Elementor\Fx_Document( $page );
$m   = $mark();
$doc->save( array( 'elements' => array( array( 'id' => 'a1', 'elType' => 'section' ) ), 'settings' => array( 'hide_title' => 'yes' ) ) );
$flush();
$r = $since( $m );
check( '[simulated] Elementor save: one event (layout fingerprint, page setting), no generic meta event', array( 'elementor.document_saved' ) === $keys( $r ) && 'page' === $r[0]['object_type'] && 'yes' === $r[0]['new']['setting.hide_title'] && 0 === strpos( $r[0]['new']['elements'], '[' ) && 'plugin:elementor' === $r[0]['source'] && 'wp-page' === $r[0]['meta']['elementor_document_type'] );
$m = $mark();
$doc->save( array( 'elements' => array( array( 'id' => 'a1', 'elType' => 'section' ) ), 'settings' => array( 'hide_title' => 'yes' ) ) );
( new \Elementor\Fx_Document( $page, 'wp-page', true ) )->save( array( 'elements' => array(), 'settings' => array() ) );
$flush();
check( '[simulated] Elementor: unchanged save and autosave log nothing', ! $since( $m ) );
$kit = wp_insert_post( array( 'post_title' => 'Default Kit', 'post_status' => 'publish', 'post_type' => 'page' ) );
$flush();
$m = $mark();
( new \Elementor\Fx_Document( $kit, 'kit' ) )->save( array( 'elements' => array(), 'settings' => array( 'system_colors' => array( array( '_id' => 'primary', 'color' => '#112233' ) ) ) ) );
$flush();
$r = $since( $m );
check( '[simulated] Elementor kit: site settings event', 1 === count( $r ) && 'Elementor site settings changed' === $r[0]['description'] );

$rec = new \ElementorPro\Fx_Record( array( 'id' => 'f1a2', 'form_name' => 'Newsletter' ), array( 'email' => array( 'id' => 'email', 'value' => 'sam@visitor.test' ), 'name' => array( 'id' => 'name', 'value' => 'Sam Visitor' ) ) );
$m  = $mark();
$em = $emark();
\ElementorPro\fx_submit( $rec, new \ElementorPro\Fx_Handler() );
$r = $since( $m );
$e = $esince( $em );
check( '[simulated] Elementor Pro form: submission with field ids and its email', array( 'forms.submission_sent' ) === $keys( $r ) && 'elementor_form' === $r[0]['object_type'] && 'f1a2' === $r[0]['object_id'] && 'email, name' === $r[0]['meta']['fields_submitted'] && 'plugin:elementor-pro' === $r[0]['source'] && 1 === count( $e ) && 'elementor_form' === $e[0]['related_object_type'] );
$h         = new \ElementorPro\Fx_Handler();
$h->errors = array( 'email' => 'Invalid email.' );
$m         = $mark();
\ElementorPro\fx_submit( $rec, $h );
$r = $since( $m );
check( '[simulated] Elementor Pro form: validation failure with field ids', array( 'forms.validation_failed' ) === $keys( $r ) && 'email' === $r[0]['meta']['invalid_fields'] );
check( '[simulated] Elementor Pro form: values stored nowhere', ! $stored( 'Sam Visitor' ) && ! $stored( 'sam@visitor.test' ) );

// ---------------------------------------------------------------- WooCommerce Bookings.
$fixture( 'woocommerce-bookings', <<<'FX'
<?php
/* Plugin Name: WooCommerce Bookings (MDWL stand-in) */
class WC_Booking {
	public $id; public $data; public $changes = array();
	public function __construct( $id, $data ) { $this->id = $id; $this->data = $data; }
	public function get_id() { return $this->id; }
	private function v( $k ) { return array_key_exists( $k, $this->changes ) ? $this->changes[ $k ] : ( isset( $this->data[ $k ] ) ? $this->data[ $k ] : null ); }
	public function get_status() { return $this->v( 'status' ); }
	public function get_product_id() { return $this->v( 'product_id' ); }
	public function get_start() { return $this->v( 'start' ); }
	public function get_end() { return $this->v( 'end' ); }
	public function get_persons() { return $this->v( 'persons' ); }
	public function get_customer_id() { return $this->v( 'customer_id' ); }
	public function get_order_id() { return $this->v( 'order_id' ); }
	public function get_changes() { return $this->changes; }
	public function get_data() { return $this->data; }
	public function set( $k, $v ) { $this->changes[ $k ] = $v; return $this; }
	public function save() { do_action( 'woocommerce_before_booking_object_save', $this, null ); $this->data = array_merge( $this->data, $this->changes ); $this->changes = array(); }
}
$GLOBALS['mdwl_fx_bookings'] = array();
function get_wc_booking( $id ) { return isset( $GLOBALS['mdwl_fx_bookings'][ $id ] ) ? $GLOBALS['mdwl_fx_bookings'][ $id ] : false; }
FX );
MDWL_WC_Bookings::maybe_hook();
$bk = 'plugin:woocommerce-bookings';
$b  = new WC_Booking( 501, array( 'status' => 'in-cart', 'product_id' => 88, 'start' => 1767261600, 'end' => 1767265200, 'persons' => array( 2 ), 'customer_id' => $admin->ID, 'order_id' => 0 ) );
$GLOBALS['mdwl_fx_bookings'][501] = $b;
$m = $mark();
do_action( 'woocommerce_new_booking', 501 );
check( '[simulated] booking added to a cart: not logged', ! $since( $m ) );
$b->set( 'status', 'unpaid' )->set( 'order_id', 900 )->save();
$r = $since( $m );
check( '[simulated] booking leaves the cart: placed, with product, dates and order', array( 'bookings.created' ) === $keys( $r ) && 'unpaid' === $r[0]['new']['status'] && '2026-01-01 10:00' === $r[0]['new']['start'] && 900 === (int) $r[0]['new']['order_id'] && 'wc_booking' === $r[0]['object_type'] && $bk === $r[0]['source'] );
$m = $mark();
$b->set( 'status', 'paid' )->save();
$b->set( 'start', 1767348000 )->save();
$b->set( 'status', 'cancelled' )->save();
$b->save();
$r = $since( $m );
check( '[simulated] booking status changes and edits, nothing for an empty save', array( 'bookings.status_changed', 'bookings.updated', 'bookings.status_changed' ) === $keys( $r ) && 'unpaid' === $r[0]['old']['status'] && 'paid' === $r[0]['new']['status'] && '2026-01-01 10:00' === $r[1]['old']['start'] && '2026-01-02 10:00' === $r[1]['new']['start'] && 'warning' === $r[2]['status'] );
$c = new WC_Booking( 502, array( 'status' => 'in-cart', 'product_id' => 88 ) );
$m = $mark();
$c->set( 'status', 'was-in-cart' )->save();
check( '[simulated] booking dropped from a cart: not logged', ! $since( $m ) );
$m  = $mark();
$em = $emark();
$params = MDWL_Email_Monitor::relate_woocommerce( array( 'customer@example.test', 'Your booking is confirmed', 'Body', '', array() ), (object) array( 'object' => $b, 'id' => 'booking_confirmed' ) );
wp_mail( $params[0], $params[1], $params[2] );
$e = $esince( $em );
check( '[simulated] booking email related to the booking', 1 === count( $e ) && 'wc_booking' === $e[0]['related_object_type'] && '501' === $e[0]['related_object_id'] && false !== strpos( $e[0]['details'], 'booking_confirmed' ) );
$m = $mark();
do_action( 'woocommerce_trash_booking', 501 );
do_action( 'woocommerce_delete_booking', 501 );
check( '[simulated] booking trashed and deleted', array( 'bookings.trashed', 'bookings.deleted' ) === $keys( $since( $m ) ) );

// ==================================================================================
// Screens.
// ==================================================================================
MDWL_Plugin_Scanner::scan();
$html = $render( 'mdwl-integrations' );
check( 'integrations: WooCommerce, CF7, ACF specialized; WPForms, Gravity Forms, Bookings, Elementor marked untested; nothing planned', 3 <= substr_count( $html, 'Fully supported (tested)' ) && 4 === substr_count( $html, 'Integration added, not yet tested with this plugin' ) && false === strpos( $html, 'Planned (phase' ) );
$html = $render( 'mdwl-content' );
check( 'content activities list ACF and Elementor events', false !== strpos( $html, 'Event info' ) && false !== strpos( $html, 'edited in Elementor' ) );
$html = $render( 'mdwl-forms' );
check( 'forms screen lists WPForms, Gravity Forms and Elementor Pro events', false !== strpos( $html, 'Quote request' ) && false !== strpos( $html, 'Newsletter' ) && false !== strpos( $html, 'Contact' ) );
$html = $render( 'mdwl-woocommerce' );
check( 'WooCommerce screen lists bookings', false !== strpos( $html, 'Booking #501' ) );
$html = $render( 'mdwl-plugins' );
check( 'plugin monitor: ACF PRO specialized', (bool) preg_match( '/Advanced Custom Fields PRO.*?Fully supported/s', $html ) );

check( 'no PHP warnings or notices from plugin files', ! $GLOBALS['mdwl_php_errors'] );
if ( $GLOBALS['mdwl_php_errors'] ) {
	echo '    ' . implode( "\n    ", array_slice( array_unique( $GLOBALS['mdwl_php_errors'] ), 0, 10 ) ) . "\n";
}

// Remove stand-in plugin files (tables are dropped by the sandbox).
foreach ( $plugins as $dir ) {
	array_map( 'unlink', glob( "$dir/*.php" ) );
	@rmdir( $dir );
}
check( 'stand-in plugins removed', ! array_filter( $plugins, 'is_dir' ) );

mdwl_test_finish();
