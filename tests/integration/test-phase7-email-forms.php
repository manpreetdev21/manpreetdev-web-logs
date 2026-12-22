<?php
/**
 * Phase 7 integration checks: wp_mail() monitoring (accepted, failed, handled by
 * another plugin, no result), related objects, privacy of headers and previews,
 * the email screens, and Contact Form 7 forms and submissions.
 *
 * Runs in the throwaway WordPress of tests/sandbox.php with WooCommerce and Contact Form 7:
 *
 *   MDWL_SB_WP=... MDWL_SB_PLUGINS=... MDWL_SB_TMP=... \
 *   MDWL_SB_ACTIVE=woocommerce/woocommerce.php,contact-form-7/wp-contact-form-7.php \
 *   php tests/integration/test-phase7-email-forms.php
 *
 * No email leaves the machine: a stub PHPMailer accepts or rejects every message.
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

/** Stub transport: "ok" accepts, "fail" throws like an unreachable SMTP server. Nothing is sent. */
class MDWL_Test_Mailer extends WP_PHPMailer {
	public static $mode = 'ok';
	public static $sent = 0;
	public static $last = array();
	public function postSend() {
		self::$last = array( 'subject' => $this->Subject, 'to' => array_column( $this->getToAddresses(), 0 ), 'cc' => array_column( $this->getCcAddresses(), 0 ), 'from' => $this->From, 'body' => $this->Body, 'attachments' => count( $this->getAttachments() ) );
		if ( 'fail' === self::$mode ) {
			throw new PHPMailer\PHPMailer\Exception( 'SMTP Error: Could not connect to SMTP host.' );
		}
		self::$sent++;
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

// Fixture plugins (real files in the sandbox plugins folder, so attribution sees them as plugins).
$fx_dir = WP_PLUGIN_DIR . '/mdwl-fx-mail';
$fx2    = WP_PLUGIN_DIR . '/mdwl-fx-mail2';
@mkdir( $fx_dir );
@mkdir( $fx2 );
file_put_contents( "$fx_dir/mdwl-fx-mail.php", <<<'FX'
<?php
/* Plugin Name: MDWL FX Mail */
function mdwl_fx_mail( ...$a ) { return wp_mail( ...$a ); }
function mdwl_fx_save_form( $data ) { return wpcf7_save_contact_form( $data ); }
$GLOBALS['mdwl_fx_pre']    = null;  // Value this "mailer plugin" returns from pre_wp_mail.
$GLOBALS['mdwl_fx_notify'] = false; // Send a notice from inside wp_mail_failed (nested mail).
add_filter( 'pre_wp_mail', function ( $r ) { return null === $GLOBALS['mdwl_fx_pre'] ? $r : $GLOBALS['mdwl_fx_pre']; } );
add_action( 'wp_mail_failed', function () {
	if ( $GLOBALS['mdwl_fx_notify'] ) {
		$GLOBALS['mdwl_fx_notify'] = false;
		MDWL_Test_Mailer::$mode    = 'ok';
		wp_mail( 'ops@example.test', 'Mail failure notice', 'A message could not be sent.' );
	}
} );
FX );
file_put_contents( "$fx2/mdwl-fx-mail2.php", "<?php\n/* Plugin Name: MDWL FX Mail 2 */\nfunction mdwl_fx2_pass( \$r ) { return \$r; }\n" );
require "$fx_dir/mdwl-fx-mail.php";
require "$fx2/mdwl-fx-mail2.php";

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
	$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $emails WHERE id > %d ORDER BY id", $m ), ARRAY_A );
	foreach ( $rows as &$r ) {
		$r['to']   = json_decode( $r['recipients'], true );
		$r['hdr']  = json_decode( (string) $r['headers'], true );
		$r['det']  = json_decode( (string) $r['details'], true );
	}
	return $rows;
};
$keys   = function ( $rows ) { return array_column( $rows, 'event_key' ); };
/** Whether a string appears anywhere in the stored logs, log meta or email log. */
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

// ================================================================ Setup.
check( 'schema current (1.2.0 or later) with email details column', MDWL_Database::SCHEMA_VERSION === get_option( MDWL_Database::VERSION_OPTION ) && version_compare( MDWL_Database::SCHEMA_VERSION, '1.2.0', '>=' ) && in_array( 'details', $wpdb->get_col( "SHOW COLUMNS FROM $emails" ), true ) );
check( 'wp_mail() is core\'s own', '' === MDWL_Email_Monitor::wp_mail_replaced_by() );
check( 'email monitor hooked last on wp_mail and pre_wp_mail', PHP_INT_MAX === has_filter( 'wp_mail', array( 'MDWL_Email_Monitor', 'attempt' ) ) && PHP_INT_MAX === has_filter( 'pre_wp_mail', array( 'MDWL_Email_Monitor', 'short_circuit' ) ) );

// ================================================================ Accepted, with headers, attachments and privacy.
$file = getenv( 'MDWL_SB_TMP' ) . '/invoice-1042.pdf';
file_put_contents( $file, '%PDF test' );
$em = $emark();
$m  = $mark();
$ok = mdwl_fx_mail(
	'alice@example.test, Bob Two <bob@example.test>',
	'Your invoice 1042',
	'<p>Hello</p> Reset: https://shop.example.test/reset?key=SECRETKEY123&login=alice',
	array( 'From: Shop <shop@example.test>', 'Cc: carol@example.test', 'Bcc: dave@example.test', 'Reply-To: Visitor <visitor.person@example.org>', 'X-Api-Key: abc123secretvalue', 'Authorization: Bearer tokvalue999' ),
	array( $file )
);
$e = $esince( $em );
check( 'accepted: wp_mail returned true, one row', true === $ok && 1 === count( $e ) );
check( 'delivery untouched: the transport got the caller\'s subject, recipients, sender, body and attachment', 'Your invoice 1042' === MDWL_Test_Mailer::$last['subject'] && array( 'alice@example.test', 'bob@example.test' ) === MDWL_Test_Mailer::$last['to'] && array( 'carol@example.test' ) === MDWL_Test_Mailer::$last['cc'] && 'shop@example.test' === MDWL_Test_Mailer::$last['from'] && false !== strpos( MDWL_Test_Mailer::$last['body'], 'key=SECRETKEY123' ) && 1 === MDWL_Test_Mailer::$last['attachments'] );
$r = $e[0];
check( 'accepted: status "accepted" (transport hand-off, not delivery)', 'accepted' === $r['status'] && null === $r['error_message'] );
check( 'accepted: recipients split into to, cc and bcc', array( 'alice@example.test', 'Bob Two <bob@example.test>' ) === $r['to']['to'] && array( 'carol@example.test' ) === $r['to']['cc'] && array( 'dave@example.test' ) === $r['to']['bcc'] );
check( 'accepted: sender from the From header, subject kept', 'Shop <shop@example.test>' === $r['sender'] && 'Your invoice 1042' === $r['subject'] );
check( 'accepted: attachment file name and count only', array( 'invoice-1042.pdf' ) === json_decode( $r['attachments'], true ) && 1 === (int) $r['attachment_count'] && false === strpos( $r['attachments'], 'MDWL_SB' ) && false === strpos( $r['attachments'], '/' ) );
check( 'accepted: source is the plugin that called wp_mail()', 'plugin:mdwl-fx-mail' === $r['source'] );
check( 'accepted: acting user and request recorded', (int) $admin->ID === (int) $r['user_id'] && MDWL_Logger::request_id() === $r['request_id'] );
$hdr = implode( "\n", (array) $r['hdr'] );
check( 'headers: API key and Authorization masked', false === strpos( $hdr, 'abc123secretvalue' ) && false === strpos( $hdr, 'tokvalue999' ) && false !== strpos( $hdr, 'X-Api-Key: [masked]' ) && false !== strpos( $hdr, 'Authorization: [masked]' ) );
check( 'headers: Reply-To address partially redacted', false !== strpos( $hdr, 'Reply-To: Visitor <v***@example.org>' ) && ! $stored( 'visitor.person@' ) );
check( 'body: not stored by default (no preview, reset key nowhere)', null === $r['body_preview'] && ! $stored( 'SECRETKEY123' ) );
check( 'accepted: nothing in the activity log', ! $since( $m, 'email.failed' ) );

// Sender WordPress settles on when no From header is given.
$em = $emark();
mdwl_fx_mail( 'alice@example.test', 'Default sender', 'x' );
$e = $esince( $em );
check( 'sender read from the mailer when no From header (wordpress@ default)', 1 === count( $e ) && 'WordPress <wordpress@mdwl-sandbox.test>' === $e[0]['sender'] );

// ================================================================ Failures.
MDWL_Test_Mailer::$mode = 'fail';
$em = $emark();
$m  = $mark();
$ok = mdwl_fx_mail( 'alice@example.test', 'Weekly report', 'x' );
MDWL_Test_Mailer::$mode = 'ok';
$e = $esince( $em );
$l = $since( $m, 'email.failed' );
check( 'transport failure: wp_mail false, status failed with the error', false === $ok && 1 === count( $e ) && 'failed' === $e[0]['status'] && 'SMTP Error: Could not connect to SMTP host.' === $e[0]['error_message'] );
check( 'transport failure: one email.failed event (failure, same source, linked)', 1 === count( $l ) && 'failure' === $l[0]['status'] && 'plugin:mdwl-fx-mail' === $l[0]['source'] && (string) $e[0]['id'] === $l[0]['object_id'] && (string) $e[0]['id'] === $l[0]['meta']['email_log_id'] && false !== strpos( $l[0]['description'], 'Weekly report' ) );

$em = $emark();
$ok = mdwl_fx_mail( 'not-an-address', 'No valid recipient', 'x' );
$e  = $esince( $em );
check( 'invalid recipient: failed, PHPMailer\'s reason kept', false === $ok && 1 === count( $e ) && 'failed' === $e[0]['status'] && false !== stripos( (string) $e[0]['error_message'], 'recipient' ) );

// Nested: another plugin sends a notice from inside wp_mail_failed.
MDWL_Test_Mailer::$mode    = 'fail';
$GLOBALS['mdwl_fx_notify'] = true;
$em = $emark();
mdwl_fx_mail( 'alice@example.test', 'Outer email', 'x' );
MDWL_Test_Mailer::$mode = 'ok';
$e  = array_column( $esince( $em ), 'status', 'subject' );
check( 'nested mail inside wp_mail_failed: each email gets its own result', array( 'Outer email' => 'failed', 'Mail failure notice' => 'accepted' ) === $e );

// ================================================================ Handled by another plugin (pre_wp_mail).
$em = $emark();
$m  = $mark();
$sent0 = MDWL_Test_Mailer::$sent;
$GLOBALS['mdwl_fx_pre'] = true;
$ok = mdwl_fx_mail( 'alice@example.test', 'Via API mailer', 'x' );
$GLOBALS['mdwl_fx_pre'] = false;
$ok2 = mdwl_fx_mail( 'alice@example.test', 'API mailer refused', 'x' );
$GLOBALS['mdwl_fx_pre'] = null;
$e = $esince( $em );
check( 'pre_wp_mail true: short_circuited, handled by the only filtering plugin', true === $ok && 'short_circuited' === $e[0]['status'] && 'plugin:mdwl-fx-mail' === $e[0]['det']['handled_by'] && $sent0 === MDWL_Test_Mailer::$sent );
check( 'pre_wp_mail false: failed with an explanation, email.failed logged', false === $ok2 && 'failed' === $e[1]['status'] && false !== strpos( $e[1]['error_message'], 'pre_wp_mail' ) && 1 === count( $since( $m, 'email.failed' ) ) );
check( 'short-circuited: no sender invented', '' === $e[0]['sender'] );
add_filter( 'pre_wp_mail', 'mdwl_fx2_pass' );
$em = $emark();
$GLOBALS['mdwl_fx_pre'] = true;
mdwl_fx_mail( 'alice@example.test', 'Two filters', 'x' );
$GLOBALS['mdwl_fx_pre'] = null;
remove_filter( 'pre_wp_mail', 'mdwl_fx2_pass' );
$e = $esince( $em );
check( 'two plugins filter pre_wp_mail: no guess, both listed', 'short_circuited' === $e[0]['status'] && ! isset( $e[0]['det']['handled_by'] ) && array( 'plugin:mdwl-fx-mail', 'plugin:mdwl-fx-mail2' ) === array_values( array_intersect( array( 'plugin:mdwl-fx-mail', 'plugin:mdwl-fx-mail2' ), (array) $e[0]['det']['pre_wp_mail_filters'] ) ) );

// A mail whose result never arrives stays "attempted".
$em = $emark();
MDWL_Email_Monitor::attempt( array( 'to' => 'alice@example.test', 'subject' => 'Interrupted', 'message' => 'x' ) );
check( 'attempt alone writes nothing yet (one write per email, with its result)', ! $esince( $em ) );
MDWL_Email_Monitor::flush_open(); // As at shutdown, which also runs after a fatal error.
$e = $esince( $em );
check( 'no result by the end of the request: written as "attempted"', 1 === count( $e ) && 'attempted' === $e[0]['status'] && 'Interrupted' === $e[0]['subject'] );
check( 'shutdown writer registered last', PHP_INT_MAX === has_action( 'shutdown', array( 'MDWL_Email_Monitor', 'flush_open' ) ) );

// ================================================================ Body preview (opt-in).
$old_settings = MDWL_Plugin::settings();
$m = $mark();
MDWL_Admin::save_settings( array_merge( $old_settings, array( 'email_body_preview' => '1', 'mask_keys' => '', 'excluded_events' => '' ) ) );
$sev = $since( $m, 'system.settings_changed' );
check( 'turning on body preview is logged as a warning', 1 === count( $sev ) && 'warning' === $sev[0]['status'] );
$em = $emark();
mdwl_fx_mail( 'alice@example.test', 'Preview test', '<h1>Welcome</h1><p>Set your password: https://shop.example.test/reset?key=SECRETKEY456&login=alice</p> Magic link https://shop.example.test/login/AbCdEfGhIjKlMnOpQrStUvWx12/ Stripe ' . 'sk_' . 'live_' . str_repeat( 'Fake', 6 ) . ' ' . str_repeat( 'filler words ', 60 ) ); // Fake key built at runtime: no secret-shaped literal in the repository.
$e  = $esince( $em );
$pv = (string) $e[0]['body_preview'];
check( 'preview: tags stripped, text kept', 0 === strpos( $pv, 'Welcome Set your password: https://shop.example.test/reset?[masked]' ) && false === strpos( $pv, '<' ) );
check( 'preview: reset key, path token and API key masked', false === strpos( $pv, 'SECRETKEY456' ) && false === strpos( $pv, 'AbCdEfGhIjKlMnOpQrStUvWx12' ) && false === strpos( $pv, 'FakeFakeFake' ) );
check( 'preview: at most 300 characters', mb_strlen( $pv ) <= 300 && mb_strlen( $pv ) > 200 );
MDWL_Admin::save_settings( array_merge( $old_settings, array( 'mask_keys' => '', 'excluded_events' => '' ) ) );
check( 'preview setting back off', ! MDWL_Plugin::setting( 'email_body_preview' ) );

// ================================================================ Related objects.
$uid = wp_insert_user( array( 'user_login' => 'mdwl_mail_user', 'user_email' => 'mailuser@example.test', 'user_pass' => wp_generate_password( 20 ) ) );
$em  = $emark();
retrieve_password( 'mdwl_mail_user' );
$e = $esince( $em );
check( 'password reset email: related to the user, type password_reset, source core', 1 === count( $e ) && 'user' === $e[0]['related_object_type'] && (string) $uid === $e[0]['related_object_id'] && 'password_reset' === $e[0]['det']['email_type'] && 'core' === $e[0]['source'] );
check( 'password reset email: reset key not stored (no preview)', null === $e[0]['body_preview'] && ! $stored( 'key=' . get_user_by( 'id', $uid )->user_activation_key ) );
$em = $emark();
wp_new_user_notification( $uid, null, 'both' );
$e = $esince( $em );
check( 'new user emails: admin notice and user email both related to the user', 2 === count( $e ) && array( 'new_user_admin_notice', 'new_user' ) === array( $e[0]['det']['email_type'], $e[1]['det']['email_type'] ) && array( (string) $uid, (string) $uid ) === array_column( $e, 'related_object_id' ) );
$em = $emark();
MDWL_Email_Monitor::relate_next( 'user', $uid, array( 'email_type' => 'x' ), 'Expected subject' );
mdwl_fx_mail( 'alice@example.test', 'A different email', 'x' );
$e = $esince( $em );
check( 'relation not applied to an email with another subject', '' === $e[0]['related_object_type'] );

$p = new WC_Product_Simple();
$p->set_name( 'Mail Product' );
$p->set_regular_price( '10' );
$p->save();
$o = wc_create_order();
$o->add_product( $p, 1 );
$o->set_billing_email( 'buyer@example.test' );
$o->calculate_totals();
$o->save();
$em = $emark();
WC()->mailer()->emails['WC_Email_Customer_Processing_Order']->trigger( $o->get_id(), $o );
$e = $esince( $em );
check( 'WooCommerce email: source WooCommerce, related to the order, email type kept', 1 === count( $e ) && 'plugin:woocommerce' === $e[0]['source'] && 'shop_order' === $e[0]['related_object_type'] && (string) $o->get_id() === $e[0]['related_object_id'] && 'customer_processing_order' === $e[0]['det']['email_type'] && 'accepted' === $e[0]['status'] );

// ================================================================ Contact Form 7: forms.
check( 'CF7: integration implemented, generic monitor hands the form type over', in_array( 'contact-form-7', apply_filters( 'mdwl_implemented_integrations', array() ), true ) && ! MDWL_Generic_Monitor::watches_post_type( 'wpcf7_contact_form' ) );
$mail = array(
	'subject'            => 'New contact message',
	'sender'             => 'MDWL Sandbox <wordpress@mdwl-sandbox.test>',
	'recipient'          => 'owner@example.test',
	'body'               => "From: [your-name] <[your-email]>\n\n[your-message]",
	'additional_headers' => 'Reply-To: [your-email]',
	'attachments'        => '',
	'use_html'           => 0,
	'exclude_blank'      => 0,
);
$m    = $mark();
$form = wpcf7_save_contact_form(
	array(
		'title' => 'MDWL Contact',
		'form'  => "[text* your-name]\n[email* your-email]\n[textarea your-message]\n[submit \"Send\"]",
		'mail'  => $mail,
	)
);
$fid = $form->id();
$e   = $since( $m );
check( 'CF7 form created: one forms.form_created, no generic post events', array( 'forms.form_created' ) === array_values( array_filter( $keys( $e ), function ( $k ) { return 0 === strpos( $k, 'forms.' ) || 0 === strpos( $k, 'post.' ); } ) ) );
$c = $since( $m, 'forms.form_created' )[0];
check( 'CF7 form created: title, field names, recipient redacted, source Contact Form 7', 'MDWL Contact' === $c['new']['title'] && 'your-name, your-email, your-message' === $c['new']['fields'] && 'o***@example.test' === $c['new']['mail.recipient'] && 'plugin:contact-form-7' === $c['source'] && 'wpcf7_contact_form' === $c['object_type'] && (string) $fid === $c['object_id'] && 'forms' === $c['event_category'] );

$m = $mark();
wpcf7_save_contact_form( array( 'id' => $fid, 'title' => 'MDWL Contact v2', 'mail' => array_merge( $mail, array( 'recipient' => 'attacker@evil.test', 'body' => 'Changed body [your-message]' ) ) ) );
$u = $since( $m, 'forms.form_updated' );
check( 'CF7 form updated: one event, title and recipient change (redacted), body as fingerprint', 1 === count( $u ) && 'MDWL Contact v2' === $u[0]['new']['title'] && 'o***@example.test' === $u[0]['old']['mail.recipient'] && 'a***@evil.test' === $u[0]['new']['mail.recipient'] && 0 === strpos( $u[0]['new']['mail.body'], '[' ) && false !== strpos( $u[0]['new']['mail.body'], 'fingerprint' ) );
check( 'CF7 form updated: no address or body text stored in full', ! $stored( 'attacker@evil.test' ) && ! $stored( 'Changed body' ) );
$m = $mark();
wpcf7_save_contact_form( array( 'id' => $fid, 'title' => 'MDWL Contact v2', 'mail' => array_merge( $mail, array( 'recipient' => 'attacker@evil.test', 'body' => 'Changed body [your-message]' ) ) ) );
check( 'CF7 form saved unchanged: nothing logged', ! $since( $m, 'forms.form_updated' ) );
$m = $mark();
mdwl_fx_save_form( array( 'id' => $fid, 'title' => 'Renamed by sync' ) );
$u = $since( $m, 'forms.form_updated' );
check( 'CF7 form changed by another plugin through CF7: attributed to that plugin', 1 === count( $u ) && 'plugin:mdwl-fx-mail' === $u[0]['source'] && 'Renamed by sync' === $u[0]['new']['title'] );
wpcf7_save_contact_form( array( 'id' => $fid, 'title' => 'MDWL Contact', 'mail' => $mail ) );

// ================================================================ Contact Form 7: submissions.
$submit = function ( $form, $data, $ua = 'Mozilla/5.0 (MDWL test)' ) {
	$prop = new ReflectionProperty( 'WPCF7_Submission', 'instance' );
	$prop->setAccessible( true );
	$prop->setValue( null, null ); // One submission per request in CF7; reset between test submissions.
	$_SERVER['HTTP_USER_AGENT'] = $ua;
	$_SERVER['REMOTE_ADDR']     = '192.0.2.10';
	$_POST = array_merge( array( '_wpcf7' => $form->id(), '_wpcf7_version' => WPCF7_VERSION, '_wpcf7_locale' => 'en_US', '_wpcf7_unit_tag' => 'wpcf7-f' . $form->id() . '-o1', '_wpcf7_container_post' => 0 ), $data );
	wp_set_current_user( 0 );
	$result = $form->submit();
	wp_set_current_user( get_user_by( 'login', 'sbadmin' )->ID );
	$_POST = array();
	return $result;
};
$form   = wpcf7_contact_form( $fid );
$values = array( 'your-name' => 'Jane Visitor', 'your-email' => 'jane.visitor@visitor.test', 'your-message' => 'My private message 7781' );

$m  = $mark();
$em = $emark();
$res = $submit( $form, $values );
$s   = $since( $m, 'forms.submission_sent' );
$e   = $esince( $em );
check( 'submission sent: CF7 status mail_sent, one forms.submission_sent (success, visitor)', 'mail_sent' === $res['status'] && 1 === count( $s ) && 'success' === $s[0]['status'] && 0 === (int) $s[0]['user_id'] && 'plugin:contact-form-7' === $s[0]['source'] );
check( 'submission sent: field names only', 'your-name, your-email, your-message' === $s[0]['meta']['fields_submitted'] );
check( 'submission sent: its email recorded, related to the form, linked from the event', 1 === count( $e ) && 'accepted' === $e[0]['status'] && 'wpcf7_contact_form' === $e[0]['related_object_type'] && (string) $fid === $e[0]['related_object_id'] && 'plugin:contact-form-7' === $e[0]['source'] && $e[0]['id'] . ': accepted' === $s[0]['meta']['emails'] );
check( 'submission sent: submitted values stored nowhere (name, email, message)', ! $stored( 'Jane Visitor' ) && ! $stored( 'jane.visitor@' ) && ! $stored( 'private message 7781' ) );
check( 'submission sent: Reply-To with the visitor address redacted in the email log', false !== strpos( implode( "\n", (array) $e[0]['hdr'] ), 'Reply-To: j***@visitor.test' ) );

MDWL_Test_Mailer::$mode = 'fail';
$m   = $mark();
$em  = $emark();
$res = $submit( $form, $values );
MDWL_Test_Mailer::$mode = 'ok';
$s = $since( $m, 'forms.submission_mail_failed' );
$e = $esince( $em );
check( 'mail failed: forms.submission_mail_failed (failure) with the failed email linked', 'mail_failed' === $res['status'] && 1 === count( $s ) && 'failure' === $s[0]['status'] && $e[0]['id'] . ': failed' === $s[0]['meta']['emails'] && 1 === count( $since( $m, 'email.failed' ) ) );

$m   = $mark();
$em  = $emark();
$res = $submit( $form, array( 'your-name' => 'Jane Visitor', 'your-email' => '', 'your-message' => 'x' ) );
$s   = $since( $m, 'forms.validation_failed' );
check( 'validation failed: one event (info), invalid field names, no email', 'validation_failed' === $res['status'] && 1 === count( $s ) && 'info' === $s[0]['status'] && 'your-email' === $s[0]['meta']['invalid_fields'] && false !== strpos( $s[0]['description'], 'your-email' ) && ! $esince( $em ) );

$m   = $mark();
$res = $submit( $form, $values, '' ); // CF7 treats a missing User-Agent as a bot.
$s   = $since( $m, 'forms.spam_blocked' );
check( 'spam: forms.spam_blocked (warning), spam-check agent kept, reason not stored', 'spam' === $res['status'] && 1 === count( $s ) && 'warning' === $s[0]['status'] && 'wpcf7' === $s[0]['meta']['spam_checks'] && ! $stored( 'unnaturally short' ) );

$abort = function ( $f, &$abort ) { $abort = true; };
add_action( 'wpcf7_before_send_mail', $abort, 10, 2 );
$m   = $mark();
$em  = $emark();
$res = $submit( $form, $values );
remove_action( 'wpcf7_before_send_mail', $abort, 10 );
$s = $since( $m, 'forms.submission_aborted' );
check( 'aborted by another plugin: forms.submission_aborted (warning), no email', 'aborted' === $res['status'] && 1 === count( $s ) && 'warning' === $s[0]['status'] && ! $esince( $em ) );

wpcf7_save_contact_form( array( 'id' => $fid, 'additional_settings' => 'skip_mail: on' ) );
$form = wpcf7_contact_form( $fid );
$m    = $mark();
$em   = $emark();
$res  = $submit( $form, $values );
$s    = $since( $m, 'forms.submission_sent' );
check( 'mail skipped by form setting: still a submission, marked as skipped, no email', 'mail_sent' === $res['status'] && 1 === count( $s ) && '1' === $s[0]['meta']['mail_skipped'] && false !== strpos( $s[0]['description'], 'turned off' ) && ! $esince( $em ) );
wpcf7_save_contact_form( array( 'id' => $fid, 'additional_settings' => '' ) );
$form = wpcf7_contact_form( $fid );

$m  = $mark();
$em = $emark();
$submit( $form, $values );
$submit( $form, $values );
check( 'two identical submissions: two events', 2 === count( $since( $m, 'forms.submission_sent' ) ) && 2 === count( $esince( $em ) ) );

// Monitoring switched off for Contact Form 7.
$cf7_file = 'contact-form-7/wp-contact-form-7.php';
MDWL_Plugin_Scanner::set_monitoring_enabled( $cf7_file, false );
$m  = $mark();
$em = $emark();
$submit( $form, $values );
wpcf7_save_contact_form( array( 'id' => $fid, 'title' => 'Renamed while off' ) );
mdwl_fx_save_form( array( 'id' => $fid, 'title' => 'Renamed while off' ) ); // Another plugin changing a CF7 form.
mdwl_fx_save_form( array( 'id' => $fid, 'title' => 'Renamed while off', 'additional_settings' => 'acceptance_as_validation: on' ) );
check( 'CF7 monitoring disabled: no form events (whoever changes the form), no CF7 emails', ! array_filter( $keys( $since( $m ) ), function ( $k ) { return 0 === strpos( $k, 'forms.' ); } ) && ! $esince( $em ) );
MDWL_Plugin_Scanner::set_monitoring_enabled( $cf7_file, true );

$m = $mark();
wpcf7_contact_form( $fid )->delete();
$d = $since( $m, 'forms.form_deleted' );
check( 'CF7 form deleted: forms.form_deleted (warning) with its title', 1 === count( $d ) && 'warning' === $d[0]['status'] && 'Renamed while off' === $d[0]['old']['title'] );

// ================================================================ Screens.
$editor_role = add_role( 'mdwl_viewer', 'MDWL Viewer', array( 'read' => true, MDWL_Permissions::VIEW_LOGS => true ) );
$viewer      = wp_insert_user( array( 'user_login' => 'mdwl_viewer', 'user_email' => 'viewer@example.test', 'user_pass' => wp_generate_password( 20 ), 'role' => 'mdwl_viewer' ) );
$em = $emark();
mdwl_fx_mail( 'xss@example.test', '<img src=x onerror=alert(1)>', 'x' );
$xss_id = $emark();

$html = $render( 'mdwl-email' );
check( 'email screen: list with status links, no "planned" notice', false !== strpos( $html, 'Accepted by transport' ) && false !== strpos( $html, 'Handled by another plugin' ) && false !== strpos( $html, 'Your invoice 1042' ) && false === strpos( $html, 'Planned for development phase' ) );
check( 'email screen: explains that accepted is not delivered', false !== strpos( $html, 'does not confirm that it reached the inbox' ) );
check( 'email screen: subject escaped', false === strpos( $html, '<img src=x' ) && false !== strpos( $html, '&lt;img src=x onerror=alert(1)&gt;' ) );
$html = $render( 'mdwl-email', array( 'recipient' => 'carol@' ) );
check( 'recipient search (cc included)', false !== strpos( $html, 'Your invoice 1042' ) && false === strpos( $html, 'Weekly report' ) );
$html = $render( 'mdwl-email', array( 'subject' => 'Weekly' ) );
check( 'subject search', false !== strpos( $html, 'Weekly report' ) && false === strpos( $html, 'Your invoice 1042' ) );
$html = $render( 'mdwl-email', array( 'status' => 'failed' ) );
check( 'status filter: failed only', false !== strpos( $html, 'Weekly report' ) && false === strpos( $html, 'Your invoice 1042' ) && false !== strpos( $html, 'Could not connect' ) );
$html = $render( 'mdwl-email', array( 'source' => 'plugin:woocommerce' ) );
$wc_subject = $wpdb->get_var( "SELECT subject FROM $emails WHERE source = 'plugin:woocommerce' LIMIT 1" );
check( 'source filter', '' !== (string) $wc_subject && false !== strpos( $html, esc_html( $wc_subject ) ) && false === strpos( $html, 'Weekly report' ) );
$html = $render( 'mdwl-email', array( 'status' => 'nonsense', 'date_from' => '2020-13-45' ) );
check( 'invalid filters ignored', false !== strpos( $html, 'Your invoice 1042' ) );
$html = $render( 'mdwl-email', array( 'tab' => 'sources' ) );
check( 'by source: one row per sender with counts', false !== strpos( $html, 'mdwl-email-sources' ) && false !== strpos( $html, 'plugin:contact-form-7' ) && false !== strpos( $html, 'plugin:woocommerce' ) && false !== strpos( $html, 'plugin:mdwl-fx-mail' ) );
$html = $render( 'mdwl-email', array( 'tab' => 'errors' ) );
check( 'error report: grouped failure messages', false !== strpos( $html, 'mdwl-email-errors' ) && false !== strpos( $html, 'SMTP Error: Could not connect to SMTP host.' ) && false !== strpos( $html, 'pre_wp_mail' ) );
$first = $wpdb->get_var( $wpdb->prepare( "SELECT id FROM $emails WHERE subject = %s", 'Your invoice 1042' ) );
$html  = $render( 'mdwl-email', array( 'email' => $first ) );
check( 'detail: recipients, sender, attachments, source, masked headers for an administrator', false !== strpos( $html, 'carol@example.test' ) && false !== strpos( $html, 'Shop &lt;shop@example.test&gt;' ) && false !== strpos( $html, 'invoice-1042.pdf' ) && false !== strpos( $html, 'X-Api-Key: [masked]' ) && false !== strpos( $html, 'Not stored' ) );
$html = $render( 'mdwl-email', array( 'email' => $xss_id ) );
check( 'detail: subject escaped', false === strpos( $html, '<img src=x' ) );
$two  = $wpdb->get_var( $wpdb->prepare( "SELECT id FROM $emails WHERE subject = %s", 'Two filters' ) );
$html = $render( 'mdwl-email', array( 'email' => $two ) );
check( 'detail: several pre_wp_mail filters shown as undetermined', false !== strpos( $html, 'cannot be determined' ) );
wp_set_current_user( $viewer );
$html = $render( 'mdwl-email', array( 'email' => $first ) );
check( 'detail without the sensitive capability: no headers or preview', false === strpos( $html, 'X-Api-Key' ) && false !== strpos( $html, 'shown only to users who may view sensitive log data' ) && false !== strpos( $html, 'carol@example.test' ) );
wp_set_current_user( $admin->ID );
$html = $render( 'mdwl-email', array( 'email' => 999999 ) );
check( 'detail: missing email handled', false !== strpos( $html, 'does not exist' ) );
$html = $render( 'mdwl-forms' );
check( 'forms screen: CF7 events listed, no "planned" notice', false !== strpos( $html, 'MDWL Contact' ) && false !== strpos( $html, 'blocked as spam' ) && false === strpos( $html, 'Planned for development phase' ) );
$html = $render( 'mdwl-integrations' );
check( 'integrations: Contact Form 7 specialized; WPForms and Gravity Forms marked untested', 3 <= substr_count( $html, 'Fully supported (tested)' ) && 4 === substr_count( $html, 'Integration added, not yet tested with this plugin' ) && false === strpos( $html, 'Planned (phase' ) );
$html = $render( 'mdwl-overview' );
check( 'overview: failed email events listed', false !== strpos( $html, 'Weekly report' ) && false === strpos( $html, 'phase 7' ) );
$fail_log = $since( 0, 'email.failed' )[0];
$html     = $render( 'mdwl-email', array( 'log' => $fail_log['id'] ) );
check( 'email.failed event detail links to the email', false !== strpos( $html, 'page=mdwl-email&amp;email=' . $fail_log['object_id'] ) || false !== strpos( $html, 'page=mdwl-email&#038;email=' . $fail_log['object_id'] ) );
$html = $render( 'mdwl-settings' );
check( 'settings: email body preview option, off', false !== strpos( $html, 'name="email_body_preview"' ) && false === strpos( $html, 'name="email_body_preview" value="1" checked' ) );
$plugins_html = $render( 'mdwl-plugins' );
check( 'plugin monitor: Contact Form 7 specialized', 1 === preg_match( '/Contact Form 7.{0,600}Fully supported/s', $plugins_html ) );
check( 'no PHP warnings or notices from plugin files', ! $GLOBALS['mdwl_php_errors'] );
if ( $GLOBALS['mdwl_php_errors'] ) {
	echo '    ' . implode( "\n    ", array_slice( array_unique( $GLOBALS['mdwl_php_errors'] ), 0, 10 ) ) . "\n";
}

// ================================================================ Performance.
$n = 200;
$t = microtime( true );
for ( $i = 0; $i < $n; $i++ ) {
	wp_mail( 'perf@example.test', 'Perf', 'x' );
}
$with = ( microtime( true ) - $t ) / $n * 1000;
remove_filter( 'wp_mail', array( 'MDWL_Email_Monitor', 'attempt' ), PHP_INT_MAX );
remove_filter( 'pre_wp_mail', array( 'MDWL_Email_Monitor', 'short_circuit' ), PHP_INT_MAX );
remove_action( 'phpmailer_init', array( 'MDWL_Email_Monitor', 'phpmailer' ), PHP_INT_MAX );
remove_action( 'wp_mail_succeeded', array( 'MDWL_Email_Monitor', 'succeeded' ) );
$t = microtime( true );
for ( $i = 0; $i < $n; $i++ ) {
	wp_mail( 'perf@example.test', 'Perf', 'x' );
}
$without = ( microtime( true ) - $t ) / $n * 1000;
$probe = MDWL_Email_Monitor::get( $emark() );
unset( $probe['id'] );
$t = microtime( true );
for ( $i = 0; $i < $n; $i++ ) {
	$wpdb->insert( $emails, $probe );
}
$write = ( microtime( true ) - $t ) / $n * 1000;
printf( "INFO wp_mail(): %.2f ms with monitoring, %.2f ms without (stub transport); one row insert on this server: %.2f ms\n", $with, $without, $write );
check( 'monitoring costs about one database write per email', $with - $without < 1.5 * $write + 1 ); // ponytail: wall-clock bound with slack for write-latency jitter.

// ================================================================ Cleanup of fixture files (tables are dropped by the sandbox).
@unlink( "$fx_dir/mdwl-fx-mail.php" );
@unlink( "$fx2/mdwl-fx-mail2.php" );
@rmdir( $fx_dir );
@rmdir( $fx2 );
@unlink( $file );
check( 'fixture plugins removed', ! is_dir( $fx_dir ) && ! is_dir( $fx2 ) );

mdwl_test_finish();
