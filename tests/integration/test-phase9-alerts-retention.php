<?php
/**
 * Phase 9 integration checks: alert rules, queue, throttling, retries, digests,
 * recursion guard, monitoring-error alerts, test email; retention (scheduled,
 * batched, separate email retention, manual); email log export; screens and
 * capability / nonce enforcement.
 *
 * Runs in the throwaway WordPress of tests/sandbox.php:
 *
 *   MDWL_SB_WP=... MDWL_SB_PLUGINS=... MDWL_SB_TMP=... php tests/integration/test-phase9-alerts-retention.php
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

class MDWL_Test_Mailer extends WP_PHPMailer {
	public static $mode = 'ok';
	public static $sent = array();
	public static $type = '';
	public function postSend() {
		self::$type = $this->ContentType;
		if ( 'fail' === self::$mode ) {
			throw new PHPMailer\PHPMailer\Exception( 'SMTP Error: Could not connect to SMTP host.' );
		}
		self::$sent[] = array( 'subject' => $this->Subject, 'to' => array_column( $this->getToAddresses(), 0 ), 'body' => $this->Body );
		return true;
	}
}
$phpmailer = new MDWL_Test_Mailer( true );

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
/** Run an admin-post handler; returns 'die', the redirect URL, or ''. */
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
$editor = wp_insert_user( array( 'user_login' => 'sbeditor9', 'user_pass' => wp_generate_password(), 'user_email' => 'sbeditor9@example.com', 'role' => 'editor' ) );

$logs   = MDWL_Database::table( 'logs' );
$meta   = MDWL_Database::table( 'log_meta' );
$emails = MDWL_Database::table( 'email_logs' );
$queue  = MDWL_Database::table( 'alert_queue' );

$rows     = function ( $where = '1=1' ) use ( $wpdb, $queue ) { return $wpdb->get_results( "SELECT * FROM $queue WHERE $where ORDER BY id", ARRAY_A ); };
$q        = function ( $id ) use ( $wpdb, $queue ) { return $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $queue WHERE id = %d", $id ), ARRAY_A ); };
$last_log = function ( $key ) use ( $wpdb, $logs ) { return $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $logs WHERE event_key = %s ORDER BY id DESC LIMIT 1", $key ), ARRAY_A ); };
$n_email  = function () use ( $wpdb, $emails ) { return (int) $wpdb->get_var( "SELECT COUNT(*) FROM $emails" ); };
$event    = function ( $key, $obj = '7', $desc = 'Administrator account "boss" created' ) {
	return MDWL_Logger::log( array( 'event_key' => $key, 'object_type' => 'user', 'object_id' => $obj, 'description' => $desc, 'status' => 'warning', 'dedupe' => false ) );
};
/** Sender scheduled: Action Scheduler when loaded (WooCommerce), else WP-Cron. */
$woken = function () {
	return (bool) wp_next_scheduled( MDWL_Alerts::SEND_HOOK ) || ( function_exists( 'as_next_scheduled_action' ) && as_next_scheduled_action( MDWL_Alerts::SEND_HOOK, array(), 'mdwl' ) );
};
echo '    (alert sender uses ' . ( function_exists( 'as_schedule_single_action' ) ? 'Action Scheduler' : 'WP-Cron' ) . ")\n";
$past = function ( $id ) use ( $wpdb, $queue ) { $wpdb->update( $queue, array( 'scheduled_at' => gmdate( 'Y-m-d H:i:s', time() - 1 ) ), array( 'id' => $id ) ); };

// ================================================================ Defaults: nothing is sent.
$s = MDWL_Alerts::settings();
check( 'defaults: alerts off, no recipients, failed emails and WooCommerce in the digest', false === $s['enabled'] && array() === $s['recipients'] && 'digest' === $s['rules']['email_failed'] && 'digest' === $s['rules']['wc_refund'] && 'immediate' === $s['rules']['admin_accounts'] );
$event( 'security.admin_created' );
check( 'alerts off: a matching event queues nothing', ! $rows() );
check( 'activation schedules the hourly job', (bool) wp_next_scheduled( MDWL_Plugin::HOURLY_HOOK ) );

// ================================================================ Settings.
$saved = MDWL_Alerts::save( array( 'enabled' => '1', 'recipients' => "Ops@Example.com, not-an-email\nsec@example.com;ops@example.com", 'rules' => array( 'admin_accounts' => 'immediate', 'monitoring_error' => 'digest', 'theme_switched' => 'bogus' ), 'throttle_minutes' => '99999', 'subject_template' => '', 'body_template' => "<b>{description}</b>\n{link}" ) );
check( 'settings: recipients validated, lower-cased, de-duplicated', array( 'ops@example.com', 'sec@example.com' ) === $saved['recipients'] );
check( 'settings: invalid or unsubmitted modes become off; monitoring errors cannot be digested', 'immediate' === $saved['rules']['admin_accounts'] && 'off' === $saved['rules']['theme_switched'] && 'off' === $saved['rules']['monitoring_error'] && 'off' === $saved['rules']['plugin_deleted'] );
check( 'settings: throttle clamped, empty subject template restored, tags stripped from the body template', 1440 === $saved['throttle_minutes'] && MDWL_Alerts::DEFAULTS['subject_template'] === $saved['subject_template'] && false === strpos( $saved['body_template'], '<b>' ) );
$l = $last_log( 'system.alert_settings_changed' );
check( 'settings change logged as a warning (recipients changed), by this plugin', $l && 'warning' === $l['status'] && 'plugin:manpreetdev-web-logs' === $l['source'] );
$saved = MDWL_Alerts::save( array( 'enabled' => '1', 'recipients' => 'ops@example.com, sec@example.com', 'rules' => array_merge( MDWL_Alerts::DEFAULTS['rules'], array( 'email_failed' => 'immediate' ) ), 'throttle_minutes' => '60', 'email_failed_threshold' => '2', 'email_failed_window' => '60', 'body_template' => MDWL_Alerts::DEFAULTS['body_template'] ) );

// ================================================================ Immediate alert and sending.
$log_id = $event( 'security.admin_created', '41' );
$r      = $rows( "rule_key = 'admin_accounts'" );
check( 'matching event queued once, pending, linked to its log entry', 1 === count( $r ) && 'pending' === $r[0]['status'] && (int) $r[0]['log_id'] === (int) $log_id );
check( 'subject from the template; sender woken through WP-Cron', false !== strpos( $r[0]['subject'], 'Administrator account created' ) && $woken() );
$event( 'security.admin_created', '41' );
check( 'duplicate (same event and object within the throttle window) not queued', 1 === count( $rows( "rule_key = 'admin_accounts'" ) ) );
$event( 'security.admin_created', '42' );
check( 'same event for another object is queued', 2 === count( $rows( "rule_key = 'admin_accounts'" ) ) );
$event( 'user.login', '41' );
check( 'events no rule covers are never alerted', 2 === count( $rows() ) );

$emails_before = $n_email();
MDWL_Test_Mailer::$sent = array();
MDWL_Alerts::process();
$r = $rows( "rule_key = 'admin_accounts'" );
check( 'sender: both alerts sent once, status sent, one attempt', 2 === count( MDWL_Test_Mailer::$sent ) && 'sent' === $r[0]['status'] && 'sent' === $r[1]['status'] && 1 === (int) $r[0]['attempts'] && $r[0]['sent_at'] );
$m = MDWL_Test_Mailer::$sent[0];
check( 'alert email: to every recipient, body has description and a link to the entry', array( 'ops@example.com', 'sec@example.com' ) === $m['to'] && false !== strpos( $m['body'], 'Administrator account "boss" created' ) && false !== strpos( $m['body'], 'page=mdwl-logs&log=' . $log_id ) );
check( 'recursion guard: alert emails are not written to the email log', $emails_before === $n_email() );
MDWL_Alerts::process();
check( 'a sent alert is never sent again', 2 === count( MDWL_Test_Mailer::$sent ) );

// Two senders that picked up the same pending row: only the first claim wins.
$event( 'security.admin_created', '60' );
$stale = (object) $q( (int) $wpdb->get_var( "SELECT MAX(id) FROM $queue" ) );
$send  = new ReflectionMethod( 'MDWL_Alerts', 'send' );
$send->setAccessible( true );
MDWL_Test_Mailer::$sent = array();
$first  = $send->invoke( null, $stale );
$second = $send->invoke( null, $stale );
check( 'two senders holding the same queued row: sent once', true === $first && false === $second && 1 === count( MDWL_Test_Mailer::$sent ) );

// Alerts are plain text even when a site switches all mail to HTML.
$html_mail = function () { return 'text/html'; };
add_filter( 'wp_mail_content_type', $html_mail );
$event( 'security.admin_created', '61', '<img src=x onerror=alert(1)> created' );
MDWL_Alerts::process();
check( 'alert sent as text/plain despite a site-wide HTML filter', 'text/plain' === MDWL_Test_Mailer::$type );
remove_filter( 'wp_mail_content_type', $html_mail );
MDWL_Test_Mailer::$sent = array();

// Claimed rows are not sent twice; a stale claim is released by the hourly job.
$event( 'security.admin_deleted', '43', 'Administrator account deleted' );
$id = (int) $wpdb->get_var( "SELECT MAX(id) FROM $queue" );
$wpdb->update( $queue, array( 'status' => 'sending', 'updated_at' => gmdate( 'Y-m-d H:i:s', time() - 20 * MINUTE_IN_SECONDS ) ), array( 'id' => $id ) );
MDWL_Alerts::process();
check( 'a row another process claimed (sending) is skipped', 0 === count( MDWL_Test_Mailer::$sent ) );
MDWL_Alerts::hourly();
check( 'hourly job releases a stale claim and sends it', 'sent' === $q( $id )['status'] && 1 === count( MDWL_Test_Mailer::$sent ) );

// ================================================================ Retries.
MDWL_Test_Mailer::$mode = 'fail';
$emails_before          = $n_email();
$event( 'security.privilege_escalation', '50', 'User gained administrator capabilities' );
$id = (int) $wpdb->get_var( "SELECT MAX(id) FROM $queue" );
MDWL_Alerts::process();
$row = $q( $id );
check( 'failure 1: back to pending, attempt counted, error kept, retry in 5 minutes', 'pending' === $row['status'] && 1 === (int) $row['attempts'] && false !== strpos( $row['last_error'], 'SMTP' ) && abs( strtotime( $row['scheduled_at'] . ' UTC' ) - ( time() + 300 ) ) < 5 );
MDWL_Alerts::process();
check( 'not retried before it is due', 1 === (int) $q( $id )['attempts'] );
$past( $id );
MDWL_Alerts::process();
$row = $q( $id );
check( 'failure 2: retry in 30 minutes', 'pending' === $row['status'] && 2 === (int) $row['attempts'] && abs( strtotime( $row['scheduled_at'] . ' UTC' ) - ( time() + 1800 ) ) < 5 );
$past( $id );
MDWL_Alerts::process();
$row = $q( $id );
$l   = $last_log( 'system.alert_failed' );
check( 'failure 3: gives up (failed) and records system.alert_failed', 'failed' === $row['status'] && 3 === (int) $row['attempts'] && $l && (string) $id === $l['object_id'] && 'failure' === $l['status'] );
check( 'failing alerts: no email log rows, no email.failed events, no alert about the alert', $emails_before === $n_email() && ! $wpdb->get_var( $wpdb->prepare( "SELECT 1 FROM $logs WHERE event_key = 'email.failed' AND id > %d", (int) $log_id ) ) && 0 === count( $rows( "log_id = " . (int) $l['id'] ) ) );
MDWL_Test_Mailer::$mode = 'ok';
MDWL_Test_Mailer::$sent = array();
$past( $id );
MDWL_Alerts::process();
check( 'a failed alert is not retried after the last attempt', ! MDWL_Test_Mailer::$sent );

// Under Action Scheduler, a retry is scheduled from inside the running send action.
if ( function_exists( 'as_get_scheduled_actions' ) && class_exists( 'ActionScheduler' ) ) {
	MDWL_Test_Mailer::$mode = 'fail';
	as_unschedule_all_actions( MDWL_Alerts::SEND_HOOK, array(), 'mdwl' );
	$event( 'security.privilege_escalation', '51', 'User gained administrator capabilities' );
	$ids = as_get_scheduled_actions( array( 'hook' => MDWL_Alerts::SEND_HOOK, 'group' => 'mdwl', 'status' => ActionScheduler_Store::STATUS_PENDING ), 'ids' );
	ActionScheduler::runner()->process_action( reset( $ids ), 'mdwl-test' );
	$next = as_next_scheduled_action( MDWL_Alerts::SEND_HOOK, array(), 'mdwl' );
	check( 'Action Scheduler: the send ran, failed, and its retry was scheduled in 5 minutes', 1 === count( $ids ) && is_int( $next ) && abs( $next - ( time() + 300 ) ) < 10 );
	MDWL_Test_Mailer::$mode = 'ok';
}

// ================================================================ Email failure threshold (site emails, not alerts).
MDWL_Test_Mailer::$mode = 'fail';
wp_mail( 'customer@example.com', 'Order 1', 'x' );
check( 'one failed site email: logged, below the threshold, no alert', 'failed' === $wpdb->get_var( "SELECT status FROM $emails ORDER BY id DESC LIMIT 1" ) && ! $rows( "rule_key = 'email_failed'" ) );
wp_mail( 'customer@example.com', 'Order 2', 'x' );
check( 'threshold reached: one alert queued', 1 === count( $rows( "rule_key = 'email_failed'" ) ) );
wp_mail( 'customer@example.com', 'Order 3', 'x' );
check( 'more failures within the throttle window: no second alert', 1 === count( $rows( "rule_key = 'email_failed'" ) ) );
MDWL_Test_Mailer::$mode = 'ok';

// ================================================================ Digest.
MDWL_Alerts::process(); // Send the email-failure alert queued above.
check( 'email-failure alert sent', 'sent' === $rows( "rule_key = 'email_failed'" )[0]['status'] );
MDWL_Test_Mailer::$sent = array();
$event( 'woocommerce.refund_created', '900', 'Refund #900 created for order #899' );
$event( 'woocommerce.payment_failed', '901', 'Payment failed for order #901' );
$d = $rows( "status = 'digest'" );
check( 'digest-mode events wait for the digest', 2 === count( $d ) );
update_option( MDWL_Alerts::LAST_DIGEST, time(), false );
MDWL_Alerts::maybe_digest();
check( 'daily digest not sent again within the day', 2 === count( $rows( "status = 'digest'" ) ) );
MDWL_Alerts::maybe_digest( true );
MDWL_Alerts::process();
$dg = $rows( "rule_key = 'digest'" );
check( 'digest: one email listing both events; collected rows marked digested', 1 === count( $dg ) && 'sent' === $dg[0]['status'] && 1 === count( MDWL_Test_Mailer::$sent ) && false !== strpos( MDWL_Test_Mailer::$sent[0]['body'], 'Refund #900' ) && false !== strpos( MDWL_Test_Mailer::$sent[0]['body'], 'Payment failed for order #901' ) && ! $rows( "status = 'digest'" ) && 2 === count( $rows( "status = 'digested'" ) ) );
check( 'digest subject counts the events', false !== strpos( $dg[0]['subject'], '2 events' ) );
MDWL_Alerts::maybe_digest( true );
check( 'nothing to digest: no empty digest email', 1 === count( $rows( "rule_key = 'digest'" ) ) );

// ================================================================ Monitoring errors.
MDWL_Alerts::save( array_merge( MDWL_Alerts::settings(), array( 'rules' => array_merge( MDWL_Alerts::settings()['rules'], array( 'monitoring_error' => 'immediate' ) ), 'recipients' => 'ops@example.com', 'enabled' => '1' ) ) );
set_transient( MDWL_Logger::ERROR_TRANSIENT, array( 'message' => 'Table full; Authorization: Bearer abcdef0123456789xyz', 'time' => time() ), DAY_IN_SECONDS );
MDWL_Alerts::check_errors();
MDWL_Alerts::check_errors();
$e = $rows( "rule_key = 'monitoring_error'" );
check( 'logging error: one alert, not repeated for the same error', 1 === count( $e ) );
check( 'logging error alert masks secrets', false !== strpos( $e[0]['payload'], 'Table full' ) && false === strpos( $e[0]['payload'], 'abcdef0123456789xyz' ) );
delete_transient( MDWL_Logger::ERROR_TRANSIENT );

// ================================================================ Test email and disabling.
MDWL_Test_Mailer::$sent = array();
check( 'test email: sent and recorded in the history', true === MDWL_Alerts::send_test() && 1 === count( MDWL_Test_Mailer::$sent ) && 'sent' === $rows( "rule_key = 'test'" )[0]['status'] );
MDWL_Alerts::save( array_merge( MDWL_Alerts::settings(), array( 'enabled' => '', 'recipients' => 'ops@example.com' ) ) );
$before = count( $rows() );
$event( 'security.admin_created', '77' );
check( 'alerts turned off: nothing queued', $before === count( $rows() ) );
MDWL_Alerts::save( array_merge( MDWL_Alerts::settings(), array( 'enabled' => '1', 'recipients' => '' ) ) );
check( 'test email without recipients refused', null === MDWL_Alerts::send_test() );
MDWL_Alerts::save( array_merge( MDWL_Alerts::settings(), array( 'enabled' => '1', 'recipients' => 'ops@example.com' ) ) );

// ================================================================ Retention.
$old = gmdate( 'Y-m-d H:i:s', time() - 100 * DAY_IN_SECONDS );
$mid = gmdate( 'Y-m-d H:i:s', time() - 40 * DAY_IN_SECONDS );
$ins = function ( $when, $n ) use ( $wpdb, $logs, $meta ) {
	for ( $i = 0; $i < $n; $i++ ) {
		$wpdb->insert( $logs, array( 'event_key' => 'test.old', 'event_category' => 'test', 'event_action' => 'old', 'description' => 'old', 'created_at' => $when ) );
		$wpdb->insert( $meta, array( 'log_id' => $wpdb->insert_id, 'meta_key' => 'k', 'meta_value' => 'v' ) );
	}
};
$ins( $old, 3 );
$ins( $mid, 2 );
$wpdb->insert( $emails, array( 'recipients' => '[]', 'subject' => 'old mail', 'status' => 'accepted', 'created_at' => $old, 'updated_at' => $old ) );
$wpdb->insert( $queue, array( 'rule_key' => 'test', 'recipients' => '[]', 'subject' => 'old alert', 'status' => 'sent', 'scheduled_at' => $old, 'created_at' => $old, 'updated_at' => $old ) );
$count = function ( $t, $w ) use ( $wpdb ) { return (int) $wpdb->get_var( "SELECT COUNT(*) FROM $t WHERE $w" ); };
$orphans = function () use ( $wpdb, $logs, $meta ) { return (int) $wpdb->get_var( "SELECT COUNT(*) FROM $meta m LEFT JOIN $logs l ON l.id = m.log_id WHERE l.id IS NULL" ); };

$done = MDWL_Log_Cleanup::run();
check( 'retention unlimited by default: no activity or email entries deleted; alert history over 90 days pruned', 5 === $count( $logs, "event_key = 'test.old'" ) && 1 === $count( $emails, "subject = 'old mail'" ) && 0 === $count( $queue, "subject = 'old alert'" ) && 0 === $done['activity'] );
$new = MDWL_Admin::save_settings( array_merge( MDWL_Plugin::settings(), array( 'retention_days' => '45', 'email_retention_days' => '7' ) ) );
check( 'retention setting: values outside the list are refused', 0 === $new['retention_days'] && 0 === $new['email_retention_days'] );
$new = MDWL_Admin::save_settings( array_merge( MDWL_Plugin::settings(), array( 'retention_days' => '90', 'email_retention_days' => '0' ) ) );
check( 'retention shortened: settings change logged as a warning', 90 === $new['retention_days'] && 'warning' === $last_log( 'system.settings_changed' )['status'] );
$done = MDWL_Log_Cleanup::run();
check( 'retention 90 days: only older activity entries and their details deleted', 3 === $done['activity'] && 0 === $count( $logs, "event_key = 'test.old' AND created_at = '$old'" ) && 2 === $count( $logs, "event_key = 'test.old'" ) && 0 === $orphans() );
check( 'email log has its own retention (still unlimited)', 1 === $count( $emails, "subject = 'old mail'" ) );
$l = $last_log( 'system.logs_cleaned' );
check( 'cleanup recorded with counts and the last-run summary stored', $l && false !== strpos( $l['description'], '3 activity' ) && 3 === get_option( MDWL_Log_Cleanup::LAST_OPTION )['activity'] );
MDWL_Admin::save_settings( array_merge( MDWL_Plugin::settings(), array( 'retention_days' => '0', 'email_retention_days' => '30' ) ) );
$done = MDWL_Log_Cleanup::run();
check( 'email retention 30 days: old email entry deleted, activity untouched', 1 === $done['email'] && 0 === $count( $emails, "subject = 'old mail'" ) && 2 === $count( $logs, "event_key = 'test.old'" ) );
$before = $count( $logs, '1=1' );
MDWL_Log_Cleanup::run();
check( 'nothing to delete: no cleanup entry logged', $before === $count( $logs, '1=1' ) );

// Batches: a large backlog is deleted in steps and continues in the background.
$wpdb->query( 'SET SESSION cte_max_recursion_depth = 30000' );
$wpdb->query( $wpdb->prepare( "INSERT INTO $logs (event_key, event_category, event_action, description, created_at) WITH RECURSIVE seq (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 21500) SELECT 'test.bulk', 'test', 'bulk', 'bulk', %s FROM seq", $old ) );
list( $n1, $more1 ) = MDWL_Log_Cleanup::purge( 'activity', gmdate( 'Y-m-d H:i:s', time() - 90 * DAY_IN_SECONDS ), 1 );
check( 'purge works in batches of 1000 and reports what is left', 1000 === $n1 && true === $more1 );
MDWL_Admin::save_settings( array_merge( MDWL_Plugin::settings(), array( 'retention_days' => '90' ) ) );
wp_clear_scheduled_hook( MDWL_Log_Cleanup::CONTINUE_HOOK );
$t0   = microtime( true );
$done = MDWL_Log_Cleanup::run();
$secs = microtime( true ) - $t0;
check( 'scheduled run stops after 20 batches and schedules a continuation', 20000 === $done['activity'] && (bool) wp_next_scheduled( MDWL_Log_Cleanup::CONTINUE_HOOK ) );
echo '    (20,000 rows deleted in ' . round( $secs, 2 ) . "s)\n";
wp_clear_scheduled_hook( MDWL_Log_Cleanup::CONTINUE_HOOK );
$done = MDWL_Log_Cleanup::run();
check( 'continuation deletes the rest and stops', 500 === $done['activity'] && ! wp_next_scheduled( MDWL_Log_Cleanup::CONTINUE_HOOK ) && 0 === $count( $logs, "event_key = 'test.bulk'" ) );
MDWL_Admin::save_settings( array_merge( MDWL_Plugin::settings(), array( 'retention_days' => '0', 'email_retention_days' => '0' ) ) );

// Manual cleanup through the handler.
$nonce = wp_create_nonce( MDWL_Log_Cleanup::ACTION );
wp_set_current_user( $editor );
check( 'manual cleanup refused without mdwl_delete_logs', 'die' === handler( array( 'MDWL_Log_Cleanup', 'handle_request' ), array( '_wpnonce' => wp_create_nonce( MDWL_Log_Cleanup::ACTION ), 'target' => 'activity', 'older_than' => '0', 'confirm' => '1' ) ) );
wp_set_current_user( $admin->ID );
check( 'manual cleanup refused with a bad nonce', 'die' === handler( array( 'MDWL_Log_Cleanup', 'handle_request' ), array( '_wpnonce' => 'nope', 'target' => 'activity', 'older_than' => '0', 'confirm' => '1' ) ) );
$before = $count( $logs, '1=1' );
$url    = handler( array( 'MDWL_Log_Cleanup', 'handle_request' ), array( '_wpnonce' => $nonce, 'target' => 'activity', 'older_than' => '30' ) );
check( 'manual cleanup without the confirmation box deletes nothing', false !== strpos( $url, 'mdwl_cleanup=unconfirmed' ) && $before === $count( $logs, '1=1' ) );
$url = handler( array( 'MDWL_Log_Cleanup', 'handle_request' ), array( '_wpnonce' => $nonce, 'target' => 'activity', 'older_than' => '13', 'confirm' => '1' ) );
check( 'manual cleanup with an age not offered deletes nothing', false !== strpos( $url, 'mdwl_cleanup=unconfirmed' ) && $before === $count( $logs, '1=1' ) );
$url = handler( array( 'MDWL_Log_Cleanup', 'handle_request' ), array( '_wpnonce' => $nonce, 'target' => 'activity', 'older_than' => '30', 'confirm' => '1' ) );
check( 'manual cleanup older than 30 days: the 40-day-old entries deleted', false !== strpos( $url, 'mdwl_cleanup=done&deleted=2' ) && 0 === $count( $logs, "event_key = 'test.old'" ) );
$l = $last_log( 'system.logs_deleted' );
check( 'manual deletion recorded as a warning with the user who did it', $l && 'warning' === $l['status'] && (int) $admin->ID === (int) $l['user_id'] );
$url = handler( array( 'MDWL_Log_Cleanup', 'handle_request' ), array( '_wpnonce' => $nonce, 'target' => 'activity', 'older_than' => '0', 'confirm' => '1' ) );
$all = $wpdb->get_col( "SELECT event_key FROM $logs" );
check( 'delete all: only the record of the deletion remains', array( 'system.logs_deleted' ) === $all && 0 === $orphans() );

// ================================================================ Email log export.
wp_mail( 'client@example.com', '=HYPERLINK("http://x")', 'body', array( 'X-Custom: 1' ) );
$export = function ( $format, $sensitive, $filters = array() ) {
	$fh = fopen( 'php://memory', 'w+' );
	$n  = MDWL_Exporter::write( $fh, $format, $filters, $sensitive, 'email' );
	rewind( $fh );
	$out = stream_get_contents( $fh );
	fclose( $fh );
	return array( $n, $out );
};
list( $n, $csv ) = $export( 'csv', false );
$lines           = array_map( function ( $l ) { return str_getcsv( $l, ',', '"', '' ); }, array_filter( explode( "\n", substr( $csv, 3 ) ) ) );
check( 'email CSV: one row per email, no headers or body column without the sensitive capability', $n === $n_email() && $lines[0] === MDWL_Exporter::EMAIL_COLUMNS );
check( 'email CSV: formula in a subject neutralised', false !== strpos( $csv, "'=HYPERLINK" ) );
list( $n, $json ) = $export( 'json', true, array( 'subject' => 'HYPERLINK' ) );
$data             = json_decode( $json, true );
check( 'email JSON: filtered, recipients and headers decoded, sensitive columns present', 1 === $n && is_array( $data ) && array( 'client@example.com' ) === $data[0]['recipients']['to'] && is_array( $data[0]['headers'] ) && array_key_exists( 'body_preview', $data[0] ) && is_int( $data[0]['attachment_count'] ) );
$_GET = array( 'log' => 'email', 'format' => 'csv' );
$wpdb->query( "DELETE FROM $logs" );
MDWL_Exporter::log_export( 'csv', array(), 3, 'email' );
$l = $last_log( 'system.logs_exported' );
check( 'email export recorded', $l && 'email_log' === $l['object_type'] && false !== strpos( $l['description'], 'email log entries' ) );
wp_set_current_user( $editor );
check( 'email export refused without mdwl_export_logs', 'die' === handler( array( 'MDWL_Exporter', 'handle_request' ), array( '_wpnonce' => wp_create_nonce( MDWL_Exporter::ACTION ), 'log' => 'email' ) ) );

// ================================================================ Handlers and screens.
check( 'alert settings refused without mdwl_manage_alerts', 'die' === handler( array( 'MDWL_Alerts', 'handle_save' ), array( '_wpnonce' => wp_create_nonce( MDWL_Alerts::SAVE_ACTION ), 'enabled' => '' ) ) && true === MDWL_Alerts::settings()['enabled'] );
check( 'test email refused without mdwl_manage_alerts', 'die' === handler( array( 'MDWL_Alerts', 'handle_test' ), array( '_wpnonce' => wp_create_nonce( MDWL_Alerts::TEST_ACTION ) ) ) );
wp_set_current_user( $admin->ID );
check( 'alert settings refused with a bad nonce', 'die' === handler( array( 'MDWL_Alerts', 'handle_save' ), array( '_wpnonce' => 'x', 'enabled' => '' ) ) && true === MDWL_Alerts::settings()['enabled'] );
$url = handler( array( 'MDWL_Alerts', 'handle_save' ), array( '_wpnonce' => wp_create_nonce( MDWL_Alerts::SAVE_ACTION ), 'enabled' => '1', 'recipients' => 'ops@example.com', 'rules' => MDWL_Alerts::DEFAULTS['rules'], 'throttle_minutes' => '30' ) );
check( 'alert settings saved through the handler', false !== strpos( $url, 'page=mdwl-alerts&updated=1' ) && 30 === MDWL_Alerts::settings()['throttle_minutes'] );
$url = handler( array( 'MDWL_Alerts', 'handle_test' ), array( '_wpnonce' => wp_create_nonce( MDWL_Alerts::TEST_ACTION ) ) );
check( 'test email through the handler', false !== strpos( $url, 'mdwl_test=1' ) );

set_current_screen( 'toplevel_page_mdwl-overview' );
$render = function ( $page, $get = array() ) {
	$_GET = $_REQUEST = array_merge( array( 'page' => $page ), $get );
	$GLOBALS['mdwl_php_errors'] = array();
	ob_start();
	MDWL_Admin::render();
	return ob_get_clean();
};
$html = $render( 'mdwl-alerts', array( 'mdwl_test' => '1' ) );
check( 'Email Alerts screen: settings, every rule, test button, history; no "planned" notice', false !== strpos( $html, 'name="recipients"' ) && 9 === substr_count( $html, 'name="rules[' ) && false !== strpos( $html, 'Send test email' ) && false !== strpos( $html, 'Notification history' ) && false !== strpos( $html, 'Accepted by mail transport' ) && false === strpos( $html, 'Planned for development phase' ) && false !== strpos( $html, 'Test alert sent' ) );
check( 'Email Alerts screen: no PHP warnings', ! $GLOBALS['mdwl_php_errors'] );
$html = $render( 'mdwl-database', array( 'mdwl_cleanup' => 'done', 'deleted' => '5' ) );
check( 'Database screen: storage, retention, last cleanup, next run, manual cleanup form', false !== strpos( $html, 'Storage' ) && false !== strpos( $html, 'Last automatic cleanup' ) && false !== strpos( $html, 'Next run' ) && false !== strpos( $html, 'name="older_than"' ) && false !== strpos( $html, '5 entries deleted' ) && false === strpos( $html, 'Planned for development phase' ) );
check( 'Database screen: no PHP warnings', ! $GLOBALS['mdwl_php_errors'] );
$html = $render( 'mdwl-settings' );
check( 'Settings: both retention selects offered with every period', false !== strpos( $html, 'name="retention_days"' ) && false !== strpos( $html, 'name="email_retention_days"' ) && 2 === substr_count( $html, '<option value="365"' ) && 2 === substr_count( $html, '<option value="0"' ) );
$html = $render( 'mdwl-email' );
check( 'Email Monitoring screen: export buttons for the email log', false !== strpos( $html, 'log=email' ) && false !== strpos( $html, 'Export CSV' ) );
check( 'Email Monitoring screen: no PHP warnings', ! $GLOBALS['mdwl_php_errors'] );
$u = new WP_User( $editor );
$u->add_cap( MDWL_Permissions::MANAGE_SETTINGS );
wp_set_current_user( $editor );
$html = $render( 'mdwl-database' );
check( 'Database screen without mdwl_delete_logs: no manual cleanup form', false !== strpos( $html, 'Retention' ) && false === strpos( $html, 'name="older_than"' ) );
wp_set_current_user( $admin->ID );

// ================================================================ Deactivation.
wp_schedule_single_event( time() + 60, MDWL_Alerts::SEND_HOOK );
MDWL_Alerts::wake( time() + 120 );
check( 'sender pending before deactivation', $woken() );
MDWL_Deactivator::deactivate( false );
check( 'deactivation removes the hourly job and the sender (WP-Cron and Action Scheduler); keeps the queue', ! wp_next_scheduled( MDWL_Plugin::HOURLY_HOOK ) && ! $woken() && $count( $queue, '1=1' ) > 0 );
MDWL_Plugin::schedule();
check( 'admin visit re-creates the hourly job', (bool) wp_next_scheduled( MDWL_Plugin::HOURLY_HOOK ) );

require_once ABSPATH . 'wp-admin/includes/user.php';
wp_delete_user( $editor );
mdwl_test_finish();
