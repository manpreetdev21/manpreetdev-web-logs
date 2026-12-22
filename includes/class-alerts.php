<?php
/**
 * Email alerts: rules matched against logged events, a queue with retries, digests,
 * a test email and notification history (the mdwl_alert_queue table).
 *
 * Off by default and sends nothing until an administrator enables it and adds
 * recipients. Alerts go through wp_mail(), but are never written to the email log
 * and never raise alerts themselves, so a failing alert cannot start a loop.
 * The same alert (rule and object) is sent at most once per throttle window.
 * Sending runs in the background: Action Scheduler when it is loaded, else WP-Cron.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Alerts {

	const OPTION       = 'mdwl_alert_settings';
	const SEND_HOOK    = 'mdwl_send_alerts';
	const SAVE_ACTION  = 'mdwl_save_alerts';
	const TEST_ACTION  = 'mdwl_test_alert';
	const LAST_DIGEST  = 'mdwl_last_digest';
	const LAST_ERROR   = 'mdwl_last_error_alert';
	const MAX_ATTEMPTS = 3;
	/** Wait before retry 1 and retry 2, in seconds. */
	const RETRY_DELAYS = array( 300, 1800 );
	const BATCH        = 20;
	const DIGEST_MAX   = 200;
	const SELF         = 'plugin:manpreetdev-web-logs';

	/** Rule => event keys that trigger it. monitoring_error comes from the logger and database. */
	const RULES = array(
		'admin_accounts'    => array( 'security.admin_created', 'security.admin_deleted', 'security.super_admin_granted', 'security.super_admin_revoked' ),
		'role_escalation'   => array( 'security.privilege_escalation', 'security.privileged_registration' ),
		'plugin_deleted'    => array( 'plugin.deleted' ),
		'theme_switched'    => array( 'theme.switched' ),
		'failed_logins'     => array( 'security.repeated_login_failures' ),
		'wc_refund'         => array( 'woocommerce.refund_created' ),
		'wc_payment_failed' => array( 'woocommerce.payment_failed' ),
		'email_failed'      => array( 'email.failed' ),
		'malware_threat'    => array( 'scanner.threat_detected' ),
		'malware_suspicious' => array( 'scanner.suspicious_file' ),
		'monitoring_error'  => array(),
	);

	const DEFAULTS = array(
		'enabled'                => false,
		'recipients'             => array(),
		'rules'                  => array(
			'admin_accounts'    => 'immediate',
			'role_escalation'   => 'immediate',
			'plugin_deleted'    => 'immediate',
			'theme_switched'    => 'immediate',
			'failed_logins'     => 'immediate',
			'wc_refund'         => 'digest',
			'wc_payment_failed' => 'digest',
			'email_failed'      => 'digest',
			'malware_threat'    => 'immediate',
			'malware_suspicious' => 'off',
			'monitoring_error'  => 'immediate',
		),
		'digest_frequency'       => 'daily',
		'throttle_minutes'       => 60,
		'email_failed_threshold' => 3,
		'email_failed_window'    => 60,
		'subject_template'       => '[{site}] {event}',
		'body_template'          => "{description}\n\nEvent: {event} ({event_key})\nTime: {time}\nUser: {user}\nIP address: {ip}\nSource: {source}\nStatus: {status}\n\nDetails: {link}",
	);

	/** @var bool True while this class is calling wp_mail(). */
	private static $sending = false;

	public static function init() {
		MDWL_Logger::register_events( array( __CLASS__, 'register_events' ) );
		add_action( 'mdwl_event_logged', array( __CLASS__, 'on_event' ), 10, 2 );
		add_action( self::SEND_HOOK, array( __CLASS__, 'process' ) );
		add_action( MDWL_Plugin::HOURLY_HOOK, array( __CLASS__, 'hourly' ) );
		add_action( 'admin_post_' . self::SAVE_ACTION, array( __CLASS__, 'handle_save' ) );
		add_action( 'admin_post_' . self::TEST_ACTION, array( __CLASS__, 'handle_test' ) );
	}

	/** Event types and their translated labels (run once translations may load). */
	public static function register_events() {
		MDWL_Logger::register_event( 'system.alert_settings_changed', array( 'event_category' => 'system', 'label' => __( 'Alert settings changed', 'manpreetdev-web-logs' ) ) );
		MDWL_Logger::register_event( 'system.alert_failed', array( 'event_category' => 'system', 'label' => __( 'Alert email could not be sent', 'manpreetdev-web-logs' ) ) );
	}

	/** Whether an alert is being sent right now (the email monitor skips these emails). */
	public static function sending() {
		return self::$sending;
	}

	/** @return array Settings merged over defaults. */
	public static function settings() {
		$s          = get_option( self::OPTION, array() );
		$s          = array_merge( self::DEFAULTS, is_array( $s ) ? $s : array() );
		$s['rules'] = array_merge( self::DEFAULTS['rules'], is_array( $s['rules'] ) ? $s['rules'] : array() );
		return $s;
	}

	/** @return array rule => label. */
	public static function rule_labels() {
		return array(
			'admin_accounts'    => __( 'Administrator account created or deleted', 'manpreetdev-web-logs' ),
			'role_escalation'   => __( 'Role escalation (a user gains administrator-level capabilities)', 'manpreetdev-web-logs' ),
			'plugin_deleted'    => __( 'Plugin deleted', 'manpreetdev-web-logs' ),
			'theme_switched'    => __( 'Theme switched', 'manpreetdev-web-logs' ),
			'failed_logins'     => __( 'Repeated failed logins', 'manpreetdev-web-logs' ),
			'wc_refund'         => __( 'WooCommerce refund', 'manpreetdev-web-logs' ),
			'wc_payment_failed' => __( 'WooCommerce payment failed', 'manpreetdev-web-logs' ),
			'email_failed'      => __( 'Email transport failures', 'manpreetdev-web-logs' ),
			'malware_threat'    => __( 'Malware scanner: high-risk threat or modified core file found', 'manpreetdev-web-logs' ),
			'malware_suspicious' => __( 'Malware scanner: suspicious file found', 'manpreetdev-web-logs' ),
			'monitoring_error'  => __( 'Activity log cannot record events (database or logging error)', 'manpreetdev-web-logs' ),
			'digest'            => __( 'Digest', 'manpreetdev-web-logs' ),
			'test'              => __( 'Test email', 'manpreetdev-web-logs' ),
		);
	}

	/** @return string[] Modes a rule accepts. Monitoring errors are urgent: no digest. */
	public static function modes( $rule ) {
		return 'monitoring_error' === $rule ? array( 'off', 'immediate' ) : array( 'off', 'immediate', 'digest' );
	}

	private static function now() {
		return gmdate( 'Y-m-d H:i:s' );
	}

	/* ================================================================ Matching. */

	/**
	 * mdwl_event_logged: queue an alert when a rule matches. Runs inside the logger,
	 * so nothing done here is logged; errors are swallowed so logging never breaks.
	 *
	 * @param int   $log_id Log id.
	 * @param array $row    Stored (masked) row.
	 */
	public static function on_event( $log_id, $row ) {
		if ( ! is_array( $row ) || empty( $row['event_key'] ) || ( isset( $row['source_method'] ) && 'import' === $row['source_method'] ) ) {
			return;
		}
		try {
			$rule = '';
			foreach ( self::RULES as $r => $keys ) {
				if ( in_array( $row['event_key'], $keys, true ) ) {
					$rule = $r;
					break;
				}
			}
			$s = $rule ? self::settings() : null;
			if ( ! $rule || ! $s['enabled'] || ! $s['recipients'] || 'off' === $s['rules'][ $rule ] ) {
				return;
			}
			if ( 'email_failed' === $rule ) {
				if ( self::recent_email_failures( (int) $s['email_failed_window'] ) < (int) $s['email_failed_threshold'] ) {
					return;
				}
				$dedupe = 'email_failed'; // One alert per throttle window, however many emails fail.
			} else {
				$dedupe = $rule . ':' . md5( $row['event_key'] . '|' . $row['object_type'] . '|' . $row['object_id'] );
			}
			if ( self::throttled( $dedupe, (int) $s['throttle_minutes'] ) ) {
				return;
			}
			self::queue( $rule, (int) $log_id, $dedupe, self::payload( (int) $log_id, $row ), 'digest' === $s['rules'][ $rule ] ? 'digest' : 'pending', $s );
		} catch ( Throwable $e ) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement -- an alert problem must never stop logging.
		}
	}

	/** @return array What an alert says about an event. */
	private static function payload( $log_id, $row ) {
		$reg = MDWL_Logger::registered_events();
		$get = function ( $k ) use ( $row ) {
			return isset( $row[ $k ] ) ? (string) $row[ $k ] : '';
		};
		return array(
			'log_id'      => $log_id,
			'event_key'   => $get( 'event_key' ),
			'event'       => isset( $reg[ $row['event_key'] ]['label'] ) && '' !== $reg[ $row['event_key'] ]['label'] ? $reg[ $row['event_key'] ]['label'] : $get( 'event_key' ),
			'description' => $get( 'description' ),
			'created_at'  => $get( 'created_at' ),
			'user'        => $get( 'username' ),
			'ip'          => $get( 'ip_address' ),
			'source'      => $get( 'source' ),
			'status'      => $get( 'status' ),
		);
	}

	/** Failed emails recorded in the last $minutes (alert emails are never recorded). */
	private static function recent_email_failures( $minutes ) {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . MDWL_Database::table( 'email_logs' ) . " WHERE status = 'failed' AND created_at >= %s", gmdate( 'Y-m-d H:i:s', time() - $minutes * MINUTE_IN_SECONDS ) ) ); // phpcs:ignore WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
	}

	/** Whether the same alert was queued within the throttle window. */
	private static function throttled( $dedupe, $minutes ) {
		global $wpdb;
		return $minutes > 0 && (bool) $wpdb->get_var( $wpdb->prepare( 'SELECT 1 FROM ' . MDWL_Database::table( 'alert_queue' ) . ' WHERE dedupe_key = %s AND created_at >= %s LIMIT 1', $dedupe, gmdate( 'Y-m-d H:i:s', time() - $minutes * MINUTE_IN_SECONDS ) ) ); // phpcs:ignore WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
	}

	/* ================================================================ Queue. */

	/**
	 * @param string $rule    Rule key, 'digest' or 'test'.
	 * @param int    $log_id  Log id (0 = none).
	 * @param string $dedupe  Dedupe key.
	 * @param array  $payload Event fields, or [ 'text' => body ] for digests and tests.
	 * @param string $status  pending (send now) or digest (wait for the digest).
	 * @param array  $s       Settings.
	 * @return int Queue id, 0 when it could not be stored.
	 */
	private static function queue( $rule, $log_id, $dedupe, $payload, $status, $s ) {
		global $wpdb;
		$subject = isset( $payload['subject'] ) ? $payload['subject'] : self::render( $s['subject_template'], $payload );
		unset( $payload['subject'] );
		$ok = $wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			MDWL_Database::table( 'alert_queue' ),
			array(
				'rule_key'     => $rule,
				'log_id'       => $log_id,
				'dedupe_key'   => $dedupe,
				'recipients'   => wp_json_encode( array_values( $s['recipients'] ) ),
				'subject'      => mb_substr( str_replace( array( "\r", "\n" ), ' ', $subject ), 0, 200 ),
				'payload'      => wp_json_encode( $payload ),
				'status'       => $status,
				'attempts'     => 0,
				'scheduled_at' => self::now(),
				'created_at'   => self::now(),
				'updated_at'   => self::now(),
			)
		);
		if ( ! $ok ) {
			return 0;
		}
		if ( 'pending' === $status ) {
			self::wake( time() );
		}
		return (int) $wpdb->insert_id;
	}

	/** Fill a template's {placeholders}. */
	public static function render( $template, $p ) {
		$p = array_merge( array_fill_keys( array( 'event', 'event_key', 'description', 'created_at', 'user', 'ip', 'source', 'status', 'log_id' ), '' ), (array) $p );
		return strtr(
			(string) $template,
			array(
				'{site}'        => wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ),
				'{event}'       => $p['event'],
				'{event_key}'   => $p['event_key'],
				'{description}' => $p['description'],
				'{time}'        => $p['created_at'] ? wp_date( 'Y-m-d H:i:s T', strtotime( $p['created_at'] . ' UTC' ) ) : '',
				'{user}'        => '' !== $p['user'] ? $p['user'] : '—',
				'{ip}'          => '' !== $p['ip'] ? $p['ip'] : '—',
				'{source}'      => $p['source'],
				'{status}'      => $p['status'],
				'{link}'        => $p['log_id'] ? add_query_arg( array( 'page' => 'mdwl-logs', 'log' => (int) $p['log_id'] ), admin_url( 'admin.php' ) ) : '',
			)
		);
	}

	/**
	 * Make sure the sender runs at or before $ts: Action Scheduler when it is ready, else WP-Cron.
	 *
	 * @param int $ts Unix time.
	 */
	public static function wake( $ts ) {
		if ( function_exists( 'as_schedule_single_action' ) && did_action( 'action_scheduler_init' ) ) {
			$next = as_next_scheduled_action( self::SEND_HOOK, array(), 'mdwl' );
			// true = a send is running. From inside that run, schedule the next one or retries wait for the hourly job.
			if ( true === $next ? ! doing_action( self::SEND_HOOK ) : ( $next && $next <= $ts ) ) {
				return;
			}
			as_schedule_single_action( $ts, self::SEND_HOOK, array(), 'mdwl' );
			return;
		}
		$next = wp_next_scheduled( self::SEND_HOOK );
		if ( $next && $next <= $ts ) {
			return;
		}
		if ( $next ) {
			wp_unschedule_event( $next, self::SEND_HOOK );
		}
		wp_schedule_single_event( $ts, self::SEND_HOOK );
	}

	/** Background sender: due alerts, a batch at a time, each row claimed so no alert goes twice. */
	public static function process() {
		global $wpdb;
		$t    = MDWL_Database::table( 'alert_queue' );
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $t WHERE status = 'pending' AND scheduled_at <= %s ORDER BY id LIMIT %d", self::now(), self::BATCH ) ); // phpcs:ignore WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
		foreach ( (array) $rows as $row ) {
			self::send( $row );
		}
		$next = $wpdb->get_var( "SELECT MIN(scheduled_at) FROM $t WHERE status = 'pending'" ); // phpcs:ignore WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
		if ( $next ) {
			self::wake( max( time(), (int) strtotime( $next . ' UTC' ) ) );
		}
	}

	/**
	 * Claim and send one queued alert; on failure schedule a retry or give up.
	 *
	 * @param object $row Queue row.
	 * @return bool Sent (accepted by the mail transport).
	 */
	private static function send( $row ) {
		global $wpdb;
		$t = MDWL_Database::table( 'alert_queue' );
		if ( 1 !== $wpdb->update( $t, array( 'status' => 'sending', 'updated_at' => self::now() ), array( 'id' => $row->id, 'status' => 'pending' ) ) ) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			return false; // Another process took it.
		}
		$payload    = (array) json_decode( (string) $row->payload, true );
		$recipients = array_filter( (array) json_decode( (string) $row->recipients, true ), 'is_email' );
		$body       = isset( $payload['text'] ) ? (string) $payload['text'] : self::render( self::settings()['body_template'], $payload );
		$error      = '';
		$ok         = $recipients && self::mail( $recipients, (string) $row->subject, $body, $error );
		$attempts = (int) $row->attempts + 1;
		if ( $ok ) {
			$wpdb->update( $t, array( 'status' => 'sent', 'attempts' => $attempts, 'last_error' => null, 'sent_at' => self::now(), 'updated_at' => self::now() ), array( 'id' => $row->id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			return true;
		}
		$error = mb_substr( MDWL_Privacy::mask_string( wp_strip_all_tags( $error ? $error : ( $recipients ? __( 'wp_mail() returned false.', 'manpreetdev-web-logs' ) : __( 'No valid recipient.', 'manpreetdev-web-logs' ) ) ) ), 0, 500 );
		if ( $attempts < self::MAX_ATTEMPTS && $recipients ) {
			$wpdb->update( $t, array( 'status' => 'pending', 'attempts' => $attempts, 'last_error' => $error, 'scheduled_at' => gmdate( 'Y-m-d H:i:s', time() + self::RETRY_DELAYS[ $attempts - 1 ] ), 'updated_at' => self::now() ), array( 'id' => $row->id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			return false;
		}
		$wpdb->update( $t, array( 'status' => 'failed', 'attempts' => $attempts, 'last_error' => $error, 'updated_at' => self::now() ), array( 'id' => $row->id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		MDWL_Logger::log(
			array(
				'event_key'   => 'system.alert_failed',
				'object_type' => 'alert',
				'object_id'   => (string) $row->id,
				/* translators: 1: alert subject, 2: number of attempts */
				'description' => sprintf( __( 'Alert "%1$s" could not be sent after %2$d attempts', 'manpreetdev-web-logs' ), $row->subject, $attempts ),
				'status'      => 'failure',
				'source'      => self::SELF,
				'meta'        => array( 'error' => $error ),
			)
		);
		return false;
	}

	/**
	 * wp_mail() as plain text (descriptions hold user-supplied text, so never HTML), out of the email log.
	 *
	 * @param string[] $to      Recipients.
	 * @param string   $subject Subject.
	 * @param string   $body    Plain-text body.
	 * @param string   $error   Set to the transport error on failure.
	 */
	private static function mail( $to, $subject, $body, &$error = '' ) {
		$catch = function ( $e ) use ( &$error ) {
			$error = is_wp_error( $e ) ? $e->get_error_message() : 'Unknown error.';
		};
		$plain = function () {
			return 'text/plain';
		};
		add_action( 'wp_mail_failed', $catch );
		add_filter( 'wp_mail_content_type', $plain, PHP_INT_MAX );
		self::$sending = true;
		try {
			$ok = (bool) wp_mail( $to, $subject, $body );
		} catch ( Throwable $e ) {
			$ok    = false;
			$error = $e->getMessage();
		} finally {
			self::$sending = false;
			remove_action( 'wp_mail_failed', $catch );
			remove_filter( 'wp_mail_content_type', $plain, PHP_INT_MAX );
		}
		return $ok;
	}

	/* ================================================================ Hourly. */

	public static function hourly() {
		global $wpdb;
		$t = MDWL_Database::table( 'alert_queue' );
		// A sender that died mid-send leaves rows in "sending": give them back to the queue.
		$wpdb->query( $wpdb->prepare( "UPDATE $t SET status = 'pending' WHERE status = 'sending' AND updated_at < %s", gmdate( 'Y-m-d H:i:s', time() - 15 * MINUTE_IN_SECONDS ) ) ); // phpcs:ignore WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
		self::check_errors();
		self::maybe_digest();
		self::process();
	}

	/** Collect digest-mode alerts into one email (hourly or daily). */
	public static function maybe_digest( $force = false ) {
		global $wpdb;
		$s = self::settings();
		if ( ! $force && 'hourly' !== $s['digest_frequency'] && time() - (int) get_option( self::LAST_DIGEST, 0 ) < DAY_IN_SECONDS - 5 * MINUTE_IN_SECONDS ) {
			return;
		}
		if ( ! $s['enabled'] || ! $s['recipients'] ) {
			return; // Kept until alerts are on again (or pruned after 90 days).
		}
		update_option( self::LAST_DIGEST, time(), false );
		$t     = MDWL_Database::table( 'alert_queue' );
		$total = (int) $wpdb->get_var( "SELECT COUNT(*) FROM $t WHERE status = 'digest'" ); // phpcs:ignore WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
		if ( ! $total ) {
			return;
		}
		$rows   = $wpdb->get_results( $wpdb->prepare( "SELECT id, payload FROM $t WHERE status = 'digest' ORDER BY id LIMIT %d", self::DIGEST_MAX ) ); // phpcs:ignore WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
		$site   = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		/* translators: 1: number of events, 2: site name */
		$lines = array( sprintf( _n( '%1$d event on %2$s since the last digest:', '%1$d events on %2$s since the last digest:', $total, 'manpreetdev-web-logs' ), $total, $site ), '' );
		foreach ( $rows as $r ) {
			$p       = (array) json_decode( (string) $r->payload, true );
			$lines[] = '- ' . self::render( '{time} · {event} · {description}', $p ) . ( empty( $p['log_id'] ) ? '' : "\n  " . self::render( '{link}', $p ) );
		}
		if ( $total > count( $rows ) ) {
			/* translators: %d: number of events not listed */
			$lines[] = sprintf( __( '... and %d more in the activity log.', 'manpreetdev-web-logs' ), $total - count( $rows ) );
		}
		$ids = implode( ',', array_map( 'intval', wp_list_pluck( $rows, 'id' ) ) );
		self::queue(
			'digest',
			0,
			'digest:' . time(),
			array(
				/* translators: 1: site name, 2: number of events */
				'subject' => sprintf( __( '[%1$s] Activity digest: %2$d events', 'manpreetdev-web-logs' ), $site, $total ),
				'text'    => implode( "\n", $lines ),
			),
			'pending',
			$s
		);
		$wpdb->query( "UPDATE $t SET status = 'digested', updated_at = '" . esc_sql( self::now() ) . "' WHERE id IN ($ids)" ); // phpcs:ignore WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
	}

	/**
	 * Monitoring errors: the logger could not store an event, or the tables could not be
	 * created. Sent directly when the queue itself cannot be written.
	 */
	public static function check_errors() {
		$s = self::settings();
		if ( ! $s['enabled'] || ! $s['recipients'] || 'off' === $s['rules']['monitoring_error'] ) {
			return;
		}
		$err = get_transient( MDWL_Logger::ERROR_TRANSIENT );
		$db  = get_transient( MDWL_Database::FAILED_TRANSIENT );
		$at  = $db ? time() : ( is_array( $err ) && isset( $err['time'] ) ? (int) $err['time'] : 0 );
		$gap = $db ? DAY_IN_SECONDS : 0; // A lasting database failure: at most one alert a day.
		if ( ! $at || $at <= (int) get_option( self::LAST_ERROR, 0 ) + $gap ) {
			return;
		}
		update_option( self::LAST_ERROR, $at, false );
		$site    = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$message = $db
			? __( 'Web Logs could not create its database tables, so activity is not being recorded.', 'manpreetdev-web-logs' )
			/* translators: %s: error message */
			: sprintf( __( 'Web Logs could not store an activity log entry: %s', 'manpreetdev-web-logs' ), MDWL_Privacy::mask_string( (string) $err['message'] ) );
		$payload = array(
			/* translators: %s: site name */
			'subject' => sprintf( __( '[%s] Activity log error', 'manpreetdev-web-logs' ), $site ),
			'text'    => $message . "\n\n" . admin_url( 'admin.php?page=mdwl-database' ),
		);
		if ( ! $db && self::queue( 'monitoring_error', 0, 'monitoring_error:' . $at, $payload, 'pending', $s ) ) {
			return;
		}
		self::mail( $s['recipients'], $payload['subject'], $payload['text'] );
	}

	/* ================================================================ Settings and test. */

	/**
	 * @param array $in      Unslashed form input.
	 * @param array $current Current settings.
	 * @return array Sanitized settings.
	 */
	public static function sanitize( $in, $current ) {
		$s               = $current;
		$s['enabled']    = ! empty( $in['enabled'] );
		$emails          = array();
		foreach ( preg_split( '/[\s,;]+/', isset( $in['recipients'] ) && is_string( $in['recipients'] ) ? $in['recipients'] : '' ) as $e ) {
			$e = sanitize_email( $e );
			if ( $e && is_email( $e ) ) {
				$emails[] = strtolower( $e );
			}
		}
		$s['recipients'] = array_slice( array_values( array_unique( $emails ) ), 0, 10 );
		foreach ( array_keys( self::RULES ) as $rule ) {
			$v                    = isset( $in['rules'][ $rule ] ) ? $in['rules'][ $rule ] : '';
			$s['rules'][ $rule ] = in_array( $v, self::modes( $rule ), true ) ? $v : 'off';
		}
		$s['digest_frequency'] = isset( $in['digest_frequency'] ) && 'hourly' === $in['digest_frequency'] ? 'hourly' : 'daily';
		$int                   = function ( $k, $min, $max ) use ( $in, $current ) {
			return isset( $in[ $k ] ) && is_numeric( $in[ $k ] ) ? max( $min, min( $max, (int) $in[ $k ] ) ) : $current[ $k ];
		};
		$s['throttle_minutes']       = $int( 'throttle_minutes', 0, 1440 );
		$s['email_failed_threshold'] = $int( 'email_failed_threshold', 1, 1000 );
		$s['email_failed_window']    = $int( 'email_failed_window', 1, 1440 );
		$subject                     = isset( $in['subject_template'] ) && is_string( $in['subject_template'] ) ? sanitize_text_field( $in['subject_template'] ) : '';
		$body                        = isset( $in['body_template'] ) && is_string( $in['body_template'] ) ? sanitize_textarea_field( $in['body_template'] ) : '';
		$s['subject_template']       = '' !== $subject ? mb_substr( $subject, 0, 200 ) : self::DEFAULTS['subject_template'];
		$s['body_template']          = '' !== $body ? mb_substr( $body, 0, 2000 ) : self::DEFAULTS['body_template'];
		return $s;
	}

	/** @param array $input Unslashed input. Callers check capability and nonce. */
	public static function save( $input ) {
		$old = self::settings();
		$new = self::sanitize( $input, $old );
		update_option( self::OPTION, $new, false );
		if ( $new !== $old ) {
			MDWL_Logger::log(
				array(
					'event_key'   => 'system.alert_settings_changed',
					'object_type' => 'settings',
					'object_id'   => self::OPTION,
					'description' => __( 'Alert settings changed', 'manpreetdev-web-logs' ),
					'old_values'  => $old,
					'new_values'  => $new,
					'status'      => ( $old['enabled'] && ! $new['enabled'] ) || $old['recipients'] !== $new['recipients'] ? 'warning' : 'success',
					'source'      => self::SELF,
				)
			);
		}
		return $new;
	}

	private static function authorize( $action ) {
		$nonce = isset( $_POST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification -- verified here.
		if ( ! current_user_can( MDWL_Permissions::MANAGE_ALERTS ) || ! wp_verify_nonce( $nonce, $action ) ) {
			wp_die( esc_html__( 'You are not allowed to change alerts.', 'manpreetdev-web-logs' ), 403 );
		}
	}

	/** admin-post: save alert settings. */
	public static function handle_save() {
		self::authorize( self::SAVE_ACTION );
		self::save( wp_unslash( $_POST ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification -- sanitized in sanitize(), nonce checked in authorize().
		wp_safe_redirect( add_query_arg( array( 'page' => 'mdwl-alerts', 'updated' => '1' ), admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Queue a test alert and send it now.
	 *
	 * @return bool|null Accepted by the mail transport; null when there is no recipient.
	 */
	public static function send_test() {
		global $wpdb;
		$s = self::settings();
		if ( ! $s['recipients'] ) {
			return null;
		}
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$id   = self::queue(
			'test',
			0,
			'test:' . microtime( true ),
			array(
				/* translators: %s: site name */
				'subject' => sprintf( __( '[%s] Test alert', 'manpreetdev-web-logs' ), $site ),
				/* translators: %s: site name */
				'text'    => sprintf( __( 'This is a test alert from Web Logs on %s. If you received it, alert emails can be delivered to this address.', 'manpreetdev-web-logs' ), $site ),
			),
			'pending',
			$s
		);
		$row = $id ? $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . MDWL_Database::table( 'alert_queue' ) . ' WHERE id = %d', $id ) ) : null; // phpcs:ignore WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
		return $row ? self::send( $row ) : false;
	}

	/** admin-post: send a test alert. */
	public static function handle_test() {
		self::authorize( self::TEST_ACTION );
		$ok = self::send_test();
		wp_safe_redirect( add_query_arg( array( 'page' => 'mdwl-alerts', 'mdwl_test' => null === $ok ? 'none' : ( $ok ? '1' : '0' ) ), admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Notification history, newest first.
	 *
	 * @param int $limit Rows.
	 * @return object[]
	 */
	public static function history( $limit = 50 ) {
		global $wpdb;
		return (array) $wpdb->get_results( $wpdb->prepare( 'SELECT id, rule_key, log_id, recipients, subject, status, attempts, last_error, scheduled_at, sent_at, created_at FROM ' . MDWL_Database::table( 'alert_queue' ) . ' ORDER BY id DESC LIMIT %d', $limit ) ); // phpcs:ignore WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
	}

	/** @return array status => count. */
	public static function counts() {
		global $wpdb;
		return wp_list_pluck( (array) $wpdb->get_results( 'SELECT status, COUNT(*) n FROM ' . MDWL_Database::table( 'alert_queue' ) . ' GROUP BY status' ), 'n', 'status' ); // phpcs:ignore WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
	}
}
