<?php
/**
 * Retention: scheduled and manual deletion of old records, in batches.
 *
 * Activity and email logs each have their own retention period (Settings > Data);
 * both default to unlimited, so nothing is deleted until an administrator chooses a
 * period. Alert history is kept 90 days. Every deletion is itself recorded.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Log_Cleanup {

	const ACTION         = 'mdwl_cleanup_logs';
	const CONTINUE_HOOK  = 'mdwl_cleanup_continue';
	const LAST_OPTION    = 'mdwl_last_cleanup';
	const PERIODS        = array( 0, 30, 60, 90, 180, 365 );
	const MANUAL_AGES    = array( 7, 30, 90, 180, 365, 0 ); // 0 = every entry.
	const BATCH          = 1000;
	const MAX_BATCHES    = 20;  // Per table per scheduled run; the rest continues a minute later.
	const ALERT_DAYS     = 90;

	public static function init() {
		MDWL_Logger::register_events( array( __CLASS__, 'register_events' ) );
		add_action( MDWL_Plugin::HOURLY_HOOK, array( __CLASS__, 'run' ), 20 );
		add_action( self::CONTINUE_HOOK, array( __CLASS__, 'run' ) );
		add_action( 'admin_post_' . self::ACTION, array( __CLASS__, 'handle_request' ) );
	}

	/** Event types and their translated labels (run once translations may load). */
	public static function register_events() {
		MDWL_Logger::register_event( 'system.logs_cleaned', array( 'event_category' => 'system', 'label' => __( 'Old log entries removed by retention', 'manpreetdev-web-logs' ) ) );
		MDWL_Logger::register_event( 'system.logs_deleted', array( 'event_category' => 'system', 'label' => __( 'Log entries deleted manually', 'manpreetdev-web-logs' ) ) );
	}

	/** @return string UTC datetime $days ago; $days 0 = everything, including this second's entries. */
	private static function cutoff( $days ) {
		return $days ? gmdate( 'Y-m-d H:i:s', time() - (int) $days * DAY_IN_SECONDS ) : '9999-12-31 23:59:59';
	}

	/**
	 * Delete rows created before $before, oldest first.
	 *
	 * @param string $table       activity, email or alert.
	 * @param string $before      UTC datetime.
	 * @param int    $max_batches 0 = until done.
	 * @return array [ deleted, more_left ].
	 */
	public static function purge( $table, $before, $max_batches = self::MAX_BATCHES ) {
		global $wpdb;
		$t       = MDWL_Database::table( array( 'activity' => 'logs', 'email' => 'email_logs', 'alert' => 'alert_queue' )[ $table ] );
		$meta    = MDWL_Database::table( 'log_meta' );
		$deleted = 0;
		for ( $i = 0; ! $max_batches || $i < $max_batches; $i++ ) {
			$ids = array_map( 'intval', $wpdb->get_col( $wpdb->prepare( "SELECT id FROM $t WHERE created_at < %s ORDER BY id LIMIT %d", $before, self::BATCH ) ) ); // phpcs:ignore WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
			if ( ! $ids ) {
				return array( $deleted, false );
			}
			$in = implode( ',', $ids );
			if ( 'activity' === $table ) {
				$wpdb->query( "DELETE FROM $meta WHERE log_id IN ($in)" ); // phpcs:ignore WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
			}
			$deleted += (int) $wpdb->query( "DELETE FROM $t WHERE id IN ($in)" ); // phpcs:ignore WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
			if ( count( $ids ) < self::BATCH ) {
				return array( $deleted, false );
			}
		}
		return array( $deleted, true );
	}

	/** Scheduled retention run. */
	public static function run() {
		$s     = MDWL_Plugin::settings();
		$done  = array( 'activity' => 0, 'email' => 0 );
		$more  = false;
		$plans = array(
			'activity' => (int) $s['retention_days'],
			'email'    => (int) $s['email_retention_days'],
			'alert'    => self::ALERT_DAYS,
		);
		foreach ( $plans as $table => $days ) {
			if ( $days <= 0 ) {
				continue;
			}
			list( $n, $left ) = self::purge( $table, self::cutoff( $days ) );
			$more            = $more || $left;
			if ( isset( $done[ $table ] ) ) {
				$done[ $table ] = $n;
			}
		}
		if ( $more && ! wp_next_scheduled( self::CONTINUE_HOOK ) ) {
			wp_schedule_single_event( time() + MINUTE_IN_SECONDS, self::CONTINUE_HOOK );
		}
		update_option( self::LAST_OPTION, array( 'time' => time(), 'activity' => $done['activity'], 'email' => $done['email'] ), false );
		if ( $done['activity'] || $done['email'] ) {
			MDWL_Logger::log(
				array(
					'event_key'   => 'system.logs_cleaned',
					'object_type' => 'activity_log',
					/* translators: 1: activity entries, 2: email entries */
					'description' => sprintf( __( 'Retention removed %1$d activity log entries and %2$d email log entries', 'manpreetdev-web-logs' ), $done['activity'], $done['email'] ),
					'new_values'  => array( 'activity_deleted' => $done['activity'], 'email_deleted' => $done['email'], 'activity_retention_days' => $plans['activity'], 'email_retention_days' => $plans['email'] ),
					'source'      => MDWL_Alerts::SELF,
					'dedupe'      => false,
				)
			);
		}
		return $done;
	}

	/**
	 * Manual deletion. Callers check capability and nonce.
	 *
	 * @param string $target activity or email.
	 * @param int    $days   Older than this many days; 0 = every entry.
	 * @return int Rows deleted.
	 */
	public static function delete_now( $target, $days ) {
		list( $n ) = self::purge( $target, self::cutoff( $days ), 0 );
		$what      = 'email' === $target ? __( 'email log', 'manpreetdev-web-logs' ) : __( 'activity log', 'manpreetdev-web-logs' );
		MDWL_Logger::log(
			array(
				'event_key'   => 'system.logs_deleted',
				'object_type' => 'email' === $target ? 'email_log' : 'activity_log',
				'description' => $days
					/* translators: 1: number of entries, 2: log name, 3: days */
					? sprintf( __( '%1$d %2$s entries older than %3$d days deleted', 'manpreetdev-web-logs' ), $n, $what, $days )
					/* translators: 1: number of entries, 2: log name */
					: sprintf( __( 'All %1$d %2$s entries deleted', 'manpreetdev-web-logs' ), $n, $what ),
				'new_values'  => array( 'log' => $target, 'older_than_days' => $days, 'deleted' => $n ),
				'status'      => 'warning',
				'source'      => MDWL_Alerts::SELF,
				'dedupe'      => false,
			)
		);
		return $n;
	}

	/** admin-post: manual cleanup. */
	public static function handle_request() {
		$nonce = isset( $_POST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ) : '';
		if ( ! current_user_can( MDWL_Permissions::DELETE_LOGS ) || ! wp_verify_nonce( $nonce, self::ACTION ) ) {
			wp_die( esc_html__( 'You are not allowed to delete log entries.', 'manpreetdev-web-logs' ), 403 );
		}
		$target = isset( $_POST['target'] ) && 'email' === $_POST['target'] ? 'email' : 'activity';
		$days   = isset( $_POST['older_than'] ) ? absint( $_POST['older_than'] ) : -1;
		$args   = array( 'page' => 'mdwl-database' );
		if ( ! in_array( $days, self::MANUAL_AGES, true ) || empty( $_POST['confirm'] ) ) {
			$args['mdwl_cleanup'] = 'unconfirmed';
		} else {
			if ( function_exists( 'set_time_limit' ) ) {
				@set_time_limit( 0 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- may be disabled by the host.
			}
			$args['mdwl_cleanup'] = 'done';
			$args['deleted']      = self::delete_now( $target, $days );
		}
		wp_safe_redirect( add_query_arg( $args, admin_url( 'admin.php' ) ) );
		exit;
	}
}
