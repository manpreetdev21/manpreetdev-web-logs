<?php
/**
 * Read access to the activity log: filtering, paging and the aggregate
 * figures of the overview. Shared by the admin screens and the exporter.
 *
 * Every value reaching SQL goes through $wpdb->prepare(); column and
 * direction names come from allow-lists.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Log_Query {

	const STATUSES = array( 'success', 'failure', 'warning', 'info' );

	/** Filter keys accepted from requests. */
	const FILTERS = array( 's', 'date_from', 'date_to', 'user_id', 'category', 'event_action', 'source', 'status', 'event_key', 'request_id', 'object_type', 'object_id' );

	/**
	 * Clean filter values from a request array (e.g. $_GET). Unknown keys are dropped.
	 *
	 * @param array $input Raw input (slashed, as in $_GET).
	 * @return array
	 */
	public static function sanitize_filters( $input ) {
		$out = array();
		foreach ( self::FILTERS as $key ) {
			if ( ! isset( $input[ $key ] ) || is_array( $input[ $key ] ) || '' === $input[ $key ] ) {
				continue;
			}
			$value = sanitize_text_field( wp_unslash( (string) $input[ $key ] ) );
			switch ( $key ) {
				case 'date_from':
				case 'date_to':
					$d = DateTime::createFromFormat( '!Y-m-d', $value );
					if ( ! $d || $d->format( 'Y-m-d' ) !== $value ) {
						continue 2;
					}
					break;
				case 'user_id':
					if ( ! preg_match( '/^\d+$/', $value ) ) {
						continue 2;
					}
					$value = (int) $value;
					break;
				case 'status':
					if ( ! in_array( $value, self::STATUSES, true ) ) {
						continue 2;
					}
					break;
				case 'category':
				case 'event_action':
				case 'event_key':
					$value = preg_replace( '/[^a-z0-9_.\-]/', '', strtolower( $value ) );
					break;
				case 'request_id':
					$value = preg_replace( '/[^a-f0-9\-]/', '', strtolower( $value ) );
					break;
				case 's':
					$value = substr( $value, 0, 200 );
					break;
			}
			if ( '' !== $value ) {
				$out[ $key ] = $value;
			}
		}
		return $out;
	}

	/**
	 * WHERE clause for filters.
	 *
	 * @param array $f          Sanitized filters, plus optional 'categories' (string[] preset of a screen).
	 * @return string " WHERE ..." or ''.
	 */
	public static function where( $f ) {
		global $wpdb;
		$w = array();
		if ( ! empty( $f['categories'] ) ) {
			$w[] = 'event_category IN (' . implode( ',', array_fill( 0, count( $f['categories'] ), '%s' ) ) . ')';
			$w   = array( $wpdb->prepare( $w[0], array_values( $f['categories'] ) ) ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders
		}
		$exact = array( 'category' => 'event_category', 'event_action' => 'event_action', 'source' => 'source', 'status' => 'status', 'event_key' => 'event_key', 'request_id' => 'request_id', 'object_type' => 'object_type', 'object_id' => 'object_id' );
		foreach ( $exact as $key => $col ) {
			if ( isset( $f[ $key ] ) && '' !== $f[ $key ] ) {
				$w[] = $wpdb->prepare( "$col = %s", $f[ $key ] ); // phpcs:ignore WordPress.DB.PreparedSQL -- column from allow-list.
			}
		}
		if ( isset( $f['user_id'] ) ) {
			$w[] = $wpdb->prepare( 'user_id = %d', $f['user_id'] );
		}
		if ( ! empty( $f['date_from'] ) ) {
			$w[] = $wpdb->prepare( 'created_at >= %s', get_gmt_from_date( $f['date_from'] . ' 00:00:00' ) );
		}
		if ( ! empty( $f['date_to'] ) ) {
			$w[] = $wpdb->prepare( 'created_at <= %s', get_gmt_from_date( $f['date_to'] . ' 23:59:59' ) );
		}
		if ( ! empty( $f['s'] ) ) {
			$like = '%' . $wpdb->esc_like( $f['s'] ) . '%';
			$w[]  = $wpdb->prepare( '(description LIKE %s OR username LIKE %s OR object_id LIKE %s OR event_key LIKE %s)', $like, $like, $like, $like );
		}
		return $w ? ' WHERE ' . implode( ' AND ', $w ) : '';
	}

	/**
	 * @param array $f        Filters (see where()).
	 * @param int   $per_page Rows per page (1–500).
	 * @param int   $page     1-based page.
	 * @param string $order   ASC or DESC (by id, which follows insertion time).
	 * @return array Rows (ARRAY_A).
	 */
	public static function rows( $f, $per_page = 50, $page = 1, $order = 'DESC' ) {
		global $wpdb;
		$per_page = max( 1, min( 500, (int) $per_page ) );
		$offset   = max( 0, ( (int) $page - 1 ) * $per_page );
		$order    = 'ASC' === strtoupper( $order ) ? 'ASC' : 'DESC';
		$table    = MDWL_Database::table( 'logs' );
		// phpcs:ignore WordPress.DB.PreparedSQL -- WHERE built with prepare(); order from allow-list.
		return $wpdb->get_results( "SELECT * FROM $table" . self::where( $f ) . " ORDER BY id $order" . $wpdb->prepare( ' LIMIT %d OFFSET %d', $per_page, $offset ), ARRAY_A );
	}

	/** @param array $f Filters. */
	public static function count( $f ) {
		global $wpdb;
		return (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . MDWL_Database::table( 'logs' ) . self::where( $f ) ); // phpcs:ignore WordPress.DB.PreparedSQL
	}

	/**
	 * Rows after a given id, for batched export without OFFSET.
	 *
	 * @param array $f       Filters.
	 * @param int   $after   Last id seen (0 to start).
	 * @param int   $limit   Batch size.
	 */
	public static function batch( $f, $after, $limit = 500 ) {
		global $wpdb;
		$where = self::where( $f );
		$where = ( $where ? $where . ' AND ' : ' WHERE ' ) . $wpdb->prepare( 'id > %d', $after );
		return $wpdb->get_results( 'SELECT * FROM ' . MDWL_Database::table( 'logs' ) . $where . $wpdb->prepare( ' ORDER BY id ASC LIMIT %d', $limit ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL
	}

	/** @param int $id Log id. */
	public static function get( $id ) {
		global $wpdb;
		return $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . MDWL_Database::table( 'logs' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL
	}

	/**
	 * @param int $id Log id.
	 * @return array meta_key => meta_value
	 */
	public static function meta( $id ) {
		global $wpdb;
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT meta_key, meta_value FROM ' . MDWL_Database::table( 'log_meta' ) . ' WHERE log_id = %d ORDER BY meta_id', $id ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL
		return wp_list_pluck( $rows, 'meta_value', 'meta_key' );
	}

	/**
	 * Distinct values of an indexed column, for filter dropdowns.
	 *
	 * @param string $column user_id, event_category or source.
	 * @param array  $f      Base filters (e.g. a screen's preset categories).
	 */
	public static function distinct( $column, $f = array() ) {
		global $wpdb;
		if ( ! in_array( $column, array( 'user_id', 'event_category', 'source' ), true ) ) {
			return array();
		}
		// ponytail: capped at 200 values; a type-ahead is needed only if a site has more distinct users or sources.
		return $wpdb->get_col( "SELECT DISTINCT $column FROM " . MDWL_Database::table( 'logs' ) . self::where( $f ) . " ORDER BY $column LIMIT 200" ); // phpcs:ignore WordPress.DB.PreparedSQL
	}

	/**
	 * Figures for the overview. Cached for five minutes.
	 *
	 * @return array
	 */
	public static function overview() {
		$cached = get_transient( 'mdwl_overview' );
		if ( is_array( $cached ) ) {
			return $cached;
		}
		global $wpdb;
		$t         = MDWL_Database::table( 'logs' );
		$today     = get_gmt_from_date( current_time( 'Y-m-d' ) . ' 00:00:00' );
		$month_ago = gmdate( 'Y-m-d H:i:s', time() - 30 * DAY_IN_SECONDS );
		$days      = 14;
		$since     = get_gmt_from_date( wp_date( 'Y-m-d', time() - ( $days - 1 ) * DAY_IN_SECONDS ) . ' 00:00:00' );
		$offset    = (int) round( (float) get_option( 'gmt_offset' ) * HOUR_IN_SECONDS ); // ponytail: today's offset applied to the whole chart; DST shifts move at most one hour of events.

		// phpcs:disable WordPress.DB.PreparedSQL
		$status = $wpdb->get_results( $wpdb->prepare( "SELECT status, COUNT(*) n FROM $t WHERE created_at >= %s GROUP BY status", $month_ago ), OBJECT_K );
		$daily  = $wpdb->get_results(
			$wpdb->prepare( "SELECT DATE(DATE_ADD(created_at, INTERVAL %d SECOND)) d, SUM(status = 'failure') failed, COUNT(*) n FROM $t WHERE created_at >= %s GROUP BY d", $offset, $since ),
			OBJECT_K
		);
		$stats = array(
			'total'         => (int) $wpdb->get_var( "SELECT COUNT(*) FROM $t" ),
			'today'         => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $t WHERE created_at >= %s", $today ) ),
			'active_users'  => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT user_id) FROM $t WHERE created_at >= %s AND user_id > 0", $today ) ),
			'failed_logins' => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $t WHERE event_key = 'security.login_failed' AND created_at >= %s", $today ) ),
			'success_30d'   => isset( $status['success'] ) ? (int) $status['success']->n : 0,
			'failure_30d'   => isset( $status['failure'] ) ? (int) $status['failure']->n : 0,
			'warning_30d'   => isset( $status['warning'] ) ? (int) $status['warning']->n : 0,
			'daily'         => array(),
		);
		// phpcs:enable
		for ( $i = $days - 1; $i >= 0; $i-- ) {
			$d                    = wp_date( 'Y-m-d', time() - $i * DAY_IN_SECONDS );
			$stats['daily'][ $d ] = array(
				'total'  => isset( $daily[ $d ] ) ? (int) $daily[ $d ]->n : 0,
				'failed' => isset( $daily[ $d ] ) ? (int) $daily[ $d ]->failed : 0,
			);
		}
		set_transient( 'mdwl_overview', $stats, 5 * MINUTE_IN_SECONDS );
		return $stats;
	}
}
