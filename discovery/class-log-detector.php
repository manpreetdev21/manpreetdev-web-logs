<?php
/**
 * Detects whether a plugin has its own logging system. Runs inside the plugin scan
 * (activation, update, daily reconciliation, manual), never on ordinary requests.
 *
 * Two kinds of result, kept apart:
 * - log_interface: a documented interface an adapter implements. Only these are
 *   ever read (live or import).
 * - log_candidate: storage whose name suggests a log (post type, REST route,
 *   database table). Shown so an administrator or developer knows it exists; it
 *   is never read, imported or counted as support. Names are evidence, not proof.
 *
 * Nothing here runs plugin code, includes files, reads table rows or opens files.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Log_Detector {

	/** A whole word of the name: log, logs, logging, audit, audittrail. */
	const PATTERN = '/(^|[_\-\/.])(logs?|logging|audit|audit_?trail)([_\-\/.]|$)/i';

	/**
	 * @param callable $add      Scanner's add( source, type, key, label, method, status ).
	 * @param string[] $slugs    Inventory plugin slugs.
	 * @param array    $captured Post types captured by discovery: name => source.
	 */
	public static function detect( $add, $slugs, $captured ) {
		// Documented interfaces of available adapters.
		foreach ( MDWL_Adapters::all() as $key => $a ) {
			if ( ! MDWL_Adapters::guard( $key, array( $a, 'available' ), array(), false ) ) {
				continue;
			}
			$source = MDWL_Adapters::guard( $key, array( $a, 'source' ), array(), '' );
			$import = MDWL_Adapters::guard( $key, array( $a, 'can_import' ), array(), false );
			foreach ( (array) MDWL_Adapters::guard( $key, array( $a, 'log_interfaces' ), array(), array() ) as $i ) {
				if ( $source && is_array( $i ) && isset( $i[0], $i[1] ) ) {
					$add( $source, 'log_interface', $key . ':' . $i[0], $i[1], 'adapter', $import ? 'import' : 'specialized' );
				}
			}
		}

		// Post types named like logs.
		foreach ( get_post_types( array( '_builtin' => false ) ) as $name ) {
			if ( preg_match( self::PATTERN, $name ) && ! empty( $captured[ $name ] ) ) {
				$add( $captured[ $name ], 'log_candidate', 'post_type:' . $name, $name, 'name_pattern', 'unsupported' );
			}
		}

		// REST routes named like logs, attributed from their callbacks during the REST snapshot.
		$snap = get_option( MDWL_Discovery::REST_SNAPSHOT_OPTION );
		if ( is_array( $snap ) && ! empty( $snap['log_routes'] ) ) {
			foreach ( (array) $snap['log_routes'] as $route => $source ) {
				$add( $source, 'log_candidate', 'rest:' . $route, $route, 'rest_route_callback', 'unsupported' );
			}
		}

		// Tables named like logs whose name starts with an installed plugin's slug. Names only: rows are never read.
		foreach ( self::tables() as $table => $rest ) {
			$owner = self::table_owner( $rest, $slugs );
			if ( $owner ) {
				$add( 'plugin:' . $owner, 'log_candidate', 'table:' . $table, $table, 'table_name', 'unsupported' );
			}
		}
	}

	/** @return array Table name => name without the site prefix, for tables named like logs. */
	private static function tables() {
		global $wpdb;
		$out  = array();
		$like = $wpdb->esc_like( $wpdb->prefix ) . '%';
		foreach ( (array) $wpdb->get_col( $wpdb->prepare( 'SHOW TABLES LIKE %s', $like ) ) as $table ) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$rest = substr( $table, strlen( $wpdb->prefix ) );
			// Skip this plugin's tables and other sites' tables on multisite (wp_2_...).
			if ( 0 === strpos( $rest, 'mdwl_' ) || preg_match( '/^\d+_/', $rest ) || ! preg_match( self::PATTERN, $rest ) ) {
				continue;
			}
			$out[ $table ] = $rest;
		}
		return $out;
	}

	/**
	 * The installed plugin whose slug the table name starts with (longest match), or ''.
	 *
	 * @param string   $rest  Table name without prefix.
	 * @param string[] $slugs Plugin slugs.
	 */
	public static function table_owner( $rest, $slugs ) {
		$best = '';
		$len  = 0;
		foreach ( $slugs as $slug ) {
			foreach ( array_unique( array( str_replace( '-', '_', $slug ), str_replace( '-', '', $slug ) ) ) as $stem ) {
				if ( strlen( $stem ) >= 3 && ( $rest === $stem || 0 === strpos( $rest, $stem . '_' ) ) && strlen( $stem ) > $len ) {
					$best = $slug;
					$len  = strlen( $stem );
				}
			}
		}
		return $best;
	}
}
