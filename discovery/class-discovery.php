<?php
/**
 * Runtime ownership discovery: records which plugin registered each post type,
 * taxonomy, setting and REST namespace, from evidence only (the call stack at
 * registration time, or the file a REST callback is defined in). Also triggers
 * rescans on plugin lifecycle events and supplies request/ownership attribution
 * to the logger.
 *
 * Nothing here calls plugin callbacks, includes plugin files or scans the filesystem.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Discovery {

	const PENDING_OPTION       = 'mdwl_rescan_pending';
	const DISABLED_OPTION      = 'mdwl_disabled_plugins';
	const REST_SNAPSHOT_OPTION = 'mdwl_rest_snapshot';
	const CRON_HOOK            = 'mdwl_daily_reconcile';
	const REST_SNAPSHOT_TTL    = 12 * HOUR_IN_SECONDS;

	/** @var string[] post type => source */
	private static $post_types = array();
	/** @var string[] taxonomy => source */
	private static $taxonomies = array();
	/** @var string[] option name => source (registered this request) */
	private static $settings = array();
	/** @var string Source of the REST route handling the current request. */
	private static $rest_source = '';
	/** @var string[]|null option name => source, from the last scan (lazy). */
	private static $known_options = null;

	public static function init() {
		add_action( 'registered_post_type', array( __CLASS__, 'capture_post_type' ), 10, 2 );
		add_action( 'registered_taxonomy', array( __CLASS__, 'capture_taxonomy' ), 10, 3 );
		add_action( 'register_setting', array( __CLASS__, 'capture_setting' ), 10, 2 );
		add_action( 'rest_api_init', array( __CLASS__, 'snapshot_rest' ), PHP_INT_MAX );
		add_action( 'switch_blog', array( __CLASS__, 'reset_known_options' ) ); // Per-site data.
		add_filter( 'rest_request_before_callbacks', array( __CLASS__, 'enter_rest_handler' ), 10, 3 );
		add_filter( 'rest_request_after_callbacks', array( __CLASS__, 'leave_rest_handler' ), PHP_INT_MAX );
		add_filter( 'mdwl_attribute_source', array( __CLASS__, 'attribute_source' ), 10, 2 );

		add_action( 'activated_plugin', array( __CLASS__, 'flag_rescan' ) );
		add_action( 'deactivated_plugin', array( __CLASS__, 'flag_rescan' ) );
		add_action( 'deleted_plugin', array( __CLASS__, 'flag_rescan' ) );
		add_action( 'upgrader_process_complete', array( __CLASS__, 'flag_rescan_after_upgrade' ), 10, 2 );
		add_action( 'admin_init', array( __CLASS__, 'admin_init' ), PHP_INT_MAX );
		add_action( self::CRON_HOOK, array( 'MDWL_Plugin_Scanner', 'scan' ) );
	}

	/* ------------------------------------------------------------ Captures. */

	/**
	 * @param string       $post_type Post type.
	 * @param WP_Post_Type $object    Post type object.
	 */
	public static function capture_post_type( $post_type, $object ) {
		if ( empty( $object->_builtin ) ) {
			self::$post_types[ $post_type ] = MDWL_Logger::source_from_call_stack();
		}
	}

	/**
	 * @param string       $taxonomy    Taxonomy.
	 * @param string|array $object_type Object types.
	 * @param array        $args        Taxonomy object as array.
	 */
	public static function capture_taxonomy( $taxonomy, $object_type, $args ) {
		if ( empty( $args['_builtin'] ) ) {
			self::$taxonomies[ $taxonomy ] = MDWL_Logger::source_from_call_stack();
		}
	}

	/**
	 * @param string $group  Option group.
	 * @param string $option Option name.
	 */
	public static function capture_setting( $group, $option ) {
		$source = MDWL_Logger::source_from_call_stack();
		if ( self::is_component( $source ) ) {
			self::$settings[ $option ] = $source;
		}
	}

	/**
	 * Map REST namespaces to the component whose code handles their routes.
	 * Runs during a normal rest_api_init, at most every 12 hours or when the
	 * set of active plugins changes.
	 *
	 * @param WP_REST_Server $server REST server.
	 */
	public static function snapshot_rest( $server ) {
		if ( ! $server instanceof WP_REST_Server ) {
			return;
		}
		$hash = md5( wp_json_encode( array( get_option( 'active_plugins' ), is_multisite() ? get_site_option( 'active_sitewide_plugins' ) : array() ) ) );
		$snap = get_option( self::REST_SNAPSHOT_OPTION );
		if ( is_array( $snap ) && $snap['hash'] === $hash && time() - $snap['time'] < self::REST_SNAPSHOT_TTL ) {
			return;
		}

		$namespaces = $server->get_namespaces();
		usort( $namespaces, function ( $a, $b ) {
			return strlen( $b ) - strlen( $a ); // Longest first, so "wc/v3" wins over "wc".
		} );
		$map  = array();
		$logs = array(); // Routes named like logs, for MDWL_Log_Detector.
		foreach ( $server->get_routes() as $route => $handlers ) {
			if ( count( $logs ) < 50 && preg_match( MDWL_Log_Detector::PATTERN, $route ) ) {
				foreach ( (array) $handlers as $handler ) {
					$source = isset( $handler['callback'] ) ? MDWL_Logger::source_from_callable( $handler['callback'] ) : '';
					if ( self::is_component( $source ) && 0 === strpos( $source, 'plugin:' ) ) {
						$logs[ $route ] = $source;
						break;
					}
				}
			}
			$ns = '';
			foreach ( $namespaces as $candidate ) {
				if ( '/' . $candidate === $route || 0 === strpos( $route, '/' . $candidate . '/' ) ) {
					$ns = $candidate;
					break;
				}
			}
			if ( '' === $ns || isset( $map[ $ns ] ) ) {
				continue;
			}
			foreach ( (array) $handlers as $handler ) {
				$source = isset( $handler['callback'] ) ? MDWL_Logger::source_from_callable( $handler['callback'] ) : '';
				if ( self::is_component( $source ) ) {
					$map[ $ns ] = $source;
					break;
				}
			}
		}
		update_option( self::REST_SNAPSHOT_OPTION, array( 'time' => time(), 'hash' => $hash, 'namespaces' => $map, 'log_routes' => $logs ), false );
	}

	/**
	 * @param mixed           $response Response so far.
	 * @param array           $handler  Route handler.
	 * @param WP_REST_Request $request  Request.
	 */
	public static function enter_rest_handler( $response, $handler, $request ) {
		self::$rest_source = isset( $handler['callback'] ) ? MDWL_Logger::source_from_callable( $handler['callback'] ) : '';
		return $response;
	}

	/** @param mixed $response Response. */
	public static function leave_rest_handler( $response ) {
		self::$rest_source = '';
		return $response;
	}

	/* ------------------------------------------------------------ Ownership. */

	/**
	 * Which component owns an object, from registration evidence.
	 *
	 * @param string $object_type Post type, taxonomy, or "option".
	 * @param string $object_id   Option name when $object_type is "option".
	 * @return string Source, or '' when unknown or owned by core.
	 */
	public static function owner_of( $object_type, $object_id = '' ) {
		if ( 'option' === $object_type ) {
			if ( isset( self::$settings[ $object_id ] ) ) {
				return self::$settings[ $object_id ];
			}
			$known = self::known_options();
			return isset( $known[ $object_id ] ) ? $known[ $object_id ] : '';
		}
		if ( isset( self::$post_types[ $object_type ] ) && self::is_component( self::$post_types[ $object_type ] ) ) {
			return self::$post_types[ $object_type ];
		}
		if ( isset( self::$taxonomies[ $object_type ] ) && self::is_component( self::$taxonomies[ $object_type ] ) ) {
			return self::$taxonomies[ $object_type ];
		}
		return '';
	}

	/**
	 * Priority-4 attribution for the logger: the plugin handling the current
	 * REST request, else the registered owner of the affected object.
	 *
	 * @param string|null $source Source from earlier filters.
	 * @param array       $event  Raw event.
	 */
	public static function attribute_source( $source, $event ) {
		if ( $source ) {
			return $source;
		}
		if ( self::is_component( self::$rest_source ) ) {
			return self::$rest_source;
		}
		if ( ! empty( $event['object_type'] ) && is_string( $event['object_type'] ) ) {
			$owner = self::owner_of( $event['object_type'], isset( $event['object_id'] ) ? (string) $event['object_id'] : '' );
			if ( $owner ) {
				return $owner;
			}
		}
		return $source;
	}

	/**
	 * Whether monitoring is switched off for the plugin a source names.
	 *
	 * @param string $source Source.
	 */
	public static function is_disabled( $source ) {
		return 0 === strpos( (string) $source, 'plugin:' )
			&& in_array( substr( $source, 7 ), (array) get_option( self::DISABLED_OPTION, array() ), true );
	}

	/** @return string[] Captured post types, taxonomies and settings with their sources. */
	public static function captured() {
		return array(
			'post_type' => self::$post_types,
			'taxonomy'  => self::$taxonomies,
			'option'    => self::$settings,
		);
	}

	/** Forget the cached option ownership (after a scan). */
	public static function reset_known_options() {
		self::$known_options = null;
	}

	/**
	 * Plugin-owned registered options from the last scan, loaded once per request
	 * and only when an option change needs it.
	 */
	private static function known_options() {
		if ( null !== self::$known_options ) {
			return self::$known_options;
		}
		global $wpdb;
		self::$known_options = array();
		$caps    = MDWL_Database::table( 'plugin_capabilities' );
		$plugins = MDWL_Database::table( 'plugins' );
		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$rows = $wpdb->get_results( "SELECT c.capability_key, p.plugin_slug FROM $caps c JOIN $plugins p ON p.id = c.plugin_id WHERE c.capability_type = 'option'" );
		$wpdb->suppress_errors( $suppress );
		foreach ( (array) $rows as $row ) {
			self::$known_options[ $row->capability_key ] = 'plugin:' . $row->plugin_slug;
		}
		return self::$known_options;
	}

	/**
	 * A plugin, mu-plugin or theme (not core, unknown or wp-cli).
	 *
	 * @param string $source Source.
	 */
	public static function is_component( $source ) {
		return (bool) preg_match( '/^(plugin|mu-plugin|theme):/', (string) $source );
	}

	/* ------------------------------------------------------------ Rescans. */

	/**
	 * Mark the inventory stale; the scan runs on the next admin page load, when
	 * the changed plugin's own registrations are loaded.
	 *
	 * @param string $plugin_file Plugin that changed.
	 */
	public static function flag_rescan( $plugin_file = '' ) {
		update_option( self::PENDING_OPTION, 1, true );
		if ( is_string( $plugin_file ) && '' !== $plugin_file ) {
			global $wpdb;
			$suppress = $wpdb->suppress_errors( true );
			$wpdb->update( MDWL_Database::table( 'plugins' ), array( 'monitoring_mode' => 'scanning' ), array( 'plugin_file' => $plugin_file ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->suppress_errors( $suppress );
		}
	}

	/**
	 * @param WP_Upgrader $upgrader Upgrader.
	 * @param array       $options  type, action, plugins.
	 */
	public static function flag_rescan_after_upgrade( $upgrader, $options ) {
		if ( ! is_array( $options ) || empty( $options['type'] ) || 'plugin' !== $options['type'] ) {
			return;
		}
		$files = array();
		if ( ! empty( $options['plugins'] ) ) {
			$files = (array) $options['plugins'];
		} elseif ( ! empty( $options['plugin'] ) ) {
			$files = array( $options['plugin'] );
		}
		if ( ! $files ) {
			self::flag_rescan();
		}
		foreach ( $files as $file ) {
			self::flag_rescan( $file );
		}
	}

	/** Deferred scan, daily-cron safety net. Skipped for AJAX so heartbeat never scans. */
	public static function admin_init() {
		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::CRON_HOOK );
		}
		if ( wp_doing_ajax() ) {
			return;
		}
		if ( get_option( self::PENDING_OPTION ) || ! get_option( MDWL_Plugin_Scanner::LAST_SCAN_OPTION ) ) {
			MDWL_Plugin_Scanner::scan();
		}
	}
}
