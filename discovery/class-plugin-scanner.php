<?php
/**
 * Plugin inventory scan: syncs installed plugins, what each one registered,
 * and each plugin's monitoring mode into the mdwl_plugins and
 * mdwl_plugin_capabilities tables. Runs deferred after plugin lifecycle
 * events, daily via WP-Cron, or manually; never on ordinary page requests.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Plugin_Scanner {

	const LAST_SCAN_OPTION = 'mdwl_last_scan';
	const LOCK_TRANSIENT   = 'mdwl_scan_lock';

	/** Plugin slug → integration key. A key here means a dedicated integration exists or is planned. */
	const INTEGRATIONS = array(
		'manpreetdev-web-logs'       => 'self',
		'woocommerce'                => 'woocommerce',
		'woocommerce-bookings'       => 'woocommerce-bookings',
		'contact-form-7'             => 'contact-form-7',
		'elementor'                  => 'elementor',
		'elementor-pro'              => 'elementor',
		'advanced-custom-fields'     => 'acf',
		'advanced-custom-fields-pro' => 'acf',
		'wpforms-lite'               => 'wpforms',
		'wpforms'                    => 'wpforms',
		'gravityforms'               => 'gravity-forms',
	);

	/** Capabilities WordPress core stores in roles (from populate_roles()). Anything else in a role is custom. */
	const CORE_CAPS = array(
		'activate_plugins', 'create_users', 'delete_others_pages', 'delete_others_posts', 'delete_pages', 'delete_plugins',
		'delete_posts', 'delete_private_pages', 'delete_private_posts', 'delete_published_pages', 'delete_published_posts',
		'delete_themes', 'delete_users', 'edit_dashboard', 'edit_files', 'edit_others_pages', 'edit_others_posts', 'edit_pages',
		'edit_plugins', 'edit_posts', 'edit_private_pages', 'edit_private_posts', 'edit_published_pages', 'edit_published_posts',
		'edit_theme_options', 'edit_themes', 'edit_users', 'export', 'import', 'install_plugins', 'install_themes', 'level_0',
		'level_1', 'level_10', 'level_2', 'level_3', 'level_4', 'level_5', 'level_6', 'level_7', 'level_8', 'level_9',
		'list_users', 'manage_categories', 'manage_links', 'manage_options', 'moderate_comments', 'promote_users',
		'publish_pages', 'publish_posts', 'read', 'read_private_pages', 'read_private_posts', 'remove_users', 'switch_themes',
		'unfiltered_html', 'unfiltered_upload', 'update_core', 'update_plugins', 'update_themes', 'upload_files',
	);

	/**
	 * Run a full scan. Never throws.
	 *
	 * @return array|false Scan summary, or false when locked or failed.
	 */
	public static function scan() {
		if ( get_transient( self::LOCK_TRANSIENT ) || ! MDWL_Database::tables_exist() ) {
			return false;
		}
		set_transient( self::LOCK_TRANSIENT, 1, 5 * MINUTE_IN_SECONDS );
		$started = microtime( true );
		$now     = gmdate( 'Y-m-d H:i:s' );

		try {
			if ( ! function_exists( 'get_plugins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			$slug_ids = self::sync_inventory( $now );
			$found    = self::detect( array_keys( $slug_ids ) );
			self::sync_capabilities( $found['items'], $slug_ids, $now, $found['observed'] );
			self::sync_registry( $now );
			self::update_modes();
			MDWL_Discovery::reset_known_options();

			$summary = array(
				'time'         => time(),
				'plugins'      => count( $slug_ids ),
				'capabilities' => count( $found['items'] ),
				'observed'     => $found['observed'],
				'duration_ms'  => (int) round( ( microtime( true ) - $started ) * 1000 ),
			);
		} catch ( Throwable $e ) {
			$summary = array( 'time' => time(), 'error' => mb_substr( $e->getMessage(), 0, 500 ) );
		}

		// Cleared even on failure, so a broken scan is retried by cron or manually, not on every admin page.
		delete_option( MDWL_Discovery::PENDING_OPTION );
		update_option( self::LAST_SCAN_OPTION, $summary, false );
		delete_transient( self::LOCK_TRANSIENT );
		return isset( $summary['error'] ) ? false : $summary;
	}

	/**
	 * Upsert every installed plugin; mark plugins no longer installed as removed (history is kept).
	 *
	 * @param string $now UTC datetime.
	 * @return int[] plugin slug → row id for installed plugins.
	 */
	private static function sync_inventory( $now ) {
		global $wpdb;
		$table    = MDWL_Database::table( 'plugins' );
		$existing = $wpdb->get_results( "SELECT id, plugin_file FROM $table", OBJECT_K ); // phpcs:ignore WordPress.DB
		$by_file  = array();
		foreach ( (array) $existing as $row ) {
			$by_file[ $row->plugin_file ] = (int) $row->id;
		}

		$slug_ids = array();
		foreach ( get_plugins() as $file => $data ) {
			$slug = MDWL_Logger::slug_from_plugin_file( $file );
			$row  = array(
				'plugin_slug'       => $slug,
				'plugin_name'       => mb_substr( wp_strip_all_tags( $data['Name'] ), 0, 255 ),
				'plugin_version'    => mb_substr( wp_strip_all_tags( $data['Version'] ), 0, 50 ),
				'plugin_author'     => mb_substr( wp_strip_all_tags( $data['Author'] ), 0, 255 ),
				'is_active'         => (int) is_plugin_active( $file ),
				'is_network_active' => (int) ( is_multisite() && is_plugin_active_for_network( $file ) ),
				'integration_key'   => isset( self::INTEGRATIONS[ $slug ] ) ? self::INTEGRATIONS[ $slug ] : '',
				'discovery_status'  => 'present',
				'last_scanned_at'   => $now,
				'updated_at'        => $now,
			);
			if ( isset( $by_file[ $file ] ) ) {
				$wpdb->update( $table, $row, array( 'id' => $by_file[ $file ] ) ); // phpcs:ignore WordPress.DB
				$slug_ids[ $slug ] = $by_file[ $file ];
				unset( $by_file[ $file ] );
			} else {
				$row['plugin_file']     = mb_substr( $file, 0, 191 );
				$row['monitoring_mode'] = 'discovered';
				$row['created_at']      = $now;
				$wpdb->insert( $table, $row ); // phpcs:ignore WordPress.DB
				$slug_ids[ $slug ] = (int) $wpdb->insert_id;
			}
		}

		foreach ( $by_file as $id ) {
			$wpdb->update( $table, array( 'discovery_status' => 'removed', 'is_active' => 0, 'is_network_active' => 0, 'updated_at' => $now ), array( 'id' => $id ) ); // phpcs:ignore WordPress.DB
		}
		return $slug_ids;
	}

	/**
	 * Collect registrations visible in this request.
	 *
	 * @return array items: list of [source, type, key, label, method, status]; observed: capability types fully visible now.
	 */
	private static function detect( $slugs = array() ) {
		$captured = MDWL_Discovery::captured();
		$items    = array();
		$add      = function ( $source, $type, $key, $label, $method, $status ) use ( &$items ) {
			$items[] = compact( 'source', 'type', 'key', 'label', 'method', 'status' );
		};

		// Post types and taxonomies: owner from the call stack when they were registered.
		$cap_owner = array();
		foreach ( get_post_types( array( '_builtin' => false ), 'objects' ) as $name => $obj ) {
			$source = isset( $captured['post_type'][ $name ] ) ? $captured['post_type'][ $name ] : '';
			$add( $source, 'post_type', $name, $obj->labels->name, $source ? 'registration_hook' : 'unattributed', $obj->show_ui ? 'generic' : 'unsupported' );
			foreach ( (array) $obj->cap as $cap ) {
				$cap_owner[ $cap ] = $source;
			}
		}
		foreach ( get_taxonomies( array( '_builtin' => false ), 'objects' ) as $name => $obj ) {
			$source = isset( $captured['taxonomy'][ $name ] ) ? $captured['taxonomy'][ $name ] : '';
			$add( $source, 'taxonomy', $name, $obj->labels->name, $source ? 'registration_hook' : 'unattributed', $obj->show_ui ? 'generic' : 'unsupported' );
		}

		// Registered settings: only those a plugin was seen registering this request.
		$registered = get_registered_settings();
		foreach ( $captured['option'] as $option => $source ) {
			if ( isset( $registered[ $option ] ) ) {
				$add( $source, 'option', $option, $option, 'registration_hook', 'generic' );
			}
		}

		// REST namespaces: owner from the file of the route callbacks.
		$snap = get_option( MDWL_Discovery::REST_SNAPSHOT_OPTION );
		if ( is_array( $snap ) && ! empty( $snap['namespaces'] ) ) {
			foreach ( $snap['namespaces'] as $ns => $source ) {
				$add( $source, 'rest_namespace', $ns, $ns, 'rest_route_callback', 'generic' );
			}
		}

		// Cron hooks: owner from the file of the hooked callbacks. Unattributable hooks are skipped.
		$seen = array();
		foreach ( (array) _get_cron_array() as $events ) {
			foreach ( array_keys( (array) $events ) as $hook ) {
				if ( isset( $seen[ $hook ] ) ) {
					continue;
				}
				$seen[ $hook ] = true;
				$source        = self::hook_owner( $hook );
				if ( $source ) {
					$add( $source, 'cron_hook', $hook, $hook, 'hook_callback', 'unsupported' );
				}
			}
		}

		// Custom capabilities: owner when a plugin post type maps to the capability, otherwise unattributed.
		$caps = array();
		foreach ( wp_roles()->role_objects as $role ) {
			$caps += array_filter( (array) $role->capabilities );
		}
		foreach ( array_keys( $caps ) as $cap ) {
			if ( in_array( $cap, self::CORE_CAPS, true ) ) {
				continue;
			}
			if ( 0 === strpos( $cap, 'mdwl_' ) ) {
				$add( 'plugin:manpreetdev-web-logs', 'capability', $cap, $cap, 'own', 'unsupported' );
			} elseif ( ! empty( $cap_owner[ $cap ] ) ) {
				$add( $cap_owner[ $cap ], 'capability', $cap, $cap, 'post_type_capabilities', 'unsupported' );
			} else {
				$add( '', 'capability', $cap, $cap, 'unattributed', 'unsupported' );
			}
		}

		// Logging systems: documented interfaces of adapters, and storage named like logs.
		MDWL_Log_Detector::detect( $add, $slugs, $captured['post_type'] );

		$observed = array( 'post_type', 'taxonomy', 'cron_hook', 'capability', 'log_interface', 'log_candidate' );
		if ( is_array( $snap ) ) {
			$observed[] = 'rest_namespace';
		}
		if ( did_action( 'admin_init' ) ) {
			$observed[] = 'option'; // Settings are usually registered on admin_init.
		}
		return array( 'items' => $items, 'observed' => $observed );
	}

	/**
	 * First plugin, mu-plugin or theme whose callback is attached to a hook.
	 *
	 * @param string $hook Hook name.
	 * @return string Source, or ''.
	 */
	public static function hook_owner( $hook ) {
		global $wp_filter;
		if ( empty( $wp_filter[ $hook ] ) || ! $wp_filter[ $hook ] instanceof WP_Hook ) {
			return '';
		}
		foreach ( $wp_filter[ $hook ]->callbacks as $callbacks ) {
			foreach ( $callbacks as $cb ) {
				$source = MDWL_Logger::source_from_callable( $cb['function'] );
				if ( MDWL_Discovery::is_component( $source ) ) {
					return $source;
				}
			}
		}
		return '';
	}

	/**
	 * Upsert detections; delete stale detections only for capability types that
	 * were fully visible in this scan and only for active plugins (an inactive
	 * plugin's registrations are not loaded, so its last known ones are kept).
	 *
	 * @param array  $items    Detections.
	 * @param int[]  $slug_ids Plugin slug → id.
	 * @param string $now      UTC datetime.
	 * @param array  $observed Capability types visible in this scan.
	 */
	private static function sync_capabilities( $items, $slug_ids, $now, $observed ) {
		global $wpdb;
		$table = MDWL_Database::table( 'plugin_capabilities' );
		foreach ( $items as $item ) {
			if ( '' === $item['source'] ) {
				$plugin_id = 0; // Unattributed.
			} elseif ( 0 === strpos( $item['source'], 'plugin:' ) && isset( $slug_ids[ substr( $item['source'], 7 ) ] ) ) {
				$plugin_id = $slug_ids[ substr( $item['source'], 7 ) ];
			} else {
				continue; // Core, theme or mu-plugin: not part of the plugin inventory.
			}
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$wpdb->query( $wpdb->prepare(
				"INSERT INTO $table (plugin_id, capability_type, capability_key, capability_label, detection_method, monitoring_status, last_verified_at, created_at)
				VALUES (%d, %s, %s, %s, %s, %s, %s, %s)
				ON DUPLICATE KEY UPDATE capability_label = VALUES(capability_label), detection_method = VALUES(detection_method),
				monitoring_status = VALUES(monitoring_status), last_verified_at = VALUES(last_verified_at)",
				$plugin_id,
				$item['type'],
				mb_substr( $item['key'], 0, 191 ),
				mb_substr( wp_strip_all_tags( (string) $item['label'] ), 0, 255 ),
				$item['method'],
				$item['status'],
				$now,
				$now
			) );
		}

		$plugins = MDWL_Database::table( 'plugins' );
		$types   = "'" . implode( "','", array_map( 'esc_sql', $observed ) ) . "'";
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query( $wpdb->prepare(
			"DELETE c FROM $table c LEFT JOIN $plugins p ON p.id = c.plugin_id
			WHERE c.capability_type IN ($types) AND c.last_verified_at < %s AND (c.plugin_id = 0 OR p.is_active = 1)",
			$now
		) );
	}

	/** Copy registered event types into mdwl_event_registry for coverage reporting. */
	private static function sync_registry( $now ) {
		global $wpdb;
		$table = MDWL_Database::table( 'event_registry' );
		foreach ( MDWL_Logger::registered_events() as $key => $e ) {
			$parts = explode( '.', $key, 2 );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$wpdb->query( $wpdb->prepare(
				"INSERT INTO $table (event_key, event_category, event_action, label, source, support_level, created_at, updated_at)
				VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
				ON DUPLICATE KEY UPDATE event_category = VALUES(event_category), event_action = VALUES(event_action),
				label = VALUES(label), source = VALUES(source), support_level = VALUES(support_level), updated_at = VALUES(updated_at)",
				$key,
				$e['event_category'] ? $e['event_category'] : $parts[0],
				$e['event_action'] ? $e['event_action'] : ( isset( $parts[1] ) ? $parts[1] : 'event' ),
				$e['label'],
				$e['source'],
				$e['support_level'],
				$now,
				$now
			) );
		}
	}

	/** Recompute monitoring_mode and last_activity_at for every installed plugin, and the disabled list. */
	public static function update_modes() {
		global $wpdb;
		$plugins = MDWL_Database::table( 'plugins' );
		$caps    = MDWL_Database::table( 'plugin_capabilities' );
		$logs    = MDWL_Database::table( 'logs' );
		// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$rows   = $wpdb->get_results( "SELECT id, plugin_slug, is_active, monitoring_enabled, integration_key FROM $plugins WHERE discovery_status = 'present'" );
		$counts = $wpdb->get_results( "SELECT plugin_id, SUM(monitoring_status = 'generic') AS generic, COUNT(*) AS total FROM $caps WHERE plugin_id > 0 GROUP BY plugin_id", OBJECT_K );
		/**
		 * Integration keys whose dedicated integration is implemented and loaded.
		 *
		 * @param string[] $keys Integration keys.
		 */
		$implemented = array_merge( array( 'self' ), (array) apply_filters( 'mdwl_implemented_integrations', array() ) );

		foreach ( (array) $rows as $row ) {
			try {
				$generic = isset( $counts[ $row->id ] ) ? (int) $counts[ $row->id ]->generic : 0;
				$total   = isset( $counts[ $row->id ] ) ? (int) $counts[ $row->id ]->total : 0;
				$adapter = MDWL_Adapters::get( $row->integration_key );
				$mode    = self::mode_for(
					(bool) $row->monitoring_enabled,
					(bool) $row->is_active,
					$row->integration_key,
					in_array( $row->integration_key, $implemented, true ),
					$generic,
					$total,
					! $adapter || 'self' === $row->integration_key || $adapter->tested(),
					$row->is_active && MDWL_Adapters::can_import( $row->plugin_slug ),
					$row->is_active && MDWL_Adapters::has_recent_error( $row->plugin_slug )
				);
			} catch ( Throwable $e ) {
				$mode = 'error';
			}
			$wpdb->update( $plugins, array( 'monitoring_mode' => $mode ), array( 'id' => $row->id ) );
		}

		$wpdb->query( "UPDATE $plugins p SET last_activity_at = (SELECT MAX(l.created_at) FROM $logs l WHERE l.source = CONCAT('plugin:', p.plugin_slug))" );
		$disabled = $wpdb->get_col( "SELECT plugin_slug FROM $plugins WHERE monitoring_enabled = 0" );
		// phpcs:enable
		update_option( MDWL_Discovery::DISABLED_OPTION, array_values( array_unique( $disabled ) ), true );
	}

	/**
	 * Monitoring mode rules. See EVENT-COVERAGE.md for what each mode means.
	 *
	 * @param bool   $enabled     Monitoring enabled for this plugin.
	 * @param bool   $active      Plugin active.
	 * @param string $integration Integration key ('' when none exists or is planned).
	 * @param bool   $implemented Integration implemented and loaded.
	 * @param int    $generic     Detections the generic monitor covers.
	 * @param int    $total       All detections.
	 * @param bool   $tested      Its integration is tested with the real plugin.
	 * @param bool   $import      An adapter can import its existing logs.
	 * @param bool   $error       An adapter of the plugin failed recently.
	 */
	public static function mode_for( $enabled, $active, $integration, $implemented, $generic, $total, $tested = true, $import = false, $error = false ) {
		if ( ! $enabled ) {
			return 'disabled';
		}
		if ( $error ) {
			return 'error';
		}
		if ( $integration && $implemented && ( $active || 'self' === $integration ) ) {
			return $tested ? 'specialized' : 'partial';
		}
		if ( $import ) {
			return 'import';
		}
		if ( $generic > 0 ) {
			return $integration ? 'partial' : 'generic'; // A planned integration means known gaps.
		}
		if ( $total > 0 || $active ) {
			return 'unsupported';
		}
		return 'discovered'; // Inactive and never seen active: its registrations cannot be detected.
	}

	/**
	 * Switch monitoring on or off for one plugin. Events attributed to a
	 * disabled plugin, and changes to objects it owns, are not logged.
	 *
	 * @param string $plugin_file Plugin file, e.g. woocommerce/woocommerce.php.
	 * @param bool   $enabled     New state.
	 * @return bool False for unknown plugins or this plugin itself.
	 */
	public static function set_monitoring_enabled( $plugin_file, $enabled ) {
		global $wpdb;
		$table = MDWL_Database::table( 'plugins' );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT id, plugin_slug, plugin_name, monitoring_enabled FROM $table WHERE plugin_file = %s", $plugin_file ) );
		if ( ! $row || MDWL_BASENAME === $plugin_file ) {
			return false;
		}
		$enabled = (int) (bool) $enabled;
		if ( (int) $row->monitoring_enabled !== $enabled ) {
			// Logged before switching off, so the change itself is always recorded.
			MDWL_Logger::log(
				array(
					'event_key'   => 'system.plugin_monitoring_changed',
					'object_type' => 'plugin',
					'object_id'   => $plugin_file,
					/* translators: 1: plugin name, 2: "enabled" or "disabled" */
					'description' => sprintf( __( 'Monitoring %2$s for plugin %1$s', 'manpreetdev-web-logs' ), $row->plugin_name, $enabled ? __( 'enabled', 'manpreetdev-web-logs' ) : __( 'disabled', 'manpreetdev-web-logs' ) ),
					'old_values'  => array( 'monitoring_enabled' => (bool) $row->monitoring_enabled ),
					'new_values'  => array( 'monitoring_enabled' => (bool) $enabled ),
					'source'      => 'plugin:manpreetdev-web-logs',
				)
			);
			$wpdb->update( $table, array( 'monitoring_enabled' => $enabled ), array( 'id' => $row->id ) ); // phpcs:ignore WordPress.DB
		}
		self::update_modes();
		return true;
	}

	/* ------------------------------------------------------------ Admin endpoints (UI arrives in Phase 5). */

	/**
	 * Capability and nonce check for the admin-post endpoints.
	 *
	 * @param string $action Nonce action.
	 */
	public static function authorize( $action ) {
		$nonce = isset( $_REQUEST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['_wpnonce'] ) ) : '';
		return current_user_can( MDWL_Permissions::MANAGE_SETTINGS ) && wp_verify_nonce( $nonce, $action );
	}

	/** admin-post.php?action=mdwl_scan_plugins */
	public static function handle_scan_request() {
		if ( ! self::authorize( 'mdwl_scan_plugins' ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'manpreetdev-web-logs' ), 403 );
		}
		delete_transient( self::LOCK_TRANSIENT ); // An explicit request overrides a stale lock.
		$result = self::scan();
		MDWL_Logger::log(
			array(
				'event_key'   => 'system.plugin_scan',
				'description' => $result ? __( 'Manual plugin scan completed', 'manpreetdev-web-logs' ) : __( 'Manual plugin scan failed', 'manpreetdev-web-logs' ),
				'status'      => $result ? 'success' : 'failure',
				'source'      => 'plugin:manpreetdev-web-logs',
			)
		);
		wp_safe_redirect( add_query_arg( 'mdwl_scan', $result ? 'done' : 'failed', wp_get_referer() ? wp_get_referer() : admin_url() ) );
		exit;
	}

	/** admin-post.php?action=mdwl_toggle_plugin_monitoring&plugin=…&enabled=0|1 */
	public static function handle_toggle_request() {
		if ( ! self::authorize( 'mdwl_toggle_plugin_monitoring' ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'manpreetdev-web-logs' ), 403 );
		}
		$plugin  = isset( $_REQUEST['plugin'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['plugin'] ) ) : '';
		$enabled = isset( $_REQUEST['enabled'] ) && '1' === $_REQUEST['enabled'];
		$ok      = self::set_monitoring_enabled( $plugin, $enabled );
		wp_safe_redirect( add_query_arg( 'mdwl_toggle', $ok ? 'done' : 'failed', wp_get_referer() ? wp_get_referer() : admin_url() ) );
		exit;
	}
}
