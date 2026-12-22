<?php
/**
 * Plugin Monitor screen: the discovered plugin inventory, and per-plugin
 * detail tabs (Overview, Detected Functionality, Activity History, Settings).
 *
 * Scan and enable/disable forms post to the Phase 3 admin-post handlers,
 * which check mdwl_manage_settings and the nonce.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Plugin_Monitor_Page {

	public static function render() {
		$id = isset( $_GET['plugin_id'] ) ? absint( $_GET['plugin_id'] ) : 0; // phpcs:ignore WordPress.Security.NonceVerification
		$id ? self::render_detail( $id ) : self::render_list();
	}

	/** @return array Short description of each monitoring mode. */
	public static function mode_descriptions() {
		return array(
			'discovered'  => __( 'Inactive and never seen active, so what it registers cannot be detected yet.', 'manpreetdev-web-logs' ),
			'scanning'    => __( 'A rescan is pending after the plugin was activated, updated, deactivated or deleted.', 'manpreetdev-web-logs' ),
			'generic'     => __( 'Content, settings or REST routes it owns are covered by generic monitoring.', 'manpreetdev-web-logs' ),
			'specialized' => __( 'A tested integration records every event it declares.', 'manpreetdev-web-logs' ),
			'partial'     => __( 'Only some of its events are recorded: generic monitoring covers part of it, or its integration is not yet tested with the plugin.', 'manpreetdev-web-logs' ),
			'import'      => __( 'Its existing logs can be imported through a documented interface. Live activity is covered by generic monitoring only.', 'manpreetdev-web-logs' ),
			'unsupported' => __( 'Nothing the generic monitor can observe was detected.', 'manpreetdev-web-logs' ),
			'disabled'    => __( 'An administrator switched monitoring off for this plugin.', 'manpreetdev-web-logs' ),
			'error'       => __( 'Its integration reported an error in the last 24 hours, or its data could not be processed in the last scan.', 'manpreetdev-web-logs' ),
		);
	}

	/** Labels of detection types. */
	private static function type_labels() {
		return array(
			'post_type'      => __( 'Post types', 'manpreetdev-web-logs' ),
			'taxonomy'       => __( 'Taxonomies', 'manpreetdev-web-logs' ),
			'option'         => __( 'Settings', 'manpreetdev-web-logs' ),
			'rest_namespace' => __( 'REST namespaces', 'manpreetdev-web-logs' ),
			'cron_hook'      => __( 'Scheduled tasks', 'manpreetdev-web-logs' ),
			'capability'     => __( 'Capabilities', 'manpreetdev-web-logs' ),
			'log_interface'  => __( 'Logging interfaces', 'manpreetdev-web-logs' ),
			'log_candidate'  => __( 'Possible log storage', 'manpreetdev-web-logs' ),
		);
	}

	private static function render_list() {
		global $wpdb;
		$pt      = MDWL_Database::table( 'plugins' );
		$ct      = MDWL_Database::table( 'plugin_capabilities' );
		$plugins = $wpdb->get_results( "SELECT * FROM $pt ORDER BY discovery_status = 'removed', is_active DESC, plugin_name", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL
		$caps    = $wpdb->get_results( "SELECT plugin_id, capability_type, monitoring_status, COUNT(*) n FROM $ct GROUP BY plugin_id, capability_type, monitoring_status", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL
		$by      = array();
		foreach ( $caps as $c ) {
			$by[ $c['plugin_id'] ][ $c['capability_type'] ][ $c['monitoring_status'] ] = (int) $c['n'];
		}
		$manage    = current_user_can( MDWL_Permissions::MANAGE_SETTINGS );
		$last_scan = get_option( MDWL_Plugin_Scanner::LAST_SCAN_OPTION );

		echo '<div class="mdwl-toolbar">';
		if ( ! empty( $last_scan['time'] ) ) {
			/* translators: %s: date and time */
			$text = sprintf( __( 'Last scan: %s', 'manpreetdev-web-logs' ), wp_date( 'Y-m-d H:i', (int) $last_scan['time'] ) );
			if ( ! empty( $last_scan['error'] ) ) {
				/* translators: %s: error message */
				$text .= ' — ' . sprintf( __( 'failed: %s', 'manpreetdev-web-logs' ), $last_scan['error'] );
			}
		} else {
			$text = __( 'No scan has run yet.', 'manpreetdev-web-logs' );
		}
		printf( '<p class="mdwl-muted">%s</p>', esc_html( $text ) );
		if ( $manage ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="mdwl_scan_plugins">';
			wp_nonce_field( 'mdwl_scan_plugins' );
			submit_button( __( 'Scan plugins now', 'manpreetdev-web-logs' ), 'secondary', 'submit', false );
			echo '</form>';
		}
		echo '</div>';

		echo '<table class="widefat striped mdwl-plugins"><thead><tr>';
		foreach ( array( __( 'Plugin', 'manpreetdev-web-logs' ), __( 'Status', 'manpreetdev-web-logs' ), __( 'Monitoring mode', 'manpreetdev-web-logs' ), __( 'Supported functionality', 'manpreetdev-web-logs' ), __( 'Last activity', 'manpreetdev-web-logs' ), __( 'Last scan', 'manpreetdev-web-logs' ), __( 'Monitoring', 'manpreetdev-web-logs' ) ) as $h ) {
			echo '<th scope="col">' . esc_html( $h ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		if ( ! $plugins ) {
			echo '<tr><td colspan="7">' . esc_html__( 'No plugins have been discovered yet. Run a scan.', 'manpreetdev-web-logs' ) . '</td></tr>';
		}
		$modes = self::mode_descriptions();
		foreach ( $plugins as $p ) {
			$url = add_query_arg( array( 'page' => 'mdwl-plugins', 'plugin_id' => (int) $p['id'] ), admin_url( 'admin.php' ) );
			printf(
				'<tr><td><a href="%1$s"><strong>%2$s</strong></a><br><span class="mdwl-muted">%3$s</span></td><td>%4$s</td><td><span class="mdwl-badge mdwl-mode-%5$s" title="%6$s">%7$s</span></td><td>%8$s</td><td>%9$s</td><td>%10$s</td><td>%11$s</td></tr>',
				esc_url( $url ),
				esc_html( $p['plugin_name'] ),
				/* translators: %s: version */
				esc_html( sprintf( __( 'Version %s', 'manpreetdev-web-logs' ), $p['plugin_version'] ) ),
				esc_html( self::status_text( $p ) ),
				esc_attr( $p['monitoring_mode'] ),
				esc_attr( isset( $modes[ $p['monitoring_mode'] ] ) ? $modes[ $p['monitoring_mode'] ] : '' ),
				esc_html( MDWL_Admin::mode_label( $p['monitoring_mode'] ) ) . ( 'import' !== $p['monitoring_mode'] && $p['is_active'] && MDWL_Adapters::can_import( $p['plugin_slug'] ) ? '</span> <span class="mdwl-badge mdwl-mode-import">' . esc_html__( 'Log import supported', 'manpreetdev-web-logs' ) : '' ), // phpcs:ignore WordPress.Security.EscapeOutput
				self::functionality_summary( isset( $by[ $p['id'] ] ) ? $by[ $p['id'] ] : array() ), // phpcs:ignore WordPress.Security.EscapeOutput -- escaped inside.
				esc_html( self::date( $p['last_activity_at'] ) ),
				esc_html( self::date( $p['last_scanned_at'] ) ),
				$manage && 'removed' !== $p['discovery_status'] ? self::toggle_form( $p ) : esc_html( $p['monitoring_enabled'] ? __( 'On', 'manpreetdev-web-logs' ) : __( 'Off', 'manpreetdev-web-logs' ) ) // phpcs:ignore WordPress.Security.EscapeOutput
			);
		}
		echo '</tbody></table>';
		printf( '<p class="mdwl-muted">%s</p>', esc_html__( 'Detection is evidence-based: functionality is listed only when WordPress records which plugin registered it. Nothing is guessed from names.', 'manpreetdev-web-logs' ) );
	}

	/** @param array $p Inventory row. */
	private static function status_text( $p ) {
		if ( 'removed' === $p['discovery_status'] ) {
			return __( 'Uninstalled', 'manpreetdev-web-logs' );
		}
		if ( $p['is_network_active'] ) {
			return __( 'Network active', 'manpreetdev-web-logs' );
		}
		return $p['is_active'] ? __( 'Active', 'manpreetdev-web-logs' ) : __( 'Inactive', 'manpreetdev-web-logs' );
	}

	/**
	 * @param array $types type => status => count.
	 * @return string HTML.
	 */
	private static function functionality_summary( $types ) {
		if ( ! $types ) {
			return '<span class="mdwl-muted">—</span>';
		}
		$labels = self::type_labels();
		$out    = array();
		foreach ( $types as $type => $statuses ) {
			$total     = array_sum( $statuses );
			$monitored = $total - ( isset( $statuses['unsupported'] ) ? $statuses['unsupported'] : 0 );
			/* translators: 1: count, 2: type, 3: monitored count */
			$out[] = esc_html( sprintf( __( '%1$d %2$s (%3$d monitored)', 'manpreetdev-web-logs' ), $total, isset( $labels[ $type ] ) ? $labels[ $type ] : $type, $monitored ) );
		}
		return implode( '<br>', $out );
	}

	/** @param string|null $mysql UTC datetime. */
	private static function date( $mysql ) {
		return $mysql ? wp_date( 'Y-m-d H:i', strtotime( $mysql . ' UTC' ) ) : '—';
	}

	/**
	 * @param array $p Inventory row.
	 * @return string HTML form.
	 */
	private static function toggle_form( $p ) {
		if ( MDWL_BASENAME === $p['plugin_file'] ) {
			return '<span class="mdwl-muted">' . esc_html__( 'Always on', 'manpreetdev-web-logs' ) . '</span>';
		}
		$on = (bool) $p['monitoring_enabled'];
		return '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">'
			. '<input type="hidden" name="action" value="mdwl_toggle_plugin_monitoring">'
			. '<input type="hidden" name="plugin" value="' . esc_attr( $p['plugin_file'] ) . '">'
			. '<input type="hidden" name="enabled" value="' . ( $on ? '0' : '1' ) . '">'
			. wp_nonce_field( 'mdwl_toggle_plugin_monitoring', '_wpnonce', true, false )
			. '<button type="submit" class="button button-small">'
			/* translators: %s: plugin name */
			. esc_html( $on ? __( 'Disable', 'manpreetdev-web-logs' ) : __( 'Enable', 'manpreetdev-web-logs' ) ) . '<span class="screen-reader-text"> ' . esc_html( sprintf( __( 'monitoring of %s', 'manpreetdev-web-logs' ), $p['plugin_name'] ) ) . '</span></button></form>';
	}

	/** @param int $id Inventory id. */
	private static function render_detail( $id ) {
		global $wpdb;
		$p = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . MDWL_Database::table( 'plugins' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL
		$list = admin_url( 'admin.php?page=mdwl-plugins' );
		printf( '<p><a href="%1$s">&larr; %2$s</a></p>', esc_url( $list ), esc_html__( 'All plugins', 'manpreetdev-web-logs' ) );
		if ( ! $p ) {
			printf( '<div class="notice notice-warning inline"><p>%s</p></div>', esc_html__( 'This plugin is not in the inventory.', 'manpreetdev-web-logs' ) );
			return;
		}
		$tabs = array(
			'overview' => __( 'Overview', 'manpreetdev-web-logs' ),
			'assistant' => __( 'Integration Assistant', 'manpreetdev-web-logs' ),
			'detected' => __( 'Detected Functionality', 'manpreetdev-web-logs' ),
			'activity' => __( 'Activity History', 'manpreetdev-web-logs' ),
			'settings' => __( 'Settings', 'manpreetdev-web-logs' ),
		);
		$tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'overview'; // phpcs:ignore WordPress.Security.NonceVerification
		$tab = isset( $tabs[ $tab ] ) ? $tab : 'overview';
		printf( '<h2>%s</h2>', esc_html( $p['plugin_name'] ) );
		echo '<nav class="nav-tab-wrapper" aria-label="' . esc_attr__( 'Plugin details', 'manpreetdev-web-logs' ) . '">';
		foreach ( $tabs as $k => $label ) {
			printf(
				'<a href="%1$s" class="nav-tab%2$s"%3$s>%4$s</a>',
				esc_url( add_query_arg( array( 'page' => 'mdwl-plugins', 'plugin_id' => $id, 'tab' => $k ), admin_url( 'admin.php' ) ) ),
				$tab === $k ? ' nav-tab-active' : '',
				$tab === $k ? ' aria-current="page"' : '',
				esc_html( $label )
			);
		}
		echo '</nav><div class="mdwl-tab">';
		call_user_func( array( __CLASS__, 'tab_' . $tab ), $p );
		echo '</div>';
	}

	/** @param array $p Inventory row. */
	private static function tab_overview( $p ) {
		$modes = self::mode_descriptions();
		$rows  = array(
			__( 'Plugin', 'manpreetdev-web-logs' )          => esc_html( $p['plugin_name'] ) . ' <code>' . esc_html( $p['plugin_file'] ) . '</code>',
			__( 'Version', 'manpreetdev-web-logs' )         => esc_html( $p['plugin_version'] ),
			__( 'Author', 'manpreetdev-web-logs' )          => esc_html( wp_strip_all_tags( $p['plugin_author'] ) ),
			__( 'Status', 'manpreetdev-web-logs' )          => esc_html( self::status_text( $p ) ),
			__( 'Monitoring mode', 'manpreetdev-web-logs' ) => '<span class="mdwl-badge mdwl-mode-' . esc_attr( $p['monitoring_mode'] ) . '">' . esc_html( MDWL_Admin::mode_label( $p['monitoring_mode'] ) ) . '</span> ' . esc_html( isset( $modes[ $p['monitoring_mode'] ] ) ? $modes[ $p['monitoring_mode'] ] : '' ),
			__( 'Integration', 'manpreetdev-web-logs' )     => esc_html( '' !== $p['integration_key'] ? $p['integration_key'] : __( 'None — generic monitoring only', 'manpreetdev-web-logs' ) ),
			__( 'First discovered', 'manpreetdev-web-logs' ) => esc_html( self::date( $p['created_at'] ) ),
			__( 'Last scan', 'manpreetdev-web-logs' )       => esc_html( self::date( $p['last_scanned_at'] ) ),
			__( 'Last activity', 'manpreetdev-web-logs' )   => esc_html( self::date( $p['last_activity_at'] ) ),
		);
		echo '<table class="widefat striped mdwl-detail"><tbody>';
		foreach ( $rows as $label => $html ) {
			printf( '<tr><th scope="row">%1$s</th><td>%2$s</td></tr>', esc_html( $label ), $html ); // phpcs:ignore WordPress.Security.EscapeOutput
		}
		echo '</tbody></table>';
	}

	/**
	 * Integration Assistant: how this plugin is monitored, what was found, and why.
	 *
	 * @param array $p Inventory row.
	 */
	private static function tab_assistant( $p ) {
		global $wpdb;
		$caps     = $wpdb->get_results( $wpdb->prepare( 'SELECT capability_type, capability_key, capability_label, detection_method, monitoring_status FROM ' . MDWL_Database::table( 'plugin_capabilities' ) . ' WHERE plugin_id = %d ORDER BY capability_type, capability_key', $p['id'] ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL
		$by       = array();
		foreach ( $caps as $c ) {
			$by[ $c['capability_type'] ][] = $c;
		}
		$adapters = MDWL_Adapters::for_plugin( $p['plugin_slug'] );
		$modes    = self::mode_descriptions();
		$manage   = current_user_can( MDWL_Permissions::MANAGE_SETTINGS );
		$count    = function ( $type ) use ( $by ) {
			$all = isset( $by[ $type ] ) ? $by[ $type ] : array();
			return array( count( $all ), count( wp_list_filter( $all, array( 'monitoring_status' => 'unsupported' ), 'NOT' ) ) );
		};

		// Status.
		echo '<div class="mdwl-box"><h2>' . esc_html__( 'Integration status', 'manpreetdev-web-logs' ) . '</h2><table class="widefat striped mdwl-detail"><tbody>';
		$rows = array(
			__( 'Plugin', 'manpreetdev-web-logs' )        => esc_html( $p['plugin_name'] . ' ' . $p['plugin_version'] ) . ' <span class="mdwl-muted">(' . esc_html( self::status_text( $p ) ) . ')</span>',
			__( 'Coverage', 'manpreetdev-web-logs' )      => '<span class="mdwl-badge mdwl-mode-' . esc_attr( $p['monitoring_mode'] ) . '">' . esc_html( MDWL_Admin::mode_label( $p['monitoring_mode'] ) ) . '</span> ' . esc_html( isset( $modes[ $p['monitoring_mode'] ] ) ? $modes[ $p['monitoring_mode'] ] : '' ),
			__( 'Last scan', 'manpreetdev-web-logs' )     => esc_html( self::date( $p['last_scanned_at'] ) ),
			__( 'Last activity', 'manpreetdev-web-logs' ) => esc_html( self::date( $p['last_activity_at'] ) ),
		);
		foreach ( $rows as $label => $html ) {
			printf( '<tr><th scope="row">%1$s</th><td>%2$s</td></tr>', esc_html( $label ), $html ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped above.
		}
		echo '</tbody></table>';
		if ( $manage ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="mdwl-inline-form"><input type="hidden" name="action" value="mdwl_scan_plugins">';
			wp_nonce_field( 'mdwl_scan_plugins' );
			submit_button( __( 'Rescan plugins now', 'manpreetdev-web-logs' ), 'secondary', 'submit', false );
			echo '</form>';
		}
		echo '</div>';

		// Monitoring methods.
		$methods = array(
			array( __( 'Custom post types and their metadata', 'manpreetdev-web-logs' ), $count( 'post_type' ), __( 'Created, updated, trashed, restored and deleted; changed metadata.', 'manpreetdev-web-logs' ) ),
			array( __( 'Taxonomies', 'manpreetdev-web-logs' ), $count( 'taxonomy' ), __( 'Terms created, updated and deleted; assignments.', 'manpreetdev-web-logs' ) ),
			array( __( 'Settings (Options API)', 'manpreetdev-web-logs' ), $count( 'option' ), __( 'Registered settings, field by field.', 'manpreetdev-web-logs' ) ),
			array( __( 'REST API', 'manpreetdev-web-logs' ), $count( 'rest_namespace' ), __( 'Write requests to its routes (method and status, never the body).', 'manpreetdev-web-logs' ) ),
			array( __( 'Scheduled tasks', 'manpreetdev-web-logs' ), $count( 'cron_hook' ), __( 'Detected only: what a task does is not known.', 'manpreetdev-web-logs' ) ),
		);
		echo '<div class="mdwl-box"><h2>' . esc_html__( 'Monitoring methods', 'manpreetdev-web-logs' ) . '</h2><table class="widefat striped"><thead><tr><th scope="col">' . esc_html__( 'WordPress API', 'manpreetdev-web-logs' ) . '</th><th scope="col">' . esc_html__( 'Detected for this plugin', 'manpreetdev-web-logs' ) . '</th><th scope="col">' . esc_html__( 'What is recorded', 'manpreetdev-web-logs' ) . '</th></tr></thead><tbody>';
		foreach ( $methods as $m ) {
			/* translators: 1: items detected, 2: items monitored */
			$found = $m[1][0] ? sprintf( __( '%1$d found, %2$d monitored', 'manpreetdev-web-logs' ), $m[1][0], $m[1][1] ) : __( 'None', 'manpreetdev-web-logs' );
			printf( '<tr><td>%1$s</td><td>%2$s</td><td>%3$s</td></tr>', esc_html( $m[0] ), esc_html( $found ), esc_html( $m[2] ) );
		}
		printf( '<tr><td>%1$s</td><td>%2$s</td><td>%3$s</td></tr>', esc_html__( 'Users, roles and logins', 'manpreetdev-web-logs' ), esc_html__( 'Always available', 'manpreetdev-web-logs' ), esc_html__( 'Changes it makes through the WordPress user API are recorded and attributed to it.', 'manpreetdev-web-logs' ) );
		printf( '<tr><td>%1$s</td><td>%2$s</td><td>%3$s</td></tr>', esc_html__( 'Email (wp_mail)', 'manpreetdev-web-logs' ), esc_html__( 'Always available', 'manpreetdev-web-logs' ), esc_html__( 'Every email it sends through wp_mail() is in Email Monitoring with it as the sender.', 'manpreetdev-web-logs' ) );
		echo '</tbody></table></div>';

		// Logging systems.
		echo '<div class="mdwl-box"><h2>' . esc_html__( 'Logging interfaces', 'manpreetdev-web-logs' ) . '</h2>';
		$interfaces = isset( $by['log_interface'] ) ? $by['log_interface'] : array();
		$candidates = isset( $by['log_candidate'] ) ? $by['log_candidate'] : array();
		if ( ! $interfaces && ! $candidates ) {
			echo '<p>' . esc_html__( 'No logging system detected: no documented log interface, and no post type, REST route or database table named like a log.', 'manpreetdev-web-logs' ) . '</p>';
		}
		if ( $interfaces ) {
			echo '<p><strong>' . esc_html__( 'Documented interfaces in use', 'manpreetdev-web-logs' ) . '</strong></p><ul class="mdwl-recent">';
			foreach ( $interfaces as $c ) {
				printf( '<li>%1$s <code class="mdwl-key">%2$s</code></li>', esc_html( $c['capability_label'] ), esc_html( $c['capability_key'] ) );
			}
			echo '</ul>';
		}
		if ( $candidates ) {
			echo '<p><strong>' . esc_html__( 'Possible log storage (found by name only)', 'manpreetdev-web-logs' ) . '</strong></p><ul class="mdwl-recent">';
			foreach ( $candidates as $c ) {
				printf( '<li><code>%1$s</code></li>', esc_html( $c['capability_key'] ) );
			}
			echo '</ul><p class="mdwl-muted">' . esc_html__( 'These are not read or imported: their format is not documented, and reading a plugin\'s private tables, routes or files could expose data or break with any update.', 'manpreetdev-web-logs' ) . '</p>';
		}
		echo '</div>';

		// Events per adapter.
		echo '<div class="mdwl-box"><h2>' . esc_html__( 'Events', 'manpreetdev-web-logs' ) . '</h2>';
		if ( isset( $p['integration_key'] ) && 'self' === $p['integration_key'] ) {
			echo '<p>' . esc_html__( 'This is Web Logs itself. It records its own actions directly: settings changes, plugin scans, exports, deletions, alerts and imports.', 'manpreetdev-web-logs' ) . '</p>';
		} elseif ( ! $adapters ) {
			echo '<p><strong>' . esc_html__( 'Why there is no automatic integration', 'manpreetdev-web-logs' ) . '</strong></p><ul class="mdwl-recent">';
			echo '<li>' . esc_html__( 'No adapter knows a documented interface of this plugin, and its hooks are never interpreted just because they exist: what a hook means cannot be known without the plugin\'s documentation.', 'manpreetdev-web-logs' ) . '</li>';
			echo '<li>' . esc_html( $candidates ? __( 'Storage named like a log was found, but its format is not documented, so it is not imported.', 'manpreetdev-web-logs' ) : __( 'No log storage of its own was found to import from.', 'manpreetdev-web-logs' ) ) . '</li>';
			$generic = count( wp_list_filter( $caps, array( 'monitoring_status' => 'generic' ) ) );
			/* translators: 1: monitored items, 2: detected items */
			echo '<li>' . esc_html( $generic ? sprintf( __( 'Generic monitoring covers %1$d of the %2$d things it registers (see Monitoring methods). Activity through WordPress APIs is recorded; its own internal events are not.', 'manpreetdev-web-logs' ), $generic, count( $caps ) ) : __( 'Nothing it registers can be monitored generically, so only its use of WordPress APIs (users, email, other plugins\' content) is recorded.', 'manpreetdev-web-logs' ) ) . '</li>';
			echo '<li>' . esc_html__( 'A developer can add an adapter for it with the mdwl_register_adapters action, without changing Web Logs (see the developer documentation).', 'manpreetdev-web-logs' ) . '</li></ul>';
		}
		$imports = MDWL_Adapters::imports();
		$errors  = MDWL_Adapters::errors();
		foreach ( $adapters as $key => $ad ) {
			$available = MDWL_Adapters::guard( $key, array( $ad, 'available' ), array(), false );
			$cov       = (array) MDWL_Adapters::guard( $key, array( $ad, 'coverage' ), array(), array() );
			printf(
				'<h3>%1$s <code class="mdwl-key">%2$s</code> %3$s</h3>',
				esc_html( $ad->label() ),
				esc_html( $key ),
				! $available ? '<span class="mdwl-badge">' . esc_html__( 'Not active', 'manpreetdev-web-logs' ) . '</span>' : ( $ad->tested() ? '<span class="mdwl-badge mdwl-badge-success">' . esc_html__( 'Tested', 'manpreetdev-web-logs' ) . '</span>' : '<span class="mdwl-badge mdwl-badge-warning">' . esc_html__( 'Not yet tested with this plugin', 'manpreetdev-web-logs' ) . '</span>' )
			);
			echo '<table class="widefat striped"><thead><tr><th scope="col">' . esc_html__( 'Support', 'manpreetdev-web-logs' ) . '</th><th scope="col">' . esc_html__( 'Event', 'manpreetdev-web-logs' ) . '</th><th scope="col">' . esc_html__( 'Notes', 'manpreetdev-web-logs' ) . '</th></tr></thead><tbody>';
			$levels = array(
				'supported'   => array( 'success', __( 'Supported', 'manpreetdev-web-logs' ) ),
				'partial'     => array( 'warning', __( 'Partially supported', 'manpreetdev-web-logs' ) ),
				'unsupported' => array( 'failure', __( 'Unsupported', 'manpreetdev-web-logs' ) ),
			);
			$any = false;
			foreach ( $levels as $level => $l ) {
				foreach ( isset( $cov[ $level ] ) ? (array) $cov[ $level ] : array() as $event => $note ) {
					$any = true;
					printf( '<tr><td><span class="mdwl-badge mdwl-badge-%1$s">%2$s</span></td><td>%3$s</td><td>%4$s</td></tr>', esc_attr( $l[0] ), esc_html( $l[1] ), esc_html( false !== strpos( $event, '.' ) && false === strpos( $event, ' ' ) ? MDWL_Admin::event_label( $event ) . ' (' . $event . ')' : $event ), esc_html( (string) $note ) );
				}
			}
			if ( ! $any ) {
				echo '<tr><td colspan="3">' . esc_html__( 'No events declared.', 'manpreetdev-web-logs' ) . '</td></tr>';
			}
			echo '</tbody></table>';
			if ( $available && MDWL_Adapters::guard( $key, array( $ad, 'can_import' ), array(), false ) ) {
				$st = isset( $imports[ $key ] ) ? $imports[ $key ] : null;
				echo '<p><strong>' . esc_html__( 'Existing log import', 'manpreetdev-web-logs' ) . '</strong> ';
				if ( $st ) {
					$labels = array( 'running' => __( 'Running', 'manpreetdev-web-logs' ), 'done' => __( 'Finished', 'manpreetdev-web-logs' ), 'error' => __( 'Stopped by an error', 'manpreetdev-web-logs' ) );
					/* translators: 1: status, 2: imported, 3: skipped */
					echo esc_html( sprintf( __( '%1$s: %2$d imported, %3$d skipped (already imported, excluded or disabled).', 'manpreetdev-web-logs' ), isset( $labels[ $st['status'] ] ) ? $labels[ $st['status'] ] : $st['status'], (int) $st['imported'], (int) $st['skipped'] ) );
					if ( ! empty( $st['error'] ) ) {
						echo ' <span class="mdwl-error-text">' . esc_html( $st['error'] ) . '</span>';
					}
				} else {
					echo esc_html__( 'Records from before monitoring started can be imported. They keep their original dates and are marked "Imported".', 'manpreetdev-web-logs' );
				}
				echo '</p>';
				if ( $manage && ( ! $st || 'running' !== $st['status'] ) ) {
					echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="' . esc_attr( MDWL_Adapters::IMPORT_ACTION ) . '"><input type="hidden" name="adapter" value="' . esc_attr( $key ) . '">';
					wp_nonce_field( MDWL_Adapters::IMPORT_ACTION );
					submit_button( $st ? __( 'Import again (new records only)', 'manpreetdev-web-logs' ) : __( 'Import existing logs', 'manpreetdev-web-logs' ), 'secondary', 'submit', false );
					echo '</form>';
				}
			}
			if ( isset( $errors[ $key ] ) ) {
				/* translators: 1: date, 2: count, 3: error */
				printf( '<p class="mdwl-error-text">%s</p>', esc_html( sprintf( __( 'Last adapter error %1$s (%2$d in total): %3$s', 'manpreetdev-web-logs' ), wp_date( 'Y-m-d H:i', (int) $errors[ $key ]['time'] ), (int) $errors[ $key ]['count'], $errors[ $key ]['message'] ) ) );
			}
		}
		echo '</div>';
	}

	/** @param array $p Inventory row. */
	private static function tab_detected( $p ) {
		global $wpdb;
		$rows   = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . MDWL_Database::table( 'plugin_capabilities' ) . ' WHERE plugin_id = %d ORDER BY capability_type, capability_key', $p['id'] ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL
		$labels = self::type_labels();
		$status = array(
			'generic'     => __( 'Monitored (generic)', 'manpreetdev-web-logs' ),
			'specialized' => __( 'Monitored (integration)', 'manpreetdev-web-logs' ),
			'import'      => __( 'Monitored, import supported', 'manpreetdev-web-logs' ),
			'unsupported' => __( 'Not monitored', 'manpreetdev-web-logs' ),
		);
		if ( ! $rows ) {
			printf( '<p>%s</p>', esc_html__( 'Nothing detected. Either the plugin is inactive, or it registers nothing WordPress can attribute to it.', 'manpreetdev-web-logs' ) );
			return;
		}
		echo '<table class="widefat striped"><thead><tr><th scope="col">' . esc_html__( 'Type', 'manpreetdev-web-logs' ) . '</th><th scope="col">' . esc_html__( 'Name', 'manpreetdev-web-logs' ) . '</th><th scope="col">' . esc_html__( 'Detected by', 'manpreetdev-web-logs' ) . '</th><th scope="col">' . esc_html__( 'Monitoring', 'manpreetdev-web-logs' ) . '</th><th scope="col">' . esc_html__( 'Last verified', 'manpreetdev-web-logs' ) . '</th></tr></thead><tbody>';
		foreach ( $rows as $r ) {
			printf(
				'<tr><td>%1$s</td><td><code>%2$s</code>%3$s</td><td>%4$s</td><td>%5$s</td><td>%6$s</td></tr>',
				esc_html( isset( $labels[ $r['capability_type'] ] ) ? $labels[ $r['capability_type'] ] : $r['capability_type'] ),
				esc_html( $r['capability_key'] ),
				$r['capability_label'] !== $r['capability_key'] && '' !== $r['capability_label'] ? ' ' . esc_html( $r['capability_label'] ) : '',
				esc_html( str_replace( '_', ' ', $r['detection_method'] ) ),
				'unsupported' === $r['monitoring_status'] ? '<span class="mdwl-muted">' . esc_html( $status['unsupported'] ) . '</span>' : '<span class="mdwl-badge mdwl-badge-success">' . esc_html( isset( $status[ $r['monitoring_status'] ] ) ? $status[ $r['monitoring_status'] ] : $r['monitoring_status'] ) . '</span>',
				esc_html( self::date( $r['last_verified_at'] ) )
			);
		}
		echo '</tbody></table>';
	}

	/** @param array $p Inventory row. */
	private static function tab_activity( $p ) {
		printf( '<p class="mdwl-muted">%s</p>', esc_html__( 'Actions this plugin performed. Changes other users or plugins made to objects it owns are listed under the activity of whoever made them, with this plugin recorded as the object owner.', 'manpreetdev-web-logs' ) );
		$table = new MDWL_Logs_Table( array( 'source' => 'plugin:' . $p['plugin_slug'] ), 'mdwl-plugins', array( 'plugin_id' => (int) $p['id'], 'tab' => 'activity' ) );
		$table->render();
	}

	/** @param array $p Inventory row. */
	private static function tab_settings( $p ) {
		printf(
			'<p>%1$s <strong>%2$s</strong></p><p class="mdwl-muted">%3$s</p>',
			esc_html__( 'Monitoring of this plugin is', 'manpreetdev-web-logs' ),
			esc_html( $p['monitoring_enabled'] ? __( 'on', 'manpreetdev-web-logs' ) : __( 'off', 'manpreetdev-web-logs' ) ),
			esc_html__( 'When off, events this plugin causes and changes to objects it owns are not recorded. Turning monitoring off or on is itself always recorded.', 'manpreetdev-web-logs' )
		);
		if ( current_user_can( MDWL_Permissions::MANAGE_SETTINGS ) && 'removed' !== $p['discovery_status'] ) {
			echo self::toggle_form( $p ); // phpcs:ignore WordPress.Security.EscapeOutput -- built escaped.
		}
	}
}
