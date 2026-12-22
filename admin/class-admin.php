<?php
/**
 * Admin interface: menu, section screens, event detail view, settings,
 * and the display helpers the log table shares.
 *
 * Every screen checks its capability; every value printed is escaped.
 * Write actions go through admin-post.php with a nonce.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Admin {

	const SETTINGS_ACTION = 'mdwl_save_settings';

	/** @var string[] Hook suffixes of this plugin's screens. */
	private static $hooks = array();
	/** @var array|null plugin slug => name, from the inventory. */
	private static $plugin_names = null;

	public static function init() {
		MDWL_Logger::register_events( array( __CLASS__, 'register_events' ) );
		if ( ! is_admin() ) {
			return;
		}
		add_action( 'admin_menu', array( __CLASS__, 'register_menu' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue' ) );
		add_action( 'admin_post_' . self::SETTINGS_ACTION, array( __CLASS__, 'handle_settings' ) );
	}

	/** Event types and their translated labels (run once translations may load). */
	public static function register_events() {
		MDWL_Logger::register_event( 'system.settings_changed', array( 'event_category' => 'system', 'label' => __( 'Activity log settings changed', 'manpreetdev-web-logs' ) ) );
	}

	/**
	 * The 14 sections: slug => title, capability, view, preset categories, and
	 * the phase that completes a section that is not finished yet.
	 */
	public static function sections() {
		$view = MDWL_Permissions::VIEW_LOGS;
		return array(
			'mdwl-overview'     => array( 'title' => __( 'Overview', 'manpreetdev-web-logs' ), 'cap' => $view, 'view' => 'overview' ),
			'mdwl-logs'         => array( 'title' => __( 'All Activity Logs', 'manpreetdev-web-logs' ), 'cap' => $view, 'view' => 'logs' ),
			'mdwl-users'        => array( 'title' => __( 'User Activities', 'manpreetdev-web-logs' ), 'cap' => $view, 'view' => 'logs', 'categories' => array( 'users' ) ),
			'mdwl-content'      => array( 'title' => __( 'Content Activities', 'manpreetdev-web-logs' ), 'cap' => $view, 'view' => 'logs', 'categories' => array( 'content', 'media', 'taxonomy', 'comments', 'acf', 'elementor' ) ),
			'mdwl-plugins'      => array( 'title' => __( 'Plugin Monitor', 'manpreetdev-web-logs' ), 'cap' => $view, 'view' => 'plugins' ),
			'mdwl-themes'       => array( 'title' => __( 'Theme Monitor', 'manpreetdev-web-logs' ), 'cap' => $view, 'view' => 'themes', 'categories' => array( 'themes' ) ),
			'mdwl-woocommerce'  => array( 'title' => __( 'WooCommerce', 'manpreetdev-web-logs' ), 'cap' => $view, 'view' => 'woocommerce', 'categories' => array( 'woocommerce', 'bookings' ) ),
			'mdwl-forms'        => array( 'title' => __( 'Forms Monitoring', 'manpreetdev-web-logs' ), 'cap' => $view, 'view' => 'logs', 'categories' => array( 'forms' ) ),
			'mdwl-email'        => array( 'title' => __( 'Email Monitoring', 'manpreetdev-web-logs' ), 'cap' => $view, 'view' => 'email', 'categories' => array( 'email' ) ),
			'mdwl-security'     => array( 'title' => __( 'Security Monitoring', 'manpreetdev-web-logs' ), 'cap' => $view, 'view' => 'security', 'categories' => array( 'security' ) ),
			'mdwl-integrations' => array( 'title' => __( 'Integrations', 'manpreetdev-web-logs' ), 'cap' => $view, 'view' => 'integrations' ),
			'mdwl-alerts'       => array( 'title' => __( 'Email Alerts', 'manpreetdev-web-logs' ), 'cap' => MDWL_Permissions::MANAGE_ALERTS, 'view' => 'alerts' ),
			'mdwl-database'     => array( 'title' => __( 'Database & Retention', 'manpreetdev-web-logs' ), 'cap' => MDWL_Permissions::MANAGE_SETTINGS, 'view' => 'database' ),
			'mdwl-settings'     => array( 'title' => __( 'Settings', 'manpreetdev-web-logs' ), 'cap' => MDWL_Permissions::MANAGE_SETTINGS, 'view' => 'settings' ),
		);
	}

	/** @param string $slug Section slug. @return string[] Preset categories (empty = all). */
	public static function section_categories( $slug ) {
		$s = self::sections();
		return isset( $s[ $slug ]['categories'] ) ? $s[ $slug ]['categories'] : array();
	}

	public static function register_menu() {
		$name          = __( 'Web Logs', 'manpreetdev-web-logs' ); // Admin label; the plugin itself is "ManpreetDev Web Logs".
		self::$hooks   = array();
		self::$hooks[] = add_menu_page( $name, $name, MDWL_Permissions::VIEW_LOGS, 'mdwl-overview', array( __CLASS__, 'render' ), 'dashicons-visibility', 81 );
		foreach ( self::sections() as $slug => $s ) {
			self::$hooks[] = add_submenu_page( 'mdwl-overview', $s['title'] . ' ‹ ' . $name, $s['title'], $s['cap'], $slug, array( __CLASS__, 'render' ) );
		}
	}

	/** @param string $hook Current admin page hook. */
	public static function enqueue( $hook ) {
		if ( in_array( $hook, self::$hooks, true ) ) {
			wp_enqueue_style( 'mdwl-admin', plugins_url( 'assets/css/admin.css', MDWL_FILE ), array(), MDWL_VERSION );
		}
	}

	/** Render the requested section. */
	public static function render() {
		$sections = self::sections();
		$slug     = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
		if ( ! isset( $sections[ $slug ] ) || ! current_user_can( $sections[ $slug ]['cap'] ) ) {
			wp_die( esc_html__( 'You are not allowed to access this page.', 'manpreetdev-web-logs' ), 403 );
		}
		$s = $sections[ $slug ];
		echo '<div class="wrap mdwl">';
		printf( '<div class="mdwl-masthead"><div class="mdwl-title"><h1 class="wp-heading-inline">%1$s</h1> <span class="mdwl-brand">%2$s</span></div>', esc_html( $s['title'] ), esc_html__( 'Web Logs', 'manpreetdev-web-logs' ) );
		echo '<nav class="mdwl-nav" aria-label="' . esc_attr__( 'Web Logs sections', 'manpreetdev-web-logs' ) . '">';
		foreach ( $sections as $key => $section ) {
			if ( current_user_can( $section['cap'] ) ) {
				printf( '<a href="%1$s"%2$s>%3$s</a>', esc_url( admin_url( 'admin.php?page=' . $key ) ), $key === $slug ? ' aria-current="page"' : '', esc_html( $section['title'] ) );
			}
		}
		echo '</nav></div><hr class="wp-header-end">';
		self::notices();
		$log = isset( $_GET['log'] ) ? absint( $_GET['log'] ) : 0; // phpcs:ignore WordPress.Security.NonceVerification
		if ( $log ) {
			self::render_detail( $log, add_query_arg( 'page', $slug, admin_url( 'admin.php' ) ) );
		} else {
			call_user_func( array( __CLASS__, 'view_' . $s['view'] ), $slug, $s );
		}
		echo '</div>';
	}

	private static function notices() {
		// phpcs:disable WordPress.Security.NonceVerification -- display only.
		$messages = array(
			'updated'     => array( 'success', __( 'Settings saved.', 'manpreetdev-web-logs' ) ),
			'mdwl_scan'   => array( 'success', __( 'Plugin scan completed.', 'manpreetdev-web-logs' ), 'error', __( 'The plugin scan failed. Details are in the activity log.', 'manpreetdev-web-logs' ) ),
			'mdwl_toggle' => array( 'success', __( 'Monitoring setting updated.', 'manpreetdev-web-logs' ), 'error', __( 'The monitoring setting could not be changed.', 'manpreetdev-web-logs' ) ),
			'mdwl_test'   => array( 'success', __( 'Test alert sent: the mail transport accepted it. Check the inbox (and spam folder) to confirm delivery.', 'manpreetdev-web-logs' ), 'error', isset( $_GET['mdwl_test'] ) && 'none' === $_GET['mdwl_test'] ? __( 'Add at least one recipient and save before sending a test alert.', 'manpreetdev-web-logs' ) : __( 'The test alert could not be sent. The error is shown in the notification history.', 'manpreetdev-web-logs' ) ),
			'mdwl_import' => array( 'success', __( 'Import started. It runs in the background in batches; refresh this page to follow it.', 'manpreetdev-web-logs' ), 'error', __( 'The import could not start: the plugin or its log interface is not available.', 'manpreetdev-web-logs' ) ),
			'mdwl_cleanup' => array( 'success', sprintf( /* translators: %s: number of entries */ __( '%s entries deleted. The deletion is recorded in the activity log.', 'manpreetdev-web-logs' ), number_format_i18n( isset( $_GET['deleted'] ) ? absint( $_GET['deleted'] ) : 0 ) ), 'error', __( 'Nothing was deleted: choose an age and tick the confirmation box.', 'manpreetdev-web-logs' ) ),
		);
		foreach ( $messages as $arg => $m ) {
			if ( ! isset( $_GET[ $arg ] ) ) {
				continue;
			}
			$ok = in_array( sanitize_key( wp_unslash( $_GET[ $arg ] ) ), array( '1', 'done' ), true ); // phpcs:ignore WordPress.Security.NonceVerification -- display only.
			if ( ! $ok && ! isset( $m[2] ) ) {
				continue;
			}
			printf( '<div class="notice notice-%1$s is-dismissible"><p>%2$s</p></div>', esc_attr( $ok ? $m[0] : $m[2] ), esc_html( $ok ? $m[1] : $m[3] ) );
		}
		// phpcs:enable
	}

	/* ================================================================ Views. */

	/** Overview. */
	private static function view_overview() {
		$st    = MDWL_Log_Query::overview();
		$logs  = admin_url( 'admin.php?page=mdwl-logs' );
		$today = current_time( 'Y-m-d' );
		$month = wp_date( 'Y-m-d', time() - 29 * DAY_IN_SECONDS );
		$cards = array(
			array( __( 'Total recorded activities', 'manpreetdev-web-logs' ), $st['total'], $logs ),
			array( __( "Today's activities", 'manpreetdev-web-logs' ), $st['today'], add_query_arg( array( 'date_from' => $today ), $logs ) ),
			array( __( 'Active users today', 'manpreetdev-web-logs' ), $st['active_users'], '' ),
			array( __( 'Failed logins today', 'manpreetdev-web-logs' ), $st['failed_logins'], add_query_arg( array( 'event_key' => 'security.login_failed', 'date_from' => $today ), admin_url( 'admin.php?page=mdwl-security' ) ) ),
			array( __( 'Successful (30 days)', 'manpreetdev-web-logs' ), $st['success_30d'], add_query_arg( array( 'status' => 'success', 'date_from' => $month ), $logs ) ),
			array( __( 'Failed (30 days)', 'manpreetdev-web-logs' ), $st['failure_30d'], add_query_arg( array( 'status' => 'failure', 'date_from' => $month ), $logs ), 'failure' ),
			array( __( 'Warnings (30 days)', 'manpreetdev-web-logs' ), $st['warning_30d'], add_query_arg( array( 'status' => 'warning', 'date_from' => $month ), $logs ), 'warning' ),
		);
		echo '<div class="mdwl-cards">';
		foreach ( $cards as $c ) {
			$num = esc_html( number_format_i18n( $c[1] ) );
			printf(
				'<div class="mdwl-card%1$s"><span class="mdwl-card-num">%2$s</span><span class="mdwl-card-label">%3$s</span></div>',
				isset( $c[3] ) && $c[1] ? ' mdwl-card-' . esc_attr( $c[3] ) : '',
				$c[2] ? '<a href="' . esc_url( $c[2] ) . '">' . $num . '</a>' : $num, // phpcs:ignore WordPress.Security.EscapeOutput -- escaped above.
				esc_html( $c[0] )
			);
		}
		echo '</div>';
		printf( '<p class="mdwl-muted">%s</p>', esc_html__( 'Figures are refreshed every five minutes.', 'manpreetdev-web-logs' ) );

		self::chart( $st['daily'] );

		echo '<div class="mdwl-panels">';
		self::panel( __( 'Recent plugin activity', 'manpreetdev-web-logs' ), array( 'categories' => array( 'plugins' ) ), 'mdwl-plugins', '' );
		self::panel( __( 'Recent security events', 'manpreetdev-web-logs' ), array( 'categories' => array( 'security' ) ), 'mdwl-security', '' );
		self::panel( __( 'Recent WooCommerce activity', 'manpreetdev-web-logs' ), array( 'categories' => array( 'woocommerce' ) ), 'mdwl-woocommerce', class_exists( 'WooCommerce' ) ? '' : __( 'WooCommerce is not active on this site.', 'manpreetdev-web-logs' ) );
		self::panel( __( 'Failed email events', 'manpreetdev-web-logs' ), array( 'categories' => array( 'email' ), 'status' => 'failure' ), 'mdwl-email', '' );
		echo '</div>';
	}

	/**
	 * Bar chart of the last 14 days, with failures highlighted. Plain HTML and
	 * CSS; the same figures are in a table for screen readers.
	 *
	 * @param array $daily date => [ total, failed ].
	 */
	private static function chart( $daily ) {
		$max = max( 1, max( wp_list_pluck( $daily, 'total' ) ) );
		echo '<div class="mdwl-box"><h2>' . esc_html__( 'Activity over the last 14 days', 'manpreetdev-web-logs' ) . '</h2>';
		echo '<div class="mdwl-chart" aria-hidden="true">';
		foreach ( $daily as $d => $v ) {
			$ts    = strtotime( $d . ' 12:00:00' );
			$label = sprintf( /* translators: 1: date, 2: events, 3: failed events */ __( '%1$s: %2$d events, %3$d failed', 'manpreetdev-web-logs' ), wp_date( get_option( 'date_format' ), $ts ), $v['total'], $v['failed'] );
			printf(
				'<a class="mdwl-bar" href="%1$s" title="%2$s"><span class="mdwl-bar-fill" style="height:%3$s%%"><span class="mdwl-bar-failed" style="height:%4$s%%"></span></span><span class="mdwl-bar-label">%5$s</span></a>',
				esc_url( add_query_arg( array( 'page' => 'mdwl-logs', 'date_from' => $d, 'date_to' => $d ), admin_url( 'admin.php' ) ) ),
				esc_attr( $label ),
				esc_attr( round( $v['total'] / $max * 100, 1 ) ),
				esc_attr( $v['total'] ? round( $v['failed'] / $v['total'] * 100, 1 ) : 0 ),
				esc_html( wp_date( 'j M', $ts ) )
			);
		}
		echo '</div><p class="mdwl-legend"><span class="mdwl-swatch"></span>' . esc_html__( 'All events', 'manpreetdev-web-logs' ) . ' <span class="mdwl-swatch mdwl-swatch-failed"></span>' . esc_html__( 'Failed', 'manpreetdev-web-logs' ) . '</p>';
		echo '<table class="screen-reader-text"><caption>' . esc_html__( 'Events per day', 'manpreetdev-web-logs' ) . '</caption><tr><th>' . esc_html__( 'Date', 'manpreetdev-web-logs' ) . '</th><th>' . esc_html__( 'Events', 'manpreetdev-web-logs' ) . '</th><th>' . esc_html__( 'Failed', 'manpreetdev-web-logs' ) . '</th></tr>';
		foreach ( $daily as $d => $v ) {
			printf( '<tr><td>%1$s</td><td>%2$d</td><td>%3$d</td></tr>', esc_html( $d ), (int) $v['total'], (int) $v['failed'] );
		}
		echo '</table></div>';
	}

	/**
	 * A short list of recent events.
	 *
	 * @param string $title   Heading.
	 * @param array  $filters Query filters.
	 * @param string $section Section linked by "View all".
	 * @param string $empty   Extra text when there is nothing (e.g. which phase adds it).
	 */
	private static function panel( $title, $filters, $section, $empty ) {
		$rows = MDWL_Log_Query::rows( $filters, 5 );
		printf( '<div class="mdwl-box mdwl-panel"><h2>%s</h2>', esc_html( $title ) );
		if ( ! $rows ) {
			printf( '<p class="mdwl-muted">%1$s %2$s</p>', esc_html__( 'Nothing recorded yet.', 'manpreetdev-web-logs' ), esc_html( $empty ) );
		} else {
			echo '<ul class="mdwl-recent">';
			foreach ( $rows as $r ) {
				$ts = strtotime( $r['created_at'] . ' UTC' );
				printf(
					'<li>%1$s <a href="%2$s">%3$s</a> <span class="mdwl-muted" title="%4$s">%5$s</span></li>',
					self::status_badge( $r['status'] ), // phpcs:ignore WordPress.Security.EscapeOutput
					esc_url( add_query_arg( array( 'page' => $section, 'log' => (int) $r['id'] ), admin_url( 'admin.php' ) ) ),
					esc_html( $r['description'] ),
					esc_attr( wp_date( 'Y-m-d H:i:s T', $ts ) ),
					/* translators: %s: human time difference */
					esc_html( sprintf( __( '%s ago', 'manpreetdev-web-logs' ), human_time_diff( $ts ) ) )
				);
			}
			echo '</ul>';
		}
		printf( '<p><a href="%1$s">%2$s</a></p></div>', esc_url( admin_url( 'admin.php?page=' . $section ) ), esc_html__( 'View all', 'manpreetdev-web-logs' ) );
	}

	/** Log table sections. */
	private static function view_logs( $slug, $s ) {
		$table = new MDWL_Logs_Table( isset( $s['categories'] ) ? array( 'categories' => $s['categories'] ) : array(), $slug );
		$table->render();
	}

	/** Security Monitoring: figures, then the security log. */
	private static function view_security( $slug, $s ) {
		global $wpdb;
		$t     = MDWL_Database::table( 'logs' );
		$count = function ( $key, $days ) use ( $wpdb, $t ) {
			return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $t WHERE event_key = %s AND created_at >= %s", $key, gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS ) ) ); // phpcs:ignore WordPress.DB.PreparedSQL
		};
		$cards = array(
			array( __( 'Failed logins (24 hours)', 'manpreetdev-web-logs' ), $count( 'security.login_failed', 1 ), 'security.login_failed' ),
			array( __( 'Repeated failures (7 days)', 'manpreetdev-web-logs' ), $count( 'security.repeated_login_failures', 7 ), 'security.repeated_login_failures' ),
			array( __( 'Privilege escalations (30 days)', 'manpreetdev-web-logs' ), $count( 'security.privilege_escalation', 30 ), 'security.privilege_escalation' ),
			array( __( 'REST authentication failures (7 days)', 'manpreetdev-web-logs' ), $count( 'security.rest_auth_failed', 7 ), 'security.rest_auth_failed' ),
		);
		echo '<div class="mdwl-cards">';
		foreach ( $cards as $c ) {
			printf(
				'<div class="mdwl-card%1$s"><span class="mdwl-card-num"><a href="%2$s">%3$s</a></span><span class="mdwl-card-label">%4$s</span></div>',
				$c[1] ? ' mdwl-card-warning' : '',
				esc_url( add_query_arg( array( 'page' => $slug, 'event_key' => $c[2] ), admin_url( 'admin.php' ) ) ),
				esc_html( number_format_i18n( $c[1] ) ),
				esc_html( $c[0] )
			);
		}
		echo '</div>';
		printf( '<p class="mdwl-muted">%s</p>', esc_html__( 'Web Logs is an audit and monitoring tool. It records what WordPress reports; it is not a firewall, malware scanner or intrusion prevention system, and it does not block requests.', 'manpreetdev-web-logs' ) );
		self::view_logs( $slug, $s );
	}

	/** Theme Monitor: installed themes, then theme activity. */
	private static function view_themes( $slug, $s ) {
		$active  = get_stylesheet();
		$updates = get_site_transient( 'update_themes' );
		echo '<div class="mdwl-box"><h2>' . esc_html__( 'Installed themes', 'manpreetdev-web-logs' ) . '</h2><table class="widefat striped"><thead><tr>';
		foreach ( array( __( 'Theme', 'manpreetdev-web-logs' ), __( 'Version', 'manpreetdev-web-logs' ), __( 'Status', 'manpreetdev-web-logs' ), __( 'Parent theme', 'manpreetdev-web-logs' ), __( 'Update', 'manpreetdev-web-logs' ) ) as $h ) {
			echo '<th scope="col">' . esc_html( $h ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( wp_get_themes() as $stylesheet => $theme ) {
			$update = isset( $updates->response[ $stylesheet ]['new_version'] ) ? $updates->response[ $stylesheet ]['new_version'] : '';
			printf(
				'<tr><td><strong>%1$s</strong> <code>%2$s</code></td><td>%3$s</td><td>%4$s</td><td>%5$s</td><td>%6$s</td></tr>',
				esc_html( $theme->get( 'Name' ) ),
				esc_html( $stylesheet ),
				esc_html( $theme->get( 'Version' ) ),
				$active === $stylesheet ? '<span class="mdwl-badge mdwl-badge-success">' . esc_html__( 'Active', 'manpreetdev-web-logs' ) . '</span>' : esc_html__( 'Inactive', 'manpreetdev-web-logs' ),
				esc_html( $theme->parent() ? $theme->parent()->get( 'Name' ) : '—' ),
				/* translators: %s: version */
				esc_html( $update ? sprintf( __( '%s available', 'manpreetdev-web-logs' ), $update ) : '—' )
			);
		}
		echo '</tbody></table></div>';
		echo '<h2>' . esc_html__( 'Theme activity', 'manpreetdev-web-logs' ) . '</h2>';
		self::view_logs( $slug, $s );
	}

	/**
	 * WooCommerce: the log, with a note when WooCommerce is not active.
	 *
	 * @param string $slug Page slug.
	 * @param array  $s    Section.
	 */
	private static function view_woocommerce( $slug, $s ) {
		if ( ! class_exists( 'WooCommerce' ) ) {
			printf( '<div class="notice notice-info inline"><p>%s</p></div>', esc_html__( 'WooCommerce is not active on this site. Events recorded while it was active are still listed.', 'manpreetdev-web-logs' ) );
		}
		self::view_logs( $slug, $s );
	}

	/**
	 * Email Monitoring: status links, the list, emails by source, the error report, or one email.
	 *
	 * @param string $slug Page slug.
	 */
	private static function view_email( $slug ) {
		// phpcs:disable WordPress.Security.NonceVerification -- read-only view.
		$base = admin_url( 'admin.php?page=' . $slug );
		$id   = isset( $_GET['email'] ) ? absint( $_GET['email'] ) : 0;
		if ( $id ) {
			self::render_email( $id, $base );
			return;
		}
		$replaced = MDWL_Email_Monitor::wp_mail_replaced_by();
		if ( $replaced ) {
			/* translators: %s: plugin name */
			printf( '<div class="notice notice-warning inline"><p>%s</p></div>', esc_html( sprintf( __( 'wp_mail() is replaced by %s. Emails it sends without WordPress\'s mail hooks are not recorded.', 'manpreetdev-web-logs' ), self::source_label( $replaced ) ) ) );
		}
		printf( '<p class="mdwl-muted">%s</p>', esc_html__( 'Every call to wp_mail() is recorded. "Accepted by transport" means the mail server or sending plugin took the email without reporting an error; it does not confirm that it reached the inbox. Email sent without wp_mail(), such as direct SMTP or provider APIs, is not visible here.', 'manpreetdev-web-logs' ) );

		$f      = MDWL_Email_Monitor::sanitize_filters( $_GET );
		$tab    = isset( $_GET['tab'] ) && in_array( $_GET['tab'], array( 'sources', 'errors' ), true ) ? sanitize_key( $_GET['tab'] ) : 'list';
		$counts = MDWL_Email_Monitor::status_counts( $f );
		$links  = array();
		$plain  = array_diff_key( $f, array( 'status' => 1 ) );
		$links[] = sprintf( '<a href="%1$s"%2$s>%3$s <span class="count">(%4$s)</span></a>', esc_url( add_query_arg( $plain, $base ) ), 'list' === $tab && ! isset( $f['status'] ) ? ' class="current" aria-current="page"' : '', esc_html__( 'All', 'manpreetdev-web-logs' ), esc_html( number_format_i18n( array_sum( $counts ) ) ) );
		foreach ( $counts as $status => $n ) {
			if ( $n || ( isset( $f['status'] ) && $f['status'] === $status ) ) {
				$links[] = sprintf( '<a href="%1$s"%2$s>%3$s <span class="count">(%4$s)</span></a>', esc_url( add_query_arg( array_merge( $plain, array( 'status' => $status ) ), $base ) ), 'list' === $tab && isset( $f['status'] ) && $f['status'] === $status ? ' class="current" aria-current="page"' : '', esc_html( self::email_status_label( $status ) ), esc_html( number_format_i18n( $n ) ) );
			}
		}
		foreach ( array( 'sources' => __( 'By source', 'manpreetdev-web-logs' ), 'errors' => __( 'Error report', 'manpreetdev-web-logs' ) ) as $t => $label ) {
			$links[] = sprintf( '<a href="%1$s"%2$s>%3$s</a>', esc_url( add_query_arg( array_merge( $plain, array( 'tab' => $t ) ), $base ) ), $tab === $t ? ' class="current" aria-current="page"' : '', esc_html( $label ) );
		}
		echo '<ul class="subsubsub"><li>' . implode( ' |</li> <li>', $links ) . '</li></ul><div class="clear"></div>'; // phpcs:ignore WordPress.Security.EscapeOutput -- escaped above.

		if ( 'sources' === $tab ) {
			$rows = MDWL_Email_Monitor::by_source( $f );
			$head = array( __( 'Sent by', 'manpreetdev-web-logs' ), __( 'Emails', 'manpreetdev-web-logs' ), self::email_status_label( 'accepted' ), self::email_status_label( 'failed' ), self::email_status_label( 'short_circuited' ), self::email_status_label( 'attempted' ), __( 'Last email', 'manpreetdev-web-logs' ) );
			echo '<table class="widefat striped mdwl-email-sources"><thead><tr><th scope="col">' . implode( '</th><th scope="col">', array_map( 'esc_html', $head ) ) . '</th></tr></thead><tbody>';
			foreach ( $rows as $r ) {
				printf(
					'<tr><td><a href="%1$s">%2$s</a> <code>%3$s</code></td><td>%4$s</td><td>%5$s</td><td>%6$s</td><td>%7$s</td><td>%8$s</td><td>%9$s</td></tr>',
					esc_url( add_query_arg( array_merge( $plain, array( 'source' => $r['source'] ) ), $base ) ),
					esc_html( self::source_label( $r['source'] ) ),
					esc_html( $r['source'] ),
					esc_html( number_format_i18n( (int) $r['total'] ) ),
					esc_html( number_format_i18n( (int) $r['accepted'] ) ),
					esc_html( number_format_i18n( (int) $r['failed'] ) ),
					esc_html( number_format_i18n( (int) $r['short_circuited'] ) ),
					esc_html( number_format_i18n( (int) $r['attempted'] ) ),
					esc_html( wp_date( 'Y-m-d H:i', strtotime( $r['last_at'] . ' UTC' ) ) )
				);
			}
			if ( ! $rows ) {
				echo '<tr><td colspan="7">' . esc_html__( 'No emails recorded that match these filters.', 'manpreetdev-web-logs' ) . '</td></tr>';
			}
			echo '</tbody></table>';
		} elseif ( 'errors' === $tab ) {
			$rows = MDWL_Email_Monitor::errors( $f );
			echo '<table class="widefat striped mdwl-email-errors"><thead><tr><th scope="col">' . esc_html__( 'Error', 'manpreetdev-web-logs' ) . '</th><th scope="col">' . esc_html__( 'Sent by', 'manpreetdev-web-logs' ) . '</th><th scope="col">' . esc_html__( 'Failed emails', 'manpreetdev-web-logs' ) . '</th><th scope="col">' . esc_html__( 'Last seen', 'manpreetdev-web-logs' ) . '</th></tr></thead><tbody>';
			foreach ( $rows as $r ) {
				printf(
					'<tr><td>%1$s</td><td>%2$s</td><td><a href="%3$s">%4$s</a></td><td><a href="%5$s">%6$s</a></td></tr>',
					'' !== (string) $r['error_message'] ? esc_html( $r['error_message'] ) : '<span class="mdwl-muted">' . esc_html__( '(no message)', 'manpreetdev-web-logs' ) . '</span>',
					esc_html( self::source_label( $r['source'] ) ),
					esc_url( add_query_arg( array_merge( $plain, array( 'status' => 'failed', 'source' => $r['source'] ) ), $base ) ),
					esc_html( number_format_i18n( (int) $r['total'] ) ),
					esc_url( add_query_arg( 'email', (int) $r['last_id'], $base ) ),
					esc_html( wp_date( 'Y-m-d H:i', strtotime( $r['last_at'] . ' UTC' ) ) )
				);
			}
			if ( ! $rows ) {
				echo '<tr><td colspan="4">' . esc_html__( 'No failed emails recorded that match these filters.', 'manpreetdev-web-logs' ) . '</td></tr>';
			}
			echo '</tbody></table>';
		} else {
			( new MDWL_Email_Table() )->render();
		}
		// phpcs:enable
	}

	/**
	 * One email.
	 *
	 * @param int    $id   Email log id.
	 * @param string $back List URL.
	 */
	public static function render_email( $id, $back ) {
		printf( '<p><a href="%1$s">&larr; %2$s</a></p>', esc_url( $back ), esc_html__( 'Back to the list', 'manpreetdev-web-logs' ) );
		$e = MDWL_Email_Monitor::get( $id );
		if ( ! $e ) {
			printf( '<div class="notice notice-warning inline"><p>%s</p></div>', esc_html__( 'This email log entry does not exist.', 'manpreetdev-web-logs' ) );
			return;
		}
		$details  = json_decode( (string) $e['details'], true );
		$details  = is_array( $details ) ? $details : array();
		$explain  = array(
			'accepted'        => __( 'The mail transport accepted this email without reporting an error. This does not confirm that it reached the recipient\'s inbox.', 'manpreetdev-web-logs' ),
			'short_circuited' => __( 'Another plugin took over sending through the pre_wp_mail filter and reported success. What happened afterwards is up to that plugin.', 'manpreetdev-web-logs' ),
			'attempted'       => __( 'wp_mail() started, but no result was reported. The request may have ended early, or the mail hooks were bypassed.', 'manpreetdev-web-logs' ),
			'failed'          => __( 'The email was not sent.', 'manpreetdev-web-logs' ),
			'delivered'       => __( 'A delivery provider confirmed delivery.', 'manpreetdev-web-logs' ),
		);
		$recipients = json_decode( (string) $e['recipients'], true );
		$to_html    = array();
		foreach ( is_array( $recipients ) ? $recipients : array() as $kind => $list ) {
			$to_html[] = '<strong>' . esc_html( ucfirst( (string) $kind ) ) . ':</strong> ' . esc_html( implode( ', ', (array) $list ) );
		}
		$files    = json_decode( (string) $e['attachments'], true );
		$ts       = strtotime( $e['created_at'] . ' UTC' );
		$related  = '' !== $e['related_object_type'] ? self::object_html( $e['related_object_type'], $e['related_object_id'] ) : '<span class="mdwl-muted">—</span>';
		$fields   = array(
			__( 'Date', 'manpreetdev-web-logs' )         => esc_html( wp_date( 'Y-m-d H:i:s T', $ts ) ),
			__( 'Status', 'manpreetdev-web-logs' )       => self::email_status_badge( $e['status'] ) . ( isset( $explain[ $e['status'] ] ) ? '<br><span class="mdwl-muted">' . esc_html( $explain[ $e['status'] ] ) . '</span>' : '' ),
			__( 'Subject', 'manpreetdev-web-logs' )      => '' !== $e['subject'] ? esc_html( $e['subject'] ) : '<span class="mdwl-muted">' . esc_html__( '(no subject)', 'manpreetdev-web-logs' ) . '</span>',
			__( 'From', 'manpreetdev-web-logs' )         => '' !== $e['sender'] ? esc_html( $e['sender'] ) : '<span class="mdwl-muted">' . esc_html__( 'Not recorded (the sending plugin did not use the WordPress mailer)', 'manpreetdev-web-logs' ) . '</span>',
			__( 'Recipients', 'manpreetdev-web-logs' )   => $to_html ? implode( '<br>', $to_html ) : '<span class="mdwl-muted">—</span>',
			__( 'Sent by', 'manpreetdev-web-logs' )      => esc_html( self::source_label( $e['source'] ) ) . ' <code>' . esc_html( $e['source'] ) . '</code><br><span class="mdwl-muted">' . esc_html__( 'The plugin, theme or WordPress code that called wp_mail().', 'manpreetdev-web-logs' ) . '</span>',
			__( 'Related to', 'manpreetdev-web-logs' )   => $related . ( ! empty( $details['email_type'] ) ? '<br><span class="mdwl-muted">' . esc_html( sprintf( /* translators: %s: email type */ __( 'Email type: %s', 'manpreetdev-web-logs' ), $details['email_type'] ) ) . '</span>' : '' ),
			__( 'Triggered by', 'manpreetdev-web-logs' ) => self::user_html( (int) $e['user_id'], '' ),
			__( 'Attachments', 'manpreetdev-web-logs' )  => (int) $e['attachment_count'] ? esc_html( sprintf( /* translators: 1: count, 2: file names */ _n( '%1$d file: %2$s', '%1$d files: %2$s', (int) $e['attachment_count'], 'manpreetdev-web-logs' ), (int) $e['attachment_count'], implode( ', ', (array) $files ) ) ) : esc_html__( 'None', 'manpreetdev-web-logs' ),
		);
		if ( '' !== (string) $e['error_message'] ) {
			$fields[ __( 'Error', 'manpreetdev-web-logs' ) ] = '<span class="mdwl-error-text">' . esc_html( $e['error_message'] ) . '</span>' . ( isset( $details['exception_code'] ) ? ' <span class="mdwl-muted">(' . esc_html( sprintf( /* translators: %d: code */ __( 'code %d', 'manpreetdev-web-logs' ), (int) $details['exception_code'] ) ) . ')</span>' : '' );
		}
		if ( ! empty( $details['pre_wp_mail_filters'] ) ) {
			$names = array_map( array( __CLASS__, 'source_label' ), (array) $details['pre_wp_mail_filters'] );
			$fields[ __( 'Handled by', 'manpreetdev-web-logs' ) ] = ! empty( $details['handled_by'] )
				? esc_html( self::source_label( $details['handled_by'] ) )
				/* translators: %s: plugin names */
				: esc_html( sprintf( __( 'One of: %s (several plugins filter pre_wp_mail, so which one handled this email cannot be determined)', 'manpreetdev-web-logs' ), implode( ', ', $names ) ) );
		}
		$fields[ __( 'Request', 'manpreetdev-web-logs' ) ] = '' !== $e['request_id'] ? '<a href="' . esc_url( add_query_arg( array( 'page' => 'mdwl-logs', 'request_id' => $e['request_id'] ), admin_url( 'admin.php' ) ) ) . '">' . esc_html__( 'Activity in the same request', 'manpreetdev-web-logs' ) . '</a>' : '—';
		if ( current_user_can( MDWL_Permissions::VIEW_SENSITIVE_LOGS ) ) {
			$headers = json_decode( (string) $e['headers'], true );
			$fields[ __( 'Headers', 'manpreetdev-web-logs' ) ]      = $headers ? '<pre class="mdwl-json">' . esc_html( implode( "\n", (array) $headers ) ) . '</pre>' : '<span class="mdwl-muted">—</span>';
			$fields[ __( 'Body preview', 'manpreetdev-web-logs' ) ] = null !== $e['body_preview'] ? esc_html( $e['body_preview'] ) : '<span class="mdwl-muted">' . esc_html__( 'Not stored. Email bodies are not kept unless "Email body preview" is turned on in Settings.', 'manpreetdev-web-logs' ) . '</span>';
		}
		printf( '<h2 class="mdwl-detail-title">%s</h2>', '' !== $e['subject'] ? esc_html( $e['subject'] ) : esc_html__( '(no subject)', 'manpreetdev-web-logs' ) );
		echo '<table class="widefat striped mdwl-detail"><tbody>';
		foreach ( $fields as $label => $html ) {
			printf( '<tr><th scope="row">%1$s</th><td>%2$s</td></tr>', esc_html( $label ), $html ); // phpcs:ignore WordPress.Security.EscapeOutput -- each value escaped above.
		}
		echo '</tbody></table>';
		if ( ! current_user_can( MDWL_Permissions::VIEW_SENSITIVE_LOGS ) ) {
			printf( '<p class="mdwl-muted">%s</p>', esc_html__( 'Headers and the body preview are shown only to users who may view sensitive log data.', 'manpreetdev-web-logs' ) );
		}
	}

	/** Plugin Monitor. */
	private static function view_plugins() {
		MDWL_Plugin_Monitor_Page::render();
	}

	/** Integrations whose code exists but has not yet been run against the real plugin. */
	const UNTESTED_INTEGRATIONS = MDWL_Adapters::UNTESTED;

	/** Integrations: what has a dedicated integration and what is planned. */
	private static function view_integrations() {
		global $wpdb;
		$rows      = $wpdb->get_results( 'SELECT plugin_slug, plugin_name, plugin_version, is_active, monitoring_mode FROM ' . MDWL_Database::table( 'plugins' ) . " WHERE discovery_status <> 'removed'", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL
		$installed = array();
		foreach ( $rows as $r ) {
			$installed[ $r['plugin_slug'] ] = $r;
		}
		$errors = MDWL_Adapters::errors();
		printf( '<p>%s</p>', esc_html__( 'Each integration is an adapter that reports what it really covers. Plugins without one are still covered by generic monitoring where WordPress APIs allow; the Integration Assistant in Plugin Monitor shows the details for each plugin.', 'manpreetdev-web-logs' ) );
		echo '<table class="widefat striped mdwl-integrations"><thead><tr><th scope="col">' . esc_html__( 'Integration', 'manpreetdev-web-logs' ) . '</th><th scope="col">' . esc_html__( 'On this site', 'manpreetdev-web-logs' ) . '</th><th scope="col">' . esc_html__( 'Status', 'manpreetdev-web-logs' ) . '</th></tr></thead><tbody>';
		foreach ( MDWL_Adapters::all() as $key => $ad ) {
			$here = array();
			foreach ( (array) MDWL_Adapters::guard( $key, array( $ad, 'plugins' ), array(), array() ) as $slug ) {
				if ( isset( $installed[ $slug ] ) ) {
					$r      = $installed[ $slug ];
					$here[] = esc_html( $r['plugin_name'] . ' ' . $r['plugin_version'] ) . ' — ' . ( $r['is_active'] ? esc_html__( 'active', 'manpreetdev-web-logs' ) : esc_html__( 'inactive', 'manpreetdev-web-logs' ) ) . ', ' . esc_html( self::mode_label( $r['monitoring_mode'] ) );
				}
			}
			$available = MDWL_Adapters::guard( $key, array( $ad, 'available' ), array(), false );
			if ( ! $available ) {
				$status = '<span class="mdwl-badge">' . esc_html__( 'Plugin not active', 'manpreetdev-web-logs' ) . '</span>';
			} elseif ( $ad->tested() ) {
				$status = '<span class="mdwl-badge mdwl-badge-success">' . esc_html__( 'Fully supported (tested)', 'manpreetdev-web-logs' ) . '</span>';
			} else {
				$status = '<span class="mdwl-badge mdwl-badge-warning">' . esc_html__( 'Integration added, not yet tested with this plugin', 'manpreetdev-web-logs' ) . '</span>';
			}
			if ( $available && MDWL_Adapters::guard( $key, array( $ad, 'can_import' ), array(), false ) ) {
				$status .= ' <span class="mdwl-badge mdwl-mode-import">' . esc_html__( 'Log import supported', 'manpreetdev-web-logs' ) . '</span>';
			}
			if ( isset( $errors[ $key ] ) ) {
				/* translators: 1: date, 2: error */
				$status .= '<br><span class="mdwl-error-text">' . esc_html( sprintf( __( 'Adapter error %1$s: %2$s', 'manpreetdev-web-logs' ), wp_date( 'Y-m-d H:i', (int) $errors[ $key ]['time'] ), $errors[ $key ]['message'] ) ) . '</span>';
			}
			printf( '<tr><td><strong>%1$s</strong> <code class="mdwl-key">%2$s</code></td><td>%3$s</td><td>%4$s</td></tr>', esc_html( $ad->label() ), esc_html( $key ), $here ? implode( '<br>', $here ) : esc_html__( 'Not installed', 'manpreetdev-web-logs' ), $status ); // phpcs:ignore WordPress.Security.EscapeOutput -- parts escaped above.
		}
		echo '</tbody></table>';
	}

	/** Email Alerts: settings, test email, notification history. */
	private static function view_alerts() {
		$s      = MDWL_Alerts::settings();
		$labels = MDWL_Alerts::rule_labels();
		$modes  = array( 'off' => __( 'Off', 'manpreetdev-web-logs' ), 'immediate' => __( 'Immediately', 'manpreetdev-web-logs' ), 'digest' => __( 'In the digest', 'manpreetdev-web-logs' ) );
		if ( ! $s['enabled'] ) {
			printf( '<div class="notice notice-info inline"><p>%s</p></div>', esc_html__( 'Alerts are off. No alert emails are sent until you turn them on and add a recipient.', 'manpreetdev-web-logs' ) );
		}
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="mdwl-settings">';
		echo '<input type="hidden" name="action" value="' . esc_attr( MDWL_Alerts::SAVE_ACTION ) . '">';
		wp_nonce_field( MDWL_Alerts::SAVE_ACTION );
		echo '<table class="form-table" role="presentation">';
		printf( '<tr><th scope="row">%1$s</th><td><label><input type="checkbox" name="enabled" value="1"%2$s> %3$s</label></td></tr>', esc_html__( 'Email alerts', 'manpreetdev-web-logs' ), checked( $s['enabled'], true, false ), esc_html__( 'Send alert emails', 'manpreetdev-web-logs' ) );
		printf(
			'<tr><th scope="row"><label for="mdwl-recipients">%1$s</label></th><td><textarea id="mdwl-recipients" name="recipients" rows="3" class="large-text code">%2$s</textarea><p class="description">%3$s</p></td></tr>',
			esc_html__( 'Recipients', 'manpreetdev-web-logs' ),
			esc_textarea( implode( "\n", $s['recipients'] ) ),
			esc_html__( 'One email address per line, up to 10.', 'manpreetdev-web-logs' )
		);
		echo '<tr><th scope="row">' . esc_html__( 'Events', 'manpreetdev-web-logs' ) . '</th><td><table class="widefat striped mdwl-rules"><tbody>';
		foreach ( array_keys( MDWL_Alerts::RULES ) as $rule ) {
			printf( '<tr><th scope="row"><label for="mdwl-rule-%1$s">%2$s</label></th><td><select id="mdwl-rule-%1$s" name="rules[%1$s]">', esc_attr( $rule ), esc_html( $labels[ $rule ] ) );
			foreach ( MDWL_Alerts::modes( $rule ) as $m ) {
				printf( '<option value="%1$s"%2$s>%3$s</option>', esc_attr( $m ), selected( $s['rules'][ $rule ], $m, false ), esc_html( $modes[ $m ] ) );
			}
			echo '</select></td></tr>';
		}
		echo '</tbody></table><p class="description">' . esc_html__( 'Only these events can raise an alert. Repeated failed logins use the threshold in Settings.', 'manpreetdev-web-logs' ) . '</p></td></tr>';
		printf(
			'<tr><th scope="row"><label for="mdwl-digest">%1$s</label></th><td><select id="mdwl-digest" name="digest_frequency"><option value="daily"%2$s>%3$s</option><option value="hourly"%4$s>%5$s</option></select></td></tr>',
			esc_html__( 'Digest', 'manpreetdev-web-logs' ),
			selected( $s['digest_frequency'], 'daily', false ),
			esc_html__( 'Once a day', 'manpreetdev-web-logs' ),
			selected( $s['digest_frequency'], 'hourly', false ),
			esc_html__( 'Every hour', 'manpreetdev-web-logs' )
		);
		printf(
			'<tr><th scope="row"><label for="mdwl-throttle">%1$s</label></th><td>%2$s</td></tr>',
			esc_html__( 'Duplicate alerts', 'manpreetdev-web-logs' ),
			sprintf(
				/* translators: %s: minutes input */
				esc_html__( 'Send the same alert (same event and object) at most once every %s minutes.', 'manpreetdev-web-logs' ),
				'<input type="number" id="mdwl-throttle" name="throttle_minutes" min="0" max="1440" class="small-text" value="' . esc_attr( (int) $s['throttle_minutes'] ) . '">'
			)
		);
		printf(
			'<tr><th scope="row"><label for="mdwl-email-threshold">%1$s</label></th><td>%2$s</td></tr>',
			esc_html__( 'Email failure threshold', 'manpreetdev-web-logs' ),
			sprintf(
				/* translators: 1: number input, 2: minutes input */
				esc_html__( 'Alert when %1$s or more emails fail within %2$s minutes.', 'manpreetdev-web-logs' ),
				'<input type="number" id="mdwl-email-threshold" name="email_failed_threshold" min="1" max="1000" class="small-text" value="' . esc_attr( (int) $s['email_failed_threshold'] ) . '">',
				'<input type="number" name="email_failed_window" min="1" max="1440" class="small-text" aria-label="' . esc_attr__( 'Minutes', 'manpreetdev-web-logs' ) . '" value="' . esc_attr( (int) $s['email_failed_window'] ) . '">'
			)
		);
		printf(
			'<tr><th scope="row"><label for="mdwl-subject-tpl">%1$s</label></th><td><input type="text" id="mdwl-subject-tpl" name="subject_template" class="large-text" value="%2$s"></td></tr>',
			esc_html__( 'Subject template', 'manpreetdev-web-logs' ),
			esc_attr( $s['subject_template'] )
		);
		printf(
			'<tr><th scope="row"><label for="mdwl-body-tpl">%1$s</label></th><td><textarea id="mdwl-body-tpl" name="body_template" rows="9" class="large-text code">%2$s</textarea><p class="description">%3$s <code>{site} {event} {event_key} {description} {time} {user} {ip} {source} {status} {link}</code></p></td></tr>',
			esc_html__( 'Message template', 'manpreetdev-web-logs' ),
			esc_textarea( $s['body_template'] ),
			esc_html__( 'Plain text. Placeholders:', 'manpreetdev-web-logs' )
		);
		echo '</table>';
		submit_button();
		echo '</form>';

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="' . esc_attr( MDWL_Alerts::TEST_ACTION ) . '">';
		wp_nonce_field( MDWL_Alerts::TEST_ACTION );
		submit_button( __( 'Send test email', 'manpreetdev-web-logs' ), 'secondary', 'mdwl_send_test', false );
		echo ' <span class="description">' . esc_html__( 'Sends to the saved recipients now, even while alerts are off.', 'manpreetdev-web-logs' ) . '</span></form>';

		echo '<h2>' . esc_html__( 'Notification history', 'manpreetdev-web-logs' ) . '</h2>';
		$rows = MDWL_Alerts::history( 50 );
		if ( ! $rows ) {
			echo '<p>' . esc_html__( 'No alerts yet.', 'manpreetdev-web-logs' ) . '</p>';
			return;
		}
		$status = array(
			'pending'  => __( 'Queued', 'manpreetdev-web-logs' ),
			'sending'  => __( 'Sending', 'manpreetdev-web-logs' ),
			'sent'     => __( 'Accepted by mail transport', 'manpreetdev-web-logs' ),
			'failed'   => __( 'Failed', 'manpreetdev-web-logs' ),
			'digest'   => __( 'Waiting for the digest', 'manpreetdev-web-logs' ),
			'digested' => __( 'Included in a digest', 'manpreetdev-web-logs' ),
		);
		echo '<table class="widefat striped"><thead><tr>';
		foreach ( array( __( 'Date', 'manpreetdev-web-logs' ), __( 'Alert', 'manpreetdev-web-logs' ), __( 'Subject', 'manpreetdev-web-logs' ), __( 'Recipients', 'manpreetdev-web-logs' ), __( 'Status', 'manpreetdev-web-logs' ), __( 'Attempts', 'manpreetdev-web-logs' ) ) as $h ) {
			echo '<th scope="col">' . esc_html( $h ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $rows as $r ) {
			$event = $r->log_id ? '<br><a href="' . esc_url( add_query_arg( array( 'page' => 'mdwl-logs', 'log' => (int) $r->log_id ), admin_url( 'admin.php' ) ) ) . '">' . esc_html__( 'View event', 'manpreetdev-web-logs' ) . '</a>' : '';
			$error = $r->last_error ? '<br><span class="mdwl-muted">' . esc_html( $r->last_error ) . '</span>' : '';
			$retry = 'pending' === $r->status && $r->attempts ? '<br><span class="mdwl-muted">' . esc_html( sprintf( /* translators: %s: date */ __( 'Retry at %s', 'manpreetdev-web-logs' ), wp_date( 'Y-m-d H:i', strtotime( $r->scheduled_at . ' UTC' ) ) ) ) . '</span>' : '';
			printf(
				'<tr><td>%1$s</td><td>%2$s%3$s</td><td>%4$s</td><td>%5$s</td><td>%6$s%7$s%8$s</td><td>%9$d</td></tr>',
				esc_html( wp_date( 'Y-m-d H:i:s', strtotime( ( $r->sent_at ? $r->sent_at : $r->created_at ) . ' UTC' ) ) ),
				esc_html( isset( $labels[ $r->rule_key ] ) ? $labels[ $r->rule_key ] : $r->rule_key ),
				$event, // phpcs:ignore WordPress.Security.EscapeOutput -- escaped above.
				esc_html( $r->subject ),
				esc_html( self::recipients_text( $r->recipients, 3 ) ),
				esc_html( isset( $status[ $r->status ] ) ? $status[ $r->status ] : $r->status ),
				$error, // phpcs:ignore WordPress.Security.EscapeOutput
				$retry, // phpcs:ignore WordPress.Security.EscapeOutput
				(int) $r->attempts
			);
		}
		echo '</tbody></table><p class="mdwl-muted">' . esc_html__( 'Alert emails are not listed in Email Monitoring. "Accepted by mail transport" does not prove delivery to the inbox. History is kept for 90 days.', 'manpreetdev-web-logs' ) . '</p>';
	}

	/** Database & Retention: storage statistics. */
	private static function view_database() {
		global $wpdb;
		$names = array();
		foreach ( MDWL_Database::TABLES as $t ) {
			$names[] = MDWL_Database::table( $t );
		}
		$in    = implode( ',', array_fill( 0, count( $names ), '%s' ) );
		$stats = $wpdb->get_results( $wpdb->prepare( "SELECT TABLE_NAME n, TABLE_ROWS r, DATA_LENGTH + INDEX_LENGTH b FROM information_schema.TABLES WHERE TABLE_SCHEMA = %s AND TABLE_NAME IN ($in)", array_merge( array( DB_NAME ), $names ) ), OBJECT_K ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders
		$logs  = MDWL_Database::table( 'logs' );
		$range = $wpdb->get_row( "SELECT COUNT(*) n, MIN(created_at) oldest, MAX(created_at) newest FROM $logs" ); // phpcs:ignore WordPress.DB.PreparedSQL
		$total = 0;
		echo '<div class="mdwl-box"><h2>' . esc_html__( 'Storage', 'manpreetdev-web-logs' ) . '</h2><table class="widefat striped"><thead><tr><th scope="col">' . esc_html__( 'Table', 'manpreetdev-web-logs' ) . '</th><th scope="col">' . esc_html__( 'Rows (approximate)', 'manpreetdev-web-logs' ) . '</th><th scope="col">' . esc_html__( 'Size', 'manpreetdev-web-logs' ) . '</th></tr></thead><tbody>';
		foreach ( $names as $n ) {
			$b      = isset( $stats[ $n ] ) ? (int) $stats[ $n ]->b : 0;
			$total += $b;
			printf( '<tr><td><code>%1$s</code></td><td>%2$s</td><td>%3$s</td></tr>', esc_html( $n ), esc_html( isset( $stats[ $n ] ) ? number_format_i18n( (int) $stats[ $n ]->r ) : '—' ), esc_html( size_format( $b, 1 ) ? size_format( $b, 1 ) : '0 B' ) );
		}
		printf( '</tbody><tfoot><tr><th>%1$s</th><th></th><th>%2$s</th></tr></tfoot></table>', esc_html__( 'Total', 'manpreetdev-web-logs' ), esc_html( size_format( $total, 1 ) ? size_format( $total, 1 ) : '0 B' ) );
		if ( $range && $range->n ) {
			printf(
				'<p>%s</p>',
				esc_html(
					sprintf(
						/* translators: 1: number of entries, 2: oldest date, 3: newest date */
						__( '%1$s activity log entries, from %2$s to %3$s.', 'manpreetdev-web-logs' ),
						number_format_i18n( (int) $range->n ),
						wp_date( get_option( 'date_format' ), strtotime( $range->oldest . ' UTC' ) ),
						wp_date( get_option( 'date_format' ), strtotime( $range->newest . ' UTC' ) )
					)
				)
			);
		}
		$emails = $wpdb->get_row( 'SELECT COUNT(*) n, MIN(created_at) oldest FROM ' . MDWL_Database::table( 'email_logs' ) ); // phpcs:ignore WordPress.DB.PreparedSQL
		if ( $emails && $emails->n ) {
			/* translators: 1: number of entries, 2: oldest date */
			printf( '<p>%s</p>', esc_html( sprintf( __( '%1$s email log entries, oldest from %2$s.', 'manpreetdev-web-logs' ), number_format_i18n( (int) $emails->n ), wp_date( get_option( 'date_format' ), strtotime( $emails->oldest . ' UTC' ) ) ) ) );
		}
		echo '</div>';

		$s      = MDWL_Plugin::settings();
		$period = function ( $days ) {
			/* translators: %d: number of days */
			return $days ? sprintf( _n( '%d day', '%d days', $days, 'manpreetdev-web-logs' ), $days ) : __( 'Unlimited (never deleted automatically)', 'manpreetdev-web-logs' );
		};
		$last = get_option( MDWL_Log_Cleanup::LAST_OPTION );
		$next = wp_next_scheduled( MDWL_Plugin::HOURLY_HOOK );
		echo '<div class="mdwl-box"><h2>' . esc_html__( 'Retention', 'manpreetdev-web-logs' ) . '</h2><table class="widefat striped mdwl-detail"><tbody>';
		printf( '<tr><th scope="row">%1$s</th><td>%2$s</td></tr>', esc_html__( 'Activity log', 'manpreetdev-web-logs' ), esc_html( $period( (int) $s['retention_days'] ) ) );
		printf( '<tr><th scope="row">%1$s</th><td>%2$s</td></tr>', esc_html__( 'Email log', 'manpreetdev-web-logs' ), esc_html( $period( (int) $s['email_retention_days'] ) ) );
		/* translators: %d: number of days */
		printf( '<tr><th scope="row">%1$s</th><td>%2$s</td></tr>', esc_html__( 'Alert history', 'manpreetdev-web-logs' ), esc_html( sprintf( __( '%d days', 'manpreetdev-web-logs' ), MDWL_Log_Cleanup::ALERT_DAYS ) ) );
		printf(
			'<tr><th scope="row">%1$s</th><td>%2$s</td></tr>',
			esc_html__( 'Last automatic cleanup', 'manpreetdev-web-logs' ),
			esc_html(
				is_array( $last )
					/* translators: 1: date, 2: activity entries, 3: email entries */
					? sprintf( __( '%1$s: %2$d activity and %3$d email entries removed', 'manpreetdev-web-logs' ), wp_date( 'Y-m-d H:i', (int) $last['time'] ), (int) $last['activity'], (int) $last['email'] )
					: __( 'Not run yet', 'manpreetdev-web-logs' )
			)
		);
		printf( '<tr><th scope="row">%1$s</th><td>%2$s</td></tr>', esc_html__( 'Next run', 'manpreetdev-web-logs' ), esc_html( $next ? wp_date( 'Y-m-d H:i', $next ) : __( 'Not scheduled', 'manpreetdev-web-logs' ) ) );
		echo '</tbody></table>';
		if ( current_user_can( MDWL_Permissions::MANAGE_SETTINGS ) ) {
			printf( '<p><a href="%1$s">%2$s</a></p>', esc_url( admin_url( 'admin.php?page=mdwl-settings#mdwl-retention' ) ), esc_html__( 'Change retention periods in Settings', 'manpreetdev-web-logs' ) );
		}
		echo '</div>';

		if ( ! current_user_can( MDWL_Permissions::DELETE_LOGS ) ) {
			return;
		}
		echo '<div class="mdwl-box"><h2>' . esc_html__( 'Delete entries now', 'manpreetdev-web-logs' ) . '</h2>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="' . esc_attr( MDWL_Log_Cleanup::ACTION ) . '">';
		wp_nonce_field( MDWL_Log_Cleanup::ACTION );
		echo '<p><label for="mdwl-cleanup-target">' . esc_html__( 'Log', 'manpreetdev-web-logs' ) . '</label> <select id="mdwl-cleanup-target" name="target"><option value="activity">' . esc_html__( 'Activity log', 'manpreetdev-web-logs' ) . '</option><option value="email">' . esc_html__( 'Email log', 'manpreetdev-web-logs' ) . '</option></select> ';
		echo '<label for="mdwl-cleanup-age">' . esc_html__( 'Entries', 'manpreetdev-web-logs' ) . '</label> <select id="mdwl-cleanup-age" name="older_than">';
		foreach ( MDWL_Log_Cleanup::MANUAL_AGES as $days ) {
			/* translators: %d: number of days */
			printf( '<option value="%1$d">%2$s</option>', (int) $days, esc_html( $days ? sprintf( _n( 'Older than %d day', 'Older than %d days', $days, 'manpreetdev-web-logs' ), $days ) : __( 'All entries', 'manpreetdev-web-logs' ) ) );
		}
		echo '</select></p><p><label><input type="checkbox" name="confirm" value="1"> ' . esc_html__( 'I understand that deleted entries cannot be recovered.', 'manpreetdev-web-logs' ) . '</label></p>';
		submit_button( __( 'Delete entries', 'manpreetdev-web-logs' ), 'delete', 'mdwl_cleanup_submit', false );
		echo '<p class="description">' . esc_html__( 'Export first if you need a copy. The deletion itself is recorded in the activity log.', 'manpreetdev-web-logs' ) . '</p></form></div>';
	}

	/** Settings form. */
	private static function view_settings() {
		$s = MDWL_Plugin::settings();
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="mdwl-settings">';
		echo '<input type="hidden" name="action" value="' . esc_attr( self::SETTINGS_ACTION ) . '">';
		wp_nonce_field( self::SETTINGS_ACTION );
		echo '<h2>' . esc_html__( 'Privacy', 'manpreetdev-web-logs' ) . '</h2><table class="form-table" role="presentation">';

		echo '<tr><th scope="row">' . esc_html__( 'IP addresses', 'manpreetdev-web-logs' ) . '</th><td><fieldset><legend class="screen-reader-text">' . esc_html__( 'IP addresses', 'manpreetdev-web-logs' ) . '</legend>';
		foreach ( array( 'full' => __( 'Store in full', 'manpreetdev-web-logs' ), 'anonymized' => __( 'Store anonymized (last part removed)', 'manpreetdev-web-logs' ), 'off' => __( 'Do not store', 'manpreetdev-web-logs' ) ) as $v => $l ) {
			printf( '<label><input type="radio" name="ip_tracking" value="%1$s"%2$s> %3$s</label><br>', esc_attr( $v ), checked( $s['ip_tracking'], $v, false ), esc_html( $l ) );
		}
		echo '</fieldset></td></tr>';

		printf(
			'<tr><th scope="row">%1$s</th><td><label><input type="checkbox" name="store_user_agent" value="1"%2$s> %3$s</label></td></tr>',
			esc_html__( 'Browser user agent', 'manpreetdev-web-logs' ),
			checked( ! empty( $s['store_user_agent'] ), true, false ),
			esc_html__( 'Store the browser user agent with each event', 'manpreetdev-web-logs' )
		);
		printf(
			'<tr><th scope="row"><label for="mdwl-mask-keys">%1$s</label></th><td><textarea id="mdwl-mask-keys" name="mask_keys" rows="4" class="large-text code">%2$s</textarea><p class="description">%3$s</p></td></tr>',
			esc_html__( 'Additional fields to mask', 'manpreetdev-web-logs' ),
			esc_textarea( implode( "\n", (array) $s['mask_keys'] ) ),
			esc_html__( 'One field name per line. Values of these fields are stored as [masked]. Passwords, tokens, keys, card numbers and similar fields are always masked.', 'manpreetdev-web-logs' )
		);
		printf(
			'<tr><th scope="row"><label for="mdwl-excluded">%1$s</label></th><td><textarea id="mdwl-excluded" name="excluded_events" rows="4" class="large-text code">%2$s</textarea><p class="description">%3$s</p></td></tr>',
			esc_html__( 'Events not to record', 'manpreetdev-web-logs' ),
			esc_textarea( implode( "\n", (array) $s['excluded_events'] ) ),
			esc_html__( 'One event key per line; * matches anything, e.g. comment.* or user.login.', 'manpreetdev-web-logs' )
		);
		printf(
			'<tr><th scope="row">%1$s</th><td><label><input type="checkbox" name="email_body_preview" value="1"%2$s> %3$s</label><p class="description">%4$s</p></td></tr>',
			esc_html__( 'Email body preview', 'manpreetdev-web-logs' ),
			checked( ! empty( $s['email_body_preview'] ), true, false ),
			esc_html__( 'Store a short preview of each email body', 'manpreetdev-web-logs' ),
			esc_html__( 'Off by default. The preview is plain text, at most 300 characters, with link query strings, long tokens and secrets masked. It is shown only to users who may view sensitive log data. Emails can still contain personal information.', 'manpreetdev-web-logs' )
		);
		echo '</table><h2>' . esc_html__( 'Security', 'manpreetdev-web-logs' ) . '</h2><table class="form-table" role="presentation">';
		printf(
			'<tr><th scope="row"><label for="mdwl-threshold">%1$s</label></th><td>%2$s</td></tr>',
			esc_html__( 'Repeated failed logins', 'manpreetdev-web-logs' ),
			sprintf(
				/* translators: 1: number input, 2: minutes input */
				esc_html__( 'Warn after %1$s failed logins from the same client within %2$s minutes.', 'manpreetdev-web-logs' ),
				'<input type="number" id="mdwl-threshold" name="failed_login_threshold" min="2" max="100" class="small-text" value="' . esc_attr( (int) $s['failed_login_threshold'] ) . '">',
				'<input type="number" name="failed_login_window" min="1" max="1440" class="small-text" aria-label="' . esc_attr__( 'Minutes', 'manpreetdev-web-logs' ) . '" value="' . esc_attr( (int) $s['failed_login_window'] ) . '">'
			)
		);
		echo '</table><h2 id="mdwl-retention">' . esc_html__( 'Data', 'manpreetdev-web-logs' ) . '</h2><table class="form-table" role="presentation">';
		foreach ( array( 'retention_days' => __( 'Keep activity log entries', 'manpreetdev-web-logs' ), 'email_retention_days' => __( 'Keep email log entries', 'manpreetdev-web-logs' ) ) as $key => $label ) {
			printf( '<tr><th scope="row"><label for="mdwl-%1$s">%2$s</label></th><td><select id="mdwl-%1$s" name="%1$s">', esc_attr( $key ), esc_html( $label ) );
			foreach ( MDWL_Log_Cleanup::PERIODS as $days ) {
				/* translators: %d: number of days */
				printf( '<option value="%1$d"%2$s>%3$s</option>', (int) $days, selected( (int) $s[ $key ], $days, false ), esc_html( $days ? sprintf( __( '%d days', 'manpreetdev-web-logs' ), $days ) : __( 'Forever', 'manpreetdev-web-logs' ) ) );
			}
			echo '</select></td></tr>';
		}
		printf( '<tr><th scope="row"></th><td><p class="description">%s</p></td></tr>', esc_html__( 'Older entries are deleted automatically every hour, in batches. Choosing a shorter period deletes existing older entries at the next run.', 'manpreetdev-web-logs' ) );
		printf(
			'<tr><th scope="row">%1$s</th><td><label><input type="checkbox" name="delete_data_on_uninstall" value="1"%2$s> %3$s</label><p class="description">%4$s</p></td></tr>',
			esc_html__( 'Uninstall', 'manpreetdev-web-logs' ),
			checked( ! empty( $s['delete_data_on_uninstall'] ), true, false ),
			esc_html__( 'Delete all logs and settings when the plugin is deleted', 'manpreetdev-web-logs' ),
			esc_html__( 'Off by default: deleting the plugin keeps your logs. Deactivating never deletes anything.', 'manpreetdev-web-logs' )
		);
		echo '</table>';
		submit_button();
		echo '</form>';
	}

	/* ================================================================ Detail view. */

	/**
	 * @param int    $id   Log id.
	 * @param string $back URL of the list.
	 */
	public static function render_detail( $id, $back ) {
		$row = MDWL_Log_Query::get( $id );
		printf( '<p><a href="%1$s">&larr; %2$s</a></p>', esc_url( $back ), esc_html__( 'Back to the list', 'manpreetdev-web-logs' ) );
		if ( ! $row ) {
			printf( '<div class="notice notice-warning inline"><p>%s</p></div>', esc_html__( 'This log entry does not exist.', 'manpreetdev-web-logs' ) );
			return;
		}
		$ts      = strtotime( $row['created_at'] . ' UTC' );
		$methods = array(
			'explicit'   => __( 'declared by the code that recorded the event', 'manpreetdev-web-logs' ),
			'registered' => __( 'from the event type registration', 'manpreetdev-web-logs' ),
			'context'    => __( 'from the integration that was running', 'manpreetdev-web-logs' ),
			'call_stack' => __( 'its code was on the call stack', 'manpreetdev-web-logs' ),
			'import'     => __( 'imported from the plugin\'s own log through its documented interface; the date is the original one', 'manpreetdev-web-logs' ),
			'request'    => __( 'from the request or the owner of the object', 'manpreetdev-web-logs' ),
			'fallback'   => __( 'no evidence of another source', 'manpreetdev-web-logs' ),
		);
		$same_req = $row['request_id'] ? MDWL_Log_Query::count( array( 'request_id' => $row['request_id'] ) ) : 0;
		$fields   = array(
			__( 'Date', 'manpreetdev-web-logs' )          => esc_html( wp_date( 'Y-m-d H:i:s T', $ts ) ) . ' <span class="mdwl-muted">(' . esc_html( $row['created_at'] ) . ' UTC)</span>',
			__( 'Event', 'manpreetdev-web-logs' )         => esc_html( self::event_label( $row['event_key'] ) ) . ' <code>' . esc_html( $row['event_key'] ) . '</code>',
			__( 'Category', 'manpreetdev-web-logs' )      => esc_html( self::category_label( $row['event_category'] ) . ' / ' . $row['event_action'] ),
			__( 'Status', 'manpreetdev-web-logs' )        => self::status_badge( $row['status'] ),
			__( 'User', 'manpreetdev-web-logs' )          => self::user_html( (int) $row['user_id'], $row['username'] ),
			__( 'Object', 'manpreetdev-web-logs' )        => self::object_html( $row['object_type'], $row['object_id'] ),
			__( 'Source', 'manpreetdev-web-logs' )        => esc_html( self::source_label( $row['source'] ) ) . ' <code>' . esc_html( $row['source'] ) . '</code>' . ( isset( $methods[ $row['source_method'] ] ) ? '<br><span class="mdwl-muted">' . esc_html( sprintf( /* translators: %s: how the source was determined */ __( 'How this was determined: %s', 'manpreetdev-web-logs' ), $methods[ $row['source_method'] ] ) ) . '</span>' : '' ),
			__( 'Request', 'manpreetdev-web-logs' )       => $row['request_id'] ? '<code>' . esc_html( $row['request_id'] ) . '</code>' . ( $same_req > 1 ? ' <a href="' . esc_url( add_query_arg( array( 'page' => 'mdwl-logs', 'request_id' => $row['request_id'] ), admin_url( 'admin.php' ) ) ) . '">' . esc_html( sprintf( /* translators: %d: number of events */ _n( '%d event in this request', '%d events in this request', $same_req, 'manpreetdev-web-logs' ), $same_req ) ) . '</a>' : '' ) : '—',
		);
		if ( is_multisite() ) {
			$fields[ __( 'Site', 'manpreetdev-web-logs' ) ] = esc_html( (string) $row['blog_id'] );
		}
		if ( current_user_can( MDWL_Permissions::VIEW_SENSITIVE_LOGS ) ) {
			$fields[ __( 'IP address', 'manpreetdev-web-logs' ) ] = '' !== $row['ip_address'] ? esc_html( $row['ip_address'] ) : '—';
			$fields[ __( 'User agent', 'manpreetdev-web-logs' ) ] = '' !== $row['user_agent'] ? esc_html( $row['user_agent'] ) : '—';
		}
		printf( '<h2 class="mdwl-detail-title">%s</h2>', esc_html( $row['description'] ) );
		echo '<table class="widefat striped mdwl-detail"><tbody>';
		foreach ( $fields as $label => $html ) {
			printf( '<tr><th scope="row">%1$s</th><td>%2$s</td></tr>', esc_html( $label ), $html ); // phpcs:ignore WordPress.Security.EscapeOutput -- each value escaped above.
		}
		echo '</tbody></table>';

		$old = null === $row['old_values'] ? null : json_decode( $row['old_values'], true );
		$new = null === $row['new_values'] ? null : json_decode( $row['new_values'], true );
		if ( null !== $old || null !== $new ) {
			echo '<h2>' . esc_html__( 'Changes', 'manpreetdev-web-logs' ) . '</h2>';
			echo '<table class="widefat striped mdwl-diff"><thead><tr><th scope="col">' . esc_html__( 'Field', 'manpreetdev-web-logs' ) . '</th><th scope="col">' . esc_html__( 'Before', 'manpreetdev-web-logs' ) . '</th><th scope="col">' . esc_html__( 'After', 'manpreetdev-web-logs' ) . '</th></tr></thead><tbody>';
			$old  = is_array( $old ) ? $old : ( null === $old ? array() : array( '' => $old ) );
			$new  = is_array( $new ) ? $new : ( null === $new ? array() : array( '' => $new ) );
			foreach ( array_unique( array_merge( array_keys( $old ), array_keys( $new ) ) ) as $k ) {
				printf(
					'<tr><th scope="row"><code>%1$s</code></th><td class="mdwl-before">%2$s</td><td class="mdwl-after">%3$s</td></tr>',
					esc_html( (string) $k ),
					array_key_exists( $k, $old ) ? self::value_html( $old[ $k ] ) : '<span class="mdwl-muted">—</span>', // phpcs:ignore WordPress.Security.EscapeOutput
					array_key_exists( $k, $new ) ? self::value_html( $new[ $k ] ) : '<span class="mdwl-muted">—</span>' // phpcs:ignore WordPress.Security.EscapeOutput
				);
			}
			echo '</tbody></table><p class="mdwl-muted">' . esc_html__( 'Only changed fields are stored. Sensitive values appear as [masked]; long values as their size and fingerprint.', 'manpreetdev-web-logs' ) . '</p>';
		}

		$meta = MDWL_Log_Query::meta( $id );
		if ( $meta ) {
			echo '<h2>' . esc_html__( 'Additional details', 'manpreetdev-web-logs' ) . '</h2><table class="widefat striped mdwl-detail"><tbody>';
			foreach ( $meta as $k => $v ) {
				$decoded = json_decode( (string) $v, true );
				printf( '<tr><th scope="row"><code>%1$s</code></th><td>%2$s</td></tr>', esc_html( $k ), self::value_html( is_array( $decoded ) ? $decoded : $v ) ); // phpcs:ignore WordPress.Security.EscapeOutput
			}
			echo '</tbody></table>';
		}
	}

	/* ================================================================ Settings handler. */

	/** admin-post: save settings. */
	public static function handle_settings() {
		$nonce = isset( $_POST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ) : '';
		if ( ! current_user_can( MDWL_Permissions::MANAGE_SETTINGS ) || ! wp_verify_nonce( $nonce, self::SETTINGS_ACTION ) ) {
			wp_die( esc_html__( 'You are not allowed to change these settings.', 'manpreetdev-web-logs' ), 403 );
		}
		self::save_settings( wp_unslash( $_POST ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- sanitized field by field in sanitize_settings().
		wp_safe_redirect( add_query_arg( array( 'page' => 'mdwl-settings', 'updated' => '1' ), admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Validate, store and log a settings change. Callers check capability and nonce.
	 *
	 * @param array $input Unslashed form input.
	 * @return array New settings.
	 */
	public static function save_settings( $input ) {
		$old = MDWL_Plugin::settings();
		$new = self::sanitize_settings( $input, $old );
		update_option( MDWL_Database::SETTINGS_OPTION, $new );
		if ( $new !== $old ) {
			MDWL_Logger::log(
				array(
					'event_key'   => 'system.settings_changed',
					'object_type' => 'settings',
					'object_id'   => MDWL_Database::SETTINGS_OPTION,
					'description' => __( 'Activity log settings changed', 'manpreetdev-web-logs' ),
					'old_values'  => $old,
					'new_values'  => $new,
					'status'      => $new['delete_data_on_uninstall'] !== $old['delete_data_on_uninstall'] || $new['excluded_events'] !== $old['excluded_events'] || ( $new['email_body_preview'] && ! $old['email_body_preview'] ) || self::shorter( $old['retention_days'], $new['retention_days'] ) || self::shorter( $old['email_retention_days'], $new['email_retention_days'] ) ? 'warning' : 'success',
					'source'      => 'plugin:manpreetdev-web-logs',
				)
			);
		}
		return $new;
	}

	/** Whether a retention period got shorter (0 = unlimited). */
	private static function shorter( $old, $new ) {
		return $new && ( ! $old || $new < $old );
	}

	/**
	 * @param array $in      Unslashed input.
	 * @param array $current Current settings (kept for anything invalid or not submitted).
	 * @return array
	 */
	public static function sanitize_settings( $in, $current ) {
		$lines = function ( $value, $pattern ) {
			$out = array();
			foreach ( preg_split( '/[\r\n,]+/', is_string( $value ) ? $value : '' ) as $line ) {
				$line = preg_replace( $pattern, '', strtolower( trim( $line ) ) );
				if ( '' !== $line ) {
					$out[] = substr( $line, 0, 100 );
				}
			}
			return array_slice( array_values( array_unique( $out ) ), 0, 100 );
		};
		$s                             = $current;
		$s['ip_tracking']              = isset( $in['ip_tracking'] ) && in_array( $in['ip_tracking'], array( 'full', 'anonymized', 'off' ), true ) ? $in['ip_tracking'] : $current['ip_tracking'];
		$s['store_user_agent']         = ! empty( $in['store_user_agent'] );
		$s['delete_data_on_uninstall'] = ! empty( $in['delete_data_on_uninstall'] );
		$s['email_body_preview']       = ! empty( $in['email_body_preview'] );
		$s['mask_keys']                = $lines( isset( $in['mask_keys'] ) ? $in['mask_keys'] : '', '/[^a-z0-9_.\-]/' );
		$s['excluded_events']          = $lines( isset( $in['excluded_events'] ) ? $in['excluded_events'] : '', '/[^a-z0-9_.\-*]/' );
		$s['failed_login_threshold']   = isset( $in['failed_login_threshold'] ) && is_numeric( $in['failed_login_threshold'] ) ? max( 2, min( 100, (int) $in['failed_login_threshold'] ) ) : $current['failed_login_threshold'];
		$s['failed_login_window']      = isset( $in['failed_login_window'] ) && is_numeric( $in['failed_login_window'] ) ? max( 1, min( 1440, (int) $in['failed_login_window'] ) ) : $current['failed_login_window'];
		foreach ( array( 'retention_days', 'email_retention_days' ) as $k ) {
			$s[ $k ] = isset( $in[ $k ] ) && in_array( (int) $in[ $k ], MDWL_Log_Cleanup::PERIODS, true ) ? (int) $in[ $k ] : (int) $current[ $k ];
		}
		return $s;
	}

	/* ================================================================ Display helpers (return escaped HTML or plain text). */

	/** @param string $key Event key. @return string Plain text. */
	public static function event_label( $key ) {
		$r = MDWL_Logger::registered_events();
		return isset( $r[ $key ] ) && '' !== $r[ $key ]['label'] ? $r[ $key ]['label'] : $key;
	}

	/** @param string $cat Category. @return string Plain text. */
	public static function category_label( $cat ) {
		$labels = array(
			'users'       => __( 'Users', 'manpreetdev-web-logs' ),
			'security'    => __( 'Security', 'manpreetdev-web-logs' ),
			'content'     => __( 'Content', 'manpreetdev-web-logs' ),
			'media'       => __( 'Media', 'manpreetdev-web-logs' ),
			'taxonomy'    => __( 'Taxonomies', 'manpreetdev-web-logs' ),
			'comments'    => __( 'Comments', 'manpreetdev-web-logs' ),
			'settings'    => __( 'Settings', 'manpreetdev-web-logs' ),
			'plugins'     => __( 'Plugins', 'manpreetdev-web-logs' ),
			'themes'      => __( 'Themes', 'manpreetdev-web-logs' ),
			'system'      => __( 'System', 'manpreetdev-web-logs' ),
			'rest'        => __( 'REST API', 'manpreetdev-web-logs' ),
			'woocommerce' => __( 'WooCommerce', 'manpreetdev-web-logs' ),
			'forms'       => __( 'Forms', 'manpreetdev-web-logs' ),
			'bookings'    => __( 'Bookings', 'manpreetdev-web-logs' ),
			'acf'         => __( 'Custom fields (ACF)', 'manpreetdev-web-logs' ),
			'elementor'   => __( 'Elementor', 'manpreetdev-web-logs' ),
			'email'       => __( 'Email', 'manpreetdev-web-logs' ),
		);
		return isset( $labels[ $cat ] ) ? $labels[ $cat ] : ucfirst( str_replace( array( '_', '-' ), ' ', $cat ) );
	}

	/** @param string $s Status. @return string Plain text. */
	public static function status_label( $s ) {
		$l = array(
			'success' => __( 'Success', 'manpreetdev-web-logs' ),
			'failure' => __( 'Failed', 'manpreetdev-web-logs' ),
			'warning' => __( 'Warning', 'manpreetdev-web-logs' ),
			'info'    => __( 'Info', 'manpreetdev-web-logs' ),
		);
		return isset( $l[ $s ] ) ? $l[ $s ] : $s;
	}

	/** @param string $s Status. @return string HTML. */
	public static function status_badge( $s ) {
		return sprintf( '<span class="mdwl-badge mdwl-badge-%1$s">%2$s</span>', esc_attr( sanitize_key( $s ) ), esc_html( self::status_label( $s ) ) );
	}

	/** @param string $s Email status. @return string Plain text. */
	public static function email_status_label( $s ) {
		$l = array(
			'accepted'        => __( 'Accepted by transport', 'manpreetdev-web-logs' ),
			'failed'          => __( 'Failed', 'manpreetdev-web-logs' ),
			'short_circuited' => __( 'Handled by another plugin', 'manpreetdev-web-logs' ),
			'attempted'       => __( 'No result recorded', 'manpreetdev-web-logs' ),
			'delivered'       => __( 'Delivered', 'manpreetdev-web-logs' ),
		);
		return isset( $l[ $s ] ) ? $l[ $s ] : $s;
	}

	/** @param string $s Email status. @return string HTML. */
	public static function email_status_badge( $s ) {
		$class = array( 'accepted' => 'success', 'delivered' => 'success', 'failed' => 'failure', 'short_circuited' => 'info', 'attempted' => 'warning' );
		return sprintf( '<span class="mdwl-badge mdwl-badge-%1$s">%2$s</span>', esc_attr( isset( $class[ $s ] ) ? $class[ $s ] : 'info' ), esc_html( self::email_status_label( $s ) ) );
	}

	/**
	 * Recipients as one line: "a@x, b@y +2 more (Cc: 1, Bcc: 1)". Plain text.
	 *
	 * @param string $json Stored recipients.
	 * @param int    $max  Addresses shown.
	 */
	public static function recipients_text( $json, $max ) {
		$r   = json_decode( (string) $json, true );
		$r   = is_array( $r ) ? $r : array();
		$to  = isset( $r['to'] ) ? (array) $r['to'] : array();
		$out = implode( ', ', array_slice( $to, 0, $max ) );
		if ( count( $to ) > $max ) {
			/* translators: %d: number of addresses */
			$out .= ' ' . sprintf( __( '+%d more', 'manpreetdev-web-logs' ), count( $to ) - $max );
		}
		$extra = array();
		foreach ( array( 'cc' => 'Cc', 'bcc' => 'Bcc' ) as $k => $label ) {
			if ( ! empty( $r[ $k ] ) ) {
				$extra[] = $label . ': ' . count( (array) $r[ $k ] );
			}
		}
		return $out . ( $extra ? ' (' . implode( ', ', $extra ) . ')' : '' );
	}

	/** @param string $mode Monitoring mode. @return string Plain text. */
	public static function mode_label( $mode ) {
		$l = array(
			'discovered'  => __( 'Discovered', 'manpreetdev-web-logs' ),
			'scanning'    => __( 'Scanning', 'manpreetdev-web-logs' ),
			'generic'     => __( 'Generic monitoring', 'manpreetdev-web-logs' ),
			'specialized' => __( 'Fully supported', 'manpreetdev-web-logs' ),
			'partial'     => __( 'Partially supported', 'manpreetdev-web-logs' ),
			'import'      => __( 'Log import supported', 'manpreetdev-web-logs' ),
			'unsupported' => __( 'Unsupported', 'manpreetdev-web-logs' ),
			'disabled'    => __( 'Disabled', 'manpreetdev-web-logs' ),
			'error'       => __( 'Error', 'manpreetdev-web-logs' ),
		);
		return isset( $l[ $mode ] ) ? $l[ $mode ] : $mode;
	}

	/**
	 * Who performed an action, as a readable name. Plain text.
	 *
	 * @param string $source core, unknown, wp-cli, plugin:slug, mu-plugin:slug, theme:slug, dropin:slug.
	 */
	public static function source_label( $source ) {
		$fixed = array( 'core' => __( 'WordPress Core', 'manpreetdev-web-logs' ), 'unknown' => __( 'Unknown', 'manpreetdev-web-logs' ), 'wp-cli' => 'WP-CLI' );
		if ( isset( $fixed[ $source ] ) ) {
			return $fixed[ $source ];
		}
		$parts = explode( ':', (string) $source, 2 );
		if ( 2 !== count( $parts ) ) {
			return (string) $source;
		}
		list( $type, $slug ) = $parts;
		if ( 'plugin' === $type ) {
			if ( null === self::$plugin_names ) {
				global $wpdb;
				self::$plugin_names = $wpdb->get_results( 'SELECT plugin_slug, plugin_name FROM ' . MDWL_Database::table( 'plugins' ), OBJECT_K ); // phpcs:ignore WordPress.DB.PreparedSQL
			}
			return isset( self::$plugin_names[ $slug ] ) ? self::$plugin_names[ $slug ]->plugin_name : $slug;
		}
		if ( 'theme' === $type ) {
			$theme = wp_get_theme( $slug );
			/* translators: %s: theme name */
			return sprintf( __( '%s (theme)', 'manpreetdev-web-logs' ), $theme->exists() ? $theme->get( 'Name' ) : $slug );
		}
		/* translators: 1: name, 2: kind (mu-plugin, dropin) */
		return sprintf( __( '%1$s (%2$s)', 'manpreetdev-web-logs' ), $slug, $type );
	}

	/**
	 * @param int    $user_id  Acting user (0 = not logged in).
	 * @param string $username Username at the time of the event.
	 * @return string HTML.
	 */
	/** @var true[] User IDs known not to exist: old entries often name deleted users. */
	private static $missing_users = array();

	/**
	 * Load the users of a page of entries with one query, and remember which no
	 * longer exist (WordPress does not cache a missing user, so each would cost a query).
	 *
	 * @param int[] $ids User IDs.
	 */
	public static function prime_users( $ids ) {
		$ids = array_unique( array_filter( array_map( 'absint', (array) $ids ) ) );
		if ( ! $ids ) {
			return;
		}
		cache_users( $ids );
		foreach ( $ids as $id ) {
			if ( ! wp_cache_get( $id, 'users' ) ) {
				self::$missing_users[ $id ] = true;
			}
		}
	}

	public static function user_html( $user_id, $username ) {
		if ( ! $user_id ) {
			return '' !== $username
				? esc_html( $username ) . '<br><span class="mdwl-muted">' . esc_html__( 'not logged in', 'manpreetdev-web-logs' ) . '</span>'
				: '<span class="mdwl-muted">' . esc_html__( 'Visitor / system', 'manpreetdev-web-logs' ) . '</span>';
		}
		$user = isset( self::$missing_users[ $user_id ] ) ? false : get_userdata( $user_id );
		if ( ! $user ) {
			return esc_html( '' !== $username ? $username : '#' . $user_id ) . '<br><span class="mdwl-muted">' . esc_html__( 'deleted user', 'manpreetdev-web-logs' ) . '</span>';
		}
		$name = esc_html( $user->user_login );
		return current_user_can( 'edit_user', $user_id ) ? '<a href="' . esc_url( get_edit_user_link( $user_id ) ) . '">' . $name . '</a>' : $name;
	}

	/**
	 * The object an event is about, linked to its edit screen when it still exists and the viewer may edit it.
	 *
	 * @param string $type Object type.
	 * @param string $id   Object id.
	 * @return string HTML.
	 */
	public static function object_html( $type, $id ) {
		if ( '' === $type && '' === (string) $id ) {
			return '<span class="mdwl-muted">—</span>';
		}
		$num  = ctype_digit( (string) $id ) ? (int) $id : 0;
		$url  = '';
		$name = '';
		if ( $num && 'email' === $type ) {
			$url   = current_user_can( MDWL_Permissions::VIEW_LOGS ) ? add_query_arg( array( 'page' => 'mdwl-email', 'email' => $num ), admin_url( 'admin.php' ) ) : '';
			$label = __( 'Email', 'manpreetdev-web-logs' );
		} elseif ( $num && 'wpcf7_contact_form' === $type ) {
			$post = get_post( $num );
			if ( $post && 'wpcf7_contact_form' === $post->post_type && current_user_can( 'wpcf7_edit_contact_form', $num ) ) {
				$url  = add_query_arg( array( 'page' => 'wpcf7', 'post' => $num, 'action' => 'edit' ), admin_url( 'admin.php' ) );
				$name = $post->post_title;
			}
			$label = __( 'Contact form', 'manpreetdev-web-logs' );
		} elseif ( $num && 'gf_form' === $type && class_exists( 'GFAPI' ) ) {
			$form = GFAPI::get_form( $num );
			if ( is_array( $form ) && current_user_can( 'gravityforms_edit_forms' ) ) {
				$url  = add_query_arg( array( 'page' => 'gf_edit_forms', 'id' => $num ), admin_url( 'admin.php' ) );
				$name = isset( $form['title'] ) ? (string) $form['title'] : '';
			}
			$label = __( 'Gravity Forms form', 'manpreetdev-web-logs' );
		} elseif ( $num && 'shop_order' === $type && function_exists( 'wc_get_order' ) ) {
			$order = wc_get_order( $num ); // Works with custom order tables and posts storage.
			if ( $order instanceof WC_Order && current_user_can( 'edit_shop_orders' ) ) {
				$url  = $order->get_edit_order_url();
				$name = '#' . $order->get_order_number();
			}
			$label = __( 'Order', 'manpreetdev-web-logs' );
		} elseif ( $num && post_type_exists( $type ) ) {
			$post = get_post( $num );
			if ( $post && current_user_can( 'edit_post', $num ) ) {
				$url  = get_edit_post_link( $num, 'raw' );
				$name = get_the_title( $post );
			}
			$label = get_post_type_object( $type )->labels->singular_name;
		} elseif ( $num && 'user' === $type ) {
			$u = get_userdata( $num );
			if ( $u && current_user_can( 'edit_user', $num ) ) {
				$url  = get_edit_user_link( $num );
				$name = $u->user_login;
			}
			$label = __( 'User', 'manpreetdev-web-logs' );
		} elseif ( $num && 'comment' === $type ) {
			if ( get_comment( $num ) && current_user_can( 'edit_comment', $num ) ) {
				$url = admin_url( 'comment.php?action=editcomment&c=' . $num );
			}
			$label = __( 'Comment', 'manpreetdev-web-logs' );
		} elseif ( $num && taxonomy_exists( $type ) ) {
			$term = get_term( $num, $type );
			if ( $term instanceof WP_Term && current_user_can( 'edit_term', $num ) ) {
				$url  = get_edit_term_link( $num, $type );
				$name = $term->name;
			}
			$label = get_taxonomy( $type )->labels->singular_name;
		} else {
			$labels = array( 'option' => __( 'Setting', 'manpreetdev-web-logs' ), 'plugin' => __( 'Plugin', 'manpreetdev-web-logs' ), 'theme' => __( 'Theme', 'manpreetdev-web-logs' ), 'rest_route' => __( 'REST route', 'manpreetdev-web-logs' ) );
			$label  = isset( $labels[ $type ] ) ? $labels[ $type ] : $type;
		}
		$text = esc_html( str_replace( '_', ' ', $label ) ) . ( '' !== (string) $id ? ' <code>' . esc_html( (string) $id ) . '</code>' : '' ) . ( '' !== $name ? '<br>' . esc_html( $name ) : '' );
		return $url ? '<a href="' . esc_url( $url ) . '">' . $text . '</a>' : $text;
	}

	/** @param mixed $v Stored value. @return string HTML. */
	public static function value_html( $v ) {
		if ( null === $v ) {
			return '<span class="mdwl-muted">null</span>';
		}
		if ( is_bool( $v ) ) {
			return '<code>' . ( $v ? 'true' : 'false' ) . '</code>';
		}
		if ( is_array( $v ) ) {
			return '<pre class="mdwl-json">' . esc_html( wp_json_encode( $v, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) ) . '</pre>';
		}
		return '' === (string) $v ? '<span class="mdwl-muted">' . esc_html__( '(empty)', 'manpreetdev-web-logs' ) . '</span>' : esc_html( (string) $v );
	}
}
