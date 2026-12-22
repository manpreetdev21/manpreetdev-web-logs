<?php
/**
 * Network Admin → Web Logs: one row per site, for super administrators only.
 *
 * Each site keeps its own log tables. This screen reads them one site at a time
 * (switch_to_blog / restore_current_blog) and shows counts only. Reading the
 * entries themselves happens on each site's own Web Logs screens, where that
 * site's permissions apply.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Network_Page {

	const CAP      = 'manage_network_options';
	const PER_PAGE = 50;

	/** @var string */
	private static $hook = '';

	public static function init() {
		add_action( 'network_admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue' ) );
	}

	public static function menu() {
		self::$hook = add_menu_page( __( 'Web Logs', 'manpreetdev-web-logs' ), __( 'Web Logs', 'manpreetdev-web-logs' ), self::CAP, 'mdwl-network', array( __CLASS__, 'render' ), 'dashicons-visibility', 81 );
	}

	public static function enqueue( $hook ) {
		if ( self::$hook && $hook === self::$hook ) {
			wp_enqueue_style( 'mdwl-admin', plugins_url( 'assets/css/admin.css', MDWL_FILE ), array(), MDWL_VERSION );
		}
	}

	/**
	 * Counts for the current site, or null when Web Logs is not set up on it.
	 *
	 * @return array|null total, day, failures, last, emails, email_failures.
	 */
	public static function site_stats() {
		global $wpdb;
		if ( ! get_option( MDWL_Database::VERSION_OPTION ) ) {
			return null;
		}
		$day  = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
		$logs = $wpdb->get_row( $wpdb->prepare( "SELECT COUNT(*) AS total, SUM(created_at >= %s) AS day, SUM(created_at >= %s AND status = 'failure') AS failures, MAX(created_at) AS last FROM " . MDWL_Database::table( 'logs' ), $day, $day ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
		$mail = $wpdb->get_row( $wpdb->prepare( "SELECT COUNT(*) AS emails, SUM(created_at >= %s AND status = 'failed') AS failed FROM " . MDWL_Database::table( 'email_logs' ), $day ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
		return array(
			'total'          => (int) $logs['total'],
			'day'            => (int) $logs['day'],
			'failures'       => (int) $logs['failures'],
			'last'           => $logs['last'],
			'emails'         => (int) $mail['emails'],
			'email_failures' => (int) $mail['failed'],
		);
	}

	public static function render() {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'You are not allowed to access this page.', 'manpreetdev-web-logs' ), 403 );
		}
		$paged = isset( $_GET['paged'] ) ? max( 1, absint( $_GET['paged'] ) ) : 1; // phpcs:ignore WordPress.Security.NonceVerification
		$total = (int) get_sites( array( 'count' => true, 'network_id' => get_current_network_id() ) );
		$sites = get_sites( array( 'number' => self::PER_PAGE, 'offset' => ( $paged - 1 ) * self::PER_PAGE, 'network_id' => get_current_network_id(), 'orderby' => 'id' ) );

		echo '<div class="wrap mdwl">';
		printf( '<div class="mdwl-masthead"><div class="mdwl-title"><h1 class="wp-heading-inline">%1$s</h1> <span class="mdwl-brand">%2$s</span></div></div><hr class="wp-header-end">', esc_html__( 'Network Overview', 'manpreetdev-web-logs' ), esc_html__( 'Web Logs', 'manpreetdev-web-logs' ) );
		echo '<p>' . esc_html__( 'Each site keeps its own logs. Counts are shown here; open a site\'s Web Logs to see its entries. Actions taken in Network Admin are recorded in the main site\'s log.', 'manpreetdev-web-logs' ) . '</p>';

		$rows = array();
		$sum  = array( 'total' => 0, 'day' => 0, 'failures' => 0, 'emails' => 0, 'email_failures' => 0 );
		foreach ( $sites as $site ) {
			switch_to_blog( (int) $site->blog_id );
			try {
				$stats = self::site_stats();
				$name  = get_bloginfo( 'name' );
				$url   = admin_url( 'admin.php?page=mdwl-overview' );
			} finally {
				restore_current_blog();
			}
			if ( $stats ) {
				foreach ( $sum as $k => $v ) {
					$sum[ $k ] = $v + $stats[ $k ];
				}
			}
			$rows[] = array( $site, $name, $url, $stats );
		}

		echo '<div class="mdwl-cards">';
		$cards = array(
			__( 'Sites', 'manpreetdev-web-logs' )                   => $total,
			__( 'Events, last 24 hours', 'manpreetdev-web-logs' )   => $sum['day'],
			__( 'Failures, last 24 hours', 'manpreetdev-web-logs' ) => $sum['failures'],
			__( 'Failed emails, last 24 hours', 'manpreetdev-web-logs' ) => $sum['email_failures'],
		);
		foreach ( $cards as $label => $n ) {
			printf( '<div class="mdwl-card"><span class="mdwl-card-num">%1$s</span><span class="mdwl-card-label">%2$s</span></div>', esc_html( number_format_i18n( $n ) ), esc_html( $label ) );
		}
		echo '</div>';
		if ( $total > self::PER_PAGE ) {
			/* translators: 1: first site, 2: last site, 3: number of sites */
			echo '<p class="mdwl-muted">' . esc_html( sprintf( __( 'Totals cover sites %1$d–%2$d of %3$d.', 'manpreetdev-web-logs' ), ( $paged - 1 ) * self::PER_PAGE + 1, min( $total, $paged * self::PER_PAGE ), $total ) ) . '</p>';
		}

		echo '<table class="widefat striped mdwl-network"><thead><tr>';
		foreach ( array( __( 'Site', 'manpreetdev-web-logs' ), __( 'Web Logs', 'manpreetdev-web-logs' ), __( 'Entries', 'manpreetdev-web-logs' ), __( 'Last 24 hours', 'manpreetdev-web-logs' ), __( 'Failures (24 h)', 'manpreetdev-web-logs' ), __( 'Emails', 'manpreetdev-web-logs' ), __( 'Last event', 'manpreetdev-web-logs' ) ) as $h ) {
			echo '<th scope="col">' . esc_html( $h ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $rows as $r ) {
			list( $site, $name, $url, $s ) = $r;
			$title = sprintf( '<strong>%1$s</strong><br><span class="mdwl-muted">%2$s</span>', esc_html( $name ), esc_html( $site->domain . $site->path ) );
			if ( ! $s ) {
				printf( '<tr><td>%1$s</td><td colspan="6"><span class="mdwl-badge">%2$s</span></td></tr>', $title, esc_html__( 'Not active on this site', 'manpreetdev-web-logs' ) ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped above.
				continue;
			}
			printf(
				'<tr><td>%1$s</td><td><a href="%2$s">%3$s</a></td><td>%4$s</td><td>%5$s</td><td>%6$s</td><td>%7$s</td><td>%8$s</td></tr>',
				$title, // phpcs:ignore WordPress.Security.EscapeOutput -- escaped above.
				esc_url( $url ),
				esc_html__( 'Open', 'manpreetdev-web-logs' ),
				esc_html( number_format_i18n( $s['total'] ) ),
				esc_html( number_format_i18n( $s['day'] ) ),
				$s['failures'] ? '<span class="mdwl-badge mdwl-badge-failure">' . esc_html( number_format_i18n( $s['failures'] ) ) . '</span>' : '0', // phpcs:ignore WordPress.Security.EscapeOutput
				esc_html( number_format_i18n( $s['emails'] ) . ( $s['email_failures'] ? ' (' . sprintf( /* translators: %d: failed emails */ __( '%d failed today', 'manpreetdev-web-logs' ), $s['email_failures'] ) . ')' : '' ) ),
				esc_html( $s['last'] ? get_date_from_gmt( $s['last'], 'Y-m-d H:i' ) : '—' )
			);
		}
		echo '</tbody></table>';
		$pages = (int) ceil( $total / self::PER_PAGE );
		if ( $pages > 1 ) {
			echo '<p class="mdwl-pages">' . wp_kses_post( paginate_links( array( 'base' => add_query_arg( 'paged', '%#%' ), 'format' => '', 'current' => $paged, 'total' => $pages ) ) ) . '</p>';
		}
		echo '</div>';
	}
}
