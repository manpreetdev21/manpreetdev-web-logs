<?php
/**
 * Malware Scanner admin menu (Section 23.4): Security Overview, Start New Scan,
 * Scan History, Detected Threats, File Integrity, Trusted Files, Excluded Files
 * and Scanner Settings.
 *
 * Screens need the scanner capability (and super administrator on a network,
 * from the main site only). Every change goes through admin-post.php with a
 * nonce, the capability is checked again by MDWL_Scanner and MDWL_Threats, and
 * moving or deleting files also needs a ticked confirmation. Every printed value
 * is escaped. Scan progress is polled by administrators only; it can also run
 * the next batch, so scans finish on sites where WP-Cron is off.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Scanner_Page {

	const ACTION      = 'mdwl_scanner';
	const AJAX        = 'mdwl_scan_status';
	const PER_PAGE    = 50;
	const DESTRUCTIVE = array( 'quarantine', 'delete', 'restore', 'restore_official' );

	private static $hooks = array();

	public static function init() {
		if ( ! is_admin() ) {
			return;
		}
		add_action( 'admin_menu', array( __CLASS__, 'register_menu' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue' ) );
		add_action( 'admin_post_' . self::ACTION, array( __CLASS__, 'handle' ) );
		add_action( 'wp_ajax_' . self::AJAX, array( __CLASS__, 'ajax_status' ) );
	}

	public static function sections() {
		$run = MDWL_Permissions::RUN_SCANS;
		return array(
			'mdwl-scanner'           => array( __( 'Security Overview', 'manpreetdev-web-logs' ), $run, 'overview' ),
			'mdwl-scanner-scan'      => array( __( 'Start New Scan', 'manpreetdev-web-logs' ), $run, 'scan' ),
			'mdwl-scanner-history'   => array( __( 'Scan History', 'manpreetdev-web-logs' ), $run, 'history' ),
			'mdwl-scanner-threats'   => array( __( 'Detected Threats', 'manpreetdev-web-logs' ), $run, 'threats' ),
			'mdwl-scanner-integrity' => array( __( 'File Integrity', 'manpreetdev-web-logs' ), $run, 'integrity' ),
			'mdwl-scanner-trusted'   => array( __( 'Trusted Files', 'manpreetdev-web-logs' ), $run, 'trusted' ),
			'mdwl-scanner-excluded'  => array( __( 'Excluded Files', 'manpreetdev-web-logs' ), $run, 'excluded' ),
			'mdwl-scanner-settings'  => array( __( 'Scanner Settings', 'manpreetdev-web-logs' ), MDWL_Permissions::MANAGE_SETTINGS, 'settings' ),
		);
	}

	public static function register_menu() {
		if ( ! MDWL_Scanner::can() ) {
			return; // Files are shared by the network: scans run from the main site, by super administrators.
		}
		$name        = __( 'Malware Scanner', 'manpreetdev-web-logs' );
		self::$hooks = array( add_menu_page( $name, $name, MDWL_Permissions::RUN_SCANS, 'mdwl-scanner', array( __CLASS__, 'render' ), 'dashicons-shield', 82 ) );
		foreach ( self::sections() as $slug => $s ) {
			self::$hooks[] = add_submenu_page( 'mdwl-scanner', $s[0] . ' ‹ ' . $name, $s[0], $s[1], $slug, array( __CLASS__, 'render' ) );
		}
	}

	public static function enqueue( $hook ) {
		if ( in_array( $hook, self::$hooks, true ) ) {
			wp_enqueue_style( 'mdwl-admin', plugins_url( 'assets/css/admin.css', MDWL_FILE ), array(), MDWL_VERSION );
		}
	}

	/** @return bool Whether the current user may use this section. */
	private static function allowed( $cap ) {
		return current_user_can( $cap ) && MDWL_Scanner::can( $cap );
	}

	public static function render() {
		$all  = self::sections();
		$slug = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
		if ( ! isset( $all[ $slug ] ) || ! self::allowed( $all[ $slug ][1] ) ) {
			wp_die( esc_html__( 'You are not allowed to access this page.', 'manpreetdev-web-logs' ), 403 );
		}
		echo '<div class="wrap mdwl">';
		printf( '<div class="mdwl-masthead"><div class="mdwl-title"><h1 class="wp-heading-inline">%1$s</h1> <span class="mdwl-brand">%2$s</span></div>', esc_html( $all[ $slug ][0] ), esc_html__( 'Malware Scanner', 'manpreetdev-web-logs' ) );
		echo '<nav class="mdwl-nav" aria-label="' . esc_attr__( 'Malware Scanner sections', 'manpreetdev-web-logs' ) . '">';
		foreach ( $all as $key => $s ) {
			if ( self::allowed( $s[1] ) ) {
				printf( '<a href="%1$s"%2$s>%3$s</a>', esc_url( admin_url( 'admin.php?page=' . $key ) ), $key === $slug ? ' aria-current="page"' : '', esc_html( $s[0] ) );
			}
		}
		echo '</nav></div><hr class="wp-header-end">';
		self::notice();
		call_user_func( array( __CLASS__, 'view_' . $all[ $slug ][2] ) );
		echo '</div>';
	}

	/* ================================================================ Views. */

	private static function view_overview() {
		global $wpdb;
		$jobs = MDWL_Database::table( 'scan_jobs' );
		$res  = MDWL_Database::table( 'scan_results' );
		// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table names only.
		$last  = $wpdb->get_row( "SELECT * FROM $jobs WHERE status = 'completed' ORDER BY id DESC LIMIT 1" );
		$sev   = $wpdb->get_results( "SELECT severity, COUNT(*) n FROM $res WHERE status = 'open' GROUP BY severity", OBJECT_K );
		$cats  = $wpdb->get_results( "SELECT category, COUNT(*) n FROM $res WHERE status = 'open' AND match_type = 'integrity' GROUP BY category", OBJECT_K );
		$files = (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . MDWL_Database::table( 'file_integrity' ) . " WHERE status <> 'deleted'" );
		$bad   = (int) $wpdb->get_var( "SELECT COUNT(DISTINCT path_hash) FROM $res WHERE status = 'open' AND severity <> 'info'" );
		$theme = (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . MDWL_Database::table( 'file_integrity' ) . " WHERE area = 'themes' AND status = 'modified'" );
		// phpcs:enable
		$n      = function ( $rows, $key ) {
			return isset( $rows[ $key ] ) ? (int) $rows[ $key ]->n : 0;
		};
		$threat = admin_url( 'admin.php?page=mdwl-scanner-threats' );
		$active = MDWL_Scanner::active_job();
		if ( $active ) {
			printf( '<div class="notice notice-info inline"><p>%1$s <a href="%2$s">%3$s</a></p></div>', esc_html__( 'A scan is running in the background.', 'manpreetdev-web-logs' ), esc_url( admin_url( 'admin.php?page=mdwl-scanner-scan' ) ), esc_html__( 'Follow its progress', 'manpreetdev-web-logs' ) );
		}
		if ( ! $last ) {
			printf( '<div class="mdwl-box"><h2>%1$s</h2><p>%2$s</p><p><a class="button button-primary" href="%3$s">%4$s</a></p></div>', esc_html__( 'No scan yet', 'manpreetdev-web-logs' ), esc_html__( 'Run a first scan. It records a baseline of your files and looks for malware; later scans report what changed.', 'manpreetdev-web-logs' ), esc_url( admin_url( 'admin.php?page=mdwl-scanner-scan' ) ), esc_html__( 'Start a scan', 'manpreetdev-web-logs' ) );
		}
		$high  = $n( $sev, 'critical' ) + $n( $sev, 'high' );
		$cards = array(
			array( __( 'Last scan', 'manpreetdev-web-logs' ), $last ? sprintf( /* translators: %s: time ago */ __( '%s ago', 'manpreetdev-web-logs' ), human_time_diff( strtotime( $last->finished_at . ' UTC' ) ) ) : '—', '', '' ),
			array( __( 'Files scanned', 'manpreetdev-web-logs' ), $last ? number_format_i18n( $last->files_scanned ) : '—', '', '' ),
			array( __( 'Files without findings', 'manpreetdev-web-logs' ), number_format_i18n( max( 0, $files - $bad ) ), '', '' ),
			array( __( 'High risk', 'manpreetdev-web-logs' ), number_format_i18n( $high ), add_query_arg( 'severity', 'high', $threat ), $high ? 'failure' : '' ),
			array( __( 'Medium', 'manpreetdev-web-logs' ), number_format_i18n( $n( $sev, 'medium' ) ), add_query_arg( 'severity', 'medium', $threat ), $n( $sev, 'medium' ) ? 'warning' : '' ),
			array( __( 'Low', 'manpreetdev-web-logs' ), number_format_i18n( $n( $sev, 'low' ) ), add_query_arg( 'severity', 'low', $threat ), '' ),
			array( __( 'Modified core files', 'manpreetdev-web-logs' ), number_format_i18n( $n( $cats, 'core_modified' ) ), add_query_arg( 'category', 'core_modified', $threat ), $n( $cats, 'core_modified' ) ? 'failure' : '' ),
			array( __( 'Modified plugin files', 'manpreetdev-web-logs' ), number_format_i18n( $n( $cats, 'plugin_modified' ) ), add_query_arg( 'category', 'plugin_modified', $threat ), $n( $cats, 'plugin_modified' ) ? 'warning' : '' ),
			array( __( 'Changed theme files', 'manpreetdev-web-logs' ), number_format_i18n( $theme ), admin_url( 'admin.php?page=mdwl-scanner-integrity&area=themes' ), '' ),
			array( __( 'New files (last scan)', 'manpreetdev-web-logs' ), $last ? number_format_i18n( $last->files_new ) : '—', admin_url( 'admin.php?page=mdwl-scanner-integrity' ), '' ),
			array( __( 'Scan errors (last scan)', 'manpreetdev-web-logs' ), $last ? number_format_i18n( $last->errors ) : '—', add_query_arg( array( 'category' => 'scan_error', 'status' => 'all' ), $threat ), $last && $last->errors ? 'warning' : '' ),
		);
		echo '<div class="mdwl-cards">';
		foreach ( $cards as $c ) {
			$num = $c[2] ? sprintf( '<a href="%1$s">%2$s</a>', esc_url( $c[2] ), esc_html( $c[1] ) ) : esc_html( $c[1] );
			printf( '<div class="mdwl-card%1$s"><span class="mdwl-card-num">%2$s</span><span class="mdwl-card-label">%3$s</span></div>', $c[3] ? ' mdwl-card-' . esc_attr( $c[3] ) : '', $num, esc_html( $c[0] ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $num is escaped above.
		}
		echo '</div>';
		self::integrity_box( self::last_checked_job() );
		printf( '<p class="mdwl-muted">%s</p>', esc_html__( 'Scans run in the background when you start them (and on a schedule, if you set one). This is not real-time antivirus protection, and no scanner can guarantee that every threat is found: keep WordPress, plugins and themes updated and keep backups.', 'manpreetdev-web-logs' ) );
	}

	private static function view_scan() {
		$job  = MDWL_Scanner::active_job();
		$last = self::jobs( 1 );
		$last = $last ? $last[0] : null;
		if ( $job ) {
			$p = self::progress( $job );
			echo '<div class="mdwl-box" id="mdwl-scan-progress"><h2>' . esc_html__( 'Scan in progress', 'manpreetdev-web-logs' ) . '</h2>';
			printf(
				'<p><span class="spinner is-active" style="float:none;margin:0 6px 0 0"></span><strong data-mdwl="phase">%1$s</strong></p><p>%2$s: <strong data-mdwl="files_scanned">%3$s</strong> · %4$s: <strong data-mdwl="files_analyzed">%5$s</strong> · %6$s: <strong data-mdwl="detections">%7$s</strong> · %8$s: <strong data-mdwl="batches">%9$s</strong></p>',
				esc_html( $p['phase'] ),
				esc_html__( 'Files scanned', 'manpreetdev-web-logs' ),
				esc_html( number_format_i18n( $job->files_scanned ) ),
				esc_html__( 'analyzed', 'manpreetdev-web-logs' ),
				esc_html( number_format_i18n( $job->files_analyzed ) ),
				esc_html__( 'findings', 'manpreetdev-web-logs' ),
				esc_html( number_format_i18n( $job->detections ) ),
				esc_html__( 'batches', 'manpreetdev-web-logs' ),
				esc_html( number_format_i18n( $job->batches ) )
			);
			echo '<p class="mdwl-muted">' . esc_html__( 'You can leave this page: the scan continues in the background. Keeping it open also lets it continue where scheduled tasks do not run.', 'manpreetdev-web-logs' ) . '</p>';
			self::button( 'cancel', array( 'job' => $job->id ), __( 'Cancel scan', 'manpreetdev-web-logs' ), 'button delete' );
			echo '</div>';
			self::poll_script( (int) $job->id );
		} elseif ( $last && in_array( $last->status, array( 'failed', 'cancelled' ), true ) ) {
			printf( '<div class="notice notice-warning inline"><p>%1$s %2$s</p>', esc_html( sprintf( /* translators: 1: scan ID, 2: status */ __( 'Scan #%1$d was %2$s.', 'manpreetdev-web-logs' ), $last->id, self::status_label( $last->status ) ) ), esc_html( (string) $last->last_error ) );
			self::button( 'resume', array( 'job' => $last->id ), __( 'Resume it', 'manpreetdev-web-logs' ) );
			echo '</div>';
		}
		$types = array(
			'quick'   => __( 'Quick: code and configuration files in the WordPress folder, plugins, themes and uploads, using stored hashes. The fastest check.', 'manpreetdev-web-logs' ),
			'full'    => __( 'Full: WordPress core, wp-content, plugins, themes, uploads and your custom folders, with official checksum checks.', 'manpreetdev-web-logs' ),
			'deep'    => __( 'Deep: like Full, but every file type, hashes recalculated and a larger size limit. Slowest.', 'manpreetdev-web-logs' ),
			'core'    => __( 'Core: WordPress files only, compared with the official checksums.', 'manpreetdev-web-logs' ),
			'plugins' => __( 'Plugins: all plugins and must-use plugins, compared with official releases where available.', 'manpreetdev-web-logs' ),
			'themes'  => __( 'Themes: all installed themes.', 'manpreetdev-web-logs' ),
			'uploads' => __( 'Uploads: the media folder, including media files, for executable files and PHP hidden in images.', 'manpreetdev-web-logs' ),
			'custom'  => __( 'Custom: the folders listed in Scanner Settings.', 'manpreetdev-web-logs' ),
		);
		printf( '<form method="post" action="%s" class="mdwl-box"><h2>%s</h2>', esc_url( admin_url( 'admin-post.php' ) ), esc_html__( 'Choose a scan', 'manpreetdev-web-logs' ) );
		self::hidden( 'start' );
		echo '<fieldset><legend class="screen-reader-text">' . esc_html__( 'Scan type', 'manpreetdev-web-logs' ) . '</legend>';
		foreach ( $types as $type => $label ) {
			printf( '<p><label><input type="radio" name="type" value="%1$s"%2$s> %3$s</label></p>', esc_attr( $type ), checked( 'quick', $type, false ), esc_html( $label ) );
		}
		echo '</fieldset>';
		printf( '<p class="submit"><button type="submit" class="button button-primary"%1$s>%2$s</button></p></form>', $job ? ' disabled' : '', esc_html__( 'Start scan', 'manpreetdev-web-logs' ) );
		if ( ! empty( MDWL_Scanner::settings()['official_checksums'] ) ) {
			echo '<p class="mdwl-muted">' . esc_html__( 'Core and plugin checks download official checksums from WordPress.org. Only the WordPress version, language and plugin names and versions are sent; your files never leave the server. You can turn this off in Scanner Settings.', 'manpreetdev-web-logs' ) . '</p>';
		}
	}

	private static function view_history() {
		$page = self::page_num();
		$rows = self::jobs( 20, ( $page - 1 ) * 20 );
		echo '<table class="widefat striped"><thead><tr>';
		foreach ( array( __( 'Scan', 'manpreetdev-web-logs' ), __( 'Type', 'manpreetdev-web-logs' ), __( 'Status', 'manpreetdev-web-logs' ), __( 'Started', 'manpreetdev-web-logs' ), __( 'Duration', 'manpreetdev-web-logs' ), __( 'Files', 'manpreetdev-web-logs' ), __( 'Changes', 'manpreetdev-web-logs' ), __( 'Findings', 'manpreetdev-web-logs' ), __( 'Errors', 'manpreetdev-web-logs' ) ) as $h ) {
			echo '<th scope="col">' . esc_html( $h ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		if ( ! $rows ) {
			echo '<tr><td colspan="9">' . esc_html__( 'No scans yet.', 'manpreetdev-web-logs' ) . '</td></tr>';
		}
		foreach ( $rows as $j ) {
			$user = $j->user_id ? get_userdata( $j->user_id ) : null;
			$end  = $j->finished_at ? strtotime( $j->finished_at . ' UTC' ) : time();
			$beg  = strtotime( ( $j->started_at ? $j->started_at : $j->created_at ) . ' UTC' );
			printf(
				'<tr><td>#%1$d<br><span class="mdwl-muted">%2$s</span></td><td>%3$s</td><td>%4$s%5$s</td><td>%6$s</td><td>%7$s</td><td>%8$s<br><span class="mdwl-muted">%9$s</span></td><td>%10$s</td><td><a href="%11$s">%12$s</a></td><td>%13$s</td></tr>',
				(int) $j->id,
				esc_html( 'scheduled' === $j->trigger_type ? __( 'Scheduled', 'manpreetdev-web-logs' ) : ( $user ? $user->display_name : __( 'Manual', 'manpreetdev-web-logs' ) ) ),
				esc_html( ucfirst( $j->scan_type ) ),
				self::badge( self::status_label( $j->status ), 'completed' === $j->status ? 'success' : ( 'failed' === $j->status ? 'failure' : 'warning' ) ), // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- badge() escapes.
				$j->last_error ? '<br><span class="mdwl-error-text">' . esc_html( $j->last_error ) . '</span>' : '',
				esc_html( get_date_from_gmt( $j->created_at, get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) ) ),
				esc_html( human_time_diff( $beg, max( $beg, $end ) ) ),
				esc_html( number_format_i18n( $j->files_scanned ) ),
				esc_html( sprintf( /* translators: %s: number of files */ __( '%s analyzed', 'manpreetdev-web-logs' ), number_format_i18n( $j->files_analyzed ) ) ),
				esc_html( sprintf( /* translators: 1: new, 2: modified, 3: deleted files */ __( '%1$s new, %2$s modified, %3$s deleted', 'manpreetdev-web-logs' ), number_format_i18n( $j->files_new ), number_format_i18n( $j->files_modified ), number_format_i18n( $j->files_deleted ) ) ),
				esc_url( admin_url( 'admin.php?page=mdwl-scanner-threats&status=all&job=' . (int) $j->id ) ),
				esc_html( number_format_i18n( $j->detections ) ),
				esc_html( number_format_i18n( $j->errors ) )
			);
		}
		echo '</tbody></table>';
		self::pager( self::count( 'scan_jobs', '1=1', array() ), 20 );
	}

	private static function view_threats() {
		global $wpdb;
		// phpcs:disable WordPress.Security.NonceVerification -- filters only.
		$id = isset( $_GET['result'] ) ? absint( $_GET['result'] ) : 0;
		if ( $id ) {
			self::view_detail( $id );
			return;
		}
		$f = array();
		foreach ( array( 'status', 'severity', 'match', 'area', 'category' ) as $k ) {
			$f[ $k ] = isset( $_GET[ $k ] ) ? sanitize_key( wp_unslash( $_GET[ $k ] ) ) : '';
		}
		$f['job'] = isset( $_GET['job'] ) ? absint( $_GET['job'] ) : 0;
		// phpcs:enable
		$f['status'] = '' === $f['status'] ? 'open' : $f['status'];
		$where       = array( '1=1' );
		$args        = array();
		if ( 'all' !== $f['status'] ) {
			$where[] = 'status = %s';
			$args[]  = $f['status'];
		}
		if ( 'high' === $f['severity'] ) {
			$where[] = "severity IN ('critical','high')";
		} elseif ( $f['severity'] ) {
			$where[] = 'severity = %s';
			$args[]  = $f['severity'];
		}
		foreach ( array( 'match' => 'match_type', 'area' => 'area', 'category' => 'category' ) as $k => $col ) {
			if ( $f[ $k ] ) {
				$where[] = "$col = %s";
				$args[]  = $f[ $k ];
			}
		}
		if ( $f['job'] ) {
			$where[] = 'job_id = %d';
			$args[]  = $f['job'];
		}
		$sql_where = implode( ' AND ', $where );
		$table     = MDWL_Database::table( 'scan_results' );
		// Status tabs.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$counts = $wpdb->get_results( "SELECT status, COUNT(*) n FROM $table GROUP BY status", OBJECT_K );
		$base   = admin_url( 'admin.php?page=mdwl-scanner-threats' );
		$tabs   = array();
		foreach ( array_merge( MDWL_Threats::STATUSES, array( 'all' ) ) as $s ) {
			$n = 'all' === $s ? array_sum( wp_list_pluck( $counts, 'n' ) ) : ( isset( $counts[ $s ] ) ? (int) $counts[ $s ]->n : 0 );
			if ( $n || 'open' === $s || 'all' === $s ) {
				$tabs[] = sprintf( '<li><a href="%1$s"%2$s>%3$s <span class="count">(%4$s)</span></a></li>', esc_url( add_query_arg( 'status', $s, $base ) ), $s === $f['status'] ? ' class="current" aria-current="page"' : '', esc_html( self::status_label( $s ) ), esc_html( number_format_i18n( $n ) ) );
			}
		}
		echo '<ul class="subsubsub">' . implode( ' | ', $tabs ) . '</ul>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built from escaped parts.
		// Filters.
		printf( '<form method="get" class="tablenav top"><input type="hidden" name="page" value="mdwl-scanner-threats"><input type="hidden" name="status" value="%s"><div class="alignleft actions">', esc_attr( $f['status'] ) );
		$selects = array(
			'severity' => array( __( 'All severities', 'manpreetdev-web-logs' ), array( 'high' => __( 'Critical and high', 'manpreetdev-web-logs' ), 'critical' => __( 'Critical', 'manpreetdev-web-logs' ), 'medium' => __( 'Medium', 'manpreetdev-web-logs' ), 'low' => __( 'Low', 'manpreetdev-web-logs' ), 'info' => __( 'Informational', 'manpreetdev-web-logs' ) ) ),
			'match'    => array( __( 'All detection types', 'manpreetdev-web-logs' ), array( 'signature' => __( 'Signature match', 'manpreetdev-web-logs' ), 'heuristic' => __( 'Heuristic', 'manpreetdev-web-logs' ), 'integrity' => __( 'Integrity', 'manpreetdev-web-logs' ), 'scanner' => __( 'Scanner notice', 'manpreetdev-web-logs' ) ) ),
			'area'     => array( __( 'All areas', 'manpreetdev-web-logs' ), array( 'core' => __( 'WordPress core', 'manpreetdev-web-logs' ), 'plugins' => __( 'Plugins', 'manpreetdev-web-logs' ), 'themes' => __( 'Themes', 'manpreetdev-web-logs' ), 'uploads' => __( 'Uploads', 'manpreetdev-web-logs' ), 'content' => __( 'wp-content', 'manpreetdev-web-logs' ), 'other' => __( 'Other', 'manpreetdev-web-logs' ), 'custom' => __( 'Custom', 'manpreetdev-web-logs' ) ) ),
		);
		foreach ( $selects as $name => $sel ) {
			printf( '<label class="screen-reader-text" for="mdwl-f-%1$s">%2$s</label><select name="%1$s" id="mdwl-f-%1$s"><option value="">%2$s</option>', esc_attr( $name ), esc_html( $sel[0] ) );
			foreach ( $sel[1] as $v => $l ) {
				printf( '<option value="%1$s"%2$s>%3$s</option>', esc_attr( $v ), selected( $f[ $name ], $v, false ), esc_html( $l ) );
			}
			echo '</select>';
		}
		echo '<button class="button">' . esc_html__( 'Filter', 'manpreetdev-web-logs' ) . '</button></div><br class="clear"></form>';
		$page = self::page_num();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- $sql_where holds placeholders only.
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $table WHERE $sql_where ORDER BY FIELD(severity,'critical','high','medium','low','info'), updated_at DESC LIMIT %d OFFSET %d", array_merge( $args, array( self::PER_PAGE, ( $page - 1 ) * self::PER_PAGE ) ) ) );
		echo '<table class="widefat striped"><thead><tr>';
		foreach ( array( __( 'Severity', 'manpreetdev-web-logs' ), __( 'File', 'manpreetdev-web-logs' ), __( 'Detection', 'manpreetdev-web-logs' ), __( 'Line', 'manpreetdev-web-logs' ), __( 'Last seen', 'manpreetdev-web-logs' ), __( 'Status', 'manpreetdev-web-logs' ) ) as $h ) {
			echo '<th scope="col">' . esc_html( $h ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		if ( ! $rows ) {
			echo '<tr><td colspan="6">' . esc_html__( 'Nothing found with these filters.', 'manpreetdev-web-logs' ) . '</td></tr>';
		}
		foreach ( $rows as $r ) {
			printf(
				'<tr><td>%1$s</td><td><a href="%2$s"><strong>%3$s</strong></a><br><span class="mdwl-muted">%4$s</span></td><td>%5$s<br><span class="mdwl-muted">%6$s</span></td><td>%7$s</td><td>%8$s</td><td>%9$s</td></tr>',
				self::severity( $r->severity ), // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escapes.
				esc_url( add_query_arg( 'result', (int) $r->id, $base ) ),
				esc_html( basename( $r->file_path ) ),
				esc_html( self::rel( dirname( $r->file_path ) ) ),
				esc_html( self::threat( $r ) ),
				esc_html( self::match_label( $r->match_type ) ),
				$r->line_number ? (int) $r->line_number : '—',
				esc_html( get_date_from_gmt( $r->updated_at, get_option( 'date_format' ) ) ),
				esc_html( self::status_label( $r->status ) )
			);
		}
		echo '</tbody></table>';
		self::pager( self::count( 'scan_results', $sql_where, $args ), self::PER_PAGE );
	}

	private static function view_detail( $id ) {
		global $wpdb;
		$r = MDWL_Threats::result( $id );
		if ( ! $r ) {
			echo '<div class="notice notice-error inline"><p>' . esc_html__( 'That detection no longer exists.', 'manpreetdev-web-logs' ) . '</p></div>';
			return;
		}
		$manage = self::allowed( MDWL_Permissions::MANAGE_THREATS );
		$exists = (bool) MDWL_Scan_Paths::validate_file( $r->file_path );
		printf( '<p><a href="%s">&larr; %s</a></p>', esc_url( admin_url( 'admin.php?page=mdwl-scanner-threats' ) ), esc_html__( 'All detections', 'manpreetdev-web-logs' ) );
		$fields = array(
			__( 'Detection ID', 'manpreetdev-web-logs' )      => '#' . $r->id,
			__( 'Severity', 'manpreetdev-web-logs' )          => array( self::severity( $r->severity ) ),
			__( 'Status', 'manpreetdev-web-logs' )            => self::status_label( $r->status ),
			__( 'File', 'manpreetdev-web-logs' )              => self::rel( $r->file_path ) . ( $exists ? '' : ' — ' . __( 'no longer on disk', 'manpreetdev-web-logs' ) ),
			__( 'File type', 'manpreetdev-web-logs' )         => $r->file_type ? $r->file_type : '—',
			__( 'Category', 'manpreetdev-web-logs' )          => $r->category,
			__( 'Threat or signature', 'manpreetdev-web-logs' ) => self::threat( $r ) . ( $r->signature_id ? ' (' . $r->signature_id . ')' : '' ),
			__( 'Detection type', 'manpreetdev-web-logs' )    => self::match_label( $r->match_type ),
			__( 'Why it was flagged', 'manpreetdev-web-logs' ) => $r->reason,
			__( 'Line', 'manpreetdev-web-logs' )              => $r->line_number ? (string) $r->line_number : '—',
			__( 'Code (shortened, secrets masked)', 'manpreetdev-web-logs' ) => array( $r->snippet ? '<pre class="mdwl-snippet"><code>' . esc_html( $r->snippet ) . '</code></pre>' : '—' ),
			__( 'Modified', 'manpreetdev-web-logs' )          => $r->file_mtime ? wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $r->file_mtime ) : '—',
			__( 'Size', 'manpreetdev-web-logs' )              => $r->file_size ? size_format( (int) $r->file_size ) : '—',
			__( 'SHA-256', 'manpreetdev-web-logs' )           => $r->file_hash ? $r->file_hash : '—',
			__( 'First detected', 'manpreetdev-web-logs' )    => get_date_from_gmt( $r->created_at, get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) ),
			__( 'Last seen', 'manpreetdev-web-logs' )         => get_date_from_gmt( $r->updated_at, get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) ),
			__( 'Scanner version', 'manpreetdev-web-logs' )   => $r->scanner_version,
			__( 'Recommended action', 'manpreetdev-web-logs' ) => self::recommendation( $r ),
		);
		echo '<div class="mdwl-box"><table class="widefat striped"><tbody>';
		foreach ( $fields as $label => $value ) {
			printf( '<tr><th scope="row" style="width:220px">%1$s</th><td>%2$s</td></tr>', esc_html( $label ), is_array( $value ) ? $value[0] : esc_html( $value ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- array values are built escaped above.
		}
		echo '</tbody></table></div>';

		// Compare with the official copy (GET with a nonce: it makes an outbound request).
		$official = in_array( $r->category, array( 'core_modified', 'core_missing', 'plugin_modified', 'plugin_missing' ), true );
		if ( in_array( $r->category, array( 'core_modified', 'plugin_modified' ), true ) ) {
			if ( isset( $_GET['compare'] ) && wp_verify_nonce( sanitize_key( wp_unslash( $_GET['_wpnonce'] ?? '' ) ), 'mdwl_compare_' . $r->id ) ) {
				$diff = MDWL_Threats::compare( $r->id );
				echo '<div class="mdwl-box"><h2>' . esc_html__( 'Changes compared with the official copy', 'manpreetdev-web-logs' ) . '</h2>';
				echo is_wp_error( $diff ) ? '<p>' . esc_html( $diff->get_error_message() ) . '</p>' : wp_kses_post( $diff );
				echo '</div>';
			} else {
				printf( '<p><a class="button" href="%1$s">%2$s</a></p>', esc_url( wp_nonce_url( add_query_arg( array( 'page' => 'mdwl-scanner-threats', 'result' => $r->id, 'compare' => 1 ), admin_url( 'admin.php' ) ), 'mdwl_compare_' . $r->id ) ), esc_html__( 'Compare with the official copy', 'manpreetdev-web-logs' ) );
			}
		}

		if ( $manage ) {
			echo '<div class="mdwl-box"><h2>' . esc_html__( 'Actions', 'manpreetdev-web-logs' ) . '</h2><p>';
			$ids = array( 'result' => $r->id );
			if ( 'open' === $r->status ) {
				self::button( 'reviewed', $ids, __( 'Mark as reviewed', 'manpreetdev-web-logs' ) );
				self::button( 'false_positive', $ids, __( 'Mark as false positive', 'manpreetdev-web-logs' ) );
			} elseif ( in_array( $r->status, array( 'reviewed', 'false_positive', 'resolved' ), true ) ) {
				self::button( 'reopen', $ids, __( 'Reopen', 'manpreetdev-web-logs' ) );
			}
			if ( $exists ) {
				self::button( 'download', $ids, __( 'Download a copy', 'manpreetdev-web-logs' ) );
			}
			echo '</p>';
			if ( $exists ) {
				self::reason_form( 'trust', $ids, __( 'Trust this file', 'manpreetdev-web-logs' ), __( 'Approves the file as it is now: it is no longer reported until its content changes. Use this for changes you made yourself.', 'manpreetdev-web-logs' ) );
				self::reason_form( 'exclude', $ids, __( 'Exclude this file from scans', 'manpreetdev-web-logs' ), __( 'The file is never scanned again, even if it changes. Trusting is safer.', 'manpreetdev-web-logs' ) );
			}
			if ( $official ) {
				self::confirm_form( 'restore_official', $ids, __( 'Restore the official copy', 'manpreetdev-web-logs' ), __( 'Downloads the official file from WordPress.org, checks it against the official checksum and writes it in place. The current file is moved to quarantine first, so it can be restored.', 'manpreetdev-web-logs' ) );
			}
			if ( $exists ) {
				self::confirm_form( 'quarantine', $ids, __( 'Quarantine', 'manpreetdev-web-logs' ), __( 'Moves the file to a protected folder where it cannot run. You can restore it later. If a plugin or theme needs this file, that part of the site may stop working.', 'manpreetdev-web-logs' ) );
				self::confirm_form( 'delete', $ids, __( 'Delete permanently', 'manpreetdev-web-logs' ), __( 'Deletes the file. This cannot be undone: quarantine is the safer choice. Its hash and this history are kept.', 'manpreetdev-web-logs' ), 'button delete' );
			}
			$q = self::open_quarantine( $r );
			if ( $q ) {
				self::confirm_form( 'restore', array( 'action_id' => $q ), __( 'Restore from quarantine', 'manpreetdev-web-logs' ), __( 'Moves the quarantined file back to its original place, unchanged.', 'manpreetdev-web-logs' ) );
				self::button( 'download', array( 'action_id' => $q ), __( 'Download the quarantined copy', 'manpreetdev-web-logs' ) );
			}
			echo '</div>';
		}

		// History of this file.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$hist = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . MDWL_Database::table( 'scan_actions' ) . ' WHERE result_id = %d OR file_path = %s ORDER BY id DESC LIMIT 50', $r->id, $r->file_path ) );
		if ( $hist ) {
			echo '<div class="mdwl-box"><h2>' . esc_html__( 'History', 'manpreetdev-web-logs' ) . '</h2><table class="widefat striped"><tbody>';
			foreach ( $hist as $h ) {
				$u = get_userdata( $h->user_id );
				printf( '<tr><td>%1$s</td><td>%2$s</td><td>%3$s</td></tr>', esc_html( get_date_from_gmt( $h->created_at, get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) ) ), esc_html( self::action_label( $h->action ) ), esc_html( $u ? $u->display_name : '#' . $h->user_id ) );
			}
			echo '</tbody></table></div>';
		}
	}

	private static function view_integrity() {
		global $wpdb;
		self::integrity_box( self::last_checked_job(), true );
		$area  = isset( $_GET['area'] ) ? sanitize_key( wp_unslash( $_GET['area'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
		$where = 'changed_at IS NOT NULL' . ( $area ? ' AND area = %s' : '' );
		$args  = $area ? array( $area ) : array();
		$page  = self::page_num();
		$table = MDWL_Database::table( 'file_integrity' );
		echo '<div class="mdwl-box"><h2>' . esc_html__( 'Recent file changes', 'manpreetdev-web-logs' ) . '</h2>';
		echo '<p class="mdwl-muted">' . esc_html__( 'Changes are found by comparing each scan with the stored hashes of the previous one. They are not seen in real time: schedule regular scans to notice them sooner.', 'manpreetdev-web-logs' ) . '</p>';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $table WHERE $where ORDER BY changed_at DESC LIMIT %d OFFSET %d", array_merge( $args, array( self::PER_PAGE, ( $page - 1 ) * self::PER_PAGE ) ) ) );
		echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'File', 'manpreetdev-web-logs' ) . '</th><th>' . esc_html__( 'Change', 'manpreetdev-web-logs' ) . '</th><th>' . esc_html__( 'Area', 'manpreetdev-web-logs' ) . '</th><th>' . esc_html__( 'Size', 'manpreetdev-web-logs' ) . '</th><th>' . esc_html__( 'When noticed', 'manpreetdev-web-logs' ) . '</th></tr></thead><tbody>';
		if ( ! $rows ) {
			echo '<tr><td colspan="5">' . esc_html__( 'No changes recorded since the baseline.', 'manpreetdev-web-logs' ) . '</td></tr>';
		}
		$labels = array( 'new' => __( 'New', 'manpreetdev-web-logs' ), 'modified' => __( 'Modified', 'manpreetdev-web-logs' ), 'deleted' => __( 'Deleted', 'manpreetdev-web-logs' ), 'unchanged' => __( 'Changed earlier', 'manpreetdev-web-logs' ), 'baseline' => __( 'Baseline', 'manpreetdev-web-logs' ) );
		foreach ( $rows as $f ) {
			printf( '<tr><td>%1$s</td><td>%2$s</td><td>%3$s</td><td>%4$s</td><td>%5$s</td></tr>', esc_html( self::rel( $f->file_path ) ), esc_html( isset( $labels[ $f->status ] ) ? $labels[ $f->status ] : $f->status ), esc_html( $f->area . ( $f->component ? ' / ' . $f->component : '' ) ), esc_html( size_format( (int) $f->file_size ) ), esc_html( get_date_from_gmt( $f->changed_at, get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) ) ) );
		}
		echo '</tbody></table>';
		self::pager( self::count( 'file_integrity', $where, $args ), self::PER_PAGE );
		echo '</div>';
	}

	private static function view_trusted() {
		global $wpdb;
		$page = self::page_num();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . MDWL_Database::table( 'trusted_files' ) . ' ORDER BY id DESC LIMIT %d OFFSET %d', self::PER_PAGE, ( $page - 1 ) * self::PER_PAGE ) );
		echo '<p class="mdwl-muted">' . esc_html__( 'Trusted files are approved in their exact content. If a trusted file changes, it is scanned and reported again.', 'manpreetdev-web-logs' ) . '</p>';
		echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'File', 'manpreetdev-web-logs' ) . '</th><th>' . esc_html__( 'Content', 'manpreetdev-web-logs' ) . '</th><th>' . esc_html__( 'Reason', 'manpreetdev-web-logs' ) . '</th><th>' . esc_html__( 'Trusted by', 'manpreetdev-web-logs' ) . '</th><th></th></tr></thead><tbody>';
		if ( ! $rows ) {
			echo '<tr><td colspan="5">' . esc_html__( 'No trusted files. Trust a file from its detection.', 'manpreetdev-web-logs' ) . '</td></tr>';
		}
		foreach ( $rows as $t ) {
			$u     = get_userdata( $t->user_id );
			$state = ! is_file( $t->file_path ) ? __( 'File is gone', 'manpreetdev-web-logs' ) : ( filesize( $t->file_path ) <= 20 * MB_IN_BYTES && hash_file( 'sha256', $t->file_path ) === $t->sha256 ? __( 'Unchanged', 'manpreetdev-web-logs' ) : __( 'Changed: trust no longer applies', 'manpreetdev-web-logs' ) );
			printf( '<tr><td>%1$s<br><span class="mdwl-muted"><code>%2$s</code></span></td><td>%3$s</td><td>%4$s</td><td>%5$s<br><span class="mdwl-muted">%6$s</span></td><td>', esc_html( self::rel( $t->file_path ) ), esc_html( substr( $t->sha256, 0, 16 ) . '…' ), esc_html( $state ), esc_html( (string) $t->reason ), esc_html( $u ? $u->display_name : '#' . $t->user_id ), esc_html( get_date_from_gmt( $t->created_at, get_option( 'date_format' ) ) ) );
			if ( self::allowed( MDWL_Permissions::MANAGE_THREATS ) ) {
				self::button( 'untrust', array( 'trusted' => $t->id ), __( 'Remove trust', 'manpreetdev-web-logs' ) );
			}
			echo '</td></tr>';
		}
		echo '</tbody></table>';
		self::pager( self::count( 'trusted_files', '1=1', array() ), self::PER_PAGE );
	}

	private static function view_excluded() {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared
		$rows   = $wpdb->get_results( 'SELECT * FROM ' . MDWL_Database::table( 'scan_exclusions' ) . ' ORDER BY id DESC LIMIT 500' );
		$manage = self::allowed( MDWL_Permissions::MANAGE_THREATS );
		echo '<p class="mdwl-muted">' . esc_html__( 'Excluded files and folders are never scanned. Exclude only what you are sure about, such as large cache or backup folders: malware is often hidden in places people do not look.', 'manpreetdev-web-logs' ) . '</p>';
		echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Excluded', 'manpreetdev-web-logs' ) . '</th><th>' . esc_html__( 'Kind', 'manpreetdev-web-logs' ) . '</th><th>' . esc_html__( 'Reason', 'manpreetdev-web-logs' ) . '</th><th>' . esc_html__( 'Added by', 'manpreetdev-web-logs' ) . '</th><th></th></tr></thead><tbody>';
		if ( ! $rows ) {
			echo '<tr><td colspan="5">' . esc_html__( 'Nothing is excluded.', 'manpreetdev-web-logs' ) . '</td></tr>';
		}
		foreach ( $rows as $x ) {
			$u = get_userdata( $x->user_id );
			printf( '<tr><td><code>%1$s</code></td><td>%2$s</td><td>%3$s</td><td>%4$s</td><td>', esc_html( 'glob' === $x->pattern_type ? $x->pattern : self::rel( $x->pattern ) ), esc_html( 'glob' === $x->pattern_type ? __( 'Pattern', 'manpreetdev-web-logs' ) : __( 'Path', 'manpreetdev-web-logs' ) ), esc_html( (string) $x->reason ), esc_html( $u ? $u->display_name : '—' ) );
			if ( $manage ) {
				self::button( 'unexclude', array( 'exclusion' => $x->id ), __( 'Remove', 'manpreetdev-web-logs' ) );
			}
			echo '</td></tr>';
		}
		echo '</tbody></table>';
		if ( $manage ) {
			printf( '<form method="post" action="%s" class="mdwl-box mdwl-settings"><h2>%s</h2>', esc_url( admin_url( 'admin-post.php' ) ), esc_html__( 'Add an exclusion', 'manpreetdev-web-logs' ) );
			self::hidden( 'exclude' );
			printf(
				'<table class="form-table"><tr><th scope="row"><label for="mdwl-x-pattern">%1$s</label></th><td><input type="text" class="regular-text code" id="mdwl-x-pattern" name="pattern" required><p class="description">%2$s</p></td></tr><tr><th scope="row"><label for="mdwl-x-type">%3$s</label></th><td><select id="mdwl-x-type" name="pattern_type"><option value="path">%4$s</option><option value="glob">%5$s</option></select></td></tr><tr><th scope="row"><label for="mdwl-x-reason">%6$s</label></th><td><input type="text" class="regular-text" id="mdwl-x-reason" name="reason"></td></tr></table>',
				esc_html__( 'File, folder or pattern', 'manpreetdev-web-logs' ),
				esc_html__( 'A path inside WordPress (for example wp-content/cache), or a pattern matched against the full path and the file name (for example *.log).', 'manpreetdev-web-logs' ),
				esc_html__( 'Kind', 'manpreetdev-web-logs' ),
				esc_html__( 'Path', 'manpreetdev-web-logs' ),
				esc_html__( 'Pattern', 'manpreetdev-web-logs' ),
				esc_html__( 'Reason', 'manpreetdev-web-logs' )
			);
			echo '<p class="submit"><button class="button button-primary">' . esc_html__( 'Add exclusion', 'manpreetdev-web-logs' ) . '</button></p></form>';
		}
	}

	private static function view_settings() {
		$s = MDWL_Scanner::settings();
		printf( '<form method="post" action="%s" class="mdwl-settings">', esc_url( admin_url( 'admin-post.php' ) ) );
		self::hidden( 'settings' );
		$rows = array(
			array( 'batch_size', __( 'Files per batch', 'manpreetdev-web-logs' ), sprintf( '<input type="number" min="20" max="2000" name="mdwl_scanner[batch_size]" id="mdwl-s-batch_size" value="%d" class="small-text">', (int) $s['batch_size'] ), __( '20–2000. Lower it on slow or shared hosting.', 'manpreetdev-web-logs' ) ),
			array( 'time_limit', __( 'Seconds per batch', 'manpreetdev-web-logs' ), sprintf( '<input type="number" min="5" max="60" name="mdwl_scanner[time_limit]" id="mdwl-s-time_limit" value="%d" class="small-text">', (int) $s['time_limit'] ), __( '5–60. Each batch stops in time, and the scan continues in the next one.', 'manpreetdev-web-logs' ) ),
			array( 'max_file_mb', __( 'Largest file to analyze (MB)', 'manpreetdev-web-logs' ), sprintf( '<input type="number" min="1" max="50" name="mdwl_scanner[max_file_mb]" id="mdwl-s-max_file_mb" value="%d" class="small-text">', (int) $s['max_file_mb'] ), __( 'Larger files are hashed for integrity but their content is not analyzed. Deep scans allow four times this size.', 'manpreetdev-web-logs' ) ),
			array( 'extensions', __( 'File types', 'manpreetdev-web-logs' ), sprintf( '<textarea name="mdwl_scanner[extensions]" id="mdwl-s-extensions" rows="3" class="large-text code">%s</textarea>', esc_textarea( implode( ', ', $s['extensions'] ) ) ), __( 'Extensions scanned by Full, Core, Plugins, Themes, Uploads and Custom scans. Deep scans read every file.', 'manpreetdev-web-logs' ) ),
			array( 'custom_dirs', __( 'Custom folders', 'manpreetdev-web-logs' ), sprintf( '<textarea name="mdwl_scanner[custom_dirs]" id="mdwl-s-custom_dirs" rows="3" class="large-text code">%s</textarea>', esc_textarea( implode( "\n", $s['custom_dirs'] ) ) ), __( 'One per line. Only folders inside the WordPress installation are accepted.', 'manpreetdev-web-logs' ) ),
			array( 'official_checksums', __( 'Official checksums', 'manpreetdev-web-logs' ), sprintf( '<label><input type="checkbox" name="mdwl_scanner[official_checksums]" id="mdwl-s-official_checksums" value="1"%s> %s</label>', checked( ! empty( $s['official_checksums'] ), true, false ), esc_html__( 'Download official checksums from WordPress.org to verify core and plugin files', 'manpreetdev-web-logs' ) ), __( 'Sends only the WordPress version, language, and plugin names and versions, to api.wordpress.org and downloads.wordpress.org. Your files are never uploaded. When off, core and plugins are reported as not verified.', 'manpreetdev-web-logs' ) ),
		);
		$freq = function ( $key ) use ( $s ) {
			$labels = array( 'off' => __( 'Off (manual only)', 'manpreetdev-web-logs' ), 'daily' => __( 'Daily', 'manpreetdev-web-logs' ), 'weekly' => __( 'Weekly', 'manpreetdev-web-logs' ), 'monthly' => __( 'Monthly', 'manpreetdev-web-logs' ), 'custom' => __( 'Every few days (below)', 'manpreetdev-web-logs' ) );
			$out    = sprintf( '<select name="mdwl_scanner[%1$s]" id="mdwl-s-%1$s">', esc_attr( $key ) );
			foreach ( $labels as $v => $l ) {
				$out .= sprintf( '<option value="%1$s"%2$s>%3$s</option>', esc_attr( $v ), selected( $s[ $key ], $v, false ), esc_html( $l ) );
			}
			return $out . '</select>';
		};
		$rows[] = array( 'schedule_full', __( 'Scheduled full scan', 'manpreetdev-web-logs' ), $freq( 'schedule_full' ), __( 'Malware and integrity: every file of WordPress, plugins, themes and uploads. It also counts as the integrity check.', 'manpreetdev-web-logs' ) );
		$rows[] = array( 'schedule_integrity', __( 'Scheduled integrity check', 'manpreetdev-web-logs' ), $freq( 'schedule_integrity' ), __( 'A Quick scan: new, changed and deleted files and official checksums, using stored hashes. Cheap enough to run daily.', 'manpreetdev-web-logs' ) );
		$rows[] = array( 'schedule_days', __( 'Custom interval (days)', 'manpreetdev-web-logs' ), sprintf( '<input type="number" min="1" max="90" name="mdwl_scanner[schedule_days]" id="mdwl-s-schedule_days" value="%d" class="small-text">', (int) $s['schedule_days'] ), __( 'Used by "Every few days". Scheduled scans start in the background through WordPress scheduled tasks, so a site with no visits starts them late.', 'manpreetdev-web-logs' ) );
		$rows[] = array( 'keep_days', __( 'Keep scan history (days)', 'manpreetdev-web-logs' ), sprintf( '<input type="number" min="7" max="3650" name="mdwl_scanner[keep_days]" id="mdwl-s-keep_days" value="%d" class="small-text">', (int) $s['keep_days'] ), __( 'Older resolved findings and finished scans are removed daily. Open findings, your decisions, trusted and excluded files, quarantined files and the action history are kept.', 'manpreetdev-web-logs' ) );
		echo '<table class="form-table">';
		foreach ( $rows as $row ) {
			printf( '<tr><th scope="row"><label for="mdwl-s-%1$s">%2$s</label></th><td>%3$s<p class="description">%4$s</p></td></tr>', esc_attr( $row[0] ), esc_html( $row[1] ), $row[2], esc_html( $row[3] ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- fields are built escaped above.
		}
		echo '</table><p class="submit"><button class="button button-primary">' . esc_html__( 'Save settings', 'manpreetdev-web-logs' ) . '</button></p></form>';
		if ( current_user_can( MDWL_Permissions::MANAGE_ALERTS ) ) {
			printf( '<p class="mdwl-muted">%1$s <a href="%2$s">%3$s</a></p>', esc_html__( 'Email alerts for new high-risk threats (and, if you choose, suspicious files) are set up with the other alerts, so they share recipients and history. Each detection is emailed once.', 'manpreetdev-web-logs' ), esc_url( admin_url( 'admin.php?page=mdwl-alerts' ) ), esc_html__( 'Web Logs → Email Alerts', 'manpreetdev-web-logs' ) );
		}
	}

	/* ================================================================ Requests. */

	/** admin-post.php handler for every scanner action. */
	public static function handle() {
		$do = isset( $_POST['do'] ) ? sanitize_key( wp_unslash( $_POST['do'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification -- verified next.
		check_admin_referer( self::ACTION . '_' . $do );
		$cap = in_array( $do, array( 'start', 'cancel', 'resume' ), true ) ? MDWL_Permissions::RUN_SCANS : ( 'settings' === $do ? MDWL_Permissions::MANAGE_SETTINGS : MDWL_Permissions::MANAGE_THREATS );
		if ( ! self::allowed( $cap ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'manpreetdev-web-logs' ), 403 );
		}
		// phpcs:disable WordPress.Security.NonceVerification -- checked above.
		$int    = function ( $key ) {
			return isset( $_POST[ $key ] ) ? absint( $_POST[ $key ] ) : 0;
		};
		$text   = function ( $key ) {
			return isset( $_POST[ $key ] ) ? sanitize_textarea_field( wp_unslash( $_POST[ $key ] ) ) : '';
		};
		$result = $int( 'result' );
		$back   = $result ? admin_url( 'admin.php?page=mdwl-scanner-threats&result=' . $result ) : wp_get_referer();
		if ( in_array( $do, self::DESTRUCTIVE, true ) && empty( $_POST['confirm'] ) ) {
			self::finish( $back, new WP_Error( 'mdwl_confirm', __( 'Nothing was changed: tick the confirmation box first.', 'manpreetdev-web-logs' ) ) );
		}
		switch ( $do ) {
			case 'start':
				$type = isset( $_POST['type'] ) ? sanitize_key( wp_unslash( $_POST['type'] ) ) : '';
				$res  = MDWL_Scanner::start( $type );
				$back = admin_url( 'admin.php?page=mdwl-scanner-scan' );
				$msg  = __( 'Scan started. It runs in the background.', 'manpreetdev-web-logs' );
				break;
			case 'cancel':
				$res = MDWL_Scanner::cancel( $int( 'job' ) ) ? true : new WP_Error( 'mdwl_cancel', __( 'The scan was not running.', 'manpreetdev-web-logs' ) );
				$msg = __( 'Scan cancelled.', 'manpreetdev-web-logs' );
				break;
			case 'resume':
				$res = MDWL_Scanner::resume( $int( 'job' ) ) ? true : new WP_Error( 'mdwl_resume', __( 'The scan could not be resumed: another scan may be running.', 'manpreetdev-web-logs' ) );
				$msg = __( 'Scan resumed.', 'manpreetdev-web-logs' );
				break;
			case 'settings':
				$res = MDWL_Scanner::save_settings( isset( $_POST['mdwl_scanner'] ) ? wp_unslash( $_POST['mdwl_scanner'] ) : array() ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- save_settings() validates every field.
				$msg = __( 'Scanner settings saved.', 'manpreetdev-web-logs' );
				break;
			case 'reviewed':
			case 'false_positive':
				$res = MDWL_Threats::set_status( $result, $do );
				$msg = 'reviewed' === $do ? __( 'Marked as reviewed.', 'manpreetdev-web-logs' ) : __( 'Marked as false positive. It will not be reported again while the file stays the same.', 'manpreetdev-web-logs' );
				break;
			case 'reopen':
				$res = MDWL_Threats::set_status( $result, 'open' );
				$msg = __( 'Detection reopened.', 'manpreetdev-web-logs' );
				break;
			case 'trust':
				$res = MDWL_Threats::trust( $result, $text( 'reason' ) );
				$msg = __( 'File trusted in its current content.', 'manpreetdev-web-logs' );
				break;
			case 'untrust':
				$res = MDWL_Threats::untrust( $int( 'trusted' ) );
				$msg = __( 'Trust removed. The next scan checks this file again.', 'manpreetdev-web-logs' );
				break;
			case 'exclude':
				$r   = $result ? MDWL_Threats::result( $result ) : null;
				$res = MDWL_Threats::exclude( $r ? $r->file_path : $text( 'pattern' ), $r ? 'path' : sanitize_key( wp_unslash( $_POST['pattern_type'] ?? 'path' ) ), $text( 'reason' ), $result );
				$msg = __( 'Exclusion saved.', 'manpreetdev-web-logs' );
				break;
			case 'unexclude':
				$res = MDWL_Threats::unexclude( $int( 'exclusion' ) );
				$msg = __( 'Exclusion removed. The next scan includes it again.', 'manpreetdev-web-logs' );
				break;
			case 'quarantine':
				$res = MDWL_Threats::quarantine( $result );
				$msg = __( 'File moved to quarantine. It can be restored from this page.', 'manpreetdev-web-logs' );
				break;
			case 'delete':
				$res = MDWL_Threats::delete( $result );
				$msg = __( 'File deleted.', 'manpreetdev-web-logs' );
				break;
			case 'restore':
				$res = MDWL_Threats::restore( $int( 'action_id' ) );
				$msg = __( 'File restored from quarantine. The next scan checks it again.', 'manpreetdev-web-logs' );
				break;
			case 'restore_official':
				$res = MDWL_Threats::restore_official( $result );
				$msg = __( 'The official copy was restored; the previous file is in quarantine.', 'manpreetdev-web-logs' );
				break;
			case 'download':
				$res = MDWL_Threats::download( $result, $int( 'action_id' ) ); // Exits on success.
				$msg = '';
				break;
			default:
				$res = new WP_Error( 'mdwl_action', __( 'Unknown action.', 'manpreetdev-web-logs' ) );
				$msg = '';
		}
		// phpcs:enable
		self::finish( $back, is_wp_error( $res ) ? $res : $msg );
	}

	/** Keep the message for the next screen (this user only), then redirect. */
	private static function finish( $back, $message ) {
		set_transient( 'mdwl_scanner_notice_' . get_current_user_id(), is_wp_error( $message ) ? array( 'error', $message->get_error_message() ) : array( 'success', $message ), 60 );
		wp_safe_redirect( $back ? $back : admin_url( 'admin.php?page=mdwl-scanner' ) );
		exit;
	}

	private static function notice() {
		$key = 'mdwl_scanner_notice_' . get_current_user_id();
		$n   = get_transient( $key );
		if ( is_array( $n ) && '' !== $n[1] ) {
			delete_transient( $key );
			printf( '<div class="notice notice-%1$s is-dismissible"><p>%2$s</p></div>', esc_attr( $n[0] ), esc_html( $n[1] ) );
		}
	}

	/** Progress for the Start New Scan screen. Also runs the next batch when none is running. */
	public static function ajax_status() {
		check_ajax_referer( self::AJAX );
		if ( ! self::allowed( MDWL_Permissions::RUN_SCANS ) ) {
			wp_send_json_error( null, 403 );
		}
		$job = MDWL_Scanner::active_job();
		if ( $job && '' === $job->claimed_by && ( ! $job->heartbeat_at || strtotime( $job->heartbeat_at . ' UTC' ) < time() - 5 ) ) {
			MDWL_Scanner::run_batch( (int) $job->id ); // Claims the job atomically: never runs beside a cron batch.
		}
		$id  = isset( $_GET['job'] ) ? absint( $_GET['job'] ) : ( $job ? (int) $job->id : 0 );
		$job = MDWL_Scanner::job( $id );
		if ( ! $job ) {
			wp_send_json_error( null, 404 );
		}
		$p = self::progress( $job );
		wp_send_json_success(
			array(
				'status'         => $job->status,
				'done'           => ! in_array( $job->status, MDWL_Scanner::ACTIVE, true ),
				'phase'          => $p['phase'],
				'files_scanned'  => number_format_i18n( $job->files_scanned ),
				'files_analyzed' => number_format_i18n( $job->files_analyzed ),
				'detections'     => number_format_i18n( $job->detections ),
				'batches'        => number_format_i18n( $job->batches ),
			)
		);
	}

	/* ================================================================ Helpers. */

	/** @return array phase: a readable description of where a scan is. */
	public static function progress( $job ) {
		$state = json_decode( (string) $job->state, true );
		if ( 'queued' === $job->status ) {
			return array( 'phase' => __( 'Waiting for the first batch to start…', 'manpreetdev-web-logs' ) );
		}
		if ( ! is_array( $state ) || ! MDWL_File_Walker::done( $state ) ) {
			return array( 'phase' => __( 'Scanning files…', 'manpreetdev-web-logs' ) );
		}
		$left = isset( $state['checks']['queue'] ) ? count( $state['checks']['queue'] ) : 0;
		/* translators: %d: checks left */
		return array( 'phase' => $left ? sprintf( _n( 'Checking file integrity: %d check left…', 'Checking file integrity: %d checks left…', $left, 'manpreetdev-web-logs' ), $left ) : __( 'Finishing…', 'manpreetdev-web-logs' ) );
	}

	private static function poll_script( $job_id ) {
		$cfg = array(
			'url'   => admin_url( 'admin-ajax.php' ),
			'query' => array( 'action' => self::AJAX, '_ajax_nonce' => wp_create_nonce( self::AJAX ), 'job' => $job_id ),
		);
		$js  = '(function(c){var box=document.getElementById("mdwl-scan-progress");function tick(){fetch(c.url+"?"+new URLSearchParams(c.query),{credentials:"same-origin"}).then(function(r){return r.json();}).then(function(r){if(!r||!r.success){return setTimeout(tick,10000);}var d=r.data;box.querySelectorAll("[data-mdwl]").forEach(function(el){var k=el.getAttribute("data-mdwl");if(k in d){el.textContent=d[k];}});if(d.done){location.reload();}else{setTimeout(tick,3000);}}).catch(function(){setTimeout(tick,10000);});}setTimeout(tick,2000);})(' . wp_json_encode( $cfg ) . ');';
		wp_print_inline_script_tag( $js );
	}

	private static function integrity_box( $job, $detailed = false ) {
		echo '<div class="mdwl-box"><h2>' . esc_html__( 'Integrity verification', 'manpreetdev-web-logs' ) . '</h2>';
		if ( ! $job ) {
			echo '<p>' . esc_html__( 'No Full, Quick, Deep, Core or Plugins scan has completed yet.', 'manpreetdev-web-logs' ) . '</p></div>';
			return;
		}
		$state = json_decode( (string) $job->state, true );
		$sum   = isset( $state['checks']['summary'] ) ? $state['checks']['summary'] : array();
		$label = array( 'verified' => __( 'Verified against official checksums', 'manpreetdev-web-logs' ), 'unverified' => __( 'Could not be verified', 'manpreetdev-web-logs' ), 'disabled' => __( 'Not verified: official checksums are turned off', 'manpreetdev-web-logs' ) );
		echo '<ul>';
		if ( isset( $sum['core'] ) ) {
			printf( '<li><strong>%1$s:</strong> %2$s</li>', esc_html__( 'WordPress core', 'manpreetdev-web-logs' ), esc_html( $label[ $sum['core'] ] ?? $sum['core'] ) );
		}
		if ( ! empty( $sum['plugins'] ) ) {
			$c = array_count_values( $sum['plugins'] );
			/* translators: 1: verified plugins, 2: plugins not verified */
			printf( '<li><strong>%1$s:</strong> %2$s</li>', esc_html__( 'Plugins', 'manpreetdev-web-logs' ), esc_html( sprintf( __( '%1$d verified, %2$d could not be verified (not on WordPress.org, premium, or checksums unavailable)', 'manpreetdev-web-logs' ), $c['verified'] ?? 0, ( $c['unverified'] ?? 0 ) + ( $c['disabled'] ?? 0 ) ) ) );
		}
		if ( isset( $sum['themes'] ) ) {
			printf( '<li><strong>%1$s:</strong> %2$s</li>', esc_html__( 'Themes', 'manpreetdev-web-logs' ), esc_html__( 'Could not be verified: WordPress.org publishes no theme checksums. Changes are tracked against your own baseline.', 'manpreetdev-web-logs' ) );
		}
		echo '</ul>';
		printf( '<p class="mdwl-muted">%s</p>', esc_html( sprintf( /* translators: 1: scan ID, 2: date */ __( 'From scan #%1$d, %2$s. "Could not be verified" is not a clean result.', 'manpreetdev-web-logs' ), $job->id, get_date_from_gmt( $job->finished_at, get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) ) ) ) );
		if ( $detailed && ! empty( $sum['plugins'] ) ) {
			echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Plugin folder', 'manpreetdev-web-logs' ) . '</th><th>' . esc_html__( 'Result', 'manpreetdev-web-logs' ) . '</th></tr></thead><tbody>';
			foreach ( $sum['plugins'] as $slug => $st ) {
				printf( '<tr><td>%1$s</td><td>%2$s</td></tr>', esc_html( $slug ), esc_html( $label[ $st ] ?? $st ) );
			}
			echo '</tbody></table>';
		}
		echo '</div>';
	}

	private static function last_checked_job() {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		return $wpdb->get_row( 'SELECT * FROM ' . MDWL_Database::table( 'scan_jobs' ) . " WHERE status = 'completed' AND scan_type IN ('full','quick','deep','core','plugins') ORDER BY id DESC LIMIT 1" );
	}

	private static function jobs( $limit, $offset = 0 ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		return $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . MDWL_Database::table( 'scan_jobs' ) . ' ORDER BY id DESC LIMIT %d OFFSET %d', $limit, $offset ) );
	}

	private static function count( $table, $where, $args ) {
		global $wpdb;
		$sql = 'SELECT COUNT(*) FROM ' . MDWL_Database::table( $table ) . " WHERE $where";
		return (int) $wpdb->get_var( $args ? $wpdb->prepare( $sql, $args ) : $sql ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared
	}

	private static function page_num() {
		return max( 1, isset( $_GET['paged'] ) ? absint( $_GET['paged'] ) : 1 ); // phpcs:ignore WordPress.Security.NonceVerification
	}

	private static function pager( $total, $per ) {
		$links = paginate_links( array( 'base' => add_query_arg( 'paged', '%#%' ), 'format' => '', 'current' => self::page_num(), 'total' => (int) ceil( $total / $per ) ) );
		if ( $links ) {
			echo '<div class="tablenav bottom"><div class="tablenav-pages">' . wp_kses_post( $links ) . '</div></div>';
		}
	}

	/** Open quarantine action for this detection's file, if any. */
	private static function open_quarantine( $r ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		foreach ( $wpdb->get_results( $wpdb->prepare( 'SELECT id, details FROM ' . MDWL_Database::table( 'scan_actions' ) . " WHERE action = 'quarantine' AND file_path = %s ORDER BY id DESC LIMIT 5", $r->file_path ) ) as $a ) {
			$d = json_decode( (string) $a->details, true );
			if ( is_array( $d ) && empty( $d['restored_at'] ) ) {
				return (int) $a->id;
			}
		}
		return 0;
	}

	private static function hidden( $do, $fields = array() ) {
		printf( '<input type="hidden" name="action" value="%1$s"><input type="hidden" name="do" value="%2$s">', esc_attr( self::ACTION ), esc_attr( $do ) );
		wp_nonce_field( self::ACTION . '_' . $do );
		foreach ( $fields as $k => $v ) {
			printf( '<input type="hidden" name="%1$s" value="%2$s">', esc_attr( $k ), esc_attr( $v ) );
		}
	}

	private static function button( $do, $fields, $label, $class = 'button' ) {
		printf( '<form method="post" action="%s" class="mdwl-inline-form">', esc_url( admin_url( 'admin-post.php' ) ) );
		self::hidden( $do, $fields );
		printf( '<button type="submit" class="%1$s">%2$s</button></form> ', esc_attr( $class ), esc_html( $label ) );
	}

	private static function reason_form( $do, $fields, $label, $help ) {
		printf( '<form method="post" action="%s"><p>', esc_url( admin_url( 'admin-post.php' ) ) );
		self::hidden( $do, $fields );
		printf( '<label>%1$s <input type="text" name="reason" class="regular-text" placeholder="%2$s"></label> <button type="submit" class="button">%3$s</button><br><span class="description">%4$s</span></p></form>', esc_html__( 'Reason', 'manpreetdev-web-logs' ), esc_attr__( 'optional', 'manpreetdev-web-logs' ), esc_html( $label ), esc_html( $help ) );
	}

	private static function confirm_form( $do, $fields, $label, $help, $class = 'button' ) {
		printf( '<form method="post" action="%s"><p>', esc_url( admin_url( 'admin-post.php' ) ) );
		self::hidden( $do, $fields );
		printf( '<label><input type="checkbox" name="confirm" value="1" required> %1$s</label> <button type="submit" class="%2$s">%3$s</button></p></form>', esc_html( $help ), esc_attr( $class ), esc_html( $label ) );
	}

	private static function rel( $path ) {
		$abs = trailingslashit( MDWL_Scan_Paths::norm( ABSPATH ) );
		return 0 === strpos( $path, $abs ) ? substr( $path, strlen( $abs ) ) : $path;
	}

	private static function badge( $text, $kind ) {
		return '<span class="mdwl-badge mdwl-badge-' . esc_attr( $kind ) . '">' . esc_html( $text ) . '</span>';
	}

	private static function severity( $s ) {
		$labels = array( 'critical' => __( 'Critical', 'manpreetdev-web-logs' ), 'high' => __( 'High', 'manpreetdev-web-logs' ), 'medium' => __( 'Medium', 'manpreetdev-web-logs' ), 'low' => __( 'Low', 'manpreetdev-web-logs' ), 'info' => __( 'Informational', 'manpreetdev-web-logs' ) );
		return self::badge( $labels[ $s ] ?? $s, in_array( $s, array( 'critical', 'high' ), true ) ? 'failure' : ( 'medium' === $s ? 'warning' : 'info' ) );
	}

	private static function threat( $r ) {
		return $r->threat_name ? $r->threat_name : ucfirst( str_replace( '_', ' ', $r->category ) );
	}

	private static function match_label( $m ) {
		$l = array( 'signature' => __( 'Signature match (known malware)', 'manpreetdev-web-logs' ), 'heuristic' => __( 'Heuristic (suspicious pattern)', 'manpreetdev-web-logs' ), 'integrity' => __( 'Integrity check', 'manpreetdev-web-logs' ), 'scanner' => __( 'Scanner notice', 'manpreetdev-web-logs' ) );
		return $l[ $m ] ?? $m;
	}

	private static function status_label( $s ) {
		$l = array( 'open' => __( 'Open', 'manpreetdev-web-logs' ), 'reviewed' => __( 'Reviewed', 'manpreetdev-web-logs' ), 'false_positive' => __( 'False positive', 'manpreetdev-web-logs' ), 'resolved' => __( 'Resolved', 'manpreetdev-web-logs' ), 'excluded' => __( 'Excluded', 'manpreetdev-web-logs' ), 'quarantined' => __( 'Quarantined', 'manpreetdev-web-logs' ), 'deleted' => __( 'Deleted', 'manpreetdev-web-logs' ), 'all' => __( 'All', 'manpreetdev-web-logs' ), 'completed' => __( 'completed', 'manpreetdev-web-logs' ), 'failed' => __( 'failed', 'manpreetdev-web-logs' ), 'cancelled' => __( 'cancelled', 'manpreetdev-web-logs' ), 'running' => __( 'running', 'manpreetdev-web-logs' ), 'queued' => __( 'queued', 'manpreetdev-web-logs' ) );
		return $l[ $s ] ?? $s;
	}

	private static function action_label( $a ) {
		$l = array( 'reviewed' => __( 'Marked as reviewed', 'manpreetdev-web-logs' ), 'false_positive' => __( 'Marked as false positive', 'manpreetdev-web-logs' ), 'open' => __( 'Reopened', 'manpreetdev-web-logs' ), 'trust' => __( 'Trusted', 'manpreetdev-web-logs' ), 'untrust' => __( 'Trust removed', 'manpreetdev-web-logs' ), 'exclude' => __( 'Excluded', 'manpreetdev-web-logs' ), 'unexclude' => __( 'Exclusion removed', 'manpreetdev-web-logs' ), 'quarantine' => __( 'Quarantined', 'manpreetdev-web-logs' ), 'restore' => __( 'Restored from quarantine', 'manpreetdev-web-logs' ), 'delete' => __( 'Deleted', 'manpreetdev-web-logs' ), 'restore_official' => __( 'Official copy restored', 'manpreetdev-web-logs' ) );
		return $l[ $a ] ?? $a;
	}

	/** @return string What an administrator should do about a detection. */
	public static function recommendation( $r ) {
		$by_cat = array(
			'core_modified'     => __( 'Compare it with the official copy. If you did not make the change, restore the official copy (or reinstall WordPress from Dashboard → Updates).', 'manpreetdev-web-logs' ),
			'core_missing'      => __( 'Restore the official copy, or reinstall WordPress from Dashboard → Updates.', 'manpreetdev-web-logs' ),
			'core_unexpected'   => __( 'WordPress does not ship this file. Find out what created it; if nothing you use did, quarantine it.', 'manpreetdev-web-logs' ),
			'plugin_modified'   => __( 'Compare it with the official copy. If you did not change the plugin, restore the official copy or reinstall the plugin.', 'manpreetdev-web-logs' ),
			'plugin_missing'    => __( 'Restore the official copy or reinstall the plugin.', 'manpreetdev-web-logs' ),
			'plugin_unexpected' => __( 'The official plugin does not contain this file. If you did not add it, quarantine it and reinstall the plugin.', 'manpreetdev-web-logs' ),
			'sensitive_changed' => __( 'Check that you or your host made this change. Unexpected changes to configuration files are a common sign of a break-in.', 'manpreetdev-web-logs' ),
			'unverified'        => __( 'Nothing to do now: verification is tried again on the next scan.', 'manpreetdev-web-logs' ),
			'too_large'         => __( 'Check the file manually if you do not expect a file this large here, or raise the size limit in Scanner Settings.', 'manpreetdev-web-logs' ),
			'scan_error'        => __( 'Check the folder permissions so the scanner can read it.', 'manpreetdev-web-logs' ),
			'symlink'           => __( 'Links are not followed. Make sure you know where it points.', 'manpreetdev-web-logs' ),
			'uploads'           => __( 'The uploads folder should only hold media. If no plugin you use needs this file, quarantine it.', 'manpreetdev-web-logs' ),
			'permissions'       => __( 'Set the file permissions to 0644 or stricter.', 'manpreetdev-web-logs' ),
		);
		if ( isset( $by_cat[ $r->category ] ) ) {
			return $by_cat[ $r->category ];
		}
		if ( 'signature' === $r->match_type ) {
			return __( 'This matches known malware. Quarantine the file, then update everything, change all passwords and look for how it got in (an outdated plugin or a stolen password).', 'manpreetdev-web-logs' );
		}
		return __( 'Review the code. If you do not recognise it, quarantine the file. If it belongs to software you trust, mark it as a false positive or trust the file.', 'manpreetdev-web-logs' );
	}
}
