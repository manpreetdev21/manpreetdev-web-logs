<?php
/**
 * Malware scanner: settings, scan jobs and the background batch runner (Section 23).
 *
 * A scan is a row in mdwl_scan_jobs. It runs in background batches (Action
 * Scheduler when available, otherwise WP-Cron). Each batch claims the job,
 * walks files until its time, memory or file budget runs out, saves its
 * position and schedules the next batch. A watchdog event resumes a scan whose
 * batch chain broke (PHP timeout, crash). Nothing runs on front-end page views,
 * and scanned files are only ever read, never executed or included.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Scanner {

	/** Engine version stored with every job and detection. */
	const VERSION = '1.0.0';

	const SETTINGS      = 'mdwl_scanner_settings';
	const BATCH_HOOK    = 'mdwl_scan_batch';
	const WATCHDOG_HOOK = 'mdwl_scan_watchdog';
	const SCHEDULE_STATE = 'mdwl_scanner_schedule_state';
	const CLEANUP_STATE  = 'mdwl_scanner_last_cleanup';
	const FREQUENCIES    = array( 'off', 'daily', 'weekly', 'monthly', 'custom' );
	const WATCHDOG_WAIT = 600;
	const CHUNK         = 50;

	const TYPES = array( 'full', 'core', 'plugins', 'themes', 'uploads', 'custom', 'quick', 'deep' );

	/** Code and configuration files: always hashed and (from 23.2) analyzed. */
	const QUICK_EXTENSIONS = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar', 'inc', 'js', 'htaccess', 'ini', 'suspected' );

	const DEFAULT_EXTENSIONS = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar', 'inc', 'js', 'mjs', 'html', 'htm', 'shtml', 'svg', 'css', 'htaccess', 'ini', 'pl', 'py', 'cgi', 'sh', 'asp', 'aspx', 'jsp', 'suspected', 'ico' );

	const ACTIVE = array( 'queued', 'running' );

	public static function init() {
		MDWL_Logger::register_events( array( __CLASS__, 'register_events' ) );
		add_action( self::BATCH_HOOK, array( __CLASS__, 'run_batch' ) );
		add_action( self::WATCHDOG_HOOK, array( __CLASS__, 'watchdog' ) );
		add_action( MDWL_Plugin::HOURLY_HOOK, array( __CLASS__, 'hourly' ) );
	}

	public static function register_events() {
		$events = array(
			'scanner.scan_started'     => __( 'Malware scan started', 'manpreetdev-web-logs' ),
			'scanner.scan_completed'   => __( 'Malware scan completed', 'manpreetdev-web-logs' ),
			'scanner.scan_failed'      => __( 'Malware scan failed', 'manpreetdev-web-logs' ),
			'scanner.scan_cancelled'   => __( 'Malware scan cancelled', 'manpreetdev-web-logs' ),
			'scanner.settings_changed' => __( 'Scanner settings changed', 'manpreetdev-web-logs' ),
			'scanner.threat_detected'  => __( 'High-risk threat detected', 'manpreetdev-web-logs' ),
			'scanner.suspicious_file'  => __( 'Suspicious file detected', 'manpreetdev-web-logs' ),
		);
		foreach ( $events as $key => $label ) {
			MDWL_Logger::register_event( $key, array( 'event_category' => 'scanner', 'label' => $label ) );
		}
	}

	/**
	 * Whether the current user may use the scanner. Files are shared by every site
	 * of a network, so on Multisite only super administrators may scan, and only
	 * from the main site (whose tables hold the scan data).
	 *
	 * @param string $cap MDWL_Permissions::RUN_SCANS or MANAGE_THREATS.
	 */
	public static function can( $cap = MDWL_Permissions::RUN_SCANS ) {
		return current_user_can( $cap ) && ( ! is_multisite() || ( is_super_admin() && is_main_site() ) );
	}

	// ------------------------------------------------------------------ Settings.

	/** @return array Scanner settings merged over defaults. */
	public static function settings() {
		$defaults = array(
			'batch_size'         => 200,
			'time_limit'         => 20,
			'max_file_mb'        => 5,
			'extensions'         => self::DEFAULT_EXTENSIONS,
			'custom_dirs'        => array(),
			'official_checksums' => 1,
			'schedule_full'      => 'off',
			'schedule_integrity' => 'off',
			'schedule_days'      => 3,
			'keep_days'          => 180,
		);
		$saved = get_option( self::SETTINGS, array() );
		return array_merge( $defaults, is_array( $saved ) ? $saved : array() );
	}

	/**
	 * Validate and save settings, and record the change.
	 *
	 * @param array $input Raw input.
	 * @return array Saved settings.
	 */
	public static function save_settings( $input ) {
		$old = self::settings();
		$in  = is_array( $input ) ? $input : array();
		$num = function ( $key, $min, $max ) use ( $in, $old ) {
			return isset( $in[ $key ] ) && is_numeric( $in[ $key ] ) ? max( $min, min( $max, (int) $in[ $key ] ) ) : $old[ $key ];
		};
		$ext  = isset( $in['extensions'] ) ? ( is_array( $in['extensions'] ) ? $in['extensions'] : preg_split( '/[\s,]+/', (string) $in['extensions'] ) ) : $old['extensions'];
		$ext  = array_values( array_unique( array_filter( array_map( 'sanitize_key', array_map( 'strval', $ext ) ) ) ) );
		$dirs = isset( $in['custom_dirs'] ) ? ( is_array( $in['custom_dirs'] ) ? $in['custom_dirs'] : preg_split( '/[\r\n]+/', (string) $in['custom_dirs'] ) ) : $old['custom_dirs'];
		$dirs = array_values( array_unique( array_filter( array_map( array( 'MDWL_Scan_Paths', 'validate_dir' ), array_map( 'strval', $dirs ) ) ) ) );
		$new  = array(
			'batch_size'         => $num( 'batch_size', 20, 2000 ),
			'time_limit'         => $num( 'time_limit', 5, 60 ),
			'max_file_mb'        => $num( 'max_file_mb', 1, 50 ),
			'extensions'         => $ext ? $ext : self::DEFAULT_EXTENSIONS,
			'custom_dirs'        => $dirs,
			'official_checksums' => empty( $in['official_checksums'] ) ? 0 : 1,
			'schedule_full'      => isset( $in['schedule_full'] ) && in_array( $in['schedule_full'], self::FREQUENCIES, true ) ? $in['schedule_full'] : $old['schedule_full'],
			'schedule_integrity' => isset( $in['schedule_integrity'] ) && in_array( $in['schedule_integrity'], self::FREQUENCIES, true ) ? $in['schedule_integrity'] : $old['schedule_integrity'],
			'schedule_days'      => $num( 'schedule_days', 1, 90 ),
			'keep_days'          => $num( 'keep_days', 7, 3650 ),
		);
		update_option( self::SETTINGS, $new, false );
		$changed = array();
		foreach ( $new as $k => $v ) {
			if ( $v != $old[ $k ] ) { // phpcs:ignore Universal.Operators.StrictComparisons -- loose on purpose: "20" and 20 are the same setting.
				$changed[] = $k;
			}
		}
		if ( $changed ) {
			MDWL_Logger::log(
				array(
					'event_key'   => 'scanner.settings_changed',
					'object_type' => 'settings',
					'object_id'   => 'scanner',
					'description' => __( 'Scanner settings changed', 'manpreetdev-web-logs' ),
					'old_values'  => array_intersect_key( $old, array_flip( $changed ) ),
					'new_values'  => array_intersect_key( $new, array_flip( $changed ) ),
				)
			);
		}
		return $new;
	}

	// ------------------------------------------------------------------ Schedules and retention.

	/**
	 * Hourly: start a due scheduled scan, and once a day remove old scan history.
	 * The full scan and the integrity check (a Quick scan: stored hashes plus
	 * official checksums) have separate schedules; a due full scan also counts as
	 * the integrity check. Runs on the main site only.
	 */
	public static function hourly() {
		if ( ( is_multisite() && ! is_main_site() ) || ! MDWL_Database::ready() ) {
			return;
		}
		$s    = self::settings();
		$last = get_option( self::SCHEDULE_STATE, array() );
		$last = is_array( $last ) ? $last : array();
		$now  = time();
		$due  = function ( $kind ) use ( $s, $last, $now ) {
			$freq = $s[ 'schedule_' . $kind ];
			$days = array( 'daily' => 1, 'weekly' => 7, 'monthly' => 30, 'custom' => (int) $s['schedule_days'] );
			// Half an hour of slack, so an hourly check never slips a whole day.
			return isset( $days[ $freq ] ) && $now - ( isset( $last[ $kind ] ) ? (int) $last[ $kind ] : 0 ) >= $days[ $freq ] * DAY_IN_SECONDS - 30 * MINUTE_IN_SECONDS;
		};
		foreach ( array( 'full' => 'full', 'integrity' => 'quick' ) as $kind => $type ) {
			if ( $due( $kind ) && ! self::active_job() && ! is_wp_error( self::start( $type, 'scheduled' ) ) ) {
				$last[ $kind ] = $now;
				if ( 'full' === $kind ) {
					$last['integrity'] = $now;
				}
				update_option( self::SCHEDULE_STATE, $last, false );
				break; // One scan at a time; the other waits for the next hour.
			}
		}
		if ( (int) get_option( self::CLEANUP_STATE, 0 ) < $now - DAY_IN_SECONDS ) {
			update_option( self::CLEANUP_STATE, $now, false );
			self::cleanup( (int) $s['keep_days'] );
		}
	}

	/**
	 * Remove scan history older than $days: resolved and deleted findings, scans no
	 * finding refers to (never the latest completed one) and baseline rows of deleted
	 * files. Open findings, administrator decisions, trusted files, exclusions,
	 * quarantined files and the action history are kept.
	 *
	 * @return int Rows removed.
	 */
	public static function cleanup( $days ) {
		global $wpdb;
		$cut  = gmdate( 'Y-m-d H:i:s', time() - max( 7, (int) $days ) * DAY_IN_SECONDS );
		$res  = MDWL_Database::table( 'scan_results' );
		$jobs = MDWL_Database::table( 'scan_jobs' );
		$keep = (int) $wpdb->get_var( "SELECT MAX(id) FROM $jobs WHERE status = 'completed'" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		// ponytail: capped per day; a backlog larger than this shrinks over the following days.
		// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$n  = (int) $wpdb->query( $wpdb->prepare( "DELETE FROM $res WHERE status IN ('resolved','deleted') AND updated_at < %s LIMIT 20000", $cut ) );
		$n += (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM ' . MDWL_Database::table( 'file_integrity' ) . " WHERE status = 'deleted' AND changed_at < %s LIMIT 20000", $cut ) );
		$n += (int) $wpdb->query( $wpdb->prepare( "DELETE j FROM $jobs j LEFT JOIN $res r ON r.job_id = j.id WHERE r.id IS NULL AND j.id <> %d AND j.status IN ('completed','failed','cancelled') AND j.created_at < %s", $keep, $cut ) );
		// phpcs:enable
		return $n;
	}

	// ------------------------------------------------------------------ Jobs.

	/** @return object|null Job row. */
	public static function job( $id ) {
		global $wpdb;
		$t = MDWL_Database::table( 'scan_jobs' );
		return $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $t WHERE id = %d", $id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}

	/** @return object|null The queued or running job, if any. */
	public static function active_job() {
		global $wpdb;
		$t = MDWL_Database::table( 'scan_jobs' );
		return $wpdb->get_row( "SELECT * FROM $t WHERE status IN ('queued','running') ORDER BY id LIMIT 1" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}

	/**
	 * Queue a scan. Only one scan runs at a time.
	 *
	 * @param string $type    One of self::TYPES.
	 * @param string $trigger manual or scheduled.
	 * @return int|WP_Error Job ID.
	 */
	public static function start( $type, $trigger = 'manual' ) {
		global $wpdb;
		if ( ! in_array( $type, self::TYPES, true ) ) {
			return new WP_Error( 'mdwl_scan_type', __( 'Unknown scan type.', 'manpreetdev-web-logs' ) );
		}
		if ( is_multisite() && ! is_main_site() ) {
			return new WP_Error( 'mdwl_scan_site', __( 'On a network, scans run from the main site only.', 'manpreetdev-web-logs' ) );
		}
		$s     = self::settings();
		$roots = MDWL_Scan_Paths::roots( $type, $s['custom_dirs'] );
		if ( ! $roots ) {
			return new WP_Error( 'mdwl_scan_roots', 'custom' === $type ? __( 'No valid custom directory is configured.', 'manpreetdev-web-logs' ) : __( 'Nothing to scan: the directories do not exist.', 'manpreetdev-web-logs' ) );
		}
		MDWL_Signatures::sync();
		$t        = MDWL_Database::table( 'scan_jobs' );
		$deep     = 'deep' === $type;
		$baseline = ! $wpdb->get_var( 'SELECT 1 FROM ' . MDWL_Database::table( 'file_integrity' ) . ' LIMIT 1' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared
		$options  = array(
			'all_files'  => $deep,
			'rehash'     => $deep,
			'extensions' => 'quick' === $type ? self::QUICK_EXTENSIONS : $s['extensions'],
			'max_bytes'  => $s['max_file_mb'] * MB_IN_BYTES * ( $deep ? 4 : 1 ),
			'baseline'   => $baseline,
			// Uploads and deep scans also read media files, to find PHP hidden in images.
			'inspect_media' => $deep || 'uploads' === $type,
			// Integrity checks after the walk: official checksums where the scan covers core or plugins.
			'checks'        => in_array( $type, array( 'full', 'quick', 'deep' ), true ) ? array( 'core', 'plugins', 'themes' ) : array_intersect( array( $type ), array( 'core', 'plugins', 'themes' ) ),
		);
		$now = current_time( 'mysql', true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->insert(
			$t,
			array(
				'scan_type'       => $type,
				'status'          => 'queued',
				'trigger_type'    => 'scheduled' === $trigger ? 'scheduled' : 'manual',
				'user_id'         => get_current_user_id(),
				'roots'           => wp_json_encode( $roots ),
				'options'         => wp_json_encode( $options ),
				'state'           => wp_json_encode( MDWL_File_Walker::start( $roots ) ),
				'scanner_version' => self::VERSION,
				'created_at'      => $now,
			)
		);
		$id = (int) $wpdb->insert_id;
		if ( ! $id ) {
			return new WP_Error( 'mdwl_scan_db', __( 'The scan could not be saved.', 'manpreetdev-web-logs' ) );
		}
		// Two requests starting at once both insert; the later one backs off.
		$first = (int) $wpdb->get_var( "SELECT MIN(id) FROM $t WHERE status IN ('queued','running')" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		if ( $first !== $id ) {
			$wpdb->delete( $t, array( 'id' => $id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			return new WP_Error( 'mdwl_scan_running', __( 'A scan is already running.', 'manpreetdev-web-logs' ), array( 'job_id' => $first ) );
		}
		self::log( 'scanner.scan_started', $id, sprintf( /* translators: %s: scan type */ __( 'Malware scan started (%s)', 'manpreetdev-web-logs' ), $type ), array( 'scan_type' => $type, 'trigger' => $trigger, 'directories' => count( $roots ) ) );
		self::schedule( $id );
		return $id;
	}

	/** Queue the next batch, and (re)arm the watchdog that resumes a broken chain. */
	public static function schedule( $id ) {
		$args = array( (int) $id );
		if ( function_exists( 'as_enqueue_async_action' ) && did_action( 'action_scheduler_init' ) ) {
			as_enqueue_async_action( self::BATCH_HOOK, $args, 'mdwl' );
		} elseif ( ! wp_next_scheduled( self::BATCH_HOOK, $args ) ) {
			wp_schedule_single_event( time(), self::BATCH_HOOK, $args );
		}
		wp_clear_scheduled_hook( self::WATCHDOG_HOOK, $args );
		wp_schedule_single_event( time() + self::WATCHDOG_WAIT, self::WATCHDOG_HOOK, $args );
	}

	/** Remove every pending batch and watchdog event of a job. */
	private static function unschedule( $id ) {
		$args = array( (int) $id );
		if ( function_exists( 'as_unschedule_all_actions' ) && did_action( 'action_scheduler_init' ) ) {
			as_unschedule_all_actions( self::BATCH_HOOK, $args, 'mdwl' );
		}
		wp_clear_scheduled_hook( self::BATCH_HOOK, $args );
		wp_clear_scheduled_hook( self::WATCHDOG_HOOK, $args );
	}

	/** Resume a scan whose last batch has not reported for a while. */
	public static function watchdog( $id ) {
		$job = self::job( $id );
		if ( $job && in_array( $job->status, self::ACTIVE, true ) ) {
			self::schedule( $id );
		}
	}

	/**
	 * Resume an interrupted scan now (administrator action).
	 *
	 * @return bool False when the job is not active.
	 */
	public static function resume( $id ) {
		$job = self::job( $id );
		if ( ! $job || ! in_array( $job->status, self::ACTIVE, true ) ) {
			return false;
		}
		self::schedule( $id );
		return true;
	}

	/** @return bool True when the job was active and is now cancelled. */
	public static function cancel( $id ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$done = $wpdb->query( $wpdb->prepare( 'UPDATE ' . MDWL_Database::table( 'scan_jobs' ) . " SET status = 'cancelled', finished_at = %s WHERE id = %d AND status IN ('queued','running')", current_time( 'mysql', true ), $id ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
		if ( ! $done ) {
			return false;
		}
		self::unschedule( $id );
		self::log( 'scanner.scan_cancelled', $id, __( 'Malware scan cancelled', 'manpreetdev-web-logs' ), array(), 'warning' );
		return true;
	}

	/**
	 * Claim a job for this request, so two workers never walk it at once. A claim
	 * older than three time limits belongs to a request that died and is taken over.
	 *
	 * @return string|false Claim token.
	 */
	private static function claim( $id, $time_limit ) {
		global $wpdb;
		$token = wp_generate_password( 32, false );
		$now   = current_time( 'mysql', true );
		$stale = gmdate( 'Y-m-d H:i:s', time() - max( 90, 3 * $time_limit ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$ok = $wpdb->query(
			$wpdb->prepare(
				'UPDATE ' . MDWL_Database::table( 'scan_jobs' ) . " SET claimed_by = %s, heartbeat_at = %s, status = 'running', started_at = COALESCE(started_at, %s)
				WHERE id = %d AND status IN ('queued','running') AND ( claimed_by = '' OR heartbeat_at IS NULL OR heartbeat_at < %s )", // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
				$token,
				$now,
				$now,
				$id,
				$stale
			)
		);
		return 1 === $ok ? $token : false;
	}

	/**
	 * Run one batch of a job: the background hook, also callable directly.
	 *
	 * @param int $id Job ID.
	 */
	public static function run_batch( $id ) {
		global $wpdb;
		$s     = self::settings();
		$token = self::claim( (int) $id, $s['time_limit'] );
		if ( ! $token ) {
			return; // Not active, or another request is working on it.
		}
		$job     = self::job( $id );
		$table   = MDWL_Database::table( 'scan_jobs' );
		$state   = json_decode( (string) $job->state, true );
		$options = json_decode( (string) $job->options, true );
		if ( ! is_array( $state ) || ! isset( $state['dirs'] ) || ! is_array( $options ) ) {
			self::fail( $id, __( 'The saved scan position is damaged.', 'manpreetdev-web-logs' ) );
			return;
		}
		$count = array( 'files_scanned' => 0, 'files_analyzed' => 0, 'files_skipped' => 0, 'files_new' => 0, 'files_modified' => 0, 'files_deleted' => 0, 'detections' => 0, 'errors' => 0, 'bytes_scanned' => 0 );
		foreach ( $count as $k => $v ) {
			$count[ $k ] = (int) $job->$k;
		}
		$deadline = microtime( true ) + $s['time_limit'];
		$memory   = wp_convert_hr_to_bytes( ini_get( 'memory_limit' ) );
		$memory   = $memory > 0 ? 0.75 * $memory : PHP_INT_MAX;
		$budget   = $s['batch_size'];
		$excluded = self::excluder();
		try {
			$roots = json_decode( (string) $job->roots, true );
			do { // At least one unit per batch, so a scan always moves forward.
				if ( ! MDWL_File_Walker::done( $state ) ) {
					$entries = MDWL_File_Walker::next( $state, min( self::CHUNK, $budget ), $excluded );
					self::process( (int) $id, $entries, $options, $count );
					$budget -= max( 1, count( $entries ) );
				} else {
					MDWL_Integrity::step( (int) $id, $state, $options, $roots, $count );
					$budget -= self::CHUNK;
				}
				// Save the position after every chunk: a crash repeats at most one chunk.
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery
				$wpdb->update( $table, array_merge( $count, array( 'state' => wp_json_encode( $state ), 'heartbeat_at' => current_time( 'mysql', true ) ) ), array( 'id' => $id, 'claimed_by' => $token ) );
			} while ( ! self::finished( $state ) && $budget > 0 && microtime( true ) < $deadline && memory_get_usage() < $memory );
		} catch ( Throwable $e ) {
			self::fail( $id, $e->getMessage() );
			return;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query( $wpdb->prepare( "UPDATE $table SET batches = batches + 1, claimed_by = '' WHERE id = %d AND claimed_by = %s", $id, $token ) );
		$job = self::job( $id );
		if ( 'running' !== $job->status ) {
			return; // Cancelled while this batch ran.
		}
		if ( self::finished( $state ) ) {
			self::complete( $job );
		} else {
			self::schedule( $id );
		}
	}

	/** @return bool Whether the walk and the integrity checks are both done. */
	private static function finished( $state ) {
		return MDWL_File_Walker::done( $state ) && MDWL_Integrity::done( $state );
	}

	/**
	 * Handle a chunk of walked entries. Files are opened for reading only.
	 *
	 * @param int   $id      Job ID.
	 * @param array $entries Walker entries.
	 * @param array $options Job options.
	 * @param array $count   Counters, updated.
	 */
	public static function process( $id, $entries, $options, &$count ) {
		$paths = array();
		foreach ( $entries as $entry ) {
			if ( isset( $entry['error'] ) ) {
				++$count['errors'];
				self::add_result( $id, $entry['path'], array( 'category' => 'scan_error', 'severity' => 'info', 'match_type' => 'scanner', 'reason' => __( 'Directory could not be read; its files were not scanned.', 'manpreetdev-web-logs' ) ) );
			} elseif ( ! empty( $entry['link'] ) ) {
				++$count['files_skipped'];
				$target = @readlink( $entry['path'] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
				self::add_result( $id, $entry['path'], array( 'category' => 'symlink', 'severity' => 'info', 'match_type' => 'scanner', 'reason' => sprintf( /* translators: %s: link target */ __( 'Symbolic link not followed (points to %s).', 'manpreetdev-web-logs' ), false === $target ? '?' : wp_normalize_path( $target ) ) ) );
			} elseif ( empty( $options['all_files'] ) && ! in_array( strtolower( (string) pathinfo( $entry['path'], PATHINFO_EXTENSION ) ), (array) $options['extensions'], true ) ) {
				++$count['files_skipped'];
				self::check_unhashed( $id, $entry['path'], $options, $count );
			} else {
				$paths[] = $entry['path'];
			}
		}
		$files    = MDWL_File_Hashes::record_many( $paths, $id, ! empty( $options['rehash'] ), ! empty( $options['baseline'] ) );
		$trusted  = MDWL_Detector::trusted( $files );
		$engine   = MDWL_Detector::engine();
		$analyzed = array();
		foreach ( $files as $path => $file ) {
			if ( ! $file ) {
				++$count['errors'];
				self::add_result( $id, $path, array( 'category' => 'scan_error', 'severity' => 'info', 'match_type' => 'scanner', 'reason' => __( 'File could not be read (removed during the scan, or no permission).', 'manpreetdev-web-logs' ) ) );
				continue;
			}
			++$count['files_scanned'];
			$count['bytes_scanned'] += $file['size'];
			if ( 'new' === $file['change'] ) {
				++$count['files_new'];
			} elseif ( 'modified' === $file['change'] ) {
				++$count['files_modified'];
			}
			if ( ( in_array( $file['change'], array( 'new', 'modified' ), true ) || ! empty( $file['perms_changed'] ) ) && MDWL_Integrity::sensitive( $path ) ) {
				$what                 = 'modified' === $file['change'] ? __( 'changed', 'manpreetdev-web-logs' ) : ( 'new' === $file['change'] ? __( 'created', 'manpreetdev-web-logs' ) : __( 'given new permissions', 'manpreetdev-web-logs' ) );
				$count['detections'] += MDWL_Detector::store( $id, $path, $file, array( MDWL_Integrity::finding( 'sensitive_changed', 'medium', 'configuration file ' . ( 'modified' === $file['change'] ? 'changed' : ( 'new' === $file['change'] ? 'created' : 'permissions changed' ) ), sprintf( /* translators: %s: changed, created or given new permissions */ __( 'A server or WordPress configuration file was %s since the last scan. Check that the change was made by you or your host.', 'manpreetdev-web-logs' ), $what ) ) ), false );
			}
			// Unchanged files already analyzed by this engine and these signatures keep their findings.
			if ( empty( $options['rehash'] ) && 'unchanged' === $file['change'] && $engine === $file['analyzed_with'] ) {
				continue;
			}
			$analyzed[] = sha1( $path );
			if ( isset( $trusted[ $path ] ) ) {
				MDWL_Detector::store( $id, $path, $file, array() ); // Trusted as it is now: resolve old findings.
				continue;
			}
			++$count['files_analyzed'];
			$count['detections'] += MDWL_Detector::store( $id, $path, $file, MDWL_Detector::inspect( $path, $file, $options ) );
		}
		if ( $analyzed ) {
			global $wpdb;
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
			$wpdb->query( $wpdb->prepare( 'UPDATE ' . MDWL_Database::table( 'file_integrity' ) . ' SET analyzed_with = %s WHERE path_hash IN (' . implode( ',', array_fill( 0, count( $analyzed ), '%s' ) ) . ')', array_merge( array( $engine ), $analyzed ) ) );
		}
	}

	/**
	 * Files that are not hashed (media, other types): name rules in uploads and,
	 * in uploads and deep scans, a look inside media files for hidden PHP.
	 */
	private static function check_unhashed( $id, $path, $options, &$count ) {
		if ( 'uploads' !== MDWL_Scan_Paths::classify( $path )[0] ) {
			return;
		}
		$size     = (int) @filesize( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$file     = array( 'size' => $size, 'mtime' => (int) @filemtime( $path ), 'sha256' => '', 'perms' => '' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$findings = MDWL_File_Rules::by_name( $path, 'uploads' );
		if ( ! empty( $options['inspect_media'] ) && $size > 0 && $size <= $options['max_bytes'] ) {
			$content = @file_get_contents( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions -- read-only.
			if ( false !== $content ) {
				foreach ( MDWL_File_Rules::by_content( $path, 'uploads', $content ) as $f ) {
					$f['line_number'] = isset( $f['offset'] ) ? substr_count( $content, "\n", 0, (int) $f['offset'] ) + 1 : 0;
					$f['snippet']     = MDWL_Detector::snippet( $content, $f );
					$findings[]       = $f;
				}
			}
		}
		if ( $findings ) {
			$count['detections'] += MDWL_Detector::store( $id, $path, $file, $findings, false );
		}
	}
	/**
	 * Store a finding, or update it when the same finding (fingerprint) exists.
	 * Snippets pass through the privacy mask before storage.
	 *
	 * @param int    $id   Job ID.
	 * @param string $path File path.
	 * @param array  $r    category, severity, match_type, reason; optional signature_id, threat_name, line_number, snippet, file facts, fingerprint.
	 * @return array [ result ID, whether it is new ].
	 */
	public static function add_result( $id, $path, $r ) {
		global $wpdb;
		$now   = current_time( 'mysql', true );
		$hash  = isset( $r['file_hash'] ) ? $r['file_hash'] : '';
		$sig   = isset( $r['signature_id'] ) && '' !== $r['signature_id'] ? $r['signature_id'] : $r['category'];
		$print = isset( $r['fingerprint'] ) ? $r['fingerprint'] : sha1( $path . '|' . $sig . '|' . $hash );
		$table = MDWL_Database::table( 'scan_results' );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$old = $wpdb->get_row( $wpdb->prepare( "SELECT id, status FROM $table WHERE fingerprint = %s LIMIT 1", $print ) );
		if ( $old ) {
			// Seen again: keep the administrator's decision (reviewed, false positive); reopen what was
			// resolved, quarantined or deleted, since the same content is back.
			$wpdb->update( $table, array( 'job_id' => (int) $id, 'updated_at' => $now, 'status' => in_array( $old->status, array( 'resolved', 'quarantined', 'deleted' ), true ) ? 'open' : $old->status ), array( 'id' => $old->id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			return array( (int) $old->id, false );
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->insert(
			MDWL_Database::table( 'scan_results' ),
			array(
				'job_id'          => (int) $id,
				'path_hash'       => sha1( $path ),
				'file_path'       => $path,
				'file_type'       => substr( strtolower( (string) pathinfo( $path, PATHINFO_EXTENSION ) ), 0, 20 ),
				'area'            => MDWL_Scan_Paths::classify( $path )[0],
				'category'        => $r['category'],
				'signature_id'    => isset( $r['signature_id'] ) ? $r['signature_id'] : '',
				'threat_name'     => isset( $r['threat_name'] ) ? $r['threat_name'] : '',
				'severity'        => $r['severity'],
				'match_type'      => $r['match_type'],
				'reason'          => $r['reason'],
				'line_number'     => isset( $r['line_number'] ) ? (int) $r['line_number'] : 0,
				'snippet'         => isset( $r['snippet'] ) ? MDWL_Privacy::mask_string( $r['snippet'] ) : null,
				'file_size'       => isset( $r['file_size'] ) ? (int) $r['file_size'] : 0,
				'file_mtime'      => isset( $r['file_mtime'] ) ? (int) $r['file_mtime'] : 0,
				'file_hash'       => $hash,
				'fingerprint'     => $print,
				'scanner_version' => self::VERSION,
				'created_at'      => $now,
				'updated_at'      => $now,
			)
		);
		return array( (int) $wpdb->insert_id, true );
	}

	/** @return callable Exclusion test built from the exclusions table, loaded once per batch. */
	private static function excluder() {
		global $wpdb;
		$rows  = $wpdb->get_results( 'SELECT pattern, pattern_type FROM ' . MDWL_Database::table( 'scan_exclusions' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared
		$paths = array();
		$globs = array();
		$key   = get_option( MDWL_Threats::VAULT_KEY );
		if ( $key ) {
			$paths[] = MDWL_Scan_Paths::areas()['uploads'] . '/mdwl-quarantine-' . $key; // Quarantined copies are never scanned.
		}
		foreach ( (array) $rows as $row ) {
			if ( 'glob' === $row->pattern_type ) {
				$globs[] = $row->pattern;
			} else {
				$paths[] = MDWL_Scan_Paths::norm( $row->pattern );
			}
		}
		return function ( $path ) use ( $paths, $globs ) {
			foreach ( $paths as $p ) {
				if ( MDWL_Scan_Paths::inside( $path, $p ) ) {
					return true;
				}
			}
			foreach ( $globs as $g ) {
				if ( fnmatch( $g, $path ) || fnmatch( $g, basename( $path ) ) ) {
					return true;
				}
			}
			return false;
		};
	}

	private static function complete( $job ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->update( MDWL_Database::table( 'scan_jobs' ), array( 'status' => 'completed', 'finished_at' => current_time( 'mysql', true ) ), array( 'id' => $job->id ) );
		self::unschedule( $job->id );
		self::log(
			'scanner.scan_completed',
			$job->id,
			/* translators: 1: scan type, 2: files scanned, 3: findings */
			sprintf( __( 'Malware scan completed (%1$s): %2$d files scanned, %3$d findings', 'manpreetdev-web-logs' ), $job->scan_type, $job->files_scanned, $job->detections ),
			array(
				'scan_type'      => $job->scan_type,
				'files_scanned'  => (int) $job->files_scanned,
				'files_analyzed' => (int) $job->files_analyzed,
				'files_skipped'  => (int) $job->files_skipped,
				'files_new'      => (int) $job->files_new,
				'files_modified' => (int) $job->files_modified,
				'files_deleted'  => (int) $job->files_deleted,
				'detections'     => (int) $job->detections,
				'integrity'      => self::integrity_summary( $job ),
				'errors'         => (int) $job->errors,
			)
		);
	}

	/** @return array Integrity outcome: core status, plugin counts by status, themes status. */
	public static function integrity_summary( $job ) {
		$state = json_decode( (string) $job->state, true );
		$sum   = isset( $state['checks']['summary'] ) ? $state['checks']['summary'] : array();
		$out   = array();
		if ( isset( $sum['core'] ) ) {
			$out['core'] = $sum['core'];
		}
		if ( isset( $sum['plugins'] ) ) {
			$out['plugins'] = array_count_values( $sum['plugins'] );
		}
		if ( isset( $sum['themes'] ) ) {
			$out['themes'] = $sum['themes'];
		}
		return $out;
	}

	private static function fail( $id, $message ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->update( MDWL_Database::table( 'scan_jobs' ), array( 'status' => 'failed', 'claimed_by' => '', 'last_error' => $message, 'finished_at' => current_time( 'mysql', true ) ), array( 'id' => $id ) );
		self::unschedule( $id );
		self::log( 'scanner.scan_failed', $id, __( 'Malware scan failed', 'manpreetdev-web-logs' ), array( 'error' => $message ), 'failure' );
	}

	private static function log( $key, $id, $description, $values = array(), $status = 'success' ) {
		MDWL_Logger::log(
			array(
				'event_key'   => $key,
				'object_type' => 'scan',
				'object_id'   => (string) $id,
				'description' => $description,
				'new_values'  => $values,
				'status'      => $status,
				'dedupe'      => false,
			)
		);
	}
}
