<?php
/**
 * Threat actions (Section 23.4): review, false positive, trust, exclude,
 * quarantine and restore, delete, compare with and restore the official copy.
 *
 * Nothing here runs on its own: every action is started by an administrator
 * from the Malware Scanner screens, which add a nonce and a confirmation. Each
 * action checks the capability again, validates the path, is recorded in the
 * scan_actions table and the activity log (with the administrator), and keeps
 * the finding's history. Files are moved, never edited; quarantined files keep
 * their content and can be restored; the current file is quarantined before
 * the official copy replaces it.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Threats {

	const STATUSES  = array( 'open', 'reviewed', 'false_positive', 'resolved', 'excluded', 'quarantined', 'deleted' );
	const VAULT_KEY = 'mdwl_quarantine_key';
	const MAX_DIFF  = 1048576;

	public static function init() {
		MDWL_Logger::register_events( array( __CLASS__, 'register_events' ) );
	}

	public static function register_events() {
		$labels = array(
			'scanner.threat_reviewed'   => __( 'Detection marked as reviewed', 'manpreetdev-web-logs' ),
			'scanner.false_positive'    => __( 'Detection marked as false positive', 'manpreetdev-web-logs' ),
			'scanner.threat_reopened'   => __( 'Detection reopened', 'manpreetdev-web-logs' ),
			'scanner.file_trusted'      => __( 'File marked as trusted', 'manpreetdev-web-logs' ),
			'scanner.trust_removed'     => __( 'File trust removed', 'manpreetdev-web-logs' ),
			'scanner.file_excluded'     => __( 'Path excluded from scans', 'manpreetdev-web-logs' ),
			'scanner.exclusion_removed' => __( 'Scan exclusion removed', 'manpreetdev-web-logs' ),
			'scanner.file_quarantined'  => __( 'File quarantined', 'manpreetdev-web-logs' ),
			'scanner.file_restored'     => __( 'File restored', 'manpreetdev-web-logs' ),
			'scanner.file_deleted'      => __( 'File deleted by an administrator', 'manpreetdev-web-logs' ),
		);
		foreach ( $labels as $key => $label ) {
			MDWL_Logger::register_event( $key, array( 'event_category' => 'security', 'label' => $label ) );
		}
	}

	/** @return object|null A detection. */
	public static function result( $id ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		return $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . MDWL_Database::table( 'scan_results' ) . ' WHERE id = %d', $id ) );
	}

	/** Mark a detection reviewed, false positive, or open again. */
	public static function set_status( $id, $status ) {
		$r = self::guard( $id );
		if ( is_wp_error( $r ) ) {
			return $r;
		}
		$events = array( 'reviewed' => 'scanner.threat_reviewed', 'false_positive' => 'scanner.false_positive', 'open' => 'scanner.threat_reopened' );
		if ( ! isset( $events[ $status ] ) ) {
			return new WP_Error( 'mdwl_status', __( 'Unknown status.', 'manpreetdev-web-logs' ) );
		}
		self::update_results( 'id = %d', array( (int) $id ), $status );
		self::record( $status, $r, array( 'from' => $r->status, 'to' => $status ), $events[ $status ] );
		return true;
	}

	/** Trust a file in its current content; its findings are resolved, and come back if it changes. */
	public static function trust( $id, $reason = '' ) {
		global $wpdb;
		$r    = self::guard( $id );
		$path = is_wp_error( $r ) ? false : MDWL_Scan_Paths::validate_file( $r->file_path );
		if ( is_wp_error( $r ) ) {
			return $r;
		}
		if ( ! $path ) {
			return self::no_file();
		}
		$table = MDWL_Database::table( 'trusted_files' );
		$hash  = hash_file( 'sha256', $path );
		$wpdb->delete( $table, array( 'path_hash' => sha1( $path ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->insert( $table, array( 'path_hash' => sha1( $path ), 'file_path' => $path, 'sha256' => $hash, 'reason' => sanitize_textarea_field( $reason ), 'user_id' => get_current_user_id(), 'created_at' => current_time( 'mysql', true ) ) );
		self::update_results( "path_hash = %s AND status IN ('open','reviewed')", array( sha1( $path ) ), 'resolved' );
		self::record( 'trust', $r, array( 'sha256' => $hash, 'reason' => sanitize_textarea_field( $reason ) ), 'scanner.file_trusted' );
		return true;
	}

	public static function untrust( $trusted_id ) {
		global $wpdb;
		if ( ! MDWL_Scanner::can( MDWL_Permissions::MANAGE_THREATS ) ) {
			return self::forbidden();
		}
		$table = MDWL_Database::table( 'trusted_files' );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $table WHERE id = %d", $trusted_id ) );
		if ( ! $row ) {
			return new WP_Error( 'mdwl_missing', __( 'That trusted file no longer exists.', 'manpreetdev-web-logs' ) );
		}
		$wpdb->delete( $table, array( 'id' => $row->id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		self::reanalyze( $row->file_path );
		self::record( 'untrust', (object) array( 'id' => 0, 'job_id' => 0, 'file_path' => $row->file_path ), array( 'sha256' => $row->sha256 ), 'scanner.trust_removed' );
		return true;
	}

	/**
	 * Exclude a file or folder (by path) or a pattern (glob) from scans.
	 *
	 * @return int|WP_Error Exclusion ID.
	 */
	public static function exclude( $pattern, $type = 'path', $reason = '', $result_id = 0 ) {
		global $wpdb;
		if ( ! MDWL_Scanner::can( MDWL_Permissions::MANAGE_THREATS ) ) {
			return self::forbidden();
		}
		$pattern = trim( (string) $pattern );
		if ( 'glob' === $type ) {
			$pattern = sanitize_text_field( $pattern );
			if ( '' === $pattern || strlen( $pattern ) > 255 || preg_match( '/^[*?\/\\\\.]*$/', $pattern ) ) {
				return new WP_Error( 'mdwl_pattern', __( 'Enter a pattern that names something, such as *.log or cache/*.', 'manpreetdev-web-logs' ) );
			}
		} else {
			$type = 'path';
			$real = MDWL_Scan_Paths::validate_file( $pattern );
			$real = $real ? $real : MDWL_Scan_Paths::validate_dir( $pattern );
			if ( ! $real || strlen( $real ) > 255 ) {
				return new WP_Error( 'mdwl_pattern', __( 'The path must be a file or folder inside the WordPress installation.', 'manpreetdev-web-logs' ) );
			}
			$pattern = $real;
		}
		$table = MDWL_Database::table( 'scan_exclusions' );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$id = (int) $wpdb->get_var( $wpdb->prepare( "SELECT id FROM $table WHERE pattern = %s AND pattern_type = %s", $pattern, $type ) );
		if ( ! $id ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->insert( $table, array( 'pattern' => $pattern, 'pattern_type' => $type, 'reason' => sanitize_textarea_field( $reason ), 'user_id' => get_current_user_id(), 'created_at' => current_time( 'mysql', true ) ) );
			$id = (int) $wpdb->insert_id;
		}
		if ( 'path' === $type ) {
			self::update_results( "(file_path = %s OR file_path LIKE %s) AND status IN ('open','reviewed')", array( $pattern, $wpdb->esc_like( $pattern ) . '/%' ), 'excluded' );
		}
		$r = $result_id ? self::result( $result_id ) : null;
		self::record( 'exclude', $r ? $r : (object) array( 'id' => 0, 'job_id' => 0, 'file_path' => $pattern ), array( 'pattern' => $pattern, 'type' => $type, 'reason' => sanitize_textarea_field( $reason ) ), 'scanner.file_excluded' );
		return $id;
	}

	public static function unexclude( $exclusion_id ) {
		global $wpdb;
		if ( ! MDWL_Scanner::can( MDWL_Permissions::MANAGE_THREATS ) ) {
			return self::forbidden();
		}
		$table = MDWL_Database::table( 'scan_exclusions' );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $table WHERE id = %d", $exclusion_id ) );
		if ( ! $row ) {
			return new WP_Error( 'mdwl_missing', __( 'That exclusion no longer exists.', 'manpreetdev-web-logs' ) );
		}
		$wpdb->delete( $table, array( 'id' => $row->id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		if ( 'path' === $row->pattern_type ) {
			self::update_results( "(file_path = %s OR file_path LIKE %s) AND status = 'excluded'", array( $row->pattern, $wpdb->esc_like( $row->pattern ) . '/%' ), 'open' );
			self::reanalyze( $row->pattern, true );
		}
		self::record( 'unexclude', (object) array( 'id' => 0, 'job_id' => 0, 'file_path' => $row->pattern ), array( 'pattern' => $row->pattern, 'type' => $row->pattern_type ), 'scanner.exclusion_removed' );
		return true;
	}

	/** Move a file into the protected quarantine folder. It can be restored. */
	public static function quarantine( $id ) {
		$r = self::guard( $id );
		if ( is_wp_error( $r ) ) {
			return $r;
		}
		$path = self::removable( $r->file_path );
		if ( is_wp_error( $path ) ) {
			return $path;
		}
		$stored = self::move_to_vault( $path );
		if ( is_wp_error( $stored ) ) {
			return $stored;
		}
		self::update_results( "path_hash = %s AND status IN ('open','reviewed','false_positive')", array( sha1( $path ) ), 'quarantined' );
		self::mark_deleted( $path );
		return self::record( 'quarantine', $r, $stored, 'scanner.file_quarantined', 'warning' );
	}

	/** Put a quarantined file back where it was, unchanged. */
	public static function restore( $action_id ) {
		global $wpdb;
		if ( ! MDWL_Scanner::can( MDWL_Permissions::MANAGE_THREATS ) ) {
			return self::forbidden();
		}
		$table = MDWL_Database::table( 'scan_actions' );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$a = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $table WHERE id = %d AND action = 'quarantine'", $action_id ) );
		$d = $a ? json_decode( (string) $a->details, true ) : null;
		if ( ! is_array( $d ) || ! empty( $d['restored_at'] ) || empty( $d['stored'] ) ) {
			return new WP_Error( 'mdwl_missing', __( 'This quarantined file was already restored or is not available.', 'manpreetdev-web-logs' ) );
		}
		$stored = self::vault_file( $d['stored'] );
		$target = MDWL_Scan_Paths::norm( $a->file_path );
		if ( ! $stored || hash_file( 'sha256', $stored ) !== $d['sha256'] ) {
			return new WP_Error( 'mdwl_vault', __( 'The quarantined copy is missing or was changed, so it was not restored.', 'manpreetdev-web-logs' ) );
		}
		if ( file_exists( $target ) || ! MDWL_Scan_Paths::validate_dir( dirname( $target ) ) ) {
			return new WP_Error( 'mdwl_target', __( 'The original location is not available (a file exists there now, or its folder is gone or outside WordPress).', 'manpreetdev-web-logs' ) );
		}
		if ( ! self::move( $stored, $target ) ) {
			return new WP_Error( 'mdwl_move', __( 'The file could not be moved back. Check folder permissions.', 'manpreetdev-web-logs' ) );
		}
		$d['restored_at'] = current_time( 'mysql', true );
		$wpdb->update( $table, array( 'details' => wp_json_encode( $d ) ), array( 'id' => $a->id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		self::update_results( "path_hash = %s AND status = 'quarantined'", array( sha1( $target ) ), 'open' );
		self::reanalyze( $target );
		return self::record( 'restore', (object) array( 'id' => (int) $a->result_id, 'job_id' => (int) $a->job_id, 'file_path' => $target ), array( 'from' => 'quarantine', 'quarantine_action' => (int) $a->id, 'sha256' => $d['sha256'] ), 'scanner.file_restored', 'warning' );
	}

	/** Delete a file for good. The hash, size and history are kept. */
	public static function delete( $id ) {
		$r = self::guard( $id );
		if ( is_wp_error( $r ) ) {
			return $r;
		}
		$path = self::removable( $r->file_path );
		if ( is_wp_error( $path ) ) {
			return $path;
		}
		$facts = array( 'sha256' => hash_file( 'sha256', $path ), 'size' => filesize( $path ) );
		wp_delete_file( $path );
		clearstatcache( true, $path );
		if ( file_exists( $path ) ) {
			return new WP_Error( 'mdwl_delete', __( 'The file could not be deleted. Check its permissions.', 'manpreetdev-web-logs' ) );
		}
		self::update_results( "path_hash = %s AND status IN ('open','reviewed','false_positive')", array( sha1( $path ) ), 'deleted' );
		self::mark_deleted( $path );
		return self::record( 'delete', $r, $facts, 'scanner.file_deleted', 'warning' );
	}

	/**
	 * The official WordPress.org copy of a core or plugin file that an integrity
	 * check reported, verified against the official checksum.
	 *
	 * @return string|WP_Error Content.
	 */
	public static function official( $id ) {
		$r = self::guard( $id, MDWL_Permissions::RUN_SCANS );
		if ( is_wp_error( $r ) ) {
			return $r;
		}
		if ( ! in_array( $r->category, array( 'core_modified', 'core_missing', 'plugin_modified', 'plugin_missing' ), true ) ) {
			return new WP_Error( 'mdwl_official', __( 'An official copy exists only for WordPress core files and WordPress.org plugin files.', 'manpreetdev-web-logs' ) );
		}
		return MDWL_Integrity::official_copy( MDWL_Scan_Paths::norm( $r->file_path ) );
	}

	/** @return string|WP_Error Diff of the official copy and the current file, as HTML. */
	public static function compare( $id ) {
		$official = self::official( $id );
		if ( is_wp_error( $official ) ) {
			return $official;
		}
		$path    = MDWL_Scan_Paths::validate_file( self::result( $id )->file_path );
		$current = $path && filesize( $path ) <= self::MAX_DIFF ? file_get_contents( $path ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions -- read-only.
		if ( strlen( $official ) > self::MAX_DIFF || preg_match( '/[\x00-\x08\x0E-\x1F]/', $official . $current ) ) {
			return new WP_Error( 'mdwl_diff', __( 'This file is binary or too large to compare here. Download it instead.', 'manpreetdev-web-logs' ) );
		}
		$diff = wp_text_diff( MDWL_Privacy::mask_string( $official ), MDWL_Privacy::mask_string( $current ), array( 'title_left' => __( 'Official copy', 'manpreetdev-web-logs' ), 'title_right' => __( 'File on this site', 'manpreetdev-web-logs' ) ) );
		return $diff ? $diff : __( 'No differences in the text.', 'manpreetdev-web-logs' );
	}

	/** Replace a modified or missing core or plugin file with its verified official copy. The current file is quarantined first. */
	public static function restore_official( $id ) {
		$r = self::guard( $id );
		if ( is_wp_error( $r ) ) {
			return $r;
		}
		$content = self::official( $id );
		if ( is_wp_error( $content ) ) {
			return $content;
		}
		$path = MDWL_Scan_Paths::norm( $r->file_path );
		if ( ! MDWL_Scan_Paths::validate_dir( dirname( $path ) ) || is_link( $path ) ) {
			return new WP_Error( 'mdwl_target', __( 'The file\'s folder is missing or outside WordPress.', 'manpreetdev-web-logs' ) );
		}
		$details = array( 'from' => 'official', 'md5' => md5( $content ) );
		if ( file_exists( $path ) ) {
			$stored = self::move_to_vault( $path );
			if ( is_wp_error( $stored ) ) {
				return $stored;
			}
			$q                    = self::record( 'quarantine', $r, $stored, 'scanner.file_quarantined', 'warning' );
			$details['previous']  = $q;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions -- writes the verified official copy chosen by an administrator.
		if ( strlen( $content ) !== file_put_contents( $path, $content, LOCK_EX ) || md5_file( $path ) !== $details['md5'] ) {
			return new WP_Error( 'mdwl_write', __( 'The official copy could not be written. The previous file is in quarantine and can be restored.', 'manpreetdev-web-logs' ) );
		}
		self::update_results( "path_hash = %s AND status IN ('open','reviewed','quarantined') AND match_type = 'integrity'", array( sha1( $path ) ), 'resolved' );
		self::reanalyze( $path );
		return self::record( 'restore_official', $r, $details, 'scanner.file_restored', 'warning' );
	}

	/** Send a file (or a quarantined copy) as a download that browsers never run. Exits. */
	public static function download( $id, $action_id = 0 ) {
		global $wpdb;
		if ( $action_id ) {
			if ( ! MDWL_Scanner::can( MDWL_Permissions::MANAGE_THREATS ) ) {
				return self::forbidden();
			}
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$a    = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . MDWL_Database::table( 'scan_actions' ) . " WHERE id = %d AND action = 'quarantine'", $action_id ) );
			$d    = $a ? json_decode( (string) $a->details, true ) : null;
			$path = is_array( $d ) && empty( $d['restored_at'] ) && ! empty( $d['stored'] ) ? self::vault_file( $d['stored'] ) : false;
			$name = $a ? basename( $a->file_path ) : '';
		} else {
			$r = self::guard( $id );
			if ( is_wp_error( $r ) ) {
				return $r;
			}
			$path = MDWL_Scan_Paths::validate_file( $r->file_path );
			$name = basename( (string) $path );
		}
		if ( ! $path ) {
			return self::no_file();
		}
		nocache_headers();
		header( 'Content-Type: application/octet-stream' );
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Content-Disposition: attachment; filename="' . sanitize_file_name( $name ) . '.txt"' );
		header( 'Content-Length: ' . filesize( $path ) );
		readfile( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- streams the file, never runs it.
		exit;
	}

	/* ================================================================ Quarantine folder. */

	/** @return string|WP_Error The quarantine folder, created and protected on first use. */
	public static function vault() {
		$key = get_option( self::VAULT_KEY );
		if ( ! $key ) {
			$key = wp_generate_password( 16, false );
			update_option( self::VAULT_KEY, $key, false );
		}
		$dir = MDWL_Scan_Paths::areas()['uploads'] . '/mdwl-quarantine-' . $key;
		if ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) {
			return new WP_Error( 'mdwl_vault', __( 'The quarantine folder could not be created in uploads.', 'manpreetdev-web-logs' ) );
		}
		$guards = array(
			'.htaccess'  => "Require all denied\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n",
			'web.config' => "<?xml version=\"1.0\"?>\n<configuration><system.webServer><authorization><deny users=\"*\" /></authorization></system.webServer></configuration>\n",
			'index.php'  => "<?php\n// Silence is golden.\n",
		);
		foreach ( $guards as $name => $content ) {
			if ( ! file_exists( "$dir/$name" ) ) {
				file_put_contents( "$dir/$name", $content ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			}
		}
		return $dir;
	}

	/** Full uninstall only: remove the quarantine folder and the copies in it. */
	public static function destroy_vault() {
		$key = get_option( self::VAULT_KEY );
		$dir = $key ? MDWL_Scan_Paths::areas()['uploads'] . '/mdwl-quarantine-' . $key : '';
		if ( ! $dir || ! is_dir( $dir ) || is_link( $dir ) ) {
			return;
		}
		foreach ( (array) scandir( $dir ) as $name ) {
			if ( '.' !== $name && '..' !== $name && is_file( "$dir/$name" ) && ! is_link( "$dir/$name" ) ) {
				wp_delete_file( "$dir/$name" );
			}
		}
		@rmdir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions -- our own folder, flat by construction.
	}

	/** @return string|false A stored file name, as a path inside the quarantine folder. */
	private static function vault_file( $name ) {
		$dir = self::vault();
		return ! is_wp_error( $dir ) && preg_match( '/^[A-Za-z0-9]+\.quarantine$/', (string) $name ) && is_file( "$dir/$name" ) ? "$dir/$name" : false;
	}

	/** @return array|WP_Error Details of the stored copy. */
	private static function move_to_vault( $path ) {
		$dir = self::vault();
		if ( is_wp_error( $dir ) ) {
			return $dir;
		}
		$name  = wp_generate_password( 24, false ) . '.quarantine'; // No executable extension: it cannot run even if reached.
		$facts = array( 'original' => $path, 'stored' => $name, 'sha256' => hash_file( 'sha256', $path ), 'size' => filesize( $path ), 'perms' => substr( sprintf( '%o', fileperms( $path ) ), -4 ) );
		if ( ! self::move( $path, "$dir/$name" ) || hash_file( 'sha256', "$dir/$name" ) !== $facts['sha256'] ) {
			return new WP_Error( 'mdwl_move', __( 'The file could not be moved to quarantine. Check folder permissions.', 'manpreetdev-web-logs' ) );
		}
		return $facts;
	}

	private static function move( $from, $to ) {
		if ( @rename( $from, $to ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors -- falls back to copy.
			return true;
		}
		if ( ! @copy( $from, $to ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
			return false;
		}
		wp_delete_file( $from );
		clearstatcache( true, $from );
		return ! file_exists( $from );
	}

	/* ================================================================ Helpers. */

	/** @return object|WP_Error The detection, when the user may act on it. */
	private static function guard( $id, $cap = MDWL_Permissions::MANAGE_THREATS ) {
		if ( ! MDWL_Scanner::can( $cap ) ) {
			return self::forbidden();
		}
		$r = self::result( $id );
		return $r ? $r : new WP_Error( 'mdwl_missing', __( 'That detection no longer exists.', 'manpreetdev-web-logs' ) );
	}

	/** @return string|WP_Error The real path of a file that may be moved or deleted. */
	private static function removable( $path ) {
		$real = MDWL_Scan_Paths::validate_file( $path );
		if ( ! $real ) {
			return self::no_file();
		}
		$self = MDWL_Scan_Paths::real( MDWL_PATH );
		if ( 'wp-config.php' === strtolower( basename( $real ) ) || ( $self && MDWL_Scan_Paths::inside( $real, $self ) ) ) {
			return new WP_Error( 'mdwl_protected', __( 'wp-config.php and Web Logs\' own files cannot be quarantined or deleted from here.', 'manpreetdev-web-logs' ) );
		}
		return $real;
	}

	private static function update_results( $where, $args, $status ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- $where is a constant.
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . MDWL_Database::table( 'scan_results' ) . " SET status = %s, updated_at = %s WHERE $where", array_merge( array( $status, current_time( 'mysql', true ) ), $args ) ) );
	}

	/** Make the next scan analyze these files again (after trust or exclusion is removed, or a restore). */
	private static function reanalyze( $path, $folder = false ) {
		global $wpdb;
		$table = MDWL_Database::table( 'file_integrity' );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query( $folder ? $wpdb->prepare( "UPDATE $table SET analyzed_with = '' WHERE file_path = %s OR file_path LIKE %s", $path, $wpdb->esc_like( $path ) . '/%' ) : $wpdb->prepare( "UPDATE $table SET analyzed_with = '' WHERE path_hash = %s", sha1( $path ) ) );
	}

	private static function mark_deleted( $path ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->update( MDWL_Database::table( 'file_integrity' ), array( 'status' => 'deleted', 'changed_at' => current_time( 'mysql', true ) ), array( 'path_hash' => sha1( $path ) ) );
	}

	/** @return int Action ID. */
	private static function record( $action, $r, $details, $event, $status = 'success' ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->insert(
			MDWL_Database::table( 'scan_actions' ),
			array(
				'result_id'  => (int) $r->id,
				'job_id'     => (int) $r->job_id,
				'action'     => $action,
				'file_path'  => $r->file_path,
				'user_id'    => get_current_user_id(),
				'details'    => wp_json_encode( $details ),
				'created_at' => current_time( 'mysql', true ),
			)
		);
		$aid = (int) $wpdb->insert_id;
		MDWL_Logger::log(
			array(
				'event_key'   => $event,
				'object_type' => 'file',
				'object_id'   => $r->file_path,
				/* translators: 1: action, 2: file name */
				'description' => sprintf( __( 'Malware scanner: %1$s (%2$s)', 'manpreetdev-web-logs' ), MDWL_Logger::registered_events()[ $event ]['label'] ?? $action, basename( $r->file_path ) ),
				'new_values'  => array_merge( array( 'path' => $r->file_path, 'detection' => (int) $r->id, 'action_id' => $aid ), array_diff_key( (array) $details, array( 'stored' => 1 ) ) ),
				'status'      => $status,
				'dedupe'      => false,
			)
		);
		return $aid;
	}

	private static function forbidden() {
		return new WP_Error( 'mdwl_forbidden', __( 'You are not allowed to manage scanner findings.', 'manpreetdev-web-logs' ) );
	}

	private static function no_file() {
		return new WP_Error( 'mdwl_file', __( 'The file no longer exists, or its path is not a regular file inside WordPress.', 'manpreetdev-web-logs' ) );
	}
}
