<?php
/**
 * Runs the detection modules on a file and stores what they find (Section 23.2).
 *
 * Findings are identified by a fingerprint of path, rule and file hash, so the
 * same finding seen by a later scan updates its row (keeping an administrator's
 * decision such as "false positive") instead of creating a new one. When a file
 * changes, its old findings that no longer match are marked resolved. Files are
 * read for analysis only, up to the scan's size limit, and never executed.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Detector {

	const PHP_EXT  = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'pht', 'phar', 'inc', 'suspected' );
	const RANK     = array( 'info' => 0, 'low' => 1, 'medium' => 2, 'high' => 3, 'critical' => 4 );
	const MAX_EACH = 20;

	/** Categories that a later analysis of the same file can resolve. */
	const ANALYSIS = array( 'backdoor', 'code_execution', 'shell', 'file_inclusion', 'uploader', 'obfuscation', 'injection', 'redirect', 'mailer', 'malware', 'uploads', 'hidden_file', 'hidden_code', 'config', 'permissions', 'too_large' );

	/** @return string Engine and signature version: files analyzed with another one are analyzed again. */
	public static function engine() {
		return substr( MDWL_Scanner::VERSION . '/' . MDWL_Signatures::version(), 0, 40 );
	}

	/** @return string File family for signatures and analyzers. */
	public static function family( $path ) {
		$base = strtolower( basename( $path ) );
		$ext  = strtolower( (string) pathinfo( $base, PATHINFO_EXTENSION ) );
		if ( in_array( $ext, self::PHP_EXT, true ) ) {
			return 'php';
		}
		if ( in_array( $ext, array( 'js', 'mjs' ), true ) ) {
			return 'js';
		}
		if ( in_array( $ext, array( 'html', 'htm', 'shtml' ), true ) ) {
			return 'html';
		}
		if ( '.htaccess' === $base || 'htaccess' === $ext ) {
			return 'htaccess';
		}
		return in_array( $ext, array( 'svg', 'ini' ), true ) ? $ext : 'other';
	}

	/**
	 * Analyze a file.
	 *
	 * @param string $path    Real path.
	 * @param array  $file    Facts from MDWL_File_Hashes (size, sha256, perms).
	 * @param array  $options Job options (max_bytes).
	 * @return array Findings.
	 */
	public static function inspect( $path, $file, $options ) {
		$area     = MDWL_Scan_Paths::classify( $path )[0];
		$findings = MDWL_File_Rules::by_name( $path, $area );
		$max      = isset( $options['max_bytes'] ) ? (int) $options['max_bytes'] : 5 * MB_IN_BYTES;
		if ( $file['size'] > $max ) {
			$findings[] = array(
				'category'    => 'too_large',
				'severity'    => 'info',
				'match_type'  => 'scanner',
				'threat_name' => '',
				'reason'      => sprintf( /* translators: %s: size limit */ __( 'Larger than the %s analysis limit: hashed for integrity, but its content was not analyzed.', 'manpreetdev-web-logs' ), size_format( $max ) ),
			);
			return $findings;
		}
		$content = @file_get_contents( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions -- read-only analysis; failure means nothing to analyze.
		if ( false === $content || '' === $content ) {
			return $findings;
		}
		$family   = self::family( $path );
		$findings = array_merge( $findings, MDWL_File_Rules::by_content( $path, $area, $content, isset( $file['perms'] ) ? $file['perms'] : '' ) );
		$signed   = MDWL_Signatures::match( $content, $family, isset( $file['sha256'] ) ? $file['sha256'] : '' );
		$heur     = array();
		if ( 'php' === $family ) {
			$heur = MDWL_PHP_Analyzer::analyze( $content );
		}
		if ( in_array( $family, array( 'js', 'html', 'svg', 'php' ), true ) ) {
			$heur = array_merge( $heur, MDWL_JS_Analyzer::analyze( $content, $family ) );
		}
		$findings = array_merge( $findings, $signed );
		// A heuristic on a line a signature already explains adds nothing.
		$lines = array();
		foreach ( $signed as $s ) {
			$lines[ self::line_of( $content, $s ) ] = true;
		}
		foreach ( $heur as $h ) {
			if ( ! isset( $lines[ self::line_of( $content, $h ) ] ) ) {
				$findings[] = $h;
			}
		}
		foreach ( $findings as $k => $f ) {
			if ( isset( $f['offset'] ) || isset( $f['line'] ) ) {
				$findings[ $k ]['line_number'] = self::line_of( $content, $f );
				$findings[ $k ]['snippet']     = self::snippet( $content, $f );
			}
		}
		usort(
			$findings,
			function ( $a, $b ) {
				return self::RANK[ $b['severity'] ] - self::RANK[ $a['severity'] ];
			}
		);
		return array_slice( $findings, 0, self::MAX_EACH );
	}

	/** @return string Identity of a finding: path, rule and file content. */
	public static function fingerprint( $path, $f, $file ) {
		$key = ! empty( $f['signature_id'] ) ? $f['signature_id'] : $f['category'] . ':' . $f['threat_name'] . ':' . ( isset( $f['line_number'] ) ? $f['line_number'] : 0 );
		return sha1( $path . '|' . $key . '|' . ( isset( $file['sha256'] ) ? $file['sha256'] : '' ) );
	}

	private static function line_of( $content, $f ) {
		if ( isset( $f['line'] ) ) {
			return (int) $f['line'];
		}
		return isset( $f['offset'] ) ? substr_count( $content, "\n", 0, min( strlen( $content ), (int) $f['offset'] ) ) + 1 : 0;
	}

	/**
	 * A short, readable, masked excerpt: long encoded runs are shortened so no
	 * payload is stored. Credentials are masked by MDWL_Scanner::add_result().
	 */
	public static function snippet( $content, $f ) {
		if ( isset( $f['offset'] ) ) {
			$start = max( 0, (int) $f['offset'] - 60 );
			$text  = substr( $content, $start, 200 );
		} else {
			$lines = explode( "\n", $content, (int) $f['line'] + 1 );
			$text  = isset( $lines[ (int) $f['line'] - 1 ] ) ? $lines[ (int) $f['line'] - 1 ] : '';
		}
		$text = preg_replace_callback(
			'/[A-Za-z0-9+\/=]{60,}|(?:\\\\x[0-9a-fA-F]{2}){20,}/',
			function ( $m ) {
				/* translators: %d: number of characters */
				return '[' . sprintf( __( 'encoded data, %d characters', 'manpreetdev-web-logs' ), strlen( $m[0] ) ) . ']';
			},
			$text
		);
		$text = trim( preg_replace( '/\s+/', ' ', wp_check_invalid_utf8( $text, true ) ) );
		return mb_substr( $text, 0, 240 ); // MDWL_Scanner::add_result() masks credentials when storing.
	}

	/**
	 * Store a file's findings and resolve its old ones; log new serious findings.
	 *
	 * @param int    $job_id   Scan job.
	 * @param string $path     Real path.
	 * @param array  $file     File facts.
	 * @param array  $findings From inspect().
	 * @param bool   $resolve  Resolve old findings of this file that were not found again.
	 * @return int Findings stored that are not informational.
	 */
	public static function store( $job_id, $path, $file, $findings, $resolve = true ) {
		global $wpdb;
		$hash   = isset( $file['sha256'] ) ? $file['sha256'] : '';
		$prints = array();
		$new    = array();
		$count  = 0;
		foreach ( $findings as $f ) {
			$f['fingerprint'] = self::fingerprint( $path, $f, $file );
			$f['file_hash']   = $hash;
			$f['file_size']   = isset( $file['size'] ) ? $file['size'] : 0;
			$f['file_mtime']  = isset( $file['mtime'] ) ? $file['mtime'] : 0;
			$prints[]         = $f['fingerprint'];
			list( , $is_new ) = MDWL_Scanner::add_result( $job_id, $path, $f );
			if ( $is_new ) {
				$new[] = $f;
			}
			$count += 'info' === $f['severity'] ? 0 : 1;
		}
		if ( $resolve ) {
			$table = MDWL_Database::table( 'scan_results' );
			$cats  = "'" . implode( "','", self::ANALYSIS ) . "'";
			$not   = $prints ? ' AND fingerprint NOT IN (' . implode( ',', array_fill( 0, count( $prints ), '%s' ) ) . ')' : '';
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- categories are constants.
			$wpdb->query( $wpdb->prepare( "UPDATE $table SET status = 'resolved', updated_at = %s WHERE path_hash = %s AND status IN ('open','reviewed') AND category IN ($cats)" . $not, array_merge( array( current_time( 'mysql', true ), sha1( $path ) ), $prints ) ) );
		}
		self::log_new( $job_id, $path, $new );
		return $count;
	}

	/** One activity log entry per file with new findings of medium severity or more. */
	private static function log_new( $job_id, $path, $new ) {
		$top = null;
		foreach ( $new as $f ) {
			if ( self::RANK[ $f['severity'] ] >= self::RANK['medium'] && ( ! $top || self::RANK[ $f['severity'] ] > self::RANK[ $top['severity'] ] ) ) {
				$top = $f;
			}
		}
		if ( ! $top ) {
			return;
		}
		$high = self::RANK[ $top['severity'] ] >= self::RANK['high'];
		MDWL_Logger::log(
			array(
				'event_key'   => $high ? 'scanner.threat_detected' : 'scanner.suspicious_file',
				'object_type' => 'file',
				'object_id'   => $path,
				/* translators: 1: severity, 2: file name, 3: threat name */
				'description' => sprintf( __( '%1$s: %2$s (%3$s)', 'manpreetdev-web-logs' ), ucfirst( $top['severity'] ), basename( $path ), $top['threat_name'] ),
				'new_values'  => array(
					'path'       => $path,
					'severity'   => $top['severity'],
					'threat'     => $top['threat_name'],
					'match_type' => $top['match_type'],
					'findings'   => count( $new ),
					'job_id'     => (int) $job_id,
				),
				'status'      => $high ? 'warning' : 'info',
				'dedupe'      => false,
			)
		);
	}

	/**
	 * Which of these files an administrator trusts in their current content.
	 *
	 * @param array $files Path => facts.
	 * @return true[] Path => true.
	 */
	public static function trusted( $files ) {
		global $wpdb;
		$files = array_filter( $files );
		if ( ! $files ) {
			return array();
		}
		$keys = array_map( 'sha1', array_keys( $files ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT path_hash, sha256 FROM ' . MDWL_Database::table( 'trusted_files' ) . ' WHERE path_hash IN (' . implode( ',', array_fill( 0, count( $keys ), '%s' ) ) . ')', $keys ) );
		$ok   = array();
		foreach ( (array) $rows as $r ) {
			$ok[ $r->path_hash . '|' . $r->sha256 ] = true;
		}
		$out = array();
		foreach ( $files as $path => $f ) {
			if ( isset( $ok[ sha1( $path ) . '|' . $f['sha256'] ] ) ) {
				$out[ $path ] = true;
			}
		}
		return $out;
	}
}
