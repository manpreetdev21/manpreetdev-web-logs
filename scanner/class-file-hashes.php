<?php
/**
 * File hashes and the file integrity baseline (mdwl_file_integrity).
 *
 * Files are read in 1 MB chunks, never whole. A file whose size and modification
 * time are unchanged reuses its stored hashes, unless the scan asks to re-hash
 * everything (deep scans do).
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_File_Hashes {

	const CHUNK = 1048576;

	/** @return string[]|false [ md5, sha256 ] from one streamed read, or false when unreadable. */
	public static function hash( $path ) {
		$fh = @fopen( $path, 'rb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions -- streamed read; failure is reported.
		if ( ! $fh ) {
			return false;
		}
		$md5 = hash_init( 'md5' );
		$sha = hash_init( 'sha256' );
		while ( ! feof( $fh ) ) {
			$buf = fread( $fh, self::CHUNK ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			if ( false === $buf ) {
				fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions
				return false;
			}
			hash_update( $md5, $buf );
			hash_update( $sha, $buf );
		}
		fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		return array( hash_final( $md5 ), hash_final( $sha ) );
	}

	/**
	 * Hash one file and update its baseline row. See record_many().
	 *
	 * @return array|false
	 */
	public static function record( $path, $job_id, $rehash = false, $baseline = false ) {
		$out = self::record_many( array( $path ), $job_id, $rehash, $baseline );
		return $out[ $path ];
	}

	/**
	 * Hash files and update their baseline rows. The rows of all files are read with
	 * one query, and unchanged files are marked seen with one update, so a rescan of
	 * an unchanged site costs two queries per chunk instead of two per file.
	 *
	 * @param string[] $paths    Real file paths.
	 * @param int      $job_id   Scan job.
	 * @param bool     $rehash   Ignore stored hashes.
	 * @param bool     $baseline No baseline exists yet: new rows are the baseline, not "new files".
	 * @return array Path => facts with 'change' (baseline|new|modified|unchanged) and 'perms_changed', or false when unreadable.
	 */
	public static function record_many( $paths, $job_id, $rehash = false, $baseline = false ) {
		global $wpdb;
		$table = MDWL_Database::table( 'file_integrity' );
		$out   = array();
		if ( ! $paths ) {
			return $out;
		}
		$keys = array_map( 'sha1', $paths );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $table WHERE path_hash IN (" . implode( ',', array_fill( 0, count( $keys ), '%s' ) ) . ')', $keys ), OBJECT_K );
		$byhash = array();
		foreach ( (array) $rows as $row ) {
			$byhash[ $row->path_hash ] = $row;
		}
		$now  = current_time( 'mysql', true );
		$seen = array();
		foreach ( $paths as $i => $path ) {
			clearstatcache( true, $path );
			$stat = @stat( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- a file removed since listing is reported.
			if ( ! $stat ) {
				$out[ $path ] = false;
				continue;
			}
			$size  = (int) $stat['size'];
			$mtime = (int) $stat['mtime'];
			$perms = substr( sprintf( '%o', $stat['mode'] ), -4 );
			$old   = isset( $byhash[ $keys[ $i ] ] ) ? $byhash[ $keys[ $i ] ] : null;
			$live  = $old && 'deleted' !== $old->status;
			$same  = $live && (int) $old->file_size === $size && (int) $old->file_mtime === $mtime && '' !== $old->sha256;
			$facts = array( 'path' => $path, 'size' => $size, 'mtime' => $mtime, 'perms' => $perms, 'perms_changed' => $live && $old->file_perms !== $perms, 'analyzed_with' => $old ? $old->analyzed_with : '' );
			if ( $same && ! $rehash && ! $facts['perms_changed'] ) {
				$seen[]       = (int) $old->id;
				$out[ $path ] = $facts + array( 'md5' => $old->md5, 'sha256' => $old->sha256, 'change' => 'unchanged' );
				continue;
			}
			$sums = $same && ! $rehash ? array( $old->md5, $old->sha256 ) : self::hash( $path );
			if ( ! $sums ) {
				$out[ $path ] = false;
				continue;
			}
			if ( ! $live ) {
				$change = $baseline && ! $old ? 'baseline' : 'new';
			} else {
				$change = $old->sha256 === $sums[1] ? 'unchanged' : 'modified';
			}
			$data = array(
				'file_path'    => $path,
				'file_size'    => $size,
				'file_mtime'   => $mtime,
				'file_perms'   => $perms,
				'md5'          => $sums[0],
				'sha256'       => $sums[1],
				'status'       => $change,
				'last_job_id'  => (int) $job_id,
				'last_seen_at' => $now,
			);
			if ( 'unchanged' !== $change && 'baseline' !== $change ) {
				$data['changed_at'] = $now;
			}
			if ( $old ) {
				$wpdb->update( $table, $data, array( 'id' => $old->id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			} else {
				list( $data['area'], $data['component'] ) = MDWL_Scan_Paths::classify( $path );
				$data['path_hash']                          = $keys[ $i ];
				$data['first_seen_at']                      = $now;
				$wpdb->insert( $table, $data ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			}
			$out[ $path ] = $facts + array( 'md5' => $sums[0], 'sha256' => $sums[1], 'change' => $change );
		}
		if ( $seen ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- IDs are integers.
			$wpdb->query( $wpdb->prepare( "UPDATE $table SET status = 'unchanged', last_job_id = %d, last_seen_at = %s WHERE id IN (" . implode( ',', $seen ) . ')', $job_id, $now ) );
		}
		return $out;
	}
}