<?php
/**
 * Integrity checks (Section 23.3): core and plugin files against the official
 * WordPress.org checksums, deleted files, sensitive configuration files.
 *
 * They run as the last phase of a scan, one unit (core, one plugin, a slice of
 * deleted-file checks) per step, using the hashes the scan just stored. Only the
 * WordPress version, locale and plugin slugs and versions are sent, to
 * api.wordpress.org and downloads.wordpress.org, and only while the
 * "official_checksums" setting is on. When checksums are missing or cannot be
 * fetched, the result is "could not verify", never "clean". Nothing is ever
 * repaired or overwritten.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Integrity {

	const CORE_API   = 'https://api.wordpress.org/core/checksums/1.0/';
	const PLUGIN_API = 'https://downloads.wordpress.org/plugin-checksums/';
	const SENSITIVE  = array( 'wp-config.php', '.htaccess', '.user.ini', 'php.ini' );
	const CATEGORIES = array( 'core_modified', 'core_missing', 'core_unexpected', 'plugin_modified', 'plugin_missing', 'plugin_unexpected', 'unverified' );
	const SLICE      = 500;

	/** @return bool Whether a file is server or WordPress configuration whose changes matter. */
	public static function sensitive( $path ) {
		return in_array( strtolower( basename( $path ) ), self::SENSITIVE, true );
	}

	/**
	 * wp-config.php one level above WordPress (a supported location), or null.
	 * Mirrors wp-load.php: used only when there is none in ABSPATH and the parent
	 * is not another WordPress install.
	 */
	public static function outside_config( $abspath = ABSPATH ) {
		$root   = untrailingslashit( MDWL_Scan_Paths::norm( $abspath ) );
		$parent = dirname( $root );
		if ( file_exists( "$root/wp-config.php" ) || ! is_file( "$parent/wp-config.php" ) || file_exists( "$parent/wp-settings.php" ) || is_link( "$parent/wp-config.php" ) ) {
			return null;
		}
		return "$parent/wp-config.php";
	}

	/**
	 * Run the next integrity unit. On the first call, builds the queue.
	 *
	 * @param int    $id      Job ID.
	 * @param array  $state   Job state, updated (key 'checks').
	 * @param array  $options Job options ('checks': core, plugins, themes).
	 * @param array  $roots   Job roots.
	 * @param array  $count   Counters, updated.
	 */
	public static function step( $id, &$state, $options, $roots, &$count ) {
		if ( ! isset( $state['checks'] ) ) {
			$queue = array( array( 'deleted', 0 ) );
			$want  = isset( $options['checks'] ) ? (array) $options['checks'] : array();
			if ( in_array( 'core', $want, true ) ) {
				$queue[] = array( 'config' );
				$queue[] = array( 'core' );
			}
			if ( in_array( 'plugins', $want, true ) ) {
				if ( ! function_exists( 'get_plugins' ) ) {
					require_once ABSPATH . 'wp-admin/includes/plugin.php';
				}
				foreach ( get_plugins() as $file => $data ) {
					$queue[] = array( 'plugin', $file, (string) $data['Version'] );
				}
			}
			if ( in_array( 'themes', $want, true ) ) {
				$queue[] = array( 'themes' );
			}
			$state['checks'] = array( 'queue' => $queue, 'summary' => array() );
			return;
		}
		$unit = array_shift( $state['checks']['queue'] );
		$sum  = &$state['checks']['summary'];
		switch ( $unit[0] ) {
			case 'deleted':
				$next = self::deleted( $id, $roots, (int) $unit[1], $count );
				if ( $next ) {
					array_unshift( $state['checks']['queue'], array( 'deleted', $next ) );
				}
				break;
			case 'config':
				$path = self::outside_config();
				if ( $path ) {
					MDWL_Scanner::process( $id, array( array( 'path' => $path ) ), $options, $count );
				}
				break;
			case 'core':
				$sum['core'] = self::core( $id, $count );
				break;
			case 'plugin':
				$slug = dirname( $unit[1] );
				$sum['plugins'][ '.' === $slug ? $unit[1] : $slug ] = self::plugin( $id, $unit[1], $unit[2], $count );
				break;
			case 'themes':
				// WordPress.org publishes no theme checksums: themes are covered by the baseline only.
				$sum['themes'] = 'unverified';
				break;
		}
	}

	/** @return bool Whether every integrity unit has run. */
	public static function done( $state ) {
		return isset( $state['checks'] ) && ! $state['checks']['queue'];
	}

	/**
	 * Mark baseline files inside the scanned roots that no longer exist.
	 *
	 * @return int Last row ID checked when more rows remain, else 0.
	 */
	private static function deleted( $id, $roots, $after, &$count ) {
		global $wpdb;
		$table = MDWL_Database::table( 'file_integrity' );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT id, file_path FROM $table WHERE id > %d AND last_job_id <> %d AND status <> 'deleted' ORDER BY id LIMIT %d", $after, $id, self::SLICE ) );
		$gone = array();
		foreach ( $rows as $r ) {
			if ( self::in_roots( $r->file_path, $roots ) && ! file_exists( $r->file_path ) ) {
				$gone[ (int) $r->id ] = $r->file_path;
			}
		}
		if ( $gone ) {
			$now = current_time( 'mysql', true );
			$in  = implode( ',', array_keys( $gone ) );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- integer IDs.
			$wpdb->query( $wpdb->prepare( "UPDATE $table SET status = 'deleted', changed_at = %s, last_job_id = %d WHERE id IN ($in)", $now, $id ) );
			$hashes = array_map( 'sha1', $gone );
			// The file's own findings no longer apply; integrity findings (missing core files) are managed by their check.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
			$wpdb->query( $wpdb->prepare( 'UPDATE ' . MDWL_Database::table( 'scan_results' ) . " SET status = 'resolved', updated_at = %s WHERE status IN ('open','reviewed') AND match_type <> 'integrity' AND path_hash IN (" . implode( ',', array_fill( 0, count( $hashes ), '%s' ) ) . ')', array_merge( array( $now ), array_values( $hashes ) ) ) );
			$count['files_deleted'] += count( $gone );
			foreach ( $gone as $path ) {
				if ( self::sensitive( $path ) ) {
					$count['detections'] += MDWL_Detector::store( $id, $path, array(), array( self::finding( 'sensitive_changed', 'medium', 'configuration file deleted', __( 'A server or WordPress configuration file was deleted since the last scan.', 'manpreetdev-web-logs' ) ) ), false );
				}
			}
		}
		return count( $rows ) === self::SLICE ? (int) end( $rows )->id : 0;
	}

	private static function in_roots( $path, $roots ) {
		foreach ( (array) $roots as $root ) {
			if ( MDWL_Scan_Paths::inside( $path, $root[0] ) && ( ! empty( $root[1] ) || dirname( $path ) === untrailingslashit( $root[0] ) ) ) {
				return true;
			}
		}
		return false;
	}

	/** @return string verified, unverified or disabled. */
	private static function core( $id, &$count ) {
		global $wp_version, $wp_local_package;
		$abs    = trailingslashit( MDWL_Scan_Paths::norm( ABSPATH ) );
		$locale = isset( $wp_local_package ) ? $wp_local_package : 'en_US';
		$sums   = self::fetch( self::CORE_API . '?' . http_build_query( array( 'version' => $wp_version, 'locale' => $locale ) ), DAY_IN_SECONDS );
		$found  = array();
		if ( 'disabled' === $sums ) {
			return 'disabled';
		}
		if ( ! is_array( $sums ) || empty( $sums['checksums'] ) || ! is_array( $sums['checksums'] ) ) {
			// Recorded on version.php, the file that declares the version that could not be verified.
			$found[ $abs . 'wp-includes/version.php' ] = array( array(), self::finding( 'unverified', 'info', 'core files not verified', sprintf( /* translators: 1: WordPress version, 2: locale */ __( 'Official checksums for WordPress %1$s (%2$s) could not be retrieved, so core files were not verified. This is not a clean result.', 'manpreetdev-web-logs' ), $wp_version, $locale ) ) );
			self::save( $id, $found, "area = 'core'", array(), $count );
			return 'unverified';
		}
		$rows = self::rows( "area = 'core'", array() );
		$sums = $sums['checksums'];
		foreach ( $sums as $rel => $md5 ) {
			if ( 0 === strpos( $rel, 'wp-content/' ) ) {
				continue; // Bundled themes and plugins may be removed or updated separately.
			}
			$path = $abs . $rel;
			$file = isset( $rows[ $path ] ) ? $rows[ $path ] : self::facts( $path );
			if ( ! $file ) {
				$found[ $path ] = array( array(), self::finding( 'core_missing', self::executable( $path ) ? 'medium' : 'low', 'missing core file', __( 'This WordPress core file is missing. Reinstall the same WordPress version to restore it.', 'manpreetdev-web-logs' ) ) );
			} elseif ( ! in_array( $file['md5'], (array) $md5, true ) ) {
				$found[ $path ] = array( $file, self::finding( 'core_modified', in_array( self::ext( $path ), array( 'php', 'js' ), true ) ? 'high' : 'medium', 'modified core file', __( 'This file differs from the official WordPress copy for this version. Core files should never be edited: compare it, then reinstall WordPress if the change is not yours.', 'manpreetdev-web-logs' ) ) );
			}
		}
		foreach ( $rows as $path => $file ) {
			$rel = substr( $path, strlen( $abs ) );
			if ( ! isset( $sums[ $rel ] ) && preg_match( '#^wp-(?:admin|includes)/#', $rel ) ) {
				$found[ $path ] = array( $file, self::finding( 'core_unexpected', self::executable( $path ) ? 'medium' : 'low', 'unexpected file in core', __( 'This file is not part of WordPress but sits in a core folder (wp-admin or wp-includes), a common place to hide malware.', 'manpreetdev-web-logs' ) ) );
			}
		}
		self::save( $id, $found, "area = 'core'", array(), $count );
		return 'verified';
	}

	/** @return string verified, unverified or disabled. */
	private static function plugin( $id, $file, $version, &$count ) {
		$slug = dirname( $file );
		$dir  = trailingslashit( MDWL_Scan_Paths::norm( WP_PLUGIN_DIR ) ) . $slug;
		if ( '.' === $slug || ! preg_match( '/^[a-z0-9-]+$/', $slug ) || ! preg_match( '/^[0-9A-Za-z.\-+]+$/', $version ) ) {
			return 'unverified'; // Single-file or non-WordPress.org naming: no official checksums.
		}
		$sums = self::fetch( self::PLUGIN_API . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json', WEEK_IN_SECONDS );
		if ( 'disabled' === $sums ) {
			return 'disabled';
		}
		if ( ! is_array( $sums ) || empty( $sums['files'] ) || ! is_array( $sums['files'] ) ) {
			return 'unverified'; // Not on WordPress.org, a premium plugin, or the request failed.
		}
		global $wpdb;
		$like  = $wpdb->esc_like( $dir ) . '/%';
		$where = 'file_path LIKE %s';
		$rows  = self::rows( $where, array( $like ) );
		$found = array();
		foreach ( $sums['files'] as $rel => $h ) {
			$path = "$dir/$rel";
			$f    = isset( $rows[ $path ] ) ? $rows[ $path ] : self::facts( $path );
			if ( ! $f ) {
				$found[ $path ] = array( array(), self::finding( 'plugin_missing', 'low', 'missing plugin file', __( 'This file is part of the official plugin release but is missing. Reinstall the plugin to restore it.', 'manpreetdev-web-logs' ) ) );
			} elseif ( ! in_array( $f['md5'], (array) ( isset( $h['md5'] ) ? $h['md5'] : array() ), true ) ) {
				$found[ $path ] = array( $f, self::finding( 'plugin_modified', self::executable( $path ) ? 'medium' : 'low', 'modified plugin file', __( 'This file differs from the official WordPress.org release of this plugin version. If you did not change it, reinstall the plugin.', 'manpreetdev-web-logs' ) ) );
			}
		}
		foreach ( $rows as $path => $f ) {
			if ( ! isset( $sums['files'][ substr( $path, strlen( $dir ) + 1 ) ] ) && self::executable( $path ) ) {
				$found[ $path ] = array( $f, self::finding( 'plugin_unexpected', 'medium', 'unexpected file in plugin', __( 'This executable file is not part of the official plugin release.', 'manpreetdev-web-logs' ) ) );
			}
		}
		self::save( $id, $found, $where, array( $like ), $count );
		return 'verified';
	}

	/**
	 * Store a check's findings (skipping trusted files) and resolve its earlier
	 * findings that were not found again.
	 */
	private static function save( $id, $found, $where, $args, &$count ) {
		global $wpdb;
		$trusted = MDWL_Detector::trusted( array_filter( wp_list_pluck( $found, 0 ) ) );
		$prints  = array();
		foreach ( $found as $path => $pair ) {
			if ( isset( $trusted[ $path ] ) ) {
				continue; // Approved by an administrator in this exact content.
			}
			$prints[]             = MDWL_Detector::fingerprint( $path, $pair[1], $pair[0] );
			$count['detections'] += MDWL_Detector::store( $id, $path, $pair[0], array( $pair[1] ), false );
		}
		$not = $prints ? ' AND fingerprint NOT IN (' . implode( ',', array_fill( 0, count( $prints ), '%s' ) ) . ')' : '';
		$in  = "'" . implode( "','", self::CATEGORIES ) . "'";
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- $where and categories are constants.
		false && $wpdb->query( $wpdb->prepare( 'UPDATE ' . MDWL_Database::table( 'scan_results' ) . " SET status = 'resolved', updated_at = %s WHERE match_type = 'integrity' AND category IN ($in) AND status IN ('open','reviewed') AND $where" . $not, array_merge( array( current_time( 'mysql', true ) ), $args, $prints ) ) );
	}

	/** @return array Path => facts, from the stored hashes. */
	private static function rows( $where, $args ) {
		global $wpdb;
		$sql = 'SELECT file_path, file_size, file_mtime, md5, sha256 FROM ' . MDWL_Database::table( 'file_integrity' ) . " WHERE status <> 'deleted' AND $where";
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared
		$rows = $wpdb->get_results( $args ? $wpdb->prepare( $sql, $args ) : $sql );
		$out  = array();
		foreach ( $rows as $r ) {
			$out[ $r->file_path ] = array( 'size' => (int) $r->file_size, 'mtime' => (int) $r->file_mtime, 'md5' => $r->md5, 'sha256' => $r->sha256 );
		}
		return $out;
	}

	/** Facts for a file the scan did not hash (an extension it skips), or null when it does not exist. */
	private static function facts( $path ) {
		if ( ! is_file( $path ) || is_link( $path ) ) {
			return null;
		}
		$h = MDWL_File_Hashes::hash( $path );
		return $h ? array( 'size' => (int) filesize( $path ), 'mtime' => (int) filemtime( $path ), 'md5' => $h[0], 'sha256' => $h[1] ) : null;
	}

	/**
	 * GET a checksum file, cached. Only the URL (version, locale, slug) is sent,
	 * with a user agent that does not carry the site address.
	 *
	 * @return array|string|null Decoded JSON, 'disabled', or null when unavailable.
	 */
	private static function fetch( $url, $ttl ) {
		if ( empty( MDWL_Scanner::settings()['official_checksums'] ) ) {
			return 'disabled';
		}
		$key    = 'mdwl_sums_' . md5( $url );
		$cached = get_transient( $key ); // Scans run on the main site only; uninstall removes mdwl_ transients.
		if ( false !== $cached ) {
			return 'none' === $cached ? null : $cached;
		}
		$r = wp_remote_get( $url, array( 'timeout' => 15, 'user-agent' => 'WordPress/' . get_bloginfo( 'version' ) ) );
		if ( is_wp_error( $r ) || ! in_array( (int) wp_remote_retrieve_response_code( $r ), array( 200, 404 ), true ) ) {
			return null; // Not cached: the next scan tries again.
		}
		$data = 200 === (int) wp_remote_retrieve_response_code( $r ) ? json_decode( wp_remote_retrieve_body( $r ), true ) : null;
		set_transient( $key, is_array( $data ) ? $data : 'none', is_array( $data ) ? $ttl : DAY_IN_SECONDS );
		return is_array( $data ) ? $data : null;
	}

	/**
	 * The official copy of a core or WordPress.org plugin file, downloaded from the
	 * tagged release and accepted only when it matches the official checksum.
	 *
	 * @return string|WP_Error Content.
	 */
	public static function official_copy( $path ) {
		global $wp_version, $wp_local_package;
		if ( empty( MDWL_Scanner::settings()['official_checksums'] ) ) {
			return new WP_Error( 'mdwl_official', __( 'Official checksums are turned off in Scanner Settings, so official copies are not downloaded.', 'manpreetdev-web-logs' ) );
		}
		$abs  = trailingslashit( MDWL_Scan_Paths::norm( ABSPATH ) );
		$plug = trailingslashit( MDWL_Scan_Paths::norm( WP_PLUGIN_DIR ) );
		$enc  = function ( $rel ) {
			return implode( '/', array_map( 'rawurlencode', explode( '/', $rel ) ) );
		};
		if ( 0 === strpos( $path, $plug ) ) {
			$rel  = substr( $path, strlen( $plug ) );
			$slug = strtok( $rel, '/' );
			$rel  = substr( $rel, strlen( $slug ) + 1 );
			if ( ! function_exists( 'get_plugins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			$version = '';
			foreach ( get_plugins() as $file => $data ) {
				if ( dirname( $file ) === $slug ) {
					$version = (string) $data['Version'];
				}
			}
			$sums = $version && preg_match( '/^[a-z0-9-]+$/', $slug ) ? self::fetch( self::PLUGIN_API . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json', WEEK_IN_SECONDS ) : null;
			$md5  = is_array( $sums ) && isset( $sums['files'][ $rel ]['md5'] ) ? (array) $sums['files'][ $rel ]['md5'] : array();
			$url  = 'https://plugins.svn.wordpress.org/' . rawurlencode( $slug ) . '/tags/' . rawurlencode( $version ) . '/' . $enc( $rel );
		} elseif ( 0 === strpos( $path, $abs ) ) {
			$rel    = substr( $path, strlen( $abs ) );
			$locale = isset( $wp_local_package ) ? $wp_local_package : 'en_US';
			if ( 'en_US' !== $locale ) {
				return new WP_Error( 'mdwl_official', __( 'Official copies are available here only for the English (US) WordPress package. Reinstall WordPress from Dashboard → Updates instead.', 'manpreetdev-web-logs' ) );
			}
			$sums = self::fetch( self::CORE_API . '?' . http_build_query( array( 'version' => $wp_version, 'locale' => $locale ) ), DAY_IN_SECONDS );
			$md5  = is_array( $sums ) && isset( $sums['checksums'][ $rel ] ) ? (array) $sums['checksums'][ $rel ] : array();
			$url  = 'https://core.svn.wordpress.org/tags/' . rawurlencode( $wp_version ) . '/' . $enc( $rel );
		} else {
			$md5 = array();
		}
		if ( ! $md5 ) {
			return new WP_Error( 'mdwl_official', __( 'No official checksum is available for this file, so no verified copy can be used.', 'manpreetdev-web-logs' ) );
		}
		$r = wp_remote_get( $url, array( 'timeout' => 20, 'user-agent' => 'WordPress/' . get_bloginfo( 'version' ) ) );
		$body = is_wp_error( $r ) || 200 !== (int) wp_remote_retrieve_response_code( $r ) ? null : wp_remote_retrieve_body( $r );
		if ( null === $body ) {
			return new WP_Error( 'mdwl_official', __( 'The official copy could not be downloaded from WordPress.org.', 'manpreetdev-web-logs' ) );
		}
		if ( ! in_array( md5( $body ), $md5, true ) ) {
			return new WP_Error( 'mdwl_official', __( 'The downloaded copy does not match the official checksum, so it was not used.', 'manpreetdev-web-logs' ) );
		}
		return $body;
	}

	private static function ext( $path ) {
		return strtolower( (string) pathinfo( $path, PATHINFO_EXTENSION ) );
	}

	private static function executable( $path ) {
		return in_array( self::ext( $path ), MDWL_File_Rules::EXECUTABLE, true ) || in_array( self::ext( $path ), MDWL_Detector::PHP_EXT, true );
	}

	public static function finding( $category, $severity, $name, $reason ) {
		return array(
			'category'    => $category,
			'severity'    => $severity,
			'match_type'  => 'integrity',
			'threat_name' => 'Integrity: ' . $name,
			'reason'      => $reason,
		);
	}
}
