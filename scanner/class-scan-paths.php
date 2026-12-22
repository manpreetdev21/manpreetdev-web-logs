<?php
/**
 * Scanner paths: which directories may be scanned, and path validation.
 *
 * Only directories WordPress itself is configured to use (ABSPATH, wp-content,
 * plugins, must-use plugins, themes, uploads) and custom directories inside them
 * are ever scanned. Paths are compared after realpath(), so "..", symbolic links
 * and look-alike prefixes (/www vs /www2) cannot escape.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Scan_Paths {

	/** @return string Normalized path with forward slashes and no trailing slash. */
	public static function norm( $path ) {
		return untrailingslashit( wp_normalize_path( (string) $path ) );
	}

	/** @return string|false Real, normalized path, or false when it does not exist. */
	public static function real( $path ) {
		if ( '' === (string) $path || false !== strpos( (string) $path, "\0" ) ) {
			return false;
		}
		$real = realpath( $path );
		return false === $real ? false : self::norm( $real );
	}

	/** @return string[] Area name => real directory, for every directory WordPress is configured to use. */
	public static function areas() {
		static $cache = array();
		$site = get_current_blog_id();
		if ( isset( $cache[ $site ] ) ) {
			return $cache[ $site ];
		}
		$uploads = wp_upload_dir( null, false );
		$areas   = array(
			'uploads' => $uploads['basedir'],
			'plugins' => WP_PLUGIN_DIR,
			'mu'      => WPMU_PLUGIN_DIR,
			'themes'  => get_theme_root(), // ponytail: the main theme root only; extra roots from register_theme_directory() can be added as custom directories.
			'content' => WP_CONTENT_DIR,
			'core'    => ABSPATH,
		);
		$out = array();
		foreach ( $areas as $name => $dir ) {
			$real = self::real( $dir );
			if ( $real && is_dir( $real ) ) {
				$out[ $name ] = $real;
			}
		}
		$cache[ $site ] = $out;
		return $out;
	}

	/** Whether $path is $root or inside it. Both must already be real, normalized paths. */
	public static function inside( $path, $root ) {
		return $path === $root || 0 === strpos( $path, $root . '/' );
	}

	/**
	 * Validate an administrator-supplied custom directory: absolute, or relative to
	 * the WordPress root, and inside one of the WordPress areas.
	 *
	 * @return string|false Real directory, or false.
	 */
	public static function validate_dir( $dir ) {
		$dir = (string) $dir;
		if ( false !== strpos( $dir, "\0" ) || '' === trim( $dir ) ) {
			return false;
		}
		$dir = trim( $dir );
		// path_is_absolute() misses C:/ paths, so check drive letters and leading slashes here.
		$real = self::real( preg_match( '#^([a-zA-Z]:)?[/\\\\]#', $dir ) ? $dir : ABSPATH . $dir );
		if ( ! $real || ! is_dir( $real ) ) {
			return false;
		}
		foreach ( self::areas() as $root ) {
			if ( self::inside( $real, $root ) ) {
				return $real;
			}
		}
		return false;
	}

	/**
	 * Validate a file path before any action on it (view, download, quarantine,
	 * delete): it must exist, be a regular file, not be a link, and sit inside a
	 * WordPress area.
	 *
	 * @return string|false Real file path, or false.
	 */
	public static function validate_file( $path ) {
		$path = (string) $path;
		if ( '' === $path || false !== strpos( $path, "\0" ) || is_link( $path ) ) {
			return false;
		}
		$real = self::real( $path );
		if ( ! $real || ! is_file( $real ) || self::norm( $path ) !== $real ) {
			return false; // A path that differs from its real path went through "..", a link or a different case.
		}
		foreach ( self::areas() as $root ) {
			if ( self::inside( $real, $root ) ) {
				return $real;
			}
		}
		return false;
	}

	/**
	 * Directories a scan type covers, as [ path, recursive ] pairs, nested ones removed.
	 *
	 * @param string   $type   Scan type.
	 * @param string[] $custom Custom directories (validated here).
	 */
	public static function roots( $type, $custom = array() ) {
		$a    = self::areas();
		$core = isset( $a['core'] ) ? array( array( $a['core'], false ), array( $a['core'] . '/wp-admin', true ), array( $a['core'] . '/wp-includes', true ) ) : array();
		$pick = function ( $names ) use ( $a ) {
			$out = array();
			foreach ( $names as $n ) {
				if ( isset( $a[ $n ] ) ) {
					$out[] = array( $a[ $n ], true );
				}
			}
			return $out;
		};
		$dirs = array();
		foreach ( (array) $custom as $dir ) {
			$real = self::validate_dir( $dir );
			if ( $real ) {
				$dirs[] = array( $real, true );
			}
		}
		switch ( $type ) {
			case 'core':
				$roots = $core;
				break;
			case 'plugins':
				$roots = $pick( array( 'plugins', 'mu' ) );
				break;
			case 'themes':
				$roots = $pick( array( 'themes' ) );
				break;
			case 'uploads':
				$roots = $pick( array( 'uploads' ) );
				break;
			case 'custom':
				$roots = $dirs;
				break;
			case 'quick':
				$roots = array_merge( $core ? array( $core[0] ) : array(), $pick( array( 'plugins', 'mu', 'themes', 'uploads' ) ) );
				break;
			default: // full, deep.
				$roots = array_merge( $core, $pick( array( 'content', 'plugins', 'mu', 'themes', 'uploads' ) ), $dirs );
		}
		return self::dedupe( $roots );
	}

	/** Drop missing directories, duplicates, and directories inside a recursive root already listed. */
	private static function dedupe( $roots ) {
		usort(
			$roots,
			function ( $x, $y ) {
				return strlen( $x[0] ) - strlen( $y[0] );
			}
		);
		$out = array();
		foreach ( $roots as $r ) {
			if ( ! is_dir( $r[0] ) ) {
				continue;
			}
			foreach ( $out as $k ) {
				if ( $k[0] === $r[0] && ( $k[1] || ! $r[1] ) ) {
					continue 2;
				}
				if ( $k[1] && self::inside( $r[0], $k[0] ) ) {
					continue 2;
				}
			}
			$out[] = $r;
		}
		return $out;
	}

	/**
	 * Area and component (plugin or theme folder) of a file, for reports and integrity checks.
	 *
	 * @return string[] [ area, component ].
	 */
	public static function classify( $path ) {
		foreach ( self::areas() as $area => $root ) {
			if ( ! self::inside( $path, $root ) ) {
				continue;
			}
			$rel = ltrim( substr( $path, strlen( $root ) ), '/' );
			if ( in_array( $area, array( 'plugins', 'themes', 'mu' ), true ) ) {
				$first = strtok( $rel, '/' );
				return array( 'mu' === $area ? 'plugins' : $area, $first === $rel && 'themes' !== $area ? $rel : (string) $first );
			}
			if ( 'core' === $area ) {
				$top = strtok( $rel, '/' );
				return array( $top === $rel || in_array( $top, array( 'wp-admin', 'wp-includes' ), true ) ? 'core' : 'other', '' );
			}
			return array( $area, '' );
		}
		return array( 'custom', '' );
	}
}
