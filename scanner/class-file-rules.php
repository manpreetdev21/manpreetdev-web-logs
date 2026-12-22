<?php
/**
 * File-level rules (Section 23.2): executable files and double extensions in
 * uploads, PHP hidden in images, hidden PHP files, server configuration that
 * makes uploads executable or prepends code, and world-writable PHP files.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_File_Rules {

	const EXECUTABLE = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'pht', 'phar', 'cgi', 'pl', 'py', 'sh', 'asp', 'aspx', 'jsp', 'shtml' );
	const IMAGES     = array( 'ico', 'png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'svg' );

	/**
	 * Rules that need only the name and place of a file.
	 *
	 * @param string $path Real path.
	 * @param string $area Area from MDWL_Scan_Paths::classify().
	 * @return array Findings.
	 */
	public static function by_name( $path, $area ) {
		$out  = array();
		$base = strtolower( basename( $path ) );
		$ext  = strtolower( (string) pathinfo( $base, PATHINFO_EXTENSION ) );
		if ( 'uploads' === $area && preg_match( '/\.(?:php\d?|phtml|pht|phar)\.[a-z0-9]{2,5}$/', $base ) ) {
			$out[] = self::finding( 'uploads', 'high', 'double extension in uploads', __( 'An uploaded file has a PHP extension hidden before another one (shell.php.jpg). Misconfigured servers run such files as PHP.', 'manpreetdev-web-logs' ) );
		}
		if ( '.' === $base[0] && in_array( $ext, self::EXECUTABLE, true ) && '.htaccess' !== $base ) {
			$out[] = self::finding( 'hidden_file', 'medium', 'hidden executable file', __( 'An executable file whose name starts with a dot, which hides it from normal directory listings.', 'manpreetdev-web-logs' ) );
		}
		return $out;
	}

	/**
	 * Rules that read the content.
	 *
	 * @param string $path    Real path.
	 * @param string $area    Area.
	 * @param string $content File content.
	 * @param string $perms   Octal permissions (e.g. 0644), '' when unknown.
	 * @return array Findings, with offset where a match has one.
	 */
	public static function by_content( $path, $area, $content, $perms = '' ) {
		$out  = array();
		$base = strtolower( basename( $path ) );
		$ext  = strtolower( (string) pathinfo( $base, PATHINFO_EXTENSION ) );

		if ( 'uploads' === $area && in_array( $ext, self::EXECUTABLE, true ) && ! self::harmless( $content ) ) {
			$out[] = self::finding( 'uploads', 'medium', 'executable file in uploads', __( 'Executable code in the uploads folder, which should only hold media. Some plugins keep cache or protection files there; check which plugin created it.', 'manpreetdev-web-logs' ) );
		}
		if ( in_array( $ext, self::IMAGES, true ) && preg_match( '/<\?php\s|<\?=\s*\$|__halt_compiler\s*\(/i', $content, $m, PREG_OFFSET_CAPTURE ) ) {
			$out[] = self::finding( 'hidden_code', 'high', 'PHP code in an image file', __( 'An image file contains PHP code. Malware hides code in .ico or image files and loads it with include.', 'manpreetdev-web-logs' ), $m[0][1] );
		}
		if ( '.htaccess' === $base || '.user.ini' === $base || 'php.ini' === $base ) {
			if ( 'uploads' === $area && preg_match( '/^\s*(?:AddHandler|SetHandler|AddType|ForceType)\b[^\n]*(?:php|x-httpd)/im', $content, $m, PREG_OFFSET_CAPTURE ) ) {
				$out[] = self::finding( 'config', 'high', 'uploads configured to run PHP', __( 'Server configuration in the uploads folder makes files there run as PHP.', 'manpreetdev-web-logs' ), $m[0][1] );
			}
			if ( preg_match( '/^\s*(?:php_value\s+)?auto_(?:prepend|append)_file\s*=?\s*["\']?([^\s"\']+)/im', $content, $m, PREG_OFFSET_CAPTURE ) && ! preg_match( '/wordfence-waf\.php|ninjafirewall|sucuri/i', $m[1][0] ) ) {
				$out[] = self::finding( 'config', 'medium', 'code prepended to every request', __( 'PHP is told to load a file before every request (auto_prepend_file). Firewalls do this legitimately; malware does it to survive cleanups.', 'manpreetdev-web-logs' ), $m[0][1] );
			}
		}
		// Windows reports every writable file as 0666, so permissions are only meaningful elsewhere.
		if ( '' !== $perms && 'Windows' !== PHP_OS_FAMILY && in_array( $ext, self::EXECUTABLE, true ) && ( octdec( $perms ) & 0002 ) ) {
			$out[] = self::finding( 'permissions', 'low', 'world-writable PHP file', __( 'Any user on the server can change this PHP file. Set its permissions to 0644 or stricter.', 'manpreetdev-web-logs' ) );
		}
		return $out;
	}

	/** Whether an executable file in uploads is an empty or "silence is golden" placeholder. */
	private static function harmless( $content ) {
		$code = preg_replace( '#/\*.*?\*/|//[^\n]*|\#[^\n]*|<\?php|\?>|\s+#s', '', (string) $content );
		return '' === $code;
	}

	private static function finding( $category, $severity, $name, $reason, $offset = null ) {
		return array(
			'category'    => $category,
			'severity'    => $severity,
			'match_type'  => 'heuristic',
			'threat_name' => 'Heuristic: ' . $name,
			'reason'      => $reason,
			'offset'      => $offset,
		);
	}
}
