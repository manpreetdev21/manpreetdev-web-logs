<?php
/**
 * Malware signature database and matcher (Section 23.2).
 *
 * Signatures ship with the plugin (self::bundled()) and are updated with plugin
 * releases: when VERSION changes, the bundled rows in mdwl_malware_signatures are
 * replaced. Code can add signatures through the mdwl_scanner_signatures filter;
 * invalid ones are ignored. There is no remote signature feed.
 *
 * A signature match is reported as a confirmed match ("signature"), distinct
 * from heuristic findings. Patterns name known malware families and
 * techniques; a character class in a key word (e[v]al) keeps the plugin's own
 * source from containing the literal markers it looks for.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Signatures {

	const VERSION  = '2026.12.1';
	const OPTION   = 'mdwl_signatures_version';
	const SEVERITY = array( 'critical', 'high', 'medium', 'low', 'info' );
	const TYPES    = array( 'regex', 'sha256' );

	/** @var array|null Enabled signatures for this request. */
	private static $cache = null;

	/** @return array Bundled signatures. file_types: comma-separated families (php, js, html, svg, htaccess, ini), empty for all. */
	public static function bundled() {
		$sig = function ( $id, $name, $severity, $category, $types, $pattern, $description ) {
			return array(
				'signature_id'   => $id,
				'name'           => $name,
				'signature_type' => 'regex',
				'pattern'        => $pattern,
				'file_types'     => $types,
				'category'       => $category,
				'severity'       => $severity,
				'description'    => $description,
			);
		};
		return array(
			$sig( 'php.backdoor.request_eval', 'PHP.Backdoor.RequestEval', 'critical', 'backdoor', 'php', '/@?\be[v]al\s*\(\s*(?:base64_decode\s*\(\s*|stripslashes\s*\(\s*)?\$_(?:POST|GET|REQUEST|COOKIE)\s*\[/i', 'One-line backdoor: runs PHP code sent in the request.' ),
			$sig( 'php.backdoor.request_assert', 'PHP.Backdoor.RequestAssert', 'critical', 'backdoor', 'php', '/\ba[s]sert\s*\(\s*(?:base64_decode\s*\(\s*)?\$_(?:POST|GET|REQUEST|COOKIE)\s*\[/i', 'Backdoor: assert() used to run code sent in the request.' ),
			$sig( 'php.backdoor.create_function', 'PHP.Backdoor.CreateFunction', 'critical', 'backdoor', 'php', '/create_fun[c]tion\s*\([^;]{0,200}\$_(?:POST|GET|REQUEST|COOKIE)\s*\[/i', 'Backdoor: create_function() built from request input.' ),
			$sig( 'php.payload.eval_gz_b64', 'PHP.Payload.EncodedEval', 'critical', 'code_execution', 'php', '/\be[v]al\s*\(\s*(?:gzinflate|gzuncompress|gzdecode|str_rot13)\s*\(\s*(?:base64_decode|str_rot13|gzinflate)\s*\(/i', 'Compressed or encoded PHP payload executed with eval().' ),
			$sig( 'php.payload.eval_b64', 'PHP.Payload.Base64Eval', 'high', 'code_execution', 'php', '/\be[v]al\s*\(\s*base64_decode\s*\(/i', 'Base64-decoded code executed with eval().' ),
			$sig( 'php.preg_e', 'PHP.Exec.PregReplaceE', 'high', 'code_execution', 'php', '/preg_rep[l]ace\s*\(\s*([\'"])(\W)[^\'"\n]{1,300}?\2[a-zA-Z]*e[a-zA-Z]*\1\s*,/', 'preg_replace() with the /e modifier, which executes the replacement as PHP (removed in PHP 7).' ),
			$sig( 'php.shell.request_command', 'PHP.Shell.RequestCommand', 'critical', 'shell', 'php', '/\b(?:sy[s]tem|passthru|shell_exec|exec|popen|proc_open)\s*\(\s*(?:base64_decode\s*\(\s*|stripslashes\s*\(\s*)?\$_(?:GET|POST|REQUEST|COOKIE)\s*\[/i', 'Runs a system command taken from the request.' ),
			$sig( 'php.uploader.request_write', 'PHP.Uploader.RequestWrite', 'critical', 'uploader', 'php', '/file_put_co[n]tents\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\s*\[/i', 'Writes a file whose name comes from the request.' ),
			$sig( 'php.uploader.move_request', 'PHP.Uploader.RequestDestination', 'high', 'uploader', 'php', '/move_uploaded_fi[l]e\s*\(\s*\$_FILES\s*\[[^\]]{1,40}\]\s*\[\s*[\'"]tmp_name[\'"]\s*\]\s*,\s*\$_(?:GET|POST|REQUEST)\s*\[/i', 'Saves an uploaded file to a path chosen by the request.' ),
			$sig( 'php.webshell.wso', 'PHP.WebShell.WSO', 'critical', 'backdoor', 'php', '/\$default_action\s*=\s*[\'"]Files[M]an[\'"]/', 'WSO web shell.' ),
			$sig( 'php.webshell.c99_r57', 'PHP.WebShell.C99R57', 'critical', 'backdoor', 'php', '/c99(?:sh_surl|_buff_prepare|_sess_put)|r57[s]hell/i', 'c99 or r57 web shell.' ),
			$sig( 'php.webshell.alfa', 'PHP.WebShell.Alfa', 'critical', 'backdoor', 'php', '/ALFA_[S]HELL|AlfaTe[a]m|Alfa[_ ]?Sh[e]ll/', 'Alfa web shell.' ),
			$sig( 'php.webshell.indo_xploit', 'PHP.WebShell.Indo-Xploit', 'critical', 'backdoor', 'php', '/Indo[X]ploit/i', 'Known web shell (Indo Xploit family).' ),
			$sig( 'php.webshell.b374k', 'PHP.WebShell.B374k', 'critical', 'backdoor', 'php', '/b374[k]\s*(?:shell|[0-9])/i', 'b374k web shell.' ),
			$sig( 'php.mailer.leaf', 'PHP.Mailer.Leaf', 'high', 'mailer', 'php', '/Leaf\s+PHP[M]ailer/i', 'Leaf mass-mailer script, used for spam.' ),
			$sig( 'php.wp_vcd', 'PHP.WordPress.WPVCD', 'critical', 'backdoor', 'php', '/\$GLOBALS\s*\[\s*[\'"]WP_CD_C[O]DE[\'"]\s*\]|wp-v[c]d\.php/i', 'WP-VCD malware, spread through pirated themes and plugins.' ),
			$sig( 'js.injected.write_unescape', 'JS.Injected.WriteUnescape', 'high', 'injection', 'js,html,php,svg', '/document\.wri[t]e\s*\(\s*unescape\s*\(\s*[\'"]%3[Cc]/', 'Injected HTML written from an escaped string, a common injection pattern.' ),
			$sig( 'js.eval_fromcharcode', 'JS.Obfuscated.EvalFromCharCode', 'high', 'injection', 'js,html,php,svg', '/\be[v]al\s*\(\s*String\.fromCharCode\s*\(/', 'JavaScript built from character codes and executed.' ),
			$sig( 'js.packer', 'JS.Packed', 'low', 'obfuscation', 'js,html,php', '/e[v]al\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[rd]\s*\)/', 'Packed JavaScript. Often legitimate in older themes, but also used to hide injections.' ),
			$sig( 'htaccess.conditional_redirect', 'Htaccess.Redirect.Conditional', 'high', 'redirect', 'htaccess', '/RewriteCond\s+%\{HTTP_(?:REFERER|USER_AGENT)\}[^\n]*(?:google|bing|yahoo|android|iphone)[^\n]*\n(?:\s*RewriteCond[^\n]*\n)*\s*RewriteRule\s+[^\n]*https?:\/\//i', 'Redirects visitors from search engines or on mobile devices to another site.' ),
		);
	}

	/** Replace the bundled rows when the bundled version changed. */
	public static function sync() {
		global $wpdb;
		if ( get_option( self::OPTION ) === self::VERSION ) {
			return;
		}
		$table = MDWL_Database::table( 'malware_signatures' );
		$wpdb->delete( $table, array( 'source' => 'bundled' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$now = current_time( 'mysql', true );
		foreach ( self::bundled() as $s ) {
			$wpdb->insert( $table, $s + array( 'source' => 'bundled', 'version' => self::VERSION, 'is_enabled' => 1, 'updated_at' => $now ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		}
		update_option( self::OPTION, self::VERSION, false );
		self::$cache = null;
	}

	/** @return array Enabled signatures: stored rows plus valid filter additions. */
	public static function all() {
		global $wpdb;
		if ( null !== self::$cache ) {
			return self::$cache;
		}
		$rows = $wpdb->get_results( 'SELECT signature_id, name, signature_type, pattern, file_types, category, severity, description FROM ' . MDWL_Database::table( 'malware_signatures' ) . ' WHERE is_enabled = 1', ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared
		if ( ! $rows ) {
			$rows = self::bundled(); // Tables not synced yet: matching still works.
		}
		/**
		 * Add malware signatures. Each: signature_id, name, signature_type (regex or
		 * sha256), pattern, file_types (comma-separated families, empty for all),
		 * category, severity (critical, high, medium, low, info), description.
		 *
		 * @param array $extra Signatures to add.
		 */
		$extra = apply_filters( 'mdwl_scanner_signatures', array() );
		foreach ( (array) $extra as $s ) {
			if ( self::valid( $s ) ) {
				$s['source'] = 'filter';
				$rows[]      = $s;
			}
		}
		self::$cache = $rows;
		return $rows;
	}

	/** Reset the per-request cache (after the filter or table changes). */
	public static function flush() {
		self::$cache = null;
	}

	/** @return string Version of the signatures in use, for re-analysis when they change. */
	public static function version() {
		$extra = array_filter( self::all(), function ( $s ) {
			return isset( $s['source'] ) && 'filter' === $s['source'];
		} );
		return self::VERSION . ( $extra ? '+' . substr( md5( wp_json_encode( array_values( $extra ) ) ), 0, 8 ) : '' );
	}

	private static function valid( $s ) {
		if ( ! is_array( $s ) || empty( $s['signature_id'] ) || empty( $s['name'] ) || empty( $s['pattern'] ) || ! isset( $s['signature_type'], $s['severity'] ) ) {
			return false;
		}
		if ( ! in_array( $s['signature_type'], self::TYPES, true ) || ! in_array( $s['severity'], self::SEVERITY, true ) ) {
			return false;
		}
		if ( 'sha256' === $s['signature_type'] ) {
			return (bool) preg_match( '/^[a-f0-9]{64}$/', $s['pattern'] );
		}
		return false !== @preg_match( $s['pattern'], '' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- an invalid pattern is skipped.
	}

	/**
	 * Match content against every signature for its file family.
	 *
	 * @param string $content File content.
	 * @param string $family  php, js, html, svg, htaccess, ini or other.
	 * @param string $sha256  File hash.
	 * @return array Findings with offset.
	 */
	public static function match( $content, $family, $sha256 ) {
		$out = array();
		foreach ( self::all() as $s ) {
			$types = array_filter( array_map( 'trim', explode( ',', (string) ( isset( $s['file_types'] ) ? $s['file_types'] : '' ) ) ) );
			if ( $types && ! in_array( $family, $types, true ) ) {
				continue;
			}
			$offset = null;
			if ( 'sha256' === $s['signature_type'] ) {
				if ( $sha256 !== $s['pattern'] ) {
					continue;
				}
				$offset = 0;
			} elseif ( preg_match( $s['pattern'], $content, $m, PREG_OFFSET_CAPTURE ) ) {
				$offset = $m[0][1];
			} else {
				continue; // No match, or a pattern error (backtrack limit): not a finding.
			}
			$out[] = array(
				'category'     => isset( $s['category'] ) && $s['category'] ? $s['category'] : 'malware',
				'severity'     => $s['severity'],
				'match_type'   => 'signature',
				'signature_id' => $s['signature_id'],
				'threat_name'  => $s['name'],
				'reason'       => isset( $s['description'] ) && $s['description'] ? $s['description'] : $s['name'],
				'offset'       => $offset,
			);
		}
		return $out;
	}
}
