<?php
/**
 * PHP heuristic analyzer (Section 23.2).
 *
 * Works on tokens from token_get_all(): the code is parsed, never run. A finding
 * needs a dangerous combination, never a single function: request input
 * reaching code execution, a system command, a file include or a dynamic call;
 * decoded data being executed; or several obfuscation signs in one file. Taint
 * is tracked through simple assignments ($a = $_GET['x']; eval($a);) and is
 * cleared by sanitizing calls (intval(), sanitize_*(), esc_*(), basename()).
 *
 * ponytail: intra-file and flow-insensitive; taint through function parameters,
 * arrays of tainted values or other files is not followed. Signatures and core
 * integrity checks cover what this misses.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_PHP_Analyzer {

	const EXEC       = array( 'eval', 'assert', 'create_function' );
	const SHELL      = array( 'system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open', 'pcntl_exec' );
	const DECODERS   = array( 'base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'strrev', 'hex2bin', 'convert_uudecode' );
	/** Function => position of its callback argument (0 = first). */
	const CALLBACKS  = array( 'call_user_func' => 0, 'call_user_func_array' => 0, 'array_map' => 0, 'register_shutdown_function' => 0, 'register_tick_function' => 0, 'array_filter' => 1, 'array_walk' => 1, 'usort' => 1, 'uasort' => 1, 'uksort' => 1 );
	const INPUT      = array( '$_GET', '$_POST', '$_REQUEST', '$_COOKIE' );
	const SANITIZERS = array( 'intval', 'absint', 'floatval', 'boolval', 'basename', 'md5', 'sha1', 'hash', 'hash_hmac', 'crc32', 'strlen', 'count', 'isset', 'empty', 'is_numeric', 'in_array', 'array_key_exists', 'htmlspecialchars', 'htmlentities', 'escapeshellarg', 'escapeshellcmd', 'wp_verify_nonce', 'check_admin_referer', 'wp_hash', 'json_encode', 'wp_json_encode', 'filter_var', 'ctype_digit', 'ctype_alnum', 'preg_match', 'wp_validate_redirect', 'wp_safe_redirect' );

	const WEIGHTS = array( 'eval_dynamic' => 2, 'hidden_name' => 2, 'decode_chain' => 1, 'long_encoded' => 1, 'hex_escapes' => 1, 'chr_chain' => 1, 'self_hiding' => 1, 'variable_variables' => 1, 'shell' => 1 );

	/** @var array Compact tokens: [ id, text, line ]. */
	private static $t = array();

	/** @var array Variable => flags. */
	private static $taint = array();

	/** @var array Findings. */
	private static $found = array();

	/** @var array Weak indicator kind => first line. */
	private static $weak = array();

	/** @return string[] Function names malware hides. */
	private static function dangerous() {
		return array_merge( self::EXEC, self::SHELL, array( 'base64_decode', 'gzinflate', 'str_rot13', 'preg_replace', 'file_put_contents', 'move_uploaded_file', 'call_user_func' ) );
	}

	/**
	 * @param string $code PHP source.
	 * @return array Findings: category, severity, match_type, threat_name, reason, line.
	 */
	public static function analyze( $code ) {
		if ( false === strpos( $code, '<?' ) ) {
			return array();
		}
		self::$t     = array();
		self::$taint = array();
		self::$found = array();
		self::$weak  = array();
		$line        = 1;
		foreach ( token_get_all( $code ) as $tok ) {
			if ( is_array( $tok ) ) {
				$line = $tok[2];
				if ( in_array( $tok[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true ) ) {
					continue;
				}
				self::$t[] = array( $tok[0], $tok[1], $tok[2] );
			} else {
				self::$t[] = array( $tok, $tok, $line );
			}
		}
		self::walk();
		self::literals();
		self::combine();
		return self::$found;
	}

	/** Lower-case function name of a call at $i, or ''. */
	private static function callee( $i ) {
		$tok   = self::$t[ $i ];
		$names = array( T_STRING, T_EVAL, T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE );
		if ( defined( 'T_NAME_FULLY_QUALIFIED' ) ) {
			$names[] = T_NAME_FULLY_QUALIFIED;
		}
		if ( ! in_array( $tok[0], $names, true ) ) {
			return '';
		}
		$prev = $i > 0 ? self::$t[ $i - 1 ][0] : null;
		$skip = array( T_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW, T_CONST );
		if ( defined( 'T_NULLSAFE_OBJECT_OPERATOR' ) ) {
			$skip[] = T_NULLSAFE_OBJECT_OPERATOR;
		}
		if ( in_array( $prev, $skip, true ) ) {
			return ''; // Method call, declaration or class constant.
		}
		$name = strtolower( ltrim( $tok[1], '\\' ) );
		if ( in_array( $tok[0], array( T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE ), true ) ) {
			return 'include';
		}
		return isset( self::$t[ $i + 1 ] ) && '(' === self::$t[ $i + 1 ][0] ? $name : '';
	}

	/** Index of the token closing the bracket opened at $open. */
	private static function close( $open ) {
		$depth = 0;
		$n     = count( self::$t );
		for ( $i = $open; $i < $n; $i++ ) {
			$c = self::$t[ $i ][0];
			if ( '(' === $c || '[' === $c || '{' === $c || T_CURLY_OPEN === $c || T_DOLLAR_OPEN_CURLY_BRACES === $c ) {
				++$depth;
			} elseif ( ')' === $c || ']' === $c || '}' === $c ) {
				if ( --$depth <= 0 ) {
					return $i;
				}
			}
		}
		return $n - 1;
	}

	/** End of the statement starting at $i (the ";" at depth 0, or a closing bracket). */
	private static function statement_end( $i ) {
		$depth = 0;
		$n     = count( self::$t );
		for ( ; $i < $n; $i++ ) {
			$c = self::$t[ $i ][0];
			if ( '(' === $c || '[' === $c || '{' === $c ) {
				++$depth;
			} elseif ( ')' === $c || ']' === $c || '}' === $c ) {
				if ( --$depth < 0 ) {
					return $i;
				}
			} elseif ( T_CLOSE_TAG === $c || ( 0 === $depth && ( ';' === $c || ',' === $c ) ) ) {
				return $i;
			}
		}
		return $n;
	}

	/** End of the first argument of a call whose "(" is at $open. */
	private static function first_arg_end( $open ) {
		$depth = 0;
		$n     = count( self::$t );
		for ( $i = $open + 1; $i < $n; $i++ ) {
			$c = self::$t[ $i ][0];
			if ( '(' === $c || '[' === $c || '{' === $c ) {
				++$depth;
			} elseif ( ')' === $c || ']' === $c || '}' === $c ) {
				if ( --$depth < 0 ) {
					return $i;
				}
			} elseif ( ',' === $c && 0 === $depth ) {
				return $i;
			}
		}
		return $n;
	}

	/** @return int[] [ start, end ) of argument $n of a call whose "(" is at $open, or null. */
	private static function arg_range( $open, $n ) {
		$start = $open + 1;
		for ( $k = 0; $k < $n; $k++ ) {
			$end = self::first_arg_end( $start - 1 );
			if ( ! isset( self::$t[ $end ] ) || ',' !== self::$t[ $end ][0] ) {
				return null;
			}
			$start = $end + 1;
		}
		return array( $start, self::first_arg_end( $start - 1 ) );
	}

	/**
	 * Whether a range starts with a fixed part (a constant, __DIR__, a function call
	 * or a non-empty literal) or joins a non-empty literal before a variable part:
	 * request input then only picks a suffix ('handle_' . $x, WP_PLUGIN_DIR . "/$p").
	 */
	private static function prefixed( $a, $b ) {
		while ( isset( self::$t[ $a ] ) && '(' === self::$t[ $a ][0] ) {
			++$a;
		}
		if ( ! isset( self::$t[ $a ] ) ) {
			return false;
		}
		$first = self::$t[ $a ];
		if ( in_array( $first[0], array( T_STRING, T_DIR, T_FILE ), true ) || ( '"' === $first[0] && isset( self::$t[ $a + 1 ] ) && T_ENCAPSED_AND_WHITESPACE === self::$t[ $a + 1 ][0] ) ) {
			return true;
		}
		for ( $i = $a; $i < $b && isset( self::$t[ $i + 1 ] ); $i++ ) {
			if ( T_CONSTANT_ENCAPSED_STRING === self::$t[ $i ][0] && strlen( self::$t[ $i ][1] ) > 2 && '.' === self::$t[ $i + 1 ][0] ) {
				return true;
			}
		}
		return false;
	}

	/** Whether a callback argument defines a closure (what its body reads is not the callback name). */
	private static function closure( $a, $b ) {
		for ( $i = $a; $i < $b && isset( self::$t[ $i ] ); $i++ ) {
			if ( in_array( self::$t[ $i ][0], array( T_FUNCTION, T_FN ), true ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether request input in a callback only picks a suffix of a fixed name:
	 * 'handle_' . $x, or array( __CLASS__, "action_$x" ) with a fixed method prefix.
	 */
	private static function fixed_callback( $a, $b ) {
		if ( isset( self::$t[ $a ] ) && ( T_ARRAY === self::$t[ $a ][0] || '[' === self::$t[ $a ][0] ) ) {
			$open   = T_ARRAY === self::$t[ $a ][0] ? $a + 1 : $a;
			$method = self::arg_range( $open, 1 );
			$object = self::flags( $open + 1, self::first_arg_end( $open ) );
			return $method && ! $object['request'] && self::prefixed( $method[0], $method[1] );
		}
		return self::prefixed( $a, $b );
	}

	/** @return string Unquoted value of a string literal token. */
	private static function literal( $text ) {
		return stripcslashes( substr( $text, 1, -1 ) );
	}

	/**
	 * What a token range contains.
	 *
	 * @return array request, decoded (count), hidden, named, dynamic, remote, chr (count).
	 */
	private static function flags( $a, $b ) {
		$f      = array( 'request' => false, 'decoded' => 0, 'hidden' => false, 'named' => '', 'dynamic' => false, 'remote' => false, 'chr' => 0 );
		$concat = array();
		for ( $i = $a; $i < $b && isset( self::$t[ $i ] ); $i++ ) {
			$tok = self::$t[ $i ];
			$id  = $tok[0];
			if ( ( T_ISSET === $id || T_EMPTY === $id ) && isset( self::$t[ $i + 1 ] ) && '(' === self::$t[ $i + 1 ][0] ) {
				$i = self::close( $i + 1 ); // isset() and empty() only test the value.
				continue;
			}
			if ( in_array( $id, array( T_INT_CAST, T_DOUBLE_CAST, T_BOOL_CAST ), true ) ) {
				$i += isset( self::$t[ $i + 1 ] ) && T_VARIABLE === self::$t[ $i + 1 ][0] ? 1 : 0;
				continue; // A cast value is clean.
			}
			if ( T_VARIABLE === $id ) {
				$f['dynamic'] = true;
				$next         = isset( self::$t[ $i + 2 ] ) && '[' === self::$t[ $i + 1 ][0] ? self::$t[ $i + 2 ] : null;
				if ( in_array( $tok[1], self::INPUT, true ) ) {
					$f['request'] = true;
				} elseif ( '$_SERVER' === $tok[1] && $next && T_CONSTANT_ENCAPSED_STRING === $next[0] && 0 === strpos( self::literal( $next[1] ), 'HTTP_' ) ) {
					$f['request'] = true; // Request headers.
				} elseif ( '$GLOBALS' === $tok[1] && $next && T_CONSTANT_ENCAPSED_STRING === $next[0] && in_array( '$' . self::literal( $next[1] ), self::INPUT, true ) ) {
					$f['request'] = true;
				} elseif ( isset( self::$taint[ $tok[1] ] ) ) {
					$f = self::merge( $f, self::$taint[ $tok[1] ] );
				}
				if ( ! in_array( $tok[1], self::INPUT, true ) && ! in_array( $tok[1], array( '$_SERVER', '$GLOBALS' ), true ) ) {
					// $table[ $_GET['k'] ]: request input only picks an entry of an existing table.
					while ( isset( self::$t[ $i + 1 ] ) && '[' === self::$t[ $i + 1 ][0] ) {
						$i = self::close( $i + 1 );
					}
				}
				continue;
			}
			$name = self::callee( $i );
			if ( '' !== $name ) {
				$f['dynamic'] = true;
				if ( in_array( $name, self::SANITIZERS, true ) || 0 === strpos( $name, 'sanitize_' ) || 0 === strpos( $name, 'esc_' ) ) {
					$i = self::close( $i + 1 ); // Sanitized: its arguments do not count.
					continue;
				}
				if ( in_array( $name, self::DECODERS, true ) ) {
					++$f['decoded'];
				} elseif ( 'chr' === $name ) {
					++$f['chr'];
				}
				continue;
			}
			if ( T_CONSTANT_ENCAPSED_STRING === $id ) {
				$v  = self::literal( $tok[1] );
				$lv = strtolower( $v );
				if ( in_array( $lv, self::dangerous(), true ) ) {
					$f['named'] = $lv;
				}
				if ( in_array( strrev( $lv ), self::dangerous(), true ) || in_array( str_rot13( $lv ), self::dangerous(), true ) ) {
					$f['hidden'] = true;
				}
				if ( preg_match( '#^(https?|ftp|data|expect)://|^php://input#i', $v ) ) {
					$f['remote'] = true;
				}
				$concat[] = $lv;
				continue;
			}
			if ( '.' !== $id && $concat ) {
				$joined = implode( '', $concat );
				if ( count( $concat ) > 1 && in_array( $joined, self::dangerous(), true ) ) {
					$f['hidden'] = true; // 'sys' . 'tem'
				}
				$concat = array();
			}
		}
		if ( count( $concat ) > 1 && in_array( implode( '', $concat ), self::dangerous(), true ) ) {
			$f['hidden'] = true;
		}
		return $f;
	}

	private static function merge( $a, $b ) {
		return array(
			'request' => $a['request'] || $b['request'],
			'decoded' => $a['decoded'] + $b['decoded'],
			'hidden'  => $a['hidden'] || $b['hidden'],
			'named'   => $a['named'] ? $a['named'] : $b['named'],
			'dynamic' => true,
			'remote'  => $a['remote'] || $b['remote'],
			'chr'     => $a['chr'] + $b['chr'],
		);
	}

	private static function add( $category, $severity, $name, $reason, $line ) {
		self::$found[] = array(
			'category'    => $category,
			'severity'    => $severity,
			'match_type'  => 'heuristic',
			'threat_name' => 'Heuristic: ' . $name,
			'reason'      => $reason,
			'line'        => $line,
		);
	}

	private static function weak( $kind, $line ) {
		if ( ! isset( self::$weak[ $kind ] ) ) {
			self::$weak[ $kind ] = $line;
		}
	}

	private static function walk() {
		$n    = count( self::$t );
		$hide = 0;
		$vv   = 0;
		$tick = false;
		for ( $i = 0; $i < $n; $i++ ) {
			$tok  = self::$t[ $i ];
			$line = $tok[2];

			// Assignments: remember what a variable holds.
			if ( T_VARIABLE === $tok[0] && isset( self::$t[ $i + 1 ] ) && ( '=' === self::$t[ $i + 1 ][0] || T_CONCAT_EQUAL === self::$t[ $i + 1 ][0] ) ) {
				$start = isset( self::$t[ $i + 2 ] ) && T_STATIC === self::$t[ $i + 2 ][0] ? $i + 3 : $i + 2;
				if ( isset( self::$t[ $start ] ) && in_array( self::$t[ $start ][0], array( T_FUNCTION, T_FN ), true ) ) {
					unset( self::$taint[ $tok[1] ] ); // A closure: what its body reads is not its name.
					continue;
				}
				$f = self::flags( $i + 2, self::statement_end( $i + 2 ) );
				if ( T_CONCAT_EQUAL === self::$t[ $i + 1 ][0] && isset( self::$taint[ $tok[1] ] ) ) {
					$f = self::merge( self::$taint[ $tok[1] ], $f );
				}
				if ( $f['request'] || $f['decoded'] || $f['hidden'] || $f['named'] ) {
					$f['prefixed']          = self::prefixed( $i + 2, self::statement_end( $i + 2 ) );
					self::$taint[ $tok[1] ] = $f;
				} else {
					unset( self::$taint[ $tok[1] ] );
				}
				continue;
			}

			// Variable variables.
			if ( '$' === $tok[0] ) {
				++$vv;
			}

			// Backtick shell execution.
			if ( '`' === $tok[0] ) {
				$tick = ! $tick;
				if ( $tick ) {
					$end = $i + 1;
					while ( $end < $n && '`' !== self::$t[ $end ][0] ) {
						++$end;
					}
					$f = self::flags( $i + 1, $end );
					if ( $f['request'] ) {
						self::add( 'shell', 'critical', 'request command', __( 'A system command (backtick operator) is built from request input.', 'manpreetdev-web-logs' ), $line );
					} else {
						self::weak( 'shell', $line );
					}
				}
				continue;
			}

			// Dynamic calls: $f(...), $_GET['f'](...).
			if ( T_VARIABLE === $tok[0] ) {
				$j = $i + 1;
				while ( isset( self::$t[ $j ] ) && '[' === self::$t[ $j ][0] ) {
					$j = self::close( $j ) + 1;
				}
				if ( isset( self::$t[ $j ] ) && '(' === self::$t[ $j ][0] && ( 0 === $i || ! in_array( self::$t[ $i - 1 ][0], array( T_FUNCTION, T_OBJECT_OPERATOR, T_DOUBLE_COLON, T_NEW ), true ) ) ) {
					$callee = self::flags( $i, $j );
					$args   = self::flags( $j + 1, self::close( $j ) );
					if ( isset( self::$taint[ $tok[1] ] ) && ! empty( self::$taint[ $tok[1] ]['prefixed'] ) ) {
						$callee['request'] = false;
					}
					if ( $callee['request'] ) {
						self::add( 'backdoor', 'critical', 'request function name', __( 'The name of the function to call is taken from request input: whoever sends the request decides what runs.', 'manpreetdev-web-logs' ), $line );
					} elseif ( $callee['hidden'] || $callee['decoded'] ) {
						self::add( 'code_execution', 'high', 'hidden dynamic call', __( 'A dangerous function name is hidden (split, reversed or encoded) and then called.', 'manpreetdev-web-logs' ), $line );
					} elseif ( $callee['named'] && in_array( $callee['named'], array_merge( self::EXEC, self::SHELL ), true ) && $args['request'] ) {
						self::add( 'backdoor', 'critical', 'request to dangerous call', __( 'A code or command function is called through a variable with request input.', 'manpreetdev-web-logs' ), $line );
					}
				}
				continue;
			}

			$name = self::callee( $i );
			if ( '' === $name ) {
				continue;
			}
			if ( 'include' === $name ) {
				$end = self::statement_end( $i + 1 );
				$f   = self::flags( $i + 1, $end );
				if ( $f['request'] && ! self::prefixed( $i + 1, $end ) ) {
					self::add( 'file_inclusion', 'high', 'request include', __( 'A file is included from a path that request input controls (local or remote file inclusion).', 'manpreetdev-web-logs' ), $line );
				} elseif ( $f['decoded'] || $f['remote'] ) {
					self::add( 'file_inclusion', 'high', 'remote or decoded include', __( 'Code is included from a remote URL, an input stream or decoded data.', 'manpreetdev-web-logs' ), $line );
				}
				continue;
			}
			$open  = $i + 1;
			$close = self::close( $open );
			$f     = self::flags( $open + 1, $close );

			if ( 'eval' === $name || 'assert' === $name ) {
				if ( $f['request'] ) {
					self::add( 'backdoor', 'critical', 'request code execution', __( 'Request input is executed as PHP code.', 'manpreetdev-web-logs' ), $line );
				} elseif ( $f['decoded'] || $f['hidden'] ) {
					self::add( 'code_execution', 'critical', 'decoded code execution', __( 'Decoded or hidden data is executed as PHP code.', 'manpreetdev-web-logs' ), $line );
				} elseif ( 'eval' === $name && $f['dynamic'] ) {
					self::weak( 'eval_dynamic', $line );
				}
			} elseif ( 'create_function' === $name ) {
				if ( $f['request'] ) {
					self::add( 'backdoor', 'critical', 'request code execution', __( 'create_function() builds code from request input.', 'manpreetdev-web-logs' ), $line );
				} elseif ( $f['decoded'] || $f['hidden'] ) {
					self::add( 'code_execution', 'high', 'decoded code execution', __( 'create_function() builds code from decoded data.', 'manpreetdev-web-logs' ), $line );
				} else {
					self::weak( 'eval_dynamic', $line );
				}
			} elseif ( in_array( $name, self::SHELL, true ) ) {
				if ( $f['request'] ) {
					self::add( 'shell', 'critical', 'request command', __( 'A system command is built from request input.', 'manpreetdev-web-logs' ), $line );
				} elseif ( $f['decoded'] || $f['hidden'] ) {
					self::add( 'shell', 'high', 'decoded command', __( 'A system command is built from decoded or hidden data.', 'manpreetdev-web-logs' ), $line );
				} else {
					self::weak( 'shell', $line );
				}
			} elseif ( isset( self::CALLBACKS[ $name ] ) && null !== ( $range = self::arg_range( $open, self::CALLBACKS[ $name ] ) ) && ! self::closure( $range[0], $range[1] ) ) {
				$cb = self::flags( $range[0], $range[1] );
				if ( $cb['request'] && self::fixed_callback( $range[0], $range[1] ) ) {
					$cb['request'] = false; // Request input picks a suffix of a fixed name.
				}
				if ( $cb['request'] ) {
					self::add( 'backdoor', 'critical', 'request callback', __( 'The callback to run is taken from request input.', 'manpreetdev-web-logs' ), $line );
				} elseif ( $cb['hidden'] || $cb['decoded'] ) {
					self::add( 'code_execution', 'high', 'hidden callback', __( 'A hidden or decoded function name is used as a callback.', 'manpreetdev-web-logs' ), $line );
				} elseif ( $cb['named'] && in_array( $cb['named'], array_merge( self::EXEC, self::SHELL ), true ) ) {
					if ( $f['request'] ) {
						self::add( 'backdoor', 'critical', 'request to dangerous callback', __( 'A code or command function runs as a callback on request input.', 'manpreetdev-web-logs' ), $line );
					} else {
						self::weak( 'shell', $line );
					}
				}
			} elseif ( 'preg_replace' === $name ) {
				$first = $open + 1;
				if ( isset( self::$t[ $first ] ) && T_CONSTANT_ENCAPSED_STRING === self::$t[ $first ][0] ) {
					$re  = self::literal( self::$t[ $first ][1] );
					$end = '' !== $re ? strrpos( $re, $re[0] ) : false;
					if ( $end && preg_match( '/^[a-zA-Z]*e[a-zA-Z]*$/', substr( $re, $end + 1 ) ) && ! ctype_alnum( $re[0] ) ) {
						self::add( 'code_execution', $f['request'] ? 'critical' : 'high', 'preg_replace /e', __( 'preg_replace() with the /e modifier executes the replacement as PHP code.', 'manpreetdev-web-logs' ), $line );
					}
				}
			} elseif ( 'file_put_contents' === $name || 'move_uploaded_file' === $name ) {
				$dest = 'file_put_contents' === $name ? self::flags( $open + 1, self::first_arg_end( $open ) ) : null;
				if ( 'move_uploaded_file' === $name ) {
					$second = self::first_arg_end( $open );
					$dest   = self::flags( $second + 1, $close );
				}
				if ( $dest['request'] ) {
					self::add( 'uploader', 'file_put_contents' === $name && $f['request'] ? 'critical' : 'high', 'request file write', __( 'A file is written to a location that request input chooses.', 'manpreetdev-web-logs' ), $line );
				}
			} elseif ( in_array( $name, self::DECODERS, true ) && $f['decoded'] > 0 ) {
				self::weak( 'decode_chain', $line );
			} elseif ( in_array( $name, array( 'error_reporting', 'set_time_limit', 'ignore_user_abort', 'ini_set' ), true ) ) {
				$arg = isset( self::$t[ $open + 1 ] ) ? strtolower( trim( self::$t[ $open + 1 ][1], '\'"' ) ) : '';
				if ( ( 'ini_set' === $name && in_array( $arg, array( 'display_errors', 'log_errors', 'error_log' ), true ) ) || ( 'ini_set' !== $name && in_array( $arg, array( '0', 'true', '1' ), true ) ) ) {
					++$hide;
				}
			}
			if ( $f['chr'] >= 15 ) {
				self::weak( 'chr_chain', $line );
			}
		}
		if ( $hide >= 3 ) {
			self::weak( 'self_hiding', 1 );
		}
		if ( $vv >= 5 ) {
			self::weak( 'variable_variables', 1 );
		}
	}

	/** Literal-level signs: long encoded blobs, escape-heavy strings, hidden names. */
	private static function literals() {
		foreach ( self::$t as $tok ) {
			if ( T_CONSTANT_ENCAPSED_STRING !== $tok[0] && T_ENCAPSED_AND_WHITESPACE !== $tok[0] ) {
				continue;
			}
			$raw = $tok[1];
			if ( strlen( $raw ) > 1000 && preg_match( '/[A-Za-z0-9+\/=]{1000,}/', $raw ) ) {
				self::weak( 'long_encoded', $tok[2] );
			}
			if ( preg_match_all( '/\\\\x[0-9a-fA-F]{2}|\\\\[0-7]{3}/', $raw ) > 30 ) {
				self::weak( 'hex_escapes', $tok[2] );
			}
			if ( T_CONSTANT_ENCAPSED_STRING === $tok[0] ) {
				$lv = strtolower( self::literal( $raw ) );
				if ( strlen( $lv ) > 3 && ( in_array( strrev( $lv ), self::dangerous(), true ) || in_array( str_rot13( $lv ), self::dangerous(), true ) ) && ! in_array( $lv, self::dangerous(), true ) ) {
					self::weak( 'hidden_name', $tok[2] );
				}
			}
		}
	}

	/** Several weak signs together make a finding; one alone never does. */
	private static function combine() {
		$w = self::$weak;
		if ( ! $w ) {
			return;
		}
		$obf = array_intersect_key( $w, array_flip( array( 'decode_chain', 'long_encoded', 'hex_escapes', 'hidden_name', 'chr_chain' ) ) );
		if ( isset( $w['eval_dynamic'] ) && $obf ) {
			self::add( 'code_execution', 'high', 'obfuscated eval', sprintf( /* translators: %s: indicator names */ __( 'eval() runs dynamic code in a file that also hides code (%s).', 'manpreetdev-web-logs' ), implode( ', ', array_keys( $obf ) ) ), $w['eval_dynamic'] );
			return;
		}
		$score = 0;
		foreach ( array_keys( $w ) as $kind ) {
			$score += self::WEIGHTS[ $kind ];
		}
		if ( $score >= 3 ) {
			$line = min( $w );
			self::add( 'obfuscation', $score >= 4 ? 'medium' : 'low', 'several obfuscation signs', sprintf( /* translators: %s: indicator names */ __( 'Several signs of hidden or obfuscated code: %s. Each can be legitimate on its own.', 'manpreetdev-web-logs' ), implode( ', ', array_keys( $w ) ) ), $line );
		}
	}
}
