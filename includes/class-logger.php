<?php
/**
 * Central event processing: validate → normalize → attribute source → mask →
 * exclude → deduplicate → store → notify. Never throws and never blocks the
 * WordPress operation that produced the event.
 *
 * Internal use:   MDWL_Logger::log( array( 'event_key' => 'user.login_failed', ... ) );
 * Other plugins:  do_action( 'mdwl_log', array( 'event_key' => 'myplugin.thing_done', ... ) );
 *
 * Event fields (only event_key is required):
 *   event_key, event_category, event_action, object_type, object_id, user_id,
 *   username, description, old_values, new_values, source, status, meta (array),
 *   dedupe (bool, default true).
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Logger {

	const STATUSES        = array( 'success', 'failure', 'info', 'warning' );
	const MAX_META        = 50;
	const MAX_JSON_BYTES  = 65000;
	const ERROR_TRANSIENT = 'mdwl_last_log_error';

	/** Sources that are not a plugin or theme slug. */
	const RESERVED_SOURCES = array( 'core', 'unknown', 'wp-cli' );

	private static $request_id;
	private static $seen         = array();
	private static $registry     = array();
	private static $source_stack = array();
	private static $logging      = false;

	/** @var string|null Original UTC time while MDWL_Logger::import() runs. */
	private static $import = null;
	private static $error_saved  = false;

	/** @var callable[] Event registrations waiting for translations (see register_events()). */
	private static $pending = array();

	/**
	 * Record an event.
	 *
	 * @param array      $event       Event fields.
	 * @param array|null $attribution Internal: [ source, method ] resolved earlier with
	 *                                resolve_source(), for events emitted after the fact
	 *                                (e.g. meta changes grouped at shutdown).
	 * @return int|false Log ID (the original ID for a duplicate), or false when not stored.
	 */
	public static function log( $event, $attribution = null ) {
		// Re-entrancy guard: anything this method triggers (option writes, hooks) is never logged.
		if ( self::$logging || ! is_array( $event ) || ! MDWL_Database::ready() || get_transient( MDWL_Database::FAILED_TRANSIENT ) ) {
			return false;
		}
		self::$logging = true;
		try {
			return self::process( $event, $attribution );
		} catch ( Throwable $e ) {
			self::record_error( $e->getMessage() );
			return false;
		} finally {
			self::$logging = false;
		}
	}

	/**
	 * Record an event imported from a plugin's own log, through the same pipeline
	 * (validation, masking, exclusions, disabled plugins). It keeps its original
	 * time and source, is marked source_method = import, and takes nothing from the
	 * current request: no current user, IP address, user agent or request ID.
	 * Alerts ignore imported events.
	 *
	 * @param array  $event      Event (user_id / username only if the original log names them).
	 * @param string $created_at Original time, UTC.
	 * @param string $source     Responsible plugin, e.g. plugin:woocommerce.
	 * @return int|false Log ID.
	 */
	public static function import( $event, $created_at, $source ) {
		$ts = is_string( $created_at ) ? strtotime( $created_at . ' UTC' ) : false;
		if ( ! $ts || ! is_array( $event ) || ! self::clean_source( $source ) ) {
			return false;
		}
		self::$import    = gmdate( 'Y-m-d H:i:s', $ts );
		$event['dedupe'] = false;
		try {
			return self::log( $event, array( self::clean_source( $source ), 'import' ) );
		} finally {
			self::$import = null;
		}
	}

	/**
	 * Register a known event type. A registered source becomes the attributed
	 * source for that event unless the event names one explicitly.
	 *
	 * @param string $event_key Event key, e.g. myplugin.thing_done.
	 * @param array  $args      source, event_category, event_action, label, support_level.
	 * @return bool
	 */
	public static function register_event( $event_key, $args = array() ) {
		$key = self::clean_event_key( $event_key );
		if ( ! $key || ! is_array( $args ) ) {
			return false;
		}
		$source = isset( $args['source'] ) ? self::clean_source( $args['source'] ) : '';
		self::$registry[ $key ] = array(
			'source'         => $source,
			'event_category' => isset( $args['event_category'] ) ? self::clean_slug( $args['event_category'] ) : '',
			'event_action'   => isset( $args['event_action'] ) ? self::clean_slug( $args['event_action'] ) : '',
			'label'          => isset( $args['label'] ) ? sanitize_text_field( (string) $args['label'] ) : '',
			'support_level'  => isset( $args['support_level'] ) && in_array( $args['support_level'], array( 'supported', 'partial', 'unsupported' ), true ) ? $args['support_level'] : 'supported',
		);
		return true;
	}

	/**
	 * Register event types whose labels are translated. WordPress 6.7+ warns when
	 * translations load before after_setup_theme, so the callback waits until then.
	 * If an event is logged earlier, pending registrations run first, so categories,
	 * labels and registered sources are always applied.
	 *
	 * @param callable $callback Calls register_event().
	 */
	public static function register_events( $callback ) {
		if ( did_action( 'after_setup_theme' ) ) {
			call_user_func( $callback );
			return;
		}
		if ( ! self::$pending ) {
			add_action( 'after_setup_theme', array( __CLASS__, 'flush_pending' ), 0 );
		}
		self::$pending[] = $callback;
	}

	public static function flush_pending() {
		while ( self::$pending ) {
			call_user_func( array_shift( self::$pending ) );
		}
	}

	/** @return array Registered event types keyed by event key. */
	public static function registered_events() {
		self::flush_pending();
		return self::$registry;
	}

	/**
	 * Integrations wrap their work in push_source()/pop_source() so events
	 * raised inside are attributed to them.
	 *
	 * @param string $source e.g. plugin:woocommerce.
	 */
	public static function push_source( $source ) {
		self::$source_stack[] = self::clean_source( $source );
	}

	public static function pop_source() {
		array_pop( self::$source_stack );
	}

	/** One ID shared by every event in the current request. */
	public static function request_id() {
		if ( ! self::$request_id ) {
			self::$request_id = wp_generate_uuid4();
		}
		return self::$request_id;
	}

	/**
	 * @param array      $event       Raw event.
	 * @param array|null $attribution Pre-resolved [ source, method ].
	 * @return int|false
	 */
	private static function process( $event, $attribution ) {
		/**
		 * Filter a raw event before processing. Return false to drop it.
		 * Runs before masking, so anything a filter adds is still masked.
		 *
		 * @param array $event Raw event.
		 */
		$event = apply_filters( 'mdwl_pre_log_event', $event );
		if ( ! is_array( $event ) ) {
			return false;
		}

		$row = self::normalize( $event, $attribution );
		if ( ! $row || self::is_excluded( $row['event_key'] ) || MDWL_Discovery::is_disabled( $row['source'] ) ) {
			return false;
		}

		$fingerprint = '';
		if ( ! isset( $event['dedupe'] ) || false !== $event['dedupe'] ) {
			$fingerprint = md5( implode( "\0", array( $row['blog_id'], $row['event_key'], $row['object_type'], $row['object_id'], $row['user_id'], $row['username'], $row['status'], $row['source'], $row['description'], (string) $row['old_values'], (string) $row['new_values'] ) ) );
			if ( isset( self::$seen[ $fingerprint ] ) ) {
				return self::$seen[ $fingerprint ];
			}
		}

		global $wpdb;
		$suppress = $wpdb->suppress_errors( true );
		// Explicit formats: without them $wpdb applies core's field_types map, which
		// casts any column named object_id to an integer.
		$formats = array();
		foreach ( array_keys( $row ) as $column ) {
			$formats[] = in_array( $column, array( 'user_id', 'blog_id' ), true ) ? '%d' : '%s';
		}
		$inserted = $wpdb->insert( MDWL_Database::table( 'logs' ), $row, $formats ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$log_id   = (int) $wpdb->insert_id;
		if ( $inserted && isset( $event['meta'] ) && is_array( $event['meta'] ) ) {
			self::insert_meta( $log_id, $event['meta'] );
		}
		$wpdb->suppress_errors( $suppress );

		if ( ! $inserted ) {
			self::record_error( $wpdb->last_error ? $wpdb->last_error : 'Insert failed.' );
			return false;
		}

		if ( $fingerprint ) {
			// ponytail: per-request dedupe only; cross-request duplicates need a time-window query if they show up.
			if ( count( self::$seen ) >= 1000 ) {
				self::$seen = array();
			}
			self::$seen[ $fingerprint ] = $log_id;
		}

		/**
		 * Fires after an event is stored. Alerts and integrations hook in here.
		 *
		 * @param int   $log_id Log ID.
		 * @param array $row    Stored (masked) row.
		 */
		do_action( 'mdwl_event_logged', $log_id, $row );
		return $log_id;
	}

	/**
	 * Validate and normalize an event into a database row.
	 *
	 * @param array      $e           Raw event.
	 * @param array|null $attribution Pre-resolved [ source, method ].
	 * @return array|false
	 */
	private static function normalize( $e, $attribution = null ) {
		self::flush_pending();
		$key = isset( $e['event_key'] ) ? self::clean_event_key( $e['event_key'] ) : '';
		if ( ! $key ) {
			return false;
		}
		$parts = explode( '.', $key, 2 );
		$reg   = isset( self::$registry[ $key ] ) ? self::$registry[ $key ] : array();

		$category = isset( $e['event_category'] ) ? self::clean_slug( $e['event_category'] ) : '';
		if ( ! $category ) {
			$category = ! empty( $reg['event_category'] ) ? $reg['event_category'] : self::clean_slug( $parts[0] );
		}
		$action = isset( $e['event_action'] ) ? self::clean_slug( $e['event_action'] ) : '';
		if ( ! $action ) {
			$action = ! empty( $reg['event_action'] ) ? $reg['event_action'] : self::clean_slug( isset( $parts[1] ) ? $parts[1] : 'event' );
		}

		// Who.
		$user_id = isset( $e['user_id'] ) ? absint( $e['user_id'] ) : ( ! self::$import && function_exists( 'get_current_user_id' ) ? get_current_user_id() : 0 );
		$user    = $user_id ? get_userdata( $user_id ) : false;
		if ( $user ) {
			$username = $user->user_login;
		} else {
			$username = isset( $e['username'] ) && is_scalar( $e['username'] ) ? sanitize_user( (string) $e['username'] ) : '';
		}

		// What changed: keep only fields that differ, then mask.
		$old = array_key_exists( 'old_values', $e ) ? $e['old_values'] : null;
		$new = array_key_exists( 'new_values', $e ) ? $e['new_values'] : null;
		if ( is_array( $old ) && is_array( $new ) ) {
			list( $old, $new ) = self::diff( $old, $new );
		}

		$description = isset( $e['description'] ) && is_scalar( $e['description'] ) ? wp_strip_all_tags( (string) $e['description'] ) : '';
		$description = MDWL_Privacy::mask_string( $description );
		if ( ! is_string( $description ) ) {
			$description = self::encode( $description );
		}

		$status = isset( $e['status'] ) ? strtolower( (string) $e['status'] ) : 'success';
		if ( ! in_array( $status, self::STATUSES, true ) ) {
			$status = 'info';
		}

		list( $source, $method ) = self::valid_attribution( $attribution ) ? $attribution : self::attribute( $e, $key );

		$ua = '';
		if ( ! self::$import && MDWL_Plugin::setting( 'store_user_agent' ) && isset( $_SERVER['HTTP_USER_AGENT'] ) ) {
			$ua = sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		}

		return array(
			'event_key'      => $key,
			'event_category' => $category,
			'event_action'   => $action,
			'object_type'    => isset( $e['object_type'] ) ? self::clean_slug( $e['object_type'] ) : '',
			'object_id'      => isset( $e['object_id'] ) && is_scalar( $e['object_id'] ) ? mb_substr( preg_replace( '/[\x00-\x1F\x7F]/', '', (string) $e['object_id'] ), 0, 191 ) : '',
			'user_id'        => $user_id,
			'username'       => mb_substr( $username, 0, 60 ),
			'description'    => mb_substr( $description, 0, 2000 ),
			'old_values'     => self::encode_values( $old ),
			'new_values'     => self::encode_values( $new ),
			'source'         => $source,
			'source_method'  => $method,
			'status'         => $status,
			'ip_address'     => self::$import ? '' : self::client_ip(),
			'user_agent'     => mb_substr( $ua, 0, 255 ),
			'request_id'     => self::$import ? 'import' : self::request_id(),
			'blog_id'        => get_current_blog_id(),
			'created_at'     => self::$import ? self::$import : gmdate( 'Y-m-d H:i:s' ),
		);
	}

	/**
	 * Resolve the source for an event now, to pass to log() later.
	 *
	 * @param array $event Event (event_key optional).
	 * @return array [ source, method ]
	 */
	public static function resolve_source( $event ) {
		$key = isset( $event['event_key'] ) ? self::clean_event_key( $event['event_key'] ) : '';
		return self::attribute( $event, $key );
	}

	/**
	 * @param mixed $attribution Candidate [ source, method ].
	 */
	private static function valid_attribution( $attribution ) {
		return is_array( $attribution ) && 2 === count( $attribution )
			&& isset( $attribution[0], $attribution[1] )
			&& self::clean_source( $attribution[0] ) === $attribution[0]
			&& ( in_array( $attribution[1], array( 'explicit', 'registered', 'context', 'call_stack', 'request', 'fallback' ), true ) || ( 'import' === $attribution[1] && null !== self::$import ) );
	}

	/**
	 * Source attribution, strongest evidence first. Never guesses: with no
	 * evidence the result is core (only WordPress code ran) or unknown.
	 *
	 * @param array  $e   Raw event.
	 * @param string $key Normalized event key.
	 * @return array [ source, method ]
	 */
	private static function attribute( $e, $key ) {
		// 1. Explicit source given by an integration or the calling plugin.
		if ( isset( $e['source'] ) ) {
			$source = self::clean_source( $e['source'] );
			if ( $source ) {
				return array( $source, 'explicit' );
			}
		}
		// 2. Explicitly registered event source.
		if ( ! empty( self::$registry[ $key ]['source'] ) ) {
			return array( self::$registry[ $key ]['source'], 'registered' );
		}
		// 3a. Integration context (push_source).
		$context = array_filter( self::$source_stack );
		if ( $context ) {
			return array( end( $context ), 'context' );
		}
		// 3b. Plugin or theme code nearest to this call in the call stack.
		$stack = self::source_from_call_stack();
		if ( ! in_array( $stack, self::RESERVED_SOURCES, true ) ) {
			return array( $stack, 'call_stack' );
		}
		// 4. Request context / registered object ownership (supplied by discovery, Phase 3).
		/**
		 * Attribute an event from request context or object ownership.
		 * Return a source string (plugin:<slug>, theme:<slug>) only when there is real evidence.
		 *
		 * @param string|null $source Null when unattributed.
		 * @param array       $e      Raw event.
		 */
		$filtered = apply_filters( 'mdwl_attribute_source', null, $e );
		$filtered = is_string( $filtered ) ? self::clean_source( $filtered ) : '';
		if ( $filtered ) {
			return array( $filtered, 'request' );
		}
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return array( 'wp-cli', 'request' );
		}
		// 5. No evidence.
		return array( $stack, 'fallback' );
	}

	/**
	 * Walk the call stack from the innermost frame outwards and return the
	 * first plugin, mu-plugin or theme found (this plugin's own files are skipped).
	 *
	 * @return string plugin:<slug>, mu-plugin:<slug>, theme:<slug>, core, or unknown
	 *                (unknown when code outside WordPress ran, e.g. a symlinked plugin).
	 */
	public static function source_from_call_stack() {
		$own     = trailingslashit( wp_normalize_path( MDWL_PATH ) );
		$unknown = false;
		foreach ( debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS ) as $frame ) { // phpcs:ignore WordPress.PHP.DevelopmentFunctions
			if ( empty( $frame['file'] ) ) {
				continue;
			}
			$file = wp_normalize_path( $frame['file'] );
			if ( 0 === strpos( $file, $own ) ) {
				continue;
			}
			$source = self::source_from_file( $file );
			if ( ! in_array( $source, self::RESERVED_SOURCES, true ) ) {
				return $source;
			}
			$unknown = $unknown || 'unknown' === $source;
		}
		return $unknown ? 'unknown' : 'core';
	}

	/**
	 * Who called into a plugin's API: walk the call stack outwards, pass over this
	 * plugin and $through, and return the first other plugin, mu-plugin or theme.
	 *
	 * @param string $through Source whose code made the change, e.g. plugin:woocommerce.
	 * @return string|null The calling component; $through when no other component was
	 *                     involved; null when $through was not on the stack at all.
	 */
	public static function caller_of( $through ) {
		$own  = trailingslashit( wp_normalize_path( MDWL_PATH ) );
		$seen = false;
		foreach ( debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS ) as $frame ) { // phpcs:ignore WordPress.PHP.DevelopmentFunctions
			if ( empty( $frame['file'] ) || 0 === strpos( wp_normalize_path( $frame['file'] ), $own ) ) {
				continue;
			}
			$source = self::source_from_file( $frame['file'] );
			if ( $through === $source ) {
				$seen = true;
			} elseif ( MDWL_Discovery::is_component( $source ) ) {
				return $source;
			}
		}
		return $seen ? $through : null;
	}

	/**
	 * Which component defines a class or function, e.g. 'ACF' → plugin:advanced-custom-fields-pro.
	 * Integrations use it so their source matches whatever folder the plugin was installed in.
	 *
	 * @param string $name Class name, or function name prefixed with 'function:'.
	 * @return string Source, or '' when it is not defined or not inside a component.
	 */
	public static function source_of( $name ) {
		try {
			$ref = 0 === strpos( $name, 'function:' ) ? new ReflectionFunction( substr( $name, 9 ) ) : new ReflectionClass( $name );
		} catch ( ReflectionException $e ) {
			return '';
		}
		$source = $ref->getFileName() ? self::source_from_file( $ref->getFileName() ) : '';
		return MDWL_Discovery::is_component( $source ) ? $source : '';
	}

	/**
	 * Which component a PHP file belongs to, from its location.
	 *
	 * @param string $file Absolute path.
	 * @return string plugin:<slug>, mu-plugin:<slug>, theme:<slug>, core (inside the
	 *                WordPress directory), or unknown (outside it).
	 */
	public static function source_from_file( $file ) {
		static $dirs = null;
		if ( null === $dirs ) {
			$dirs = array(
				'mu-plugin' => trailingslashit( wp_normalize_path( WPMU_PLUGIN_DIR ) ),
				'plugin'    => trailingslashit( wp_normalize_path( WP_PLUGIN_DIR ) ),
				'theme'     => trailingslashit( wp_normalize_path( get_theme_root() ) ),
			);
		}
		$file = wp_normalize_path( $file );
		foreach ( $dirs as $type => $dir ) {
			if ( 0 === strpos( $file, $dir ) ) {
				return $type . ':' . self::slug_from_plugin_file( substr( $file, strlen( $dir ) ) );
			}
		}
		return 0 === strpos( $file, trailingslashit( wp_normalize_path( ABSPATH ) ) ) ? 'core' : 'unknown';
	}

	/**
	 * Which component defined a callback, found by reflection. The callback is never called.
	 *
	 * @param mixed $callback Callable.
	 * @return string Source as in source_from_file(), or '' when it cannot be determined.
	 */
	public static function source_from_callable( $callback ) {
		try {
			if ( is_string( $callback ) && false !== strpos( $callback, '::' ) ) {
				$callback = explode( '::', $callback, 2 );
			}
			if ( is_array( $callback ) && 2 === count( $callback ) ) {
				$ref = new ReflectionMethod( $callback[0], $callback[1] );
			} elseif ( $callback instanceof Closure || is_string( $callback ) ) {
				$ref = new ReflectionFunction( $callback );
			} elseif ( is_object( $callback ) && method_exists( $callback, '__invoke' ) ) {
				$ref = new ReflectionMethod( $callback, '__invoke' );
			} else {
				return '';
			}
			$file = $ref->getFileName();
		} catch ( Throwable $e ) {
			return '';
		}
		return $file ? self::source_from_file( $file ) : '';
	}

	/**
	 * Slug for a path relative to the plugins (or themes) directory:
	 * "woocommerce/woocommerce.php" → "woocommerce", "hello.php" → "hello".
	 *
	 * @param string $relative Relative path.
	 */
	public static function slug_from_plugin_file( $relative ) {
		$first = strtok( wp_normalize_path( $relative ), '/' );
		return self::clean_slug( preg_replace( '/\.php$/', '', (string) $first ), 150 );
	}
	/**
	 * Keep only the fields whose values changed.
	 *
	 * @param array $old Before.
	 * @param array $new After.
	 * @return array [ old, new ]
	 */
	public static function diff( $old, $new ) {
		$o = array();
		$n = array();
		foreach ( array_unique( array_merge( array_keys( $old ), array_keys( $new ) ) ) as $k ) {
			$a = array_key_exists( $k, $old ) ? $old[ $k ] : null;
			$b = array_key_exists( $k, $new ) ? $new[ $k ] : null;
			$same = ( is_scalar( $a ) || null === $a ) && ( is_scalar( $b ) || null === $b )
				? (string) $a === (string) $b
				: $a == $b; // phpcs:ignore Universal.Operators.StrictComparisons -- structural compare of arrays.
			if ( ! $same ) {
				if ( array_key_exists( $k, $old ) ) {
					$o[ $k ] = $a;
				}
				if ( array_key_exists( $k, $new ) ) {
					$n[ $k ] = $b;
				}
			}
		}
		return array( $o, $n );
	}

	/**
	 * @param mixed $values Values to mask and encode.
	 * @return string|null
	 */
	private static function encode_values( $values ) {
		if ( null === $values || array() === $values ) {
			return null;
		}
		return self::encode( MDWL_Privacy::mask( $values ) );
	}

	/**
	 * @param mixed $value Already-masked value.
	 * @return string JSON, capped in size.
	 */
	private static function encode( $value ) {
		$json = wp_json_encode( $value, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES );
		if ( false === $json ) {
			return '"[unserializable]"';
		}
		if ( strlen( $json ) > self::MAX_JSON_BYTES ) {
			return wp_json_encode( array( '_truncated' => true, '_bytes' => strlen( $json ) ) );
		}
		return $json;
	}

	/**
	 * @param int   $log_id Log ID.
	 * @param array $meta   Extra fields.
	 */
	private static function insert_meta( $log_id, $meta ) {
		global $wpdb;
		$meta   = MDWL_Privacy::mask( array_slice( $meta, 0, self::MAX_META, true ) );
		$values = array();
		foreach ( $meta as $k => $v ) {
			$key = mb_substr( sanitize_text_field( (string) $k ), 0, 191 );
			// One INSERT for all of an entry's metadata; NULL stays NULL.
			$values[] = null === $v
				? $wpdb->prepare( '(%d, %s, NULL)', $log_id, $key )
				: $wpdb->prepare( '(%d, %s, %s)', $log_id, $key, is_scalar( $v ) ? (string) $v : self::encode( $v ) );
		}
		if ( $values ) {
			$wpdb->query( 'INSERT INTO ' . MDWL_Database::table( 'log_meta' ) . ' (log_id, meta_key, meta_value) VALUES ' . implode( ', ', $values ) ); // phpcs:ignore WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery -- each row prepared above.
		}
	}

	/** Client IP per the ip_tracking setting (full, anonymized, off). Uses REMOTE_ADDR only; proxies can supply the real IP through the mdwl_client_ip filter. */
	private static function client_ip() {
		$mode = MDWL_Plugin::setting( 'ip_tracking' );
		if ( 'off' === $mode ) {
			return '';
		}
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? wp_unslash( $_SERVER['REMOTE_ADDR'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		/**
		 * Client IP. Forwarded headers are spoofable: only trust them behind a known proxy.
		 *
		 * @param string $ip REMOTE_ADDR.
		 */
		$ip = filter_var( trim( (string) apply_filters( 'mdwl_client_ip', $ip ) ), FILTER_VALIDATE_IP );
		if ( ! $ip ) {
			return '';
		}
		return 'anonymized' === $mode ? wp_privacy_anonymize_ip( $ip ) : $ip;
	}

	/**
	 * @param string $key Event key.
	 */
	private static function is_excluded( $key ) {
		foreach ( (array) MDWL_Plugin::setting( 'excluded_events' ) as $pattern ) {
			if ( is_string( $pattern ) && '' !== $pattern && fnmatch( $pattern, $key ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Remember the latest storage failure for the admin UI, once per request.
	 *
	 * @param string $message Error message.
	 */
	private static function record_error( $message ) {
		if ( self::$error_saved ) {
			return;
		}
		self::$error_saved = true;
		set_transient( self::ERROR_TRANSIENT, array( 'message' => mb_substr( wp_strip_all_tags( $message ), 0, 500 ), 'time' => time() ), DAY_IN_SECONDS );
	}

	/**
	 * @param mixed $key Raw event key.
	 * @return string Lowercase [a-z0-9_.-], max 100 chars, or '' when invalid.
	 */
	private static function clean_event_key( $key ) {
		if ( ! is_string( $key ) ) {
			return '';
		}
		$key = substr( preg_replace( '/[^a-z0-9_.\-]/', '_', strtolower( trim( $key ) ) ), 0, 100 );
		return '' === trim( $key, '._-' ) ? '' : $key;
	}

	/**
	 * @param mixed $value Raw value.
	 * @param int   $max   Max length.
	 */
	private static function clean_slug( $value, $max = 50 ) {
		return is_scalar( $value ) ? substr( preg_replace( '/[^a-z0-9_.\-]/', '_', strtolower( trim( (string) $value ) ) ), 0, $max ) : '';
	}

	/**
	 * Normalize a source to core, unknown, wp-cli, or type:slug. A bare slug is treated as a plugin slug.
	 *
	 * @param mixed $source Raw source.
	 * @return string Normalized source, or '' when invalid.
	 */
	private static function clean_source( $source ) {
		if ( ! is_string( $source ) ) {
			return '';
		}
		$source = strtolower( trim( $source ) );
		if ( in_array( $source, self::RESERVED_SOURCES, true ) ) {
			return $source;
		}
		if ( preg_match( '/^(plugin|mu-plugin|theme|dropin):([a-z0-9_.\-]{1,150})$/', $source ) ) {
			return $source;
		}
		if ( preg_match( '/^[a-z0-9_.\-]{1,150}$/', $source ) ) {
			return 'plugin:' . $source;
		}
		return '';
	}
}
