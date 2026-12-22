<?php
/**
 * Email monitoring: every wp_mail() call, recorded in the email log table.
 *
 * Observes only. Every callback returns its input unchanged, so delivery is
 * never modified or blocked. Order inside wp_mail():
 *   wp_mail filter (attempt: the row is prepared in memory)
 *   → pre_wp_mail (a non-null value means another plugin took over: "short_circuited", or "failed" for false)
 *   → phpmailer_init (the real sender is read)
 *   → wp_mail_succeeded ("accepted": the transport took it; NOT proof of delivery) or wp_mail_failed ("failed").
 * The row is written once, with its result. An attempt with no result by the end
 * of the request (fatal error, exit, hooks bypassed) is written as "attempted".
 *
 * Mail sent without wp_mail() (direct SMTP, provider APIs) is invisible here.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Email_Monitor {

	const STATUSES    = array( 'attempted', 'accepted', 'failed', 'short_circuited', 'delivered' );
	const PREVIEW_MAX = 300;
	const MAX_LIST    = 100; // Recipients, headers or attachments kept per email.
	const SELF        = 'plugin:manpreetdev-web-logs';

	/** @var array[] Open attempts, innermost last (wp_mail can nest: a callback may send mail). */
	private static $stack = array();
	/** @var array|null One-shot relation for the next email with this subject: [ type, id, details, subject ]. */
	private static $next = null;
	/** @var array[] Sticky relations (e.g. a form submission): [ type, id, [ email id => status ] ]. */
	private static $context = array();

	public static function init() {
		MDWL_Logger::register_events( array( __CLASS__, 'register_events' ) );

		add_filter( 'wp_mail', array( __CLASS__, 'attempt' ), PHP_INT_MAX );
		add_filter( 'pre_wp_mail', array( __CLASS__, 'short_circuit' ), PHP_INT_MAX, 2 );
		add_action( 'phpmailer_init', array( __CLASS__, 'phpmailer' ), PHP_INT_MAX );
		add_action( 'wp_mail_succeeded', array( __CLASS__, 'succeeded' ) );
		add_action( 'wp_mail_failed', array( __CLASS__, 'failed' ) );
		add_action( 'shutdown', array( __CLASS__, 'flush_open' ), PHP_INT_MAX );

		// What an email is about, from the filters that build core and WooCommerce emails just before wp_mail().
		add_filter( 'retrieve_password_notification_email', array( __CLASS__, 'relate_password_reset' ), PHP_INT_MAX, 4 );
		add_filter( 'wp_new_user_notification_email', array( __CLASS__, 'relate_new_user' ), PHP_INT_MAX, 2 );
		add_filter( 'wp_new_user_notification_email_admin', array( __CLASS__, 'relate_new_user_admin' ), PHP_INT_MAX, 2 );
		add_filter( 'password_change_email', array( __CLASS__, 'relate_password_changed' ), PHP_INT_MAX, 2 );
		add_filter( 'email_change_email', array( __CLASS__, 'relate_email_changed' ), PHP_INT_MAX, 2 );
		add_filter( 'woocommerce_mail_callback_params', array( __CLASS__, 'relate_woocommerce' ), PHP_INT_MAX, 2 );
	}

	/** Event types and their translated labels (run once translations may load). */
	public static function register_events() {
		MDWL_Logger::register_event( 'email.failed', array( 'event_category' => 'email', 'label' => __( 'Email not sent', 'manpreetdev-web-logs' ) ) );
	}

	/* ================================================================ Capture. */

	/**
	 * wp_mail filter: record the attempt.
	 *
	 * @param array $atts to, subject, message, headers, attachments.
	 * @return array Unchanged.
	 */
	public static function attempt( $atts ) {
		try {
			self::open( is_array( $atts ) ? $atts : array() );
		} catch ( Throwable $e ) {
			self::$stack[] = array( 'row' => null ); // Keep the stack balanced; never break sending.
		}
		return $atts;
	}

	/**
	 * pre_wp_mail filter: a non-null value means another plugin handled (or refused) the email.
	 *
	 * @param null|bool $return Short-circuit value.
	 * @param array     $atts   Email.
	 * @return null|bool Unchanged.
	 */
	public static function short_circuit( $return, $atts = array() ) {
		if ( null === $return || ! self::$stack ) {
			return $return;
		}
		$handlers = self::pre_wp_mail_handlers();
		$details  = array( 'pre_wp_mail_filters' => $handlers );
		if ( 1 === count( $handlers ) ) {
			$details['handled_by'] = $handlers[0]; // Only one component could have returned the value.
		}
		if ( false === $return ) {
			self::close( 'failed', __( 'Another plugin took over sending through the pre_wp_mail filter and reported a failure.', 'manpreetdev-web-logs' ), $details );
		} else {
			self::close( 'short_circuited', null, $details );
		}
		return $return;
	}

	/**
	 * phpmailer_init: read the sender WordPress and its filters settled on. Nothing is changed.
	 *
	 * @param PHPMailer\PHPMailer\PHPMailer $phpmailer Mailer.
	 */
	public static function phpmailer( $phpmailer ) {
		$i = count( self::$stack ) - 1;
		if ( $i >= 0 && is_object( $phpmailer ) && isset( $phpmailer->From ) ) {
			self::$stack[ $i ]['sender'] = '' !== (string) $phpmailer->FromName ? $phpmailer->FromName . ' <' . $phpmailer->From . '>' : (string) $phpmailer->From;
		}
	}

	/** @param array $mail_data Email as sent. */
	public static function succeeded( $mail_data ) {
		if ( ! self::$stack ) {
			self::attempt( $mail_data ); // wp_mail() was replaced but still fires the result actions.
		}
		self::close( 'accepted' );
	}

	/** @param WP_Error $error PHPMailer error. */
	public static function failed( $error ) {
		$data = is_wp_error( $error ) ? (array) $error->get_error_data() : array();
		if ( ! self::$stack ) {
			self::attempt( $data );
		}
		$details = isset( $data['phpmailer_exception_code'] ) ? array( 'exception_code' => (int) $data['phpmailer_exception_code'] ) : array();
		self::close( 'failed', is_wp_error( $error ) ? $error->get_error_message() : __( 'Unknown error', 'manpreetdev-web-logs' ), $details );
	}

	/**
	 * Insert the attempt row and push it on the stack.
	 *
	 * @param array $atts Email.
	 */
	private static function open( $atts ) {
		$source  = MDWL_Logger::source_from_call_stack();
		$subject = isset( $atts['subject'] ) && is_scalar( $atts['subject'] ) ? (string) $atts['subject'] : '';
		$rel     = null;
		if ( self::$next && self::subject_matches( self::$next[3], $subject ) ) {
			$rel = self::$next;
		} elseif ( self::$context ) {
			$rel = end( self::$context );
		}
		self::$next = null;
		// This plugin's own alert emails are never logged, so a failing alert cannot raise another alert.
		if ( ! MDWL_Database::ready() || MDWL_Discovery::is_disabled( $source ) || MDWL_Alerts::sending() ) {
			self::$stack[] = array( 'row' => null );
			return;
		}
		$headers = self::headers( isset( $atts['headers'] ) ? $atts['headers'] : '' );
		$from    = '';
		$to      = array( 'to' => self::addresses( isset( $atts['to'] ) ? $atts['to'] : '' ) );
		foreach ( $headers['raw'] as $h ) {
			if ( 'from' === $h[0] ) {
				$from = $h[1];
			} elseif ( 'cc' === $h[0] || 'bcc' === $h[0] ) {
				$to[ $h[0] ] = array_merge( isset( $to[ $h[0] ] ) ? $to[ $h[0] ] : array(), self::addresses( $h[1] ) );
			}
		}
		$files   = self::attachments( isset( $atts['attachments'] ) ? $atts['attachments'] : array() );
		$details = $rel && ! empty( $rel[2] ) ? $rel[2] : array();
		$now     = gmdate( 'Y-m-d H:i:s' );
		$row     = array(
			'source'              => $source,
			'recipients'          => self::json( array_filter( $to ) ),
			'sender'              => substr( MDWL_Privacy::mask_string( $from ), 0, 255 ),
			'subject'             => substr( MDWL_Privacy::mask_string( $subject ), 0, 1000 ),
			'headers'             => self::json( $headers['safe'] ),
			'attachments'         => self::json( $files['names'] ),
			'attachment_count'    => min( 65535, $files['count'] ),
			'status'              => 'attempted',
			'body_preview'        => MDWL_Plugin::setting( 'email_body_preview' ) && isset( $atts['message'] ) && is_scalar( $atts['message'] ) ? self::preview( (string) $atts['message'] ) : null,
			'related_object_type' => $rel ? $rel[0] : '',
			'related_object_id'   => $rel ? $rel[1] : '',
			'user_id'             => get_current_user_id(),
			'request_id'          => MDWL_Logger::request_id(),
			'blog_id'             => get_current_blog_id(),
			'details'             => $details ? self::json( $details ) : null,
			'created_at'          => $now,
			'updated_at'          => $now,
		);
		self::$stack[] = array(
			'row'        => $row,
			'ctx'        => count( self::$context ) - 1, // Open context (e.g. form submission) this email belongs to, or -1.
			'recipients' => count( $to, COUNT_RECURSIVE ) - count( $to ),
			'sender'     => '',
			'has_sender' => '' !== $from,
		);
	}

	/**
	 * Record the result of the innermost open attempt.
	 *
	 * @param string      $status  Email status.
	 * @param string|null $error   Error message.
	 * @param array       $details Extra details.
	 */
	private static function close( $status, $error = null, $details = array() ) {
		global $wpdb;
		$open = array_pop( self::$stack );
		if ( ! $open || empty( $open['row'] ) ) {
			return;
		}
		$row               = $open['row'];
		$row['status']     = $status;
		$row['updated_at'] = gmdate( 'Y-m-d H:i:s' );
		if ( null !== $error ) {
			$row['error_message'] = substr( MDWL_Privacy::mask_string( wp_strip_all_tags( (string) $error ) ), 0, 1000 );
		}
		if ( ! $open['has_sender'] && '' !== $open['sender'] ) {
			$row['sender'] = substr( $open['sender'], 0, 255 );
		}
		if ( $details ) {
			$row['details'] = self::json( array_merge( (array) json_decode( (string) $row['details'], true ), $details ) );
		}
		$suppress = $wpdb->suppress_errors( true );
		$ok       = $wpdb->insert( MDWL_Database::table( 'email_logs' ), $row ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->suppress_errors( $suppress );
		$id = $ok ? (int) $wpdb->insert_id : 0;
		if ( ! $id ) {
			return;
		}
		if ( $open['ctx'] >= 0 && isset( self::$context[ $open['ctx'] ] ) ) {
			self::$context[ $open['ctx'] ][2][ $id ] = $status;
		}
		$open['id']      = $id;
		$open['source']  = $row['source'];
		$open['subject'] = $row['subject'];
		if ( 'failed' === $status ) {
			MDWL_Logger::log(
				array(
					'event_key'   => 'email.failed',
					'object_type' => 'email',
					'object_id'   => (string) $open['id'],
					/* translators: 1: email subject, 2: error message */
					'description' => sprintf( __( 'Email "%1$s" was not sent: %2$s', 'manpreetdev-web-logs' ), $open['subject'], isset( $row['error_message'] ) ? $row['error_message'] : '' ),
					'status'      => 'failure',
					'source'      => $open['source'],
					'meta'        => array( 'email_log_id' => $open['id'], 'recipient_count' => $open['recipients'] ),
				)
			);
		}
	}

	/** shutdown: write attempts that never reported a result. */
	public static function flush_open() {
		while ( self::$stack ) {
			self::close( 'attempted' );
		}
	}

	/* ================================================================ Relations. */

	/**
	 * The next email with this subject is about this object.
	 *
	 * @param string $type    Object type.
	 * @param mixed  $id      Object id.
	 * @param array  $details e.g. [ 'email_type' => 'password_reset' ].
	 * @param string $subject Subject the email will have (guards against a relation outliving its email).
	 */
	public static function relate_next( $type, $id, $details, $subject ) {
		self::$next = array( $type, (string) $id, $details, (string) $subject );
	}

	/**
	 * Emails sent until end_context() are about this object (e.g. during a form submission).
	 *
	 * @param string $type Object type.
	 * @param mixed  $id   Object id.
	 */
	public static function begin_context( $type, $id ) {
		self::$context[] = array( $type, (string) $id, array() );
	}

	/** @return array email log id => status, for the emails sent since begin_context(). */
	public static function end_context() {
		$c = array_pop( self::$context );
		return $c ? $c[2] : array();
	}

	/** @internal Filter callbacks: each returns its first argument unchanged. */
	public static function relate_password_reset( $email, $key = '', $login = '', $user = null ) {
		return self::relate_user( $email, $user, 'password_reset' );
	}

	/** @internal */
	public static function relate_new_user( $email, $user = null ) {
		return self::relate_user( $email, $user, 'new_user' );
	}

	/** @internal */
	public static function relate_new_user_admin( $email, $user = null ) {
		return self::relate_user( $email, $user, 'new_user_admin_notice' );
	}

	/** @internal */
	public static function relate_password_changed( $email, $user = null ) {
		return self::relate_user( $email, $user, 'password_changed' );
	}

	/** @internal */
	public static function relate_email_changed( $email, $user = null ) {
		return self::relate_user( $email, $user, 'email_changed' );
	}

	/**
	 * @param array             $email Email array built by core (to, subject, message, headers).
	 * @param WP_User|array|null $user User object or user data array.
	 * @param string            $type  Email type.
	 */
	private static function relate_user( $email, $user, $type ) {
		$id = $user instanceof WP_User ? $user->ID : ( is_array( $user ) && isset( $user['ID'] ) ? $user['ID'] : 0 );
		if ( $id && is_array( $email ) && isset( $email['subject'] ) ) {
			self::relate_next( 'user', (int) $id, array( 'email_type' => $type ), $email['subject'] );
		}
		return $email;
	}

	/**
	 * @param array    $params [ to, subject, message, headers, attachments ].
	 * @param WC_Email $email  WooCommerce email.
	 */
	public static function relate_woocommerce( $params, $email = null ) {
		if ( is_array( $params ) && isset( $params[1] ) && is_object( $email ) ) {
			$object = isset( $email->object ) ? $email->object : null;
			$type   = '';
			$id     = 0;
			if ( $object instanceof WC_Order ) {
				list( $type, $id ) = array( 'shop_order', $object->get_id() );
			} elseif ( $object instanceof WC_Product ) {
				list( $type, $id ) = array( 'product', $object->get_id() );
			} elseif ( $object instanceof WP_User ) {
				list( $type, $id ) = array( 'user', $object->ID );
			} elseif ( is_a( $object, 'WC_Booking' ) ) {
				list( $type, $id ) = array( 'wc_booking', $object->get_id() );
			}
			self::relate_next( $type, $id ? $id : '', array( 'email_type' => isset( $email->id ) ? sanitize_key( $email->id ) : '' ), $params[1] );
		}
		return $params;
	}

	/* ================================================================ Parsing (no value leaves here unmasked). */

	/**
	 * @param string|string[] $value Comma-separated or list.
	 * @return string[]
	 */
	private static function addresses( $value ) {
		$list = is_array( $value ) ? $value : explode( ',', (string) $value );
		$out  = array();
		foreach ( $list as $a ) {
			$a = is_scalar( $a ) ? trim( (string) $a ) : '';
			if ( '' !== $a ) {
				$out[] = substr( $a, 0, 254 );
			}
		}
		return array_slice( $out, 0, self::MAX_LIST );
	}

	/**
	 * @param string|string[] $headers As given to wp_mail().
	 * @return array [ 'raw' => [ [ lowercase name, value ] ], 'safe' => [ "Name: value" ] ]
	 */
	private static function headers( $headers ) {
		$lines = is_array( $headers ) ? $headers : explode( "\n", str_replace( "\r\n", "\n", (string) $headers ) );
		$raw   = array();
		$safe  = array();
		foreach ( array_slice( $lines, 0, self::MAX_LIST ) as $line ) {
			if ( ! is_scalar( $line ) || false === strpos( (string) $line, ':' ) ) {
				continue;
			}
			list( $name, $value ) = array_map( 'trim', explode( ':', (string) $line, 2 ) );
			$lower                = strtolower( $name );
			$raw[]                = array( $lower, $value );
			$secret               = in_array( $lower, array( 'authorization', 'proxy-authorization', 'cookie', 'set-cookie' ), true ) || MDWL_Privacy::is_sensitive_key( str_replace( '-', '_', $lower ) );
			if ( ! $secret && ! in_array( $lower, array( 'from', 'to', 'cc', 'bcc' ), true ) ) {
				$value = self::redact_addresses( $value ); // e.g. a form's Reply-To holds the visitor's address.
			}
			$safe[] = substr( $name, 0, 100 ) . ': ' . ( $secret ? MDWL_Privacy::MASK : substr( MDWL_Privacy::mask_string( $value ), 0, 300 ) );
		}
		return array( 'raw' => $raw, 'safe' => $safe );
	}

	/**
	 * Partially redact every address in a text: "Ann <ann@x.test>" → "Ann <a***@x.test>".
	 *
	 * @param string $text Text.
	 */
	public static function redact_addresses( $text ) {
		return (string) preg_replace_callback(
			'/[^\s<>,;:"\'()]+@[^\s<>,;:"\'()]+/',
			function ( $m ) {
				return MDWL_Privacy::redact_email( $m[0] );
			},
			(string) $text
		);
	}

	/**
	 * File names only, never paths or contents.
	 *
	 * @param string|array $attachments Paths, newline-separated or a list (keys may be file names).
	 * @return array [ 'names' => string[], 'count' => int ]
	 */
	private static function attachments( $attachments ) {
		$list  = is_array( $attachments ) ? $attachments : explode( "\n", str_replace( "\r\n", "\n", (string) $attachments ) );
		$names = array();
		foreach ( $list as $key => $path ) {
			$name = is_string( $key ) ? $key : ( is_scalar( $path ) ? wp_basename( (string) $path ) : '' );
			if ( '' !== trim( $name ) ) {
				$names[] = substr( sanitize_file_name( $name ), 0, 200 );
			}
		}
		return array( 'names' => array_slice( $names, 0, self::MAX_LIST ), 'count' => count( $names ) );
	}

	/**
	 * Opt-in preview: plain text, links without query strings or long path tokens, secrets masked, truncated.
	 *
	 * @param string $message Body.
	 */
	public static function preview( $message ) {
		$text = html_entity_decode( wp_strip_all_tags( str_replace( '<', ' <', $message ) ), ENT_QUOTES, 'UTF-8' ); // Tags become spaces so words do not run together.
		$text = preg_replace( '~(https?://[^\s?#<>"]+)[?#][^\s<>"]*~i', '$1?[masked]', $text ); // Reset keys, login tokens, tracking.
		$text = preg_replace( '~(?<=/)[A-Za-z0-9_\-]{20,}(?=[/\s?]|$)~', '[masked]', $text ); // Tokens in link paths.
		$text = trim( preg_replace( '/\s+/u', ' ', $text ) );
		return mb_substr( MDWL_Privacy::mask_string( $text ), 0, self::PREVIEW_MAX );
	}

	/**
	 * Whether a subject is the one a filter built. Core formats some subjects after
	 * filtering (sprintf with the site name) and decodes entities, so %s matches anything.
	 *
	 * @param string $pattern Subject from the filter.
	 * @param string $subject Subject given to wp_mail().
	 */
	private static function subject_matches( $pattern, $subject ) {
		$pattern = wp_specialchars_decode( $pattern );
		$subject = wp_specialchars_decode( $subject );
		if ( $pattern === $subject ) {
			return true;
		}
		if ( false === strpos( $pattern, '%' ) ) {
			return false;
		}
		$re = '/^' . str_replace( array( '%1\$s', '%2\$s', '%s' ), '.*', preg_quote( $pattern, '/' ) ) . '$/su';
		return 1 === preg_match( $re, $subject );
	}

	/** @return string[] Components with a pre_wp_mail callback, other than this plugin. */
	private static function pre_wp_mail_handlers() {
		global $wp_filter;
		$out = array();
		if ( isset( $wp_filter['pre_wp_mail'] ) ) {
			foreach ( $wp_filter['pre_wp_mail']->callbacks as $callbacks ) {
				foreach ( $callbacks as $cb ) {
					$src = MDWL_Logger::source_from_callable( $cb['function'] );
					if ( '' !== $src && self::SELF !== $src ) {
						$out[] = $src;
					}
				}
			}
		}
		return array_values( array_unique( $out ) );
	}

	/** @param mixed $v Value. @return string JSON. */
	private static function json( $v ) {
		return (string) wp_json_encode( $v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
	}

	/**
	 * The component that replaced the pluggable wp_mail(), or '' when it is core's.
	 * Its emails may not reach the hooks above.
	 */
	public static function wp_mail_replaced_by() {
		try {
			$file = wp_normalize_path( (string) ( new ReflectionFunction( 'wp_mail' ) )->getFileName() );
		} catch ( Throwable $e ) {
			return '';
		}
		return wp_normalize_path( ABSPATH . WPINC . '/pluggable.php' ) === $file ? '' : MDWL_Logger::source_from_file( $file );
	}

	/* ================================================================ Reading (admin). */

	/** Filter keys accepted from requests. */
	const FILTERS = array( 'recipient', 'subject', 'date_from', 'date_to', 'status', 'source' );

	/**
	 * @param array $input Raw request array (slashed).
	 * @return array Clean filters.
	 */
	public static function sanitize_filters( $input ) {
		$out = array();
		foreach ( self::FILTERS as $key ) {
			if ( empty( $input[ $key ] ) || ! is_string( $input[ $key ] ) ) {
				continue;
			}
			$v = substr( sanitize_text_field( wp_unslash( $input[ $key ] ) ), 0, 200 );
			if ( ( 'date_from' === $key || 'date_to' === $key ) && ( ! ( $d = DateTime::createFromFormat( '!Y-m-d', $v ) ) || $d->format( 'Y-m-d' ) !== $v ) ) { // phpcs:ignore Generic.CodeAnalysis.AssignmentInCondition
				continue;
			}
			if ( 'status' === $key && ! in_array( $v, self::STATUSES, true ) ) {
				continue;
			}
			if ( '' !== $v ) {
				$out[ $key ] = $v;
			}
		}
		return $out;
	}

	/** @param array $f Clean filters. @return string " WHERE ..." or ''. */
	private static function where( $f ) {
		global $wpdb;
		$w = array();
		foreach ( array( 'recipient' => 'recipients', 'subject' => 'subject' ) as $k => $col ) {
			if ( isset( $f[ $k ] ) ) {
				$w[] = $wpdb->prepare( "$col LIKE %s", '%' . $wpdb->esc_like( $f[ $k ] ) . '%' ); // phpcs:ignore WordPress.DB.PreparedSQL -- column from allow-list.
			}
		}
		foreach ( array( 'status', 'source' ) as $k ) {
			if ( isset( $f[ $k ] ) ) {
				$w[] = $wpdb->prepare( "$k = %s", $f[ $k ] ); // phpcs:ignore WordPress.DB.PreparedSQL
			}
		}
		if ( isset( $f['date_from'] ) ) {
			$w[] = $wpdb->prepare( 'created_at >= %s', get_gmt_from_date( $f['date_from'] . ' 00:00:00' ) );
		}
		if ( isset( $f['date_to'] ) ) {
			$w[] = $wpdb->prepare( 'created_at <= %s', get_gmt_from_date( $f['date_to'] . ' 23:59:59' ) );
		}
		return $w ? ' WHERE ' . implode( ' AND ', $w ) : '';
	}

	/** @return array[] Rows, newest first. */
	public static function rows( $f, $per_page = 50, $page = 1 ) {
		global $wpdb;
		return $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . MDWL_Database::table( 'email_logs' ) . self::where( $f ) . ' ORDER BY id DESC LIMIT %d OFFSET %d', $per_page, max( 0, $page - 1 ) * $per_page ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL
	}

	/** @return array[] Rows after id $after, oldest first (exports). */
	public static function batch( $f, $after, $limit = 500 ) {
		global $wpdb;
		$where = self::where( $f );
		$where = ( $where ? $where . ' AND ' : ' WHERE ' ) . $wpdb->prepare( 'id > %d', $after );
		return $wpdb->get_results( 'SELECT * FROM ' . MDWL_Database::table( 'email_logs' ) . $where . $wpdb->prepare( ' ORDER BY id ASC LIMIT %d', $limit ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL
	}

	/** @return int */
	public static function count( $f ) {
		global $wpdb;
		return (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . MDWL_Database::table( 'email_logs' ) . self::where( $f ) ); // phpcs:ignore WordPress.DB.PreparedSQL
	}

	/** @return array|null */
	public static function get( $id ) {
		global $wpdb;
		return $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . MDWL_Database::table( 'email_logs' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL
	}

	/** @return array[] Per source: total and count per status. */
	public static function by_source( $f ) {
		global $wpdb;
		return $wpdb->get_results(
			"SELECT source, COUNT(*) total, SUM(status = 'accepted') accepted, SUM(status = 'failed') failed, SUM(status = 'short_circuited') short_circuited, SUM(status = 'attempted') attempted, MAX(created_at) last_at FROM " . MDWL_Database::table( 'email_logs' ) . self::where( $f ) . ' GROUP BY source ORDER BY total DESC LIMIT 200', // phpcs:ignore WordPress.DB.PreparedSQL
			ARRAY_A
		);
	}

	/** @return array[] Most frequent failure messages. */
	public static function errors( $f ) {
		global $wpdb;
		$f['status'] = 'failed';
		return $wpdb->get_results(
			'SELECT error_message, source, COUNT(*) total, MAX(created_at) last_at, MAX(id) last_id FROM ' . MDWL_Database::table( 'email_logs' ) . self::where( $f ) . ' GROUP BY error_message, source ORDER BY total DESC LIMIT 50', // phpcs:ignore WordPress.DB.PreparedSQL
			ARRAY_A
		);
	}

	/** @return int[] status => count, for the status links. */
	public static function status_counts( $f ) {
		global $wpdb;
		unset( $f['status'] );
		$out = array_fill_keys( self::STATUSES, 0 );
		foreach ( $wpdb->get_results( 'SELECT status, COUNT(*) n FROM ' . MDWL_Database::table( 'email_logs' ) . self::where( $f ) . ' GROUP BY status', ARRAY_A ) as $r ) { // phpcs:ignore WordPress.DB.PreparedSQL
			$out[ $r['status'] ] = (int) $r['n'];
		}
		return $out;
	}
}
