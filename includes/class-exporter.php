<?php
/**
 * CSV and JSON export of the activity log and the email log, streamed in batches.
 *
 * Requires mdwl_export_logs and a nonce. IP address and user agent (activity) and
 * headers and body preview (email) are only included for users with
 * mdwl_view_sensitive_logs. Every export is itself logged (system.logs_exported).
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Exporter {

	const ACTION = 'mdwl_export_logs';

	const COLUMNS = array( 'id', 'created_at', 'event_key', 'event_category', 'event_action', 'status', 'user_id', 'username', 'object_type', 'object_id', 'description', 'old_values', 'new_values', 'source', 'source_method', 'request_id', 'blog_id' );

	const SENSITIVE_COLUMNS = array( 'ip_address', 'user_agent' );

	const EMAIL_COLUMNS = array( 'id', 'created_at', 'status', 'source', 'sender', 'recipients', 'subject', 'attachment_count', 'error_message', 'related_object_type', 'related_object_id', 'user_id', 'request_id', 'blog_id' );

	const EMAIL_SENSITIVE_COLUMNS = array( 'headers', 'body_preview' );

	public static function init() {
		MDWL_Logger::register_events( array( __CLASS__, 'register_events' ) );
		add_action( 'admin_post_' . self::ACTION, array( __CLASS__, 'handle_request' ) );
	}

	/** Event types and their translated labels (run once translations may load). */
	public static function register_events() {
		MDWL_Logger::register_event( 'system.logs_exported', array( 'event_category' => 'system', 'label' => __( 'Activity log exported', 'manpreetdev-web-logs' ) ) );
	}

	/**
	 * @param bool   $sensitive Include IP and user agent (or email headers and body preview).
	 * @param string $log       activity or email.
	 */
	public static function columns( $sensitive, $log = 'activity' ) {
		if ( 'email' === $log ) {
			return $sensitive ? array_merge( self::EMAIL_COLUMNS, self::EMAIL_SENSITIVE_COLUMNS ) : self::EMAIL_COLUMNS;
		}
		return $sensitive ? array_merge( self::COLUMNS, self::SENSITIVE_COLUMNS ) : self::COLUMNS;
	}

	/**
	 * Write matching rows to a stream.
	 *
	 * @param resource $fh        Writable stream.
	 * @param string   $format    csv or json.
	 * @param array    $filters   MDWL_Log_Query or MDWL_Email_Monitor filters.
	 * @param bool     $sensitive Include sensitive columns.
	 * @param string   $log       activity or email.
	 * @return int Rows written.
	 */
	public static function write( $fh, $format, $filters, $sensitive, $log = 'activity' ) {
		$email = 'email' === $log;
		$cols  = self::columns( $sensitive, $log );
		$json  = $email ? array( 'recipients', 'headers' ) : array( 'old_values', 'new_values' );
		$ints  = $email ? array( 'id', 'user_id', 'blog_id', 'attachment_count' ) : array( 'id', 'user_id', 'blog_id' );
		$count = 0;
		$after = 0;
		if ( 'csv' === $format ) {
			fwrite( $fh, "\xEF\xBB\xBF" ); // UTF-8 BOM, so spreadsheet apps detect the encoding.
			fputcsv( $fh, $cols, ',', '"', '' );
		} else {
			fwrite( $fh, '[' );
		}
		do {
			$rows = $email ? MDWL_Email_Monitor::batch( $filters, $after, 500 ) : MDWL_Log_Query::batch( $filters, $after, 500 );
			foreach ( $rows as $row ) {
				$after = (int) $row['id'];
				$out   = array();
				foreach ( $cols as $c ) {
					$out[ $c ] = $row[ $c ];
				}
				if ( 'csv' === $format ) {
					fputcsv( $fh, array_map( array( __CLASS__, 'csv_cell' ), $out ), ',', '"', '' );
				} else {
					foreach ( array_intersect( $json, $cols ) as $c ) {
						$out[ $c ] = null === $out[ $c ] ? null : json_decode( $out[ $c ], true );
					}
					foreach ( $ints as $c ) {
						$out[ $c ] = (int) $out[ $c ];
					}
					$out['created_at'] = str_replace( ' ', 'T', $out['created_at'] ) . 'Z';
					fwrite( $fh, ( $count ? ',' : '' ) . "\n" . wp_json_encode( $out, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) );
				}
				$count++;
			}
		} while ( count( $rows ) === 500 );
		if ( 'json' === $format ) {
			fwrite( $fh, "\n]\n" );
		}
		return $count;
	}

	/**
	 * Neutralise spreadsheet formulas (CSV injection): a cell starting with
	 * = + - @ or a control character is prefixed with a quote.
	 *
	 * @param mixed $value Cell value.
	 */
	public static function csv_cell( $value ) {
		$value = (string) $value;
		return '' !== $value && false !== strpos( "=+-@\t\r", $value[0] ) ? "'" . $value : $value;
	}

	/** admin-post handler. */
	public static function handle_request() {
		$nonce = isset( $_REQUEST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['_wpnonce'] ) ) : '';
		if ( ! current_user_can( MDWL_Permissions::EXPORT_LOGS ) || ! wp_verify_nonce( $nonce, self::ACTION ) ) {
			wp_die( esc_html__( 'You are not allowed to export the activity log.', 'manpreetdev-web-logs' ), 403 );
		}
		$format  = isset( $_REQUEST['format'] ) && 'json' === $_REQUEST['format'] ? 'json' : 'csv';
		$log     = isset( $_REQUEST['log'] ) && 'email' === $_REQUEST['log'] ? 'email' : 'activity';
		$filters = 'email' === $log ? MDWL_Email_Monitor::sanitize_filters( $_GET ) : self::request_filters( $_GET ); // phpcs:ignore WordPress.Security.NonceVerification -- verified above.

		nocache_headers();
		header( 'Content-Type: ' . ( 'json' === $format ? 'application/json' : 'text/csv' ) . '; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="' . $log . '-log-' . gmdate( 'Ymd-His' ) . '.' . $format . '"' );
		header( 'X-Content-Type-Options: nosniff' );
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 0 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- may be disabled by the host.
		}
		$fh    = fopen( 'php://output', 'w' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		$count = self::write( $fh, $format, $filters, current_user_can( MDWL_Permissions::VIEW_SENSITIVE_LOGS ), $log );
		fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		self::log_export( $format, $filters, $count, $log );
		exit;
	}

	/**
	 * Filters for an export request: the log filters plus the preset of the screen it came from.
	 *
	 * @param array $input Raw request.
	 */
	public static function request_filters( $input ) {
		$filters = MDWL_Log_Query::sanitize_filters( $input );
		$section = isset( $input['section'] ) ? sanitize_key( wp_unslash( $input['section'] ) ) : '';
		$preset  = MDWL_Admin::section_categories( $section );
		if ( $preset ) {
			$filters['categories'] = $preset;
		}
		return $filters;
	}

	/**
	 * @param string $format  csv or json.
	 * @param array  $filters Filters used.
	 * @param int    $count   Rows exported.
	 * @param string $log     activity or email.
	 */
	public static function log_export( $format, $filters, $count, $log = 'activity' ) {
		MDWL_Logger::log(
			array(
				'event_key'   => 'system.logs_exported',
				'object_type' => 'email' === $log ? 'email_log' : 'activity_log',
				'description' => 'email' === $log
					/* translators: 1: number of entries, 2: format */
					? sprintf( __( '%1$d email log entries exported as %2$s', 'manpreetdev-web-logs' ), $count, strtoupper( $format ) )
					/* translators: 1: number of entries, 2: format */
					: sprintf( __( '%1$d activity log entries exported as %2$s', 'manpreetdev-web-logs' ), $count, strtoupper( $format ) ),
				'new_values'  => array( 'log' => $log, 'format' => $format, 'rows' => $count, 'filters' => $filters ),
				'source'      => 'plugin:manpreetdev-web-logs',
				'dedupe'      => false,
			)
		);
	}
}
