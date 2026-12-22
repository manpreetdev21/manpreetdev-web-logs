<?php
/**
 * WPForms (Lite and Pro): forms created, updated, duplicated, deleted; submissions sent,
 * rejected by validation or other checks, blocked or stored as spam, with their emails.
 *
 * NOT YET TESTED against a real WPForms install. Written from WPForms Lite trunk
 * includes/class-process.php (process()) and includes/class-form.php (form handler).
 * Only field labels are stored, never submitted values.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_WPForms {

	const POST_TYPE = 'wpforms';
	/** Error keys WPForms uses for form-level messages; every other key is a field id. */
	const FORM_ERRORS = array( 'header', 'footer', 'footer_styled', 'recaptcha' );

	/** @var string */
	private static $source = '';
	/** @var array form id => settings before an update. */
	private static $before = array();
	/** @var array form id => true: created in this request (its first save is part of the creation). */
	private static $new = array();
	/** @var array form id => title, read before a delete. */
	private static $deleting = array();
	/** @var int Form id of the submission being processed (0 = none). */
	private static $submitting = 0;
	/** @var bool */
	private static $in_mail = false;

	public static function init() {
		add_filter(
			'mdwl_implemented_integrations',
			function ( $list ) {
				$list[] = 'wpforms';
				return $list;
			}
		);
		add_action( 'plugins_loaded', array( __CLASS__, 'maybe_hook' ), 20 );
	}

	public static function maybe_hook() {
		if ( ! function_exists( 'wpforms' ) ) {
			return;
		}
		self::$source = MDWL_Logger::source_of( 'function:wpforms' );
		add_action( 'pre_post_update', array( __CLASS__, 'snapshot' ) );
		add_action( 'wp_insert_post', array( __CLASS__, 'inserted' ), 10, 3 );
		add_action( 'wpforms_create_form', array( __CLASS__, 'created' ), 10, 1 );
		add_action( 'wpforms_form_handler_duplicate_form', array( __CLASS__, 'duplicated' ), 10, 2 );
		add_action( 'wpforms_save_form', array( __CLASS__, 'saved' ), 10, 1 );
		add_action( 'before_delete_post', array( __CLASS__, 'before_delete' ), 10, 2 );
		add_action( 'wpforms_delete_form', array( __CLASS__, 'deleted' ) );
		add_filter( 'wpforms_process_before_form_data', array( __CLASS__, 'start' ), PHP_INT_MAX, 2 );
		add_action( 'wpforms_process_entry_saved', array( __CLASS__, 'entry_saved' ), PHP_INT_MAX );
		add_action( 'wpforms_process_complete', array( __CLASS__, 'complete' ), PHP_INT_MAX, 4 );
		add_action( 'wpforms_process_anti_spam_entry_marked_as_spam', array( __CLASS__, 'marked_spam' ), PHP_INT_MAX, 2 );
		add_action( 'wpforms_process_after', array( __CLASS__, 'finish' ), PHP_INT_MAX );
		add_action( 'shutdown', array( __CLASS__, 'finish' ), 5 ); // AJAX submissions end with wp_send_json().
	}

	private static function off() {
		return ! self::$source || MDWL_Discovery::is_disabled( self::$source );
	}

	/* ================================================================ Forms. */

	/**
	 * @param int $id Form id.
	 * @return array Title, fields ("Label · type · required") and settings; addresses redacted.
	 */
	private static function settings( $id ) {
		$post = get_post( $id );
		$data = $post ? json_decode( $post->post_content, true ) : null;
		$out  = array( 'title' => $post ? $post->post_title : '' );
		if ( ! is_array( $data ) ) {
			return $out;
		}
		foreach ( isset( $data['fields'] ) ? (array) $data['fields'] : array() as $fid => $f ) {
			$out[ 'field.' . $fid ] = implode( ' · ', array_filter( array( isset( $f['label'] ) ? (string) $f['label'] : '', isset( $f['type'] ) ? (string) $f['type'] : '', empty( $f['required'] ) ? '' : 'required' ) ) );
		}
		foreach ( isset( $data['settings'] ) ? (array) $data['settings'] : array() as $k => $v ) {
			$v = is_scalar( $v ) || null === $v ? (string) $v : (string) wp_json_encode( $v );
			$out[ 'setting.' . $k ] = MDWL_Generic_Monitor::summarize( MDWL_Email_Monitor::redact_addresses( $v ) );
		}
		return $out;
	}

	/** pre_post_update */
	public static function snapshot( $post_id ) {
		if ( self::POST_TYPE === get_post_type( $post_id ) && ! isset( self::$new[ $post_id ] ) && ! self::off() ) {
			self::$before[ $post_id ] = self::settings( $post_id );
		}
	}

	/** wp_insert_post */
	public static function inserted( $post_id, $post, $update ) {
		if ( ! $update && $post && self::POST_TYPE === $post->post_type ) {
			self::$new[ $post_id ] = true;
		}
	}

	/** wpforms_create_form */
	public static function created( $form_id ) {
		self::log_created( $form_id, '' );
	}

	/** wpforms_form_handler_duplicate_form */
	public static function duplicated( $id, $new_id ) {
		self::log_created( $new_id, get_the_title( $id ) );
	}

	private static function log_created( $form_id, $copy_of ) {
		if ( self::off() ) {
			return;
		}
		$new = self::settings( $form_id );
		if ( '' !== $copy_of ) {
			$new['copy_of'] = $copy_of;
		}
		/* translators: %s: form title */
		MDWL_Forms::log_form( self::$source, self::POST_TYPE, $form_id, 'form_created', sprintf( __( 'Form "%s" created', 'manpreetdev-web-logs' ), $new['title'] ), null, $new );
	}

	/** wpforms_save_form: an edit, unless the form was created in this request. */
	public static function saved( $form_id ) {
		$form_id = (int) $form_id;
		if ( ! $form_id || isset( self::$new[ $form_id ] ) || ! isset( self::$before[ $form_id ] ) || self::off() ) {
			return;
		}
		list( $old, $new ) = MDWL_Logger::diff( self::$before[ $form_id ], self::settings( $form_id ) );
		unset( self::$before[ $form_id ] );
		if ( $old || $new ) {
			/* translators: %s: form title */
			MDWL_Forms::log_form( self::$source, self::POST_TYPE, $form_id, 'form_updated', sprintf( __( 'Form "%s" updated', 'manpreetdev-web-logs' ), get_the_title( $form_id ) ), $old, $new );
		}
	}

	/** before_delete_post: keep the title for the delete event. */
	public static function before_delete( $post_id, $post = null ) {
		$post = $post ? $post : get_post( $post_id );
		if ( $post && self::POST_TYPE === $post->post_type ) {
			self::$deleting[ $post_id ] = $post->post_title;
		}
	}

	/** wpforms_delete_form( $ids ) */
	public static function deleted( $ids ) {
		foreach ( (array) $ids as $id ) {
			$id = (int) $id;
			if ( isset( self::$deleting[ $id ] ) && ! get_post( $id ) && ! self::off() ) {
				/* translators: %s: form title */
				MDWL_Forms::log_form( self::$source, self::POST_TYPE, $id, 'form_deleted', sprintf( __( 'Form "%s" deleted', 'manpreetdev-web-logs' ), self::$deleting[ $id ] ), array( 'title' => self::$deleting[ $id ] ), null, 'warning' );
			}
			unset( self::$deleting[ $id ] );
		}
	}

	/* ================================================================ Submissions. */

	/** wpforms_process_before_form_data: the first step of every submission. Returns $form_data unchanged. */
	public static function start( $form_data, $entry = array() ) {
		if ( ! self::$submitting && is_array( $form_data ) && ! empty( $form_data['id'] ) ) {
			self::$submitting = (int) $form_data['id'];
		}
		return $form_data;
	}

	/** wpforms_process_entry_saved: notification emails are sent next. */
	public static function entry_saved() {
		if ( self::$submitting && ! self::$in_mail ) {
			MDWL_Email_Monitor::begin_context( self::POST_TYPE, self::$submitting );
			self::$in_mail = true;
		}
	}

	/** @return array Emails sent since entry_saved(). */
	private static function emails() {
		$emails        = self::$in_mail ? MDWL_Email_Monitor::end_context() : array();
		self::$in_mail = false;
		return $emails;
	}

	/** wpforms_process_complete: saved and emailed, not spam. */
	public static function complete( $fields, $entry, $form_data, $entry_id = 0 ) {
		$emails = self::emails();
		$id     = self::$submitting;
		self::$submitting = 0;
		if ( ! $id || self::off() ) {
			return;
		}
		MDWL_Forms::log_submission( self::$source, self::POST_TYPE, $id, self::title( $form_data, $id ), 'sent', array( 'fields_submitted' => self::labels( $fields ) ), $emails );
	}

	/** wpforms_process_anti_spam_entry_marked_as_spam: stored as spam (the form keeps spam entries). */
	public static function marked_spam( $entry_id, $form_id ) {
		$emails = self::emails();
		$id     = self::$submitting ? self::$submitting : (int) $form_id;
		self::$submitting = 0;
		if ( ! $id || self::off() ) {
			return;
		}
		$process = self::process();
		MDWL_Forms::log_submission( self::$source, self::POST_TYPE, $id, self::title( $process ? $process->form_data : null, $id ), 'spam_stored', array( 'spam_checks' => $process ? self::reason( $process->spam_reason ) : '' ), $emails );
	}

	/**
	 * wpforms_process_after and shutdown: a submission that neither completed nor was
	 * stored as spam was rejected: field errors, form-level errors, or silent spam.
	 */
	public static function finish() {
		if ( ! self::$submitting ) {
			return;
		}
		$emails           = self::emails();
		$id               = self::$submitting;
		self::$submitting = 0;
		$process          = self::process();
		if ( self::off() || ! $process ) {
			return;
		}
		$errors = isset( $process->errors[ $id ] ) && is_array( $process->errors[ $id ] ) ? $process->errors[ $id ] : array();
		$title  = self::title( $process->form_data, $id );
		$meta   = array();
		if ( ! empty( $process->spam_reason ) ) {
			$outcome             = 'spam';
			$meta['spam_checks'] = self::reason( $process->spam_reason );
		} elseif ( array_diff( array_keys( $errors ), self::FORM_ERRORS ) ) {
			$outcome = 'validation_failed';
			$invalid = array();
			foreach ( array_diff( array_keys( $errors ), self::FORM_ERRORS ) as $fid ) {
				$invalid[] = isset( $process->form_data['fields'][ $fid ]['label'] ) ? $process->form_data['fields'][ $fid ]['label'] : $fid;
			}
			$meta['invalid_fields'] = MDWL_Forms::names( $invalid );
		} else {
			$outcome = 'rejected';
			foreach ( self::FORM_ERRORS as $k ) {
				if ( ! empty( $errors[ $k ] ) && is_string( $errors[ $k ] ) ) {
					$meta['reason'] = mb_substr( wp_strip_all_tags( $errors[ $k ] ), 0, 200 ); // WPForms' own message, e.g. "Invalid form."
					break;
				}
			}
			if ( empty( $meta['reason'] ) ) {
				if ( ! $emails ) {
					return; // No error and no email: no evidence of what happened, so nothing is claimed.
				}
				$outcome = 'sent'; // Emails went out but wpforms_process_complete did not fire.
			}
		}
		MDWL_Forms::log_submission( self::$source, self::POST_TYPE, $id, $title, $outcome, $meta, $emails );
	}

	/** @return object|null WPForms' processing object (public errors, spam_reason, form_data). */
	private static function process() {
		$wpforms = function_exists( 'wpforms' ) ? wpforms() : null;
		$process = is_object( $wpforms ) && method_exists( $wpforms, 'obj' ) ? $wpforms->obj( 'process' ) : null;
		return is_object( $process ) ? $process : null;
	}

	private static function title( $form_data, $id ) {
		return isset( $form_data['settings']['form_title'] ) && '' !== $form_data['settings']['form_title'] ? (string) $form_data['settings']['form_title'] : get_the_title( $id );
	}

	/** @param array $fields Processed fields: id => [ name (label), value, ... ]. */
	private static function labels( $fields ) {
		$labels = array();
		foreach ( (array) $fields as $fid => $f ) {
			$labels[] = isset( $f['name'] ) && '' !== $f['name'] ? $f['name'] : $fid;
		}
		return MDWL_Forms::names( $labels );
	}

	/** @param mixed $reason WPForms spam reason, e.g. "Akismet" or "Honeypot V2" (a check name, not content). */
	private static function reason( $reason ) {
		return is_string( $reason ) ? mb_substr( sanitize_text_field( $reason ), 0, 60 ) : '';
	}
}
