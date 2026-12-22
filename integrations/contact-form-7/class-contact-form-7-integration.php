<?php
/**
 * Contact Form 7: form create, edit, delete, and every submission outcome
 * (sent, mail failed, validation failed, spam, aborted) with the emails it sent.
 *
 * Submitted values are never stored: only field names, invalid field names and
 * spam-check agents. Form settings are read from CF7's post meta, so loading a
 * form never changes CF7's "current form" state.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Contact_Form_7 {

	const SOURCE    = 'plugin:contact-form-7';
	const POST_TYPE = 'wpcf7_contact_form';
	/** Mail fields that hold addresses: kept, with addresses partially redacted. */
	const ADDRESS_FIELDS = array( 'sender', 'recipient', 'additional_headers' );
	/** CF7 submission status => [ action, log status ]. */
	const OUTCOMES = array(
		'mail_sent'          => array( 'submission_sent', 'success' ),
		'mail_failed'        => array( 'submission_mail_failed', 'failure' ),
		'validation_failed'  => array( 'validation_failed', 'info' ),
		'acceptance_missing' => array( 'validation_failed', 'info' ),
		'spam'               => array( 'spam_blocked', 'warning' ),
		'aborted'            => array( 'submission_aborted', 'warning' ),
	);

	/** @var array form id => settings before an update. */
	private static $before = array();
	/** @var bool Whether an email context is open for the current submission. */
	private static $in_submission = false;
	/** @var bool|null Final value of wpcf7_skip_mail for the current submission. */
	private static $skip_mail = null;

	public static function init() {
		MDWL_Logger::register_events( array( __CLASS__, 'register_events' ) );
		add_filter(
			'mdwl_implemented_integrations',
			function ( $list ) {
				$list[] = 'contact-form-7';
				return $list;
			}
		);
		add_action( 'plugins_loaded', array( __CLASS__, 'maybe_hook' ) );
	}

	/** Event types and their translated labels (run once translations may load). */
	public static function register_events() {
		$events = array(
			'form_created'           => __( 'Form created', 'manpreetdev-web-logs' ),
			'form_updated'           => __( 'Form updated', 'manpreetdev-web-logs' ),
			'form_deleted'           => __( 'Form deleted', 'manpreetdev-web-logs' ),
			'submission_sent'        => __( 'Form submitted, email sent', 'manpreetdev-web-logs' ),
			'submission_mail_failed' => __( 'Form submitted, email failed', 'manpreetdev-web-logs' ),
			'validation_failed'      => __( 'Form submission rejected by validation', 'manpreetdev-web-logs' ),
			'spam_blocked'           => __( 'Form submission blocked as spam', 'manpreetdev-web-logs' ),
			'submission_aborted'     => __( 'Form submission aborted', 'manpreetdev-web-logs' ),
			'submission'             => __( 'Form submission', 'manpreetdev-web-logs' ),
		);
		foreach ( $events as $action => $label ) {
			MDWL_Logger::register_event( 'forms.' . $action, array( 'event_category' => 'forms', 'label' => $label ) );
		}
	}

	public static function maybe_hook() {
		if ( ! class_exists( 'WPCF7_ContactForm' ) ) {
			return;
		}
		add_filter(
			'mdwl_generic_watch_post_type',
			function ( $watch, $post_type ) {
				return self::POST_TYPE === $post_type ? false : $watch;
			},
			10,
			2
		);
		add_action( 'pre_post_update', array( __CLASS__, 'snapshot' ) );
		add_action( 'wpcf7_after_create', array( __CLASS__, 'created' ) );
		add_action( 'wpcf7_after_update', array( __CLASS__, 'updated' ) );
		add_action( 'before_delete_post', array( __CLASS__, 'deleted' ), 10, 2 );
		add_action( 'wpcf7_before_send_mail', array( __CLASS__, 'before_mail' ), PHP_INT_MAX );
		add_filter( 'wpcf7_skip_mail', array( __CLASS__, 'skip_mail' ), PHP_INT_MAX );
		add_action( 'wpcf7_submit', array( __CLASS__, 'submitted' ), 10, 2 );
	}

	private static function off() {
		return MDWL_Discovery::is_disabled( self::SOURCE );
	}

	/* ================================================================ Forms. */

	/** @param int $post_id Post being updated. */
	public static function snapshot( $post_id ) {
		if ( self::POST_TYPE === get_post_type( $post_id ) && ! self::off() ) {
			self::$before[ $post_id ] = self::settings( $post_id );
		}
	}

	/** @param WPCF7_ContactForm $form Form. */
	public static function created( $form ) {
		if ( self::off() ) {
			return;
		}
		$s   = self::settings( $form->id() );
		$new = array(
			'title'          => $s['title'],
			'fields'         => implode( ', ', self::field_names( $form ) ),
			'mail.recipient' => isset( $s['mail.recipient'] ) ? $s['mail.recipient'] : '',
			'mail.sender'    => isset( $s['mail.sender'] ) ? $s['mail.sender'] : '',
			'mail_2.active'  => ! empty( $s['mail_2.active'] ),
		);
		/* translators: %s: form title */
		self::log_form( 'form_created', $form->id(), sprintf( __( 'Form "%s" created', 'manpreetdev-web-logs' ), $s['title'] ), null, $new );
	}

	/** @param WPCF7_ContactForm $form Form. */
	public static function updated( $form ) {
		$id = $form->id();
		if ( self::off() || ! isset( self::$before[ $id ] ) ) {
			return;
		}
		list( $old, $new ) = MDWL_Logger::diff( self::$before[ $id ], self::settings( $id ) );
		unset( self::$before[ $id ] );
		if ( $new || $old ) {
			/* translators: %s: form title */
			self::log_form( 'form_updated', $id, sprintf( __( 'Form "%s" updated', 'manpreetdev-web-logs' ), $form->title() ), $old, $new );
		}
	}

	/**
	 * @param int     $post_id Post.
	 * @param WP_Post $post    Post.
	 */
	public static function deleted( $post_id, $post = null ) {
		$post = $post ? $post : get_post( $post_id );
		if ( ! $post || self::POST_TYPE !== $post->post_type || self::off() ) {
			return;
		}
		/* translators: %s: form title */
		self::log_form( 'form_deleted', $post_id, sprintf( __( 'Form "%s" deleted', 'manpreetdev-web-logs' ), $post->post_title ), array( 'title' => $post->post_title ), null, 'warning' );
	}

	/**
	 * @param string     $action      Event action.
	 * @param int        $id          Form id.
	 * @param string     $description Description.
	 * @param array|null $old         Before.
	 * @param array|null $new         After.
	 * @param string     $status      Status.
	 */
	private static function log_form( $action, $id, $description, $old, $new, $status = 'success' ) {
		MDWL_Logger::log(
			array(
				'event_key'   => 'forms.' . $action,
				'object_type' => self::POST_TYPE,
				'object_id'   => (string) $id,
				'description' => $description,
				'old_values'  => $old,
				'new_values'  => $new,
				'status'      => $status,
				'meta'        => array( 'object_owner' => self::SOURCE ),
			),
			self::attribution()
		);
	}

	/**
	 * Form settings flattened to comparable fields, from CF7's own post meta.
	 * Long text (the form template, mail body, messages) becomes a size and fingerprint.
	 *
	 * @param int $id Form id.
	 * @return array
	 */
	private static function settings( $id ) {
		$out = array(
			'title'  => (string) get_the_title( $id ),
			'locale' => (string) get_post_meta( $id, '_locale', true ),
			'form'   => MDWL_Generic_Monitor::summarize( (string) get_post_meta( $id, '_form', true ), 0 ),
		);
		foreach ( array( 'mail', 'mail_2' ) as $m ) {
			foreach ( (array) get_post_meta( $id, '_' . $m, true ) as $k => $v ) {
				if ( is_array( $v ) ) {
					$v = implode( "\n", $v );
				}
				if ( in_array( $k, self::ADDRESS_FIELDS, true ) ) {
					$v = MDWL_Email_Monitor::redact_addresses( (string) $v );
				} elseif ( 'body' === $k ) {
					$v = MDWL_Generic_Monitor::summarize( (string) $v, 0 );
				}
				$out[ $m . '.' . $k ] = $v;
			}
		}
		foreach ( (array) get_post_meta( $id, '_messages', true ) as $k => $v ) {
			$out[ 'messages.' . $k ] = MDWL_Generic_Monitor::summarize( (string) $v, 0 );
		}
		$out['additional_settings'] = MDWL_Generic_Monitor::summarize( (string) get_post_meta( $id, '_additional_settings', true ) );
		return $out;
	}

	/**
	 * @param WPCF7_ContactForm $form Form.
	 * @return string[] Names of its input fields.
	 */
	private static function field_names( $form ) {
		$names = array();
		foreach ( (array) $form->scan_form_tags() as $tag ) {
			if ( ! empty( $tag->name ) ) {
				$names[] = (string) $tag->name;
			}
		}
		return array_slice( array_values( array_unique( $names ) ), 0, 100 );
	}

	/**
	 * Who changed a form: a plugin or theme that called Contact Form 7, else Contact Form 7
	 * itself; null (normal attribution) when CF7 code was not involved, e.g. a core delete.
	 *
	 * @return array|null [ source, method ]
	 */
	private static function attribution() {
		$src = MDWL_Logger::caller_of( self::SOURCE );
		return $src ? array( $src, 'call_stack' ) : null;
	}

	/* ================================================================ Submissions. */

	/** @param WPCF7_ContactForm $form Form about to send its mail. */
	public static function before_mail( $form ) {
		if ( ! self::$in_submission && $form instanceof WPCF7_ContactForm ) {
			MDWL_Email_Monitor::begin_context( self::POST_TYPE, $form->id() );
			self::$in_submission = true;
		}
	}

	/** @param bool $skip Whether CF7 skips sending. @return bool Unchanged. */
	public static function skip_mail( $skip ) {
		self::$skip_mail = (bool) $skip;
		return $skip;
	}

	/**
	 * @param WPCF7_ContactForm $form   Form.
	 * @param array             $result Submission result.
	 */
	public static function submitted( $form, $result ) {
		$emails              = self::$in_submission ? MDWL_Email_Monitor::end_context() : array();
		$skipped             = self::$skip_mail;
		self::$in_submission = false;
		self::$skip_mail     = null;
		if ( ! $form instanceof WPCF7_ContactForm || self::off() ) {
			return;
		}
		$status         = isset( $result['status'] ) ? (string) $result['status'] : '';
		list( $action, $log_status ) = isset( self::OUTCOMES[ $status ] ) ? self::OUTCOMES[ $status ] : array( 'submission', 'info' );
		$submission     = class_exists( 'WPCF7_Submission' ) ? WPCF7_Submission::get_instance() : null;
		$fields         = $submission ? array_keys( (array) $submission->get_posted_data() ) : array();
		$meta           = array(
			'cf7_status'       => sanitize_key( $status ),
			'fields_submitted' => implode( ', ', array_slice( $fields, 0, 50 ) ),
			'object_owner'     => self::SOURCE,
		);
		$invalid = isset( $result['invalid_fields'] ) && is_array( $result['invalid_fields'] ) ? array_slice( array_keys( $result['invalid_fields'] ), 0, 50 ) : array();
		if ( $invalid ) {
			$meta['invalid_fields'] = implode( ', ', $invalid );
		}
		if ( 'spam' === $status && $submission && method_exists( $submission, 'get_spam_log' ) ) {
			$meta['spam_checks'] = implode( ', ', array_unique( array_filter( array_map( 'sanitize_key', wp_list_pluck( (array) $submission->get_spam_log(), 'agent' ) ) ) ) ); // Reasons can quote the submission, so only agents are kept.
		}
		if ( $emails ) {
			$parts = array();
			foreach ( $emails as $id => $st ) {
				$parts[] = $id . ': ' . $st;
			}
			$meta['emails'] = implode( ', ', $parts );
		}
		if ( $skipped ) {
			$meta['mail_skipped'] = true;
		}
		if ( ! empty( $result['demo_mode'] ) ) {
			$meta['demo_mode'] = true;
		}
		$title = $form->title();
		switch ( $status ) {
			case 'mail_sent':
				/* translators: %s: form title */
				$desc = $skipped ? sprintf( __( 'Form "%s" submitted (sending mail is turned off for this form)', 'manpreetdev-web-logs' ), $title ) : sprintf( __( 'Form "%s" submitted and its email sent', 'manpreetdev-web-logs' ), $title );
				break;
			case 'mail_failed':
				/* translators: %s: form title */
				$desc = sprintf( __( 'Form "%s" submitted, but its email could not be sent', 'manpreetdev-web-logs' ), $title );
				break;
			case 'validation_failed':
				/* translators: 1: form title, 2: field names */
				$desc = sprintf( __( 'Form "%1$s" submission rejected: invalid fields (%2$s)', 'manpreetdev-web-logs' ), $title, implode( ', ', $invalid ) );
				break;
			case 'acceptance_missing':
				/* translators: %s: form title */
				$desc = sprintf( __( 'Form "%s" submission rejected: required acceptance not given', 'manpreetdev-web-logs' ), $title );
				break;
			case 'spam':
				/* translators: %s: form title */
				$desc = sprintf( __( 'Form "%s" submission blocked as spam', 'manpreetdev-web-logs' ), $title );
				break;
			case 'aborted':
				/* translators: %s: form title */
				$desc = sprintf( __( 'Form "%s" submission aborted before sending mail', 'manpreetdev-web-logs' ), $title );
				break;
			default:
				/* translators: 1: form title, 2: status */
				$desc = sprintf( __( 'Form "%1$s" submission ended with status "%2$s"', 'manpreetdev-web-logs' ), $title, sanitize_key( $status ) );
		}
		MDWL_Logger::log(
			array(
				'event_key'   => 'forms.' . $action,
				'object_type' => self::POST_TYPE,
				'object_id'   => (string) $form->id(),
				'description' => $desc,
				'status'      => $log_status,
				'source'      => self::SOURCE,
				'meta'        => $meta,
				'dedupe'      => false, // Two identical submissions are two events.
			)
		);
	}
}
