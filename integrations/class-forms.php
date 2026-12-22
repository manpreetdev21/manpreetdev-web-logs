<?php
/**
 * Shared logging for form plugin integrations (WPForms, Gravity Forms, Elementor Pro forms):
 * one event per form change and one per submission outcome, with the emails it sent.
 * Submitted values are never passed in here: callers give field names only.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Forms {

	/** Submission outcome => [ event action, log status ]. */
	const OUTCOMES = array(
		'sent'              => array( 'submission_sent', 'success' ),
		'mail_failed'       => array( 'submission_mail_failed', 'failure' ),
		'validation_failed' => array( 'validation_failed', 'info' ),
		'rejected'          => array( 'submission_rejected', 'warning' ),
		'spam'              => array( 'spam_blocked', 'warning' ),
		'spam_stored'       => array( 'spam_stored', 'warning' ),
	);

	public static function init() {
		MDWL_Logger::register_events( array( __CLASS__, 'register_events' ) );
	}

	/** Event types and their translated labels (run once translations may load). */
	public static function register_events() {
		$events = array(
			'form_created'           => __( 'Form created', 'manpreetdev-web-logs' ),
			'form_updated'           => __( 'Form updated', 'manpreetdev-web-logs' ),
			'form_trashed'           => __( 'Form moved to trash', 'manpreetdev-web-logs' ),
			'form_restored'          => __( 'Form restored from trash', 'manpreetdev-web-logs' ),
			'form_deleted'           => __( 'Form deleted', 'manpreetdev-web-logs' ),
			'submission_sent'        => __( 'Form submitted, email sent', 'manpreetdev-web-logs' ),
			'submission_mail_failed' => __( 'Form submitted, email failed', 'manpreetdev-web-logs' ),
			'validation_failed'      => __( 'Form submission rejected by validation', 'manpreetdev-web-logs' ),
			'submission_rejected'    => __( 'Form submission rejected', 'manpreetdev-web-logs' ),
			'spam_blocked'           => __( 'Form submission blocked as spam', 'manpreetdev-web-logs' ),
			'spam_stored'            => __( 'Form submission stored as spam', 'manpreetdev-web-logs' ),
		);
		foreach ( $events as $action => $label ) {
			MDWL_Logger::register_event( 'forms.' . $action, array( 'event_category' => 'forms', 'label' => $label ) );
		}
	}

	/**
	 * @param string     $owner       Source of the form plugin, e.g. plugin:wpforms-lite.
	 * @param string     $type        Object type, e.g. wpforms.
	 * @param int|string $id          Form id.
	 * @param string     $action      form_created, form_updated, ...
	 * @param string     $description Description.
	 * @param array|null $old         Before.
	 * @param array|null $new         After.
	 * @param string     $status      Log status.
	 * @param array|null $attribution [ source, method ] taken when the change happened, or null.
	 */
	public static function log_form( $owner, $type, $id, $action, $description, $old, $new, $status = 'success', $attribution = null ) {
		MDWL_Logger::log(
			array(
				'event_key'   => 'forms.' . $action,
				'object_type' => $type,
				'object_id'   => (string) $id,
				'description' => $description,
				'old_values'  => $old,
				'new_values'  => $new,
				'status'      => $status,
				'meta'        => array( 'object_owner' => $owner ),
			),
			$attribution ? $attribution : self::attribution( $owner )
		);
	}

	/**
	 * Who changed a form: a plugin or theme that called the form plugin, else the form plugin.
	 *
	 * @param string $owner Form plugin source.
	 * @return array|null [ source, method ]
	 */
	public static function attribution( $owner ) {
		$src = $owner ? MDWL_Logger::caller_of( $owner ) : null;
		return $src ? array( $src, 'call_stack' ) : null;
	}

	/**
	 * @param string     $owner   Form plugin source.
	 * @param string     $type    Object type.
	 * @param int|string $id      Form id.
	 * @param string     $title   Form title.
	 * @param string     $outcome Key of OUTCOMES. 'sent' becomes 'mail_failed' when one of its emails failed.
	 * @param array      $meta    Extra meta: fields_submitted, invalid_fields, spam_checks, reason (names only).
	 * @param array      $emails  email log id => status, from MDWL_Email_Monitor::end_context().
	 */
	public static function log_submission( $owner, $type, $id, $title, $outcome, $meta = array(), $emails = array() ) {
		if ( 'sent' === $outcome && in_array( 'failed', $emails, true ) ) {
			$outcome = 'mail_failed';
		}
		list( $action, $status ) = isset( self::OUTCOMES[ $outcome ] ) ? self::OUTCOMES[ $outcome ] : self::OUTCOMES['rejected'];
		if ( $emails ) {
			$parts = array();
			foreach ( $emails as $email_id => $st ) {
				$parts[] = $email_id . ': ' . $st;
			}
			$meta['emails'] = implode( ', ', $parts );
		}
		$meta['object_owner'] = $owner;
		$title                = (string) $title;
		switch ( $outcome ) {
			case 'sent':
				/* translators: %s: form title */
				$desc = sprintf( __( 'Form "%s" submitted', 'manpreetdev-web-logs' ), $title );
				break;
			case 'mail_failed':
				/* translators: %s: form title */
				$desc = sprintf( __( 'Form "%s" submitted, but an email could not be sent', 'manpreetdev-web-logs' ), $title );
				break;
			case 'validation_failed':
				/* translators: 1: form title, 2: field names */
				$desc = sprintf( __( 'Form "%1$s" submission rejected: invalid fields (%2$s)', 'manpreetdev-web-logs' ), $title, isset( $meta['invalid_fields'] ) ? $meta['invalid_fields'] : '' );
				break;
			case 'spam':
				/* translators: %s: form title */
				$desc = sprintf( __( 'Form "%s" submission blocked as spam', 'manpreetdev-web-logs' ), $title );
				break;
			case 'spam_stored':
				/* translators: %s: form title */
				$desc = sprintf( __( 'Form "%s" submission stored as spam', 'manpreetdev-web-logs' ), $title );
				break;
			default:
				/* translators: %s: form title */
				$desc = sprintf( __( 'Form "%s" submission rejected', 'manpreetdev-web-logs' ), $title );
		}
		MDWL_Logger::log(
			array(
				'event_key'   => 'forms.' . $action,
				'object_type' => $type,
				'object_id'   => (string) $id,
				'description' => $desc,
				'status'      => $status,
				'source'      => $owner,
				'meta'        => $meta,
				'dedupe'      => false, // Two identical submissions are two events.
			)
		);
	}

	/**
	 * Names, capped, for meta. Never pass submitted values.
	 *
	 * @param string[] $names Field names or labels.
	 */
	public static function names( $names ) {
		$names = array_filter( array_map( 'sanitize_text_field', array_map( 'strval', (array) $names ) ), 'strlen' );
		return implode( ', ', array_slice( array_values( array_unique( $names ) ), 0, 50 ) );
	}
}
