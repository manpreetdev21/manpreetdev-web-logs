<?php
/**
 * Gravity Forms: forms created, updated, duplicated, trashed, restored, deleted;
 * submissions sent, failed validation, or marked as spam, with their emails.
 *
 * NOT YET TESTED against a real Gravity Forms install. Written from the Gravity Forms
 * developer documentation (gform_after_save_form, gform_post_form_trashed,
 * gform_post_form_restored, gform_post_form_duplicated, gform_before_delete_form,
 * gform_validation, gform_entry_created, gform_after_submission).
 * Only field labels are stored, never entry values.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Gravity_Forms {

	const TYPE = 'gf_form';

	/** @var string */
	private static $source = '';
	/** @var array form id => true: validation failure already logged in this request. */
	private static $invalid = array();
	/** @var int Form id whose notifications are being sent (0 = none). */
	private static $in_mail = 0;

	public static function init() {
		add_filter(
			'mdwl_implemented_integrations',
			function ( $list ) {
				$list[] = 'gravity-forms';
				return $list;
			}
		);
		add_action( 'plugins_loaded', array( __CLASS__, 'maybe_hook' ), 20 );
	}

	public static function maybe_hook() {
		if ( ! class_exists( 'GFForms' ) || ! class_exists( 'GFAPI' ) ) {
			return;
		}
		self::$source = MDWL_Logger::source_of( 'GFForms' );
		add_action( 'gform_after_save_form', array( __CLASS__, 'saved' ), 10, 2 );
		add_action( 'gform_post_form_duplicated', array( __CLASS__, 'duplicated' ), 10, 2 );
		add_action( 'gform_post_form_trashed', array( __CLASS__, 'trashed' ) );
		add_action( 'gform_post_form_restored', array( __CLASS__, 'restored' ) );
		add_action( 'gform_before_delete_form', array( __CLASS__, 'deleting' ) );
		add_filter( 'gform_validation', array( __CLASS__, 'validation' ), PHP_INT_MAX );
		add_action( 'gform_entry_created', array( __CLASS__, 'entry_created' ), PHP_INT_MAX, 2 );
		add_action( 'gform_after_submission', array( __CLASS__, 'submitted' ), PHP_INT_MAX, 2 );
	}

	private static function off() {
		return ! self::$source || MDWL_Discovery::is_disabled( self::$source );
	}

	/* ================================================================ Forms. */

	/**
	 * @param array $form Form object.
	 * @return array Title, field labels and types, notification and confirmation counts.
	 */
	private static function summary( $form ) {
		$out = array( 'title' => isset( $form['title'] ) ? (string) $form['title'] : '' );
		foreach ( isset( $form['fields'] ) ? (array) $form['fields'] : array() as $f ) {
			$f = (object) $f;
			if ( isset( $f->id ) ) {
				$out[ 'field.' . $f->id ] = implode( ' · ', array_filter( array( isset( $f->label ) ? (string) $f->label : '', isset( $f->type ) ? (string) $f->type : '', empty( $f->isRequired ) ? '' : 'required' ) ) ); // phpcs:ignore WordPress.NamingConventions.ValidVariableName -- Gravity Forms property.
			}
		}
		$out['notifications'] = isset( $form['notifications'] ) ? count( (array) $form['notifications'] ) : 0;
		$out['confirmations'] = isset( $form['confirmations'] ) ? count( (array) $form['confirmations'] ) : 0;
		return $out;
	}

	/** @return array Form object, or an empty array. */
	private static function form( $id ) {
		$form = GFAPI::get_form( (int) $id );
		return is_array( $form ) ? $form : array();
	}

	/** @param array $form Form. @return string Title. */
	private static function title( $form, $id ) {
		return isset( $form['title'] ) ? (string) $form['title'] : '#' . $id;
	}

	/**
	 * gform_after_save_form. Gravity Forms gives no "before", so an update records the form as saved.
	 *
	 * @param array $form   Form.
	 * @param bool  $is_new Whether the form was created.
	 */
	public static function saved( $form, $is_new ) {
		if ( ! is_array( $form ) || empty( $form['id'] ) || self::off() ) {
			return;
		}
		$id = (int) $form['id'];
		if ( $is_new ) {
			/* translators: %s: form title */
			MDWL_Forms::log_form( self::$source, self::TYPE, $id, 'form_created', sprintf( __( 'Form "%s" created', 'manpreetdev-web-logs' ), self::title( $form, $id ) ), null, self::summary( $form ) );
		} else {
			/* translators: %s: form title */
			MDWL_Forms::log_form( self::$source, self::TYPE, $id, 'form_updated', sprintf( __( 'Form "%s" saved', 'manpreetdev-web-logs' ), self::title( $form, $id ) ), null, self::summary( $form ) );
		}
	}

	/** gform_post_form_duplicated */
	public static function duplicated( $form_id, $new_id ) {
		if ( self::off() ) {
			return;
		}
		$new            = self::summary( self::form( $new_id ) );
		$new['copy_of'] = self::title( self::form( $form_id ), $form_id );
		/* translators: %s: form title */
		MDWL_Forms::log_form( self::$source, self::TYPE, $new_id, 'form_created', sprintf( __( 'Form "%s" created', 'manpreetdev-web-logs' ), $new['title'] ), null, $new );
	}

	/** gform_post_form_trashed */
	public static function trashed( $form_id ) {
		self::simple( $form_id, 'form_trashed', __( 'Form "%s" moved to trash', 'manpreetdev-web-logs' ), 'warning' );
	}

	/** gform_post_form_restored */
	public static function restored( $form_id ) {
		self::simple( $form_id, 'form_restored', __( 'Form "%s" restored from trash', 'manpreetdev-web-logs' ) );
	}

	/** gform_before_delete_form: the form can still be read. */
	public static function deleting( $form_id ) {
		self::simple( $form_id, 'form_deleted', __( 'Form "%s" deleted', 'manpreetdev-web-logs' ), 'warning' );
	}

	private static function simple( $form_id, $action, $format, $status = 'success' ) {
		if ( self::off() ) {
			return;
		}
		$title = self::title( self::form( $form_id ), $form_id );
		MDWL_Forms::log_form( self::$source, self::TYPE, $form_id, $action, sprintf( $format, $title ), array( 'title' => $title ), null, $status );
	}

	/* ================================================================ Submissions. */

	/**
	 * gform_validation, last. Returns the result unchanged.
	 *
	 * @param array $result [ is_valid, form, ... ].
	 */
	public static function validation( $result ) {
		try {
			if ( ! is_array( $result ) || ! empty( $result['is_valid'] ) || empty( $result['form']['id'] ) || self::off() ) {
				return $result;
			}
			$form = $result['form'];
			$id   = (int) $form['id'];
			if ( isset( self::$invalid[ $id ] ) ) {
				return $result;
			}
			self::$invalid[ $id ] = true;
			$invalid              = array();
			foreach ( (array) $form['fields'] as $f ) {
				$f = (object) $f;
				if ( ! empty( $f->failed_validation ) ) {
					$invalid[] = isset( $f->label ) && '' !== $f->label ? $f->label : ( isset( $f->id ) ? $f->id : '' );
				}
			}
			MDWL_Forms::log_submission( self::$source, self::TYPE, $id, self::title( $form, $id ), 'validation_failed', array( 'invalid_fields' => MDWL_Forms::names( $invalid ) ) );
		} catch ( Throwable $e ) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement -- never break a submission.
		}
		return $result;
	}

	/** gform_entry_created: notifications are sent next. */
	public static function entry_created( $entry, $form ) {
		if ( ! self::$in_mail && is_array( $form ) && ! empty( $form['id'] ) ) {
			MDWL_Email_Monitor::begin_context( self::TYPE, (int) $form['id'] );
			self::$in_mail = (int) $form['id'];
		}
	}

	/**
	 * gform_after_submission: also runs for entries marked as spam.
	 *
	 * @param array $entry Entry (values are not read, only keys and status).
	 * @param array $form  Form.
	 */
	public static function submitted( $entry, $form ) {
		$emails        = self::$in_mail ? MDWL_Email_Monitor::end_context() : array();
		self::$in_mail = 0;
		if ( ! is_array( $form ) || empty( $form['id'] ) || self::off() ) {
			return;
		}
		$id = (int) $form['id'];
		if ( is_array( $entry ) && isset( $entry['status'] ) && 'spam' === $entry['status'] ) {
			MDWL_Forms::log_submission( self::$source, self::TYPE, $id, self::title( $form, $id ), 'spam_stored', array(), $emails );
			return;
		}
		MDWL_Forms::log_submission( self::$source, self::TYPE, $id, self::title( $form, $id ), 'sent', array( 'fields_submitted' => self::filled( $entry, $form ) ), $emails );
	}

	/** @return string Labels of the fields that have a value in the entry (the values are not kept). */
	private static function filled( $entry, $form ) {
		$ids = array();
		foreach ( (array) $entry as $k => $v ) {
			if ( preg_match( '/^(\d+)(\.\d+)?$/', (string) $k, $m ) && '' !== (string) ( is_scalar( $v ) ? $v : wp_json_encode( $v ) ) ) {
				$ids[ (int) $m[1] ] = true;
			}
		}
		$labels = array();
		foreach ( (array) $form['fields'] as $f ) {
			$f = (object) $f;
			if ( isset( $f->id, $ids[ (int) $f->id ] ) ) {
				$labels[] = isset( $f->label ) && '' !== $f->label ? $f->label : $f->id;
			}
		}
		return MDWL_Forms::names( $labels );
	}
}
