<?php
/**
 * Elementor: documents (pages, templates, site settings kit) saved in the editor, and
 * Elementor Pro form submissions.
 *
 * NOT YET TESTED against a real Elementor install. Written from Elementor's
 * core/base/document.php (save(): before_save, after_save) and the Elementor Pro
 * forms hook reference. Every hook argument is type-checked, so an API change makes
 * this integration log nothing rather than break the save.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Elementor {

	/** Meta Elementor writes on every save: replaced by one "edited in Elementor" event. */
	const META = array(
		'_elementor_data', '_elementor_page_settings', '_elementor_edit_mode', '_elementor_template_type',
		'_elementor_version', '_elementor_pro_version', '_elementor_css', '_elementor_element_cache',
		'_elementor_page_assets', '_elementor_controls_usage', '_elementor_screenshot',
	);

	/** @var string */
	private static $source = '';
	/** @var string */
	private static $pro = '';
	/** @var array post id => state before the save. */
	private static $before = array();
	/** @var bool */
	private static $in_form = false;

	public static function init() {
		MDWL_Logger::register_events( array( __CLASS__, 'register_events' ) );
		add_filter(
			'mdwl_implemented_integrations',
			function ( $list ) {
				$list[] = 'elementor';
				return $list;
			}
		);
		add_action( 'plugins_loaded', array( __CLASS__, 'maybe_hook' ), 20 );
	}

	/** Event types and their translated labels (run once translations may load). */
	public static function register_events() {
		MDWL_Logger::register_event( 'elementor.document_saved', array( 'event_category' => 'elementor', 'label' => __( 'Edited in Elementor', 'manpreetdev-web-logs' ) ) );
	}

	public static function maybe_hook() {
		if ( class_exists( '\Elementor\Plugin' ) ) {
			self::$source = MDWL_Logger::source_of( '\Elementor\Plugin' );
			add_filter(
				'mdwl_ignored_meta_keys',
				function ( $keys ) {
					return array_merge( (array) $keys, self::META );
				}
			);
			add_action( 'elementor/document/before_save', array( __CLASS__, 'before_save' ), 10, 2 );
			add_action( 'elementor/document/after_save', array( __CLASS__, 'after_save' ), 10, 2 );
		}
		if ( class_exists( '\ElementorPro\Plugin' ) ) {
			self::$pro = MDWL_Logger::source_of( '\ElementorPro\Plugin' );
			add_action( 'elementor_pro/forms/validation', array( __CLASS__, 'validated' ), PHP_INT_MAX, 2 );
			add_action( 'elementor_pro/forms/process', array( __CLASS__, 'processing' ), PHP_INT_MAX, 2 );
			add_action( 'elementor_pro/forms/new_record', array( __CLASS__, 'new_record' ), PHP_INT_MAX, 2 );
		}
	}

	/* ================================================================ Documents. */

	/** @return int Main post id of a document, 0 if it is not one. */
	private static function doc_id( $document ) {
		return is_object( $document ) && method_exists( $document, 'get_main_id' ) ? (int) $document->get_main_id() : 0;
	}

	/** @param int $id Post id. @return array */
	private static function state( $id ) {
		$out = array(
			'post_status' => (string) get_post_status( $id ),
			'elements'    => MDWL_Generic_Monitor::summarize( (string) get_post_meta( $id, '_elementor_data', true ), 0 ),
		);
		foreach ( (array) get_post_meta( $id, '_elementor_page_settings', true ) as $k => $v ) {
			$out[ 'setting.' . $k ] = MDWL_Generic_Monitor::summarize( $v );
		}
		return $out;
	}

	private static function is_autosave( $document, $data ) {
		return ( method_exists( $document, 'is_autosave' ) && $document->is_autosave() )
			|| ( isset( $data['settings']['post_status'] ) && 'autosave' === $data['settings']['post_status'] );
	}

	/** elementor/document/before_save */
	public static function before_save( $document, $data = array() ) {
		$id = self::doc_id( $document );
		if ( $id && ! self::is_autosave( $document, $data ) && ! MDWL_Discovery::is_disabled( self::$source ) ) {
			self::$before[ $id ] = self::state( $id );
		}
	}

	/** elementor/document/after_save */
	public static function after_save( $document, $data = array() ) {
		$id = self::doc_id( $document );
		if ( ! $id || ! isset( self::$before[ $id ] ) ) {
			return;
		}
		list( $old, $new ) = MDWL_Logger::diff( self::$before[ $id ], self::state( $id ) );
		unset( self::$before[ $id ] );
		if ( ! $old && ! $new ) {
			return;
		}
		$post = get_post( $id );
		$type = method_exists( $document, 'get_name' ) ? sanitize_key( $document->get_name() ) : '';
		MDWL_Logger::log(
			array(
				'event_key'   => 'elementor.document_saved',
				'object_type' => $post ? $post->post_type : 'post',
				'object_id'   => (string) $id,
				/* translators: %s: title */
				'description' => 'kit' === $type ? __( 'Elementor site settings changed', 'manpreetdev-web-logs' ) : sprintf( __( '"%s" edited in Elementor', 'manpreetdev-web-logs' ), $post ? $post->post_title : '#' . $id ),
				'old_values'  => $old,
				'new_values'  => $new,
				'meta'        => array(
					'object_owner'           => self::$source,
					'elementor_document_type' => $type,
				),
			),
			MDWL_Forms::attribution( self::$source )
		);
	}

	/* ================================================================ Pro forms. */

	/** @return array [ form id, form name ] */
	private static function form_of( $record ) {
		if ( ! is_object( $record ) || ! method_exists( $record, 'get_form_settings' ) ) {
			return array( '', '' );
		}
		return array( sanitize_key( (string) $record->get_form_settings( 'id' ) ), (string) $record->get_form_settings( 'form_name' ) );
	}

	/** @return string[] Field ids submitted (never values). */
	private static function field_ids( $record ) {
		$fields = is_object( $record ) && method_exists( $record, 'get' ) ? $record->get( 'fields' ) : array();
		return is_array( $fields ) ? array_keys( $fields ) : array();
	}

	/** elementor_pro/forms/validation, last: errors added by every validator are known. */
	public static function validated( $record, $handler ) {
		$errors = is_object( $handler ) && isset( $handler->errors ) && is_array( $handler->errors ) ? $handler->errors : array();
		if ( ! $errors || MDWL_Discovery::is_disabled( self::$pro ) ) {
			return;
		}
		list( $id, $name ) = self::form_of( $record );
		MDWL_Forms::log_submission( self::$pro, 'elementor_form', $id, $name, 'validation_failed', array( 'invalid_fields' => MDWL_Forms::names( array_keys( $errors ) ) ) );
	}

	/** elementor_pro/forms/process: actions (email) run next. */
	public static function processing( $record, $handler ) {
		if ( ! self::$in_form ) {
			list( $id ) = self::form_of( $record );
			MDWL_Email_Monitor::begin_context( 'elementor_form', $id );
			self::$in_form = true;
		}
	}

	/** elementor_pro/forms/new_record: the submission's actions have run. */
	public static function new_record( $record, $handler ) {
		$emails        = self::$in_form ? MDWL_Email_Monitor::end_context() : array();
		self::$in_form = false;
		if ( MDWL_Discovery::is_disabled( self::$pro ) ) {
			return;
		}
		list( $id, $name ) = self::form_of( $record );
		MDWL_Forms::log_submission( self::$pro, 'elementor_form', $id, $name, 'sent', array( 'fields_submitted' => MDWL_Forms::names( self::field_ids( $record ) ) ), $emails );
	}
}
