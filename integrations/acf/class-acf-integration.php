<?php
/**
 * Advanced Custom Fields (free and PRO): field groups (with their fields), post types,
 * taxonomies and options pages created in ACF, and field values saved through ACF on
 * posts, users, terms, comments and options pages.
 *
 * Structures: snapshot before the first write in a request, compare at shutdown, so a
 * field group and all its fields saved in one request give one event. Values: one event
 * per object per request, keyed by field name; unchanged values are dropped. ACF's
 * "_name" reference meta (the field key) is hidden from the generic post meta events.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_ACF {

	/** ACF internal post type => event noun. */
	const TYPES = array(
		'acf-field-group'     => 'field_group',
		'acf-post-type'       => 'post_type',
		'acf-taxonomy'        => 'taxonomy',
		'acf-ui-options-page' => 'options_page',
	);
	const MAX_DEPTH = 10;

	/** @var string Source of the ACF plugin, e.g. plugin:advanced-custom-fields-pro. */
	private static $source = '';
	/** @var array post id => [ snapshot|null, attribution ] */
	private static $touched = array();
	/** @var array ACF post id => [ field name => [ old, new, label ] ] */
	private static $values = array();
	/** @var array ACF post id => attribution */
	private static $value_source = array();
	/** @var array Meta keys ACF wrote this request (name and _name), hidden from generic meta events. */
	private static $meta_keys = array();

	public static function init() {
		MDWL_Logger::register_events( array( __CLASS__, 'register_events' ) );
		add_filter(
			'mdwl_implemented_integrations',
			function ( $list ) {
				$list[] = 'acf';
				return $list;
			}
		);
		add_action( 'plugins_loaded', array( __CLASS__, 'maybe_hook' ) );
	}

	/** Event types and their translated labels (run once translations may load). */
	public static function register_events() {
		$labels = array(
			'field_group'  => __( 'Field group', 'manpreetdev-web-logs' ),
			'post_type'    => __( 'ACF post type', 'manpreetdev-web-logs' ),
			'taxonomy'     => __( 'ACF taxonomy', 'manpreetdev-web-logs' ),
			'options_page' => __( 'ACF options page', 'manpreetdev-web-logs' ),
		);
		foreach ( $labels as $noun => $label ) {
			foreach ( array( 'created', 'updated', 'trashed', 'restored', 'deleted' ) as $verb ) {
				MDWL_Logger::register_event( "acf.{$noun}_{$verb}", array( 'event_category' => 'acf', 'label' => $label . ' ' . $verb ) );
			}
		}
		MDWL_Logger::register_event( 'acf.values_updated', array( 'event_category' => 'acf', 'label' => __( 'Custom field values changed', 'manpreetdev-web-logs' ) ) );
	}

	public static function maybe_hook() {
		if ( ! class_exists( 'ACF' ) || ! function_exists( 'acf_get_metadata' ) ) {
			return;
		}
		self::$source = MDWL_Logger::source_of( 'ACF' );
		add_filter(
			'mdwl_generic_watch_post_type',
			function ( $watch, $post_type ) {
				return isset( self::TYPES[ $post_type ] ) || 'acf-field' === $post_type ? false : $watch;
			},
			10,
			2
		);
		add_filter(
			'mdwl_ignored_meta_keys',
			function ( $keys ) {
				return self::$meta_keys ? array_merge( (array) $keys, array_keys( self::$meta_keys ) ) : $keys;
			}
		);
		add_filter( 'wp_insert_post_data', array( __CLASS__, 'before_write' ), PHP_INT_MAX, 2 );
		add_action( 'wp_insert_post', array( __CLASS__, 'inserted' ), 10, 3 );
		add_action( 'trashed_post', array( __CLASS__, 'trashed' ) );
		add_action( 'untrashed_post', array( __CLASS__, 'restored' ) );
		add_action( 'before_delete_post', array( __CLASS__, 'deleting' ), 10, 2 );
		add_filter( 'acf/update_value', array( __CLASS__, 'value' ), PHP_INT_MAX, 3 );
		add_action( 'acf/delete_value', array( __CLASS__, 'value_deleted' ), 10, 3 );
		add_action( 'shutdown', array( __CLASS__, 'flush' ), 5 );
	}

	private static function off() {
		return ! self::$source || MDWL_Discovery::is_disabled( self::$source );
	}

	/* ================================================================ Structures. */

	/**
	 * wp_insert_post_data: before an ACF structure or field is written. Returns $data unchanged.
	 *
	 * @param array $data    Post data about to be saved.
	 * @param array $postarr Raw post array.
	 */
	public static function before_write( $data, $postarr ) {
		try {
			$type = isset( $data['post_type'] ) ? $data['post_type'] : '';
			if ( isset( self::TYPES[ $type ] ) && ! empty( $postarr['ID'] ) ) {
				self::touch( (int) $postarr['ID'] );
			} elseif ( 'acf-field' === $type && ! empty( $data['post_parent'] ) ) {
				self::touch( self::root( (int) $data['post_parent'] ) );
			}
		} catch ( Throwable $e ) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement -- never break a save.
		}
		return $data;
	}

	/** wp_insert_post: a new structure has no "before". */
	public static function inserted( $post_id, $post, $update ) {
		if ( ! $update && $post && isset( self::TYPES[ $post->post_type ] ) && ! self::off() && ! isset( self::$touched[ $post_id ] ) ) {
			self::$touched[ $post_id ] = array( null, MDWL_Forms::attribution( self::$source ) );
		}
	}

	/** @param int $id Field group, post type, taxonomy or options page id (0 = none). */
	private static function touch( $id ) {
		if ( $id && ! isset( self::$touched[ $id ] ) && ! self::off() ) {
			self::$touched[ $id ] = array( self::snapshot( $id ), MDWL_Forms::attribution( self::$source ) );
		}
	}

	/** @return int The structure a field belongs to (fields nest under fields), or 0. */
	private static function root( $id ) {
		for ( $i = 0; $id && $i < self::MAX_DEPTH; $i++ ) {
			$post = get_post( $id );
			if ( ! $post ) {
				return 0;
			}
			if ( isset( self::TYPES[ $post->post_type ] ) ) {
				return $id;
			}
			$id = (int) $post->post_parent;
		}
		return 0;
	}

	/**
	 * Comparable state: title, active, settings, and for a field group every field
	 * ("Label · type · required · settings fingerprint"), keyed by its name path.
	 *
	 * @param int $id Post id.
	 * @return array|null Null for a structure that does not exist yet.
	 */
	private static function snapshot( $id ) {
		global $wpdb;
		$post = get_post( $id );
		if ( ! $post || 'auto-draft' === $post->post_status ) {
			return null;
		}
		$out = array(
			'title'  => $post->post_title,
			'active' => 'acf-disabled' === $post->post_status ? 'no' : 'yes',
		);
		foreach ( (array) maybe_unserialize( $post->post_content ) as $k => $v ) {
			$out[ 'setting.' . $k ] = is_scalar( $v ) || null === $v ? $v : MDWL_Generic_Monitor::summarize( $v );
		}
		if ( 'acf-field-group' !== $post->post_type ) {
			return $out;
		}
		$paths   = array( $id => '' );
		$parents = array( $id );
		for ( $depth = 0; $parents && $depth < self::MAX_DEPTH; $depth++ ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- ids are integers.
			$rows    = $wpdb->get_results( "SELECT ID, post_parent, post_title, post_excerpt, post_content FROM {$wpdb->posts} WHERE post_type = 'acf-field' AND post_parent IN (" . implode( ',', array_map( 'intval', $parents ) ) . ') ORDER BY menu_order, ID' );
			$parents = array();
			foreach ( (array) $rows as $r ) {
				$settings         = (array) maybe_unserialize( $r->post_content );
				$paths[ $r->ID ]  = ( '' === $paths[ $r->post_parent ] ? '' : $paths[ $r->post_parent ] . '.' ) . $r->post_excerpt;
				$parents[]        = (int) $r->ID;
				$out[ 'field.' . $paths[ $r->ID ] ] = implode(
					' · ',
					array_filter(
						array(
							$r->post_title,
							isset( $settings['type'] ) ? $settings['type'] : '',
							empty( $settings['required'] ) ? '' : 'required',
							'settings ' . substr( md5( $r->post_content ), 0, 8 ),
						)
					)
				);
			}
		}
		return $out;
	}

	/** trashed_post */
	public static function trashed( $post_id ) {
		self::structure_event( $post_id, 'trashed', __( '%1$s "%2$s" moved to trash', 'manpreetdev-web-logs' ), 'warning' );
	}

	/** untrashed_post */
	public static function restored( $post_id ) {
		self::structure_event( $post_id, 'restored', __( '%1$s "%2$s" restored from trash', 'manpreetdev-web-logs' ) );
	}

	/** before_delete_post: a structure is logged; a deleted field changes its group. */
	public static function deleting( $post_id, $post = null ) {
		$post = $post ? $post : get_post( $post_id );
		if ( ! $post ) {
			return;
		}
		if ( 'acf-field' === $post->post_type ) {
			self::touch( self::root( (int) $post->post_parent ) );
		} elseif ( 'auto-draft' !== $post->post_status ) {
			self::structure_event( $post_id, 'deleted', __( '%1$s "%2$s" permanently deleted', 'manpreetdev-web-logs' ), 'warning' );
		}
	}

	/**
	 * @param int    $post_id Post id.
	 * @param string $verb    trashed, restored, deleted.
	 * @param string $format  Description: %1$s kind label, %2$s title.
	 * @param string $status  Log status.
	 */
	private static function structure_event( $post_id, $verb, $format, $status = 'success' ) {
		$post = get_post( $post_id );
		if ( ! $post || ! isset( self::TYPES[ $post->post_type ] ) || self::off() ) {
			return;
		}
		self::log_structure( $post, $verb, sprintf( $format, self::label( $post->post_type ), $post->post_title ), array( 'title' => $post->post_title ), null, $status, MDWL_Forms::attribution( self::$source ) );
	}

	/** @param string $type ACF post type. */
	private static function label( $type ) {
		$labels = array(
			'acf-field-group'     => __( 'Field group', 'manpreetdev-web-logs' ),
			'acf-post-type'       => __( 'ACF post type', 'manpreetdev-web-logs' ),
			'acf-taxonomy'        => __( 'ACF taxonomy', 'manpreetdev-web-logs' ),
			'acf-ui-options-page' => __( 'ACF options page', 'manpreetdev-web-logs' ),
		);
		return $labels[ $type ];
	}

	private static function log_structure( $post, $verb, $description, $old, $new, $status, $attribution ) {
		MDWL_Logger::log(
			array(
				'event_key'   => 'acf.' . self::TYPES[ $post->post_type ] . '_' . $verb,
				'object_type' => $post->post_type,
				'object_id'   => (string) $post->ID,
				'description' => $description,
				'old_values'  => $old,
				'new_values'  => $new,
				'status'      => $status,
				'meta'        => array( 'object_owner' => self::$source ),
			),
			$attribution
		);
	}

	/* ================================================================ Values. */

	/**
	 * acf/update_value, last: the final value about to be written. Returns it unchanged.
	 *
	 * @param mixed      $value   New value (null deletes).
	 * @param int|string $post_id ACF post id: 12, user_3, term_5, comment_9, options, ...
	 * @param array      $field   Field.
	 */
	public static function value( $value, $post_id, $field ) {
		try {
			if ( self::off() || ! is_array( $field ) || empty( $field['name'] ) ) {
				return $value;
			}
			$name = (string) $field['name'];
			$key  = (string) $post_id;
			if ( is_numeric( $post_id ) ) {
				self::$meta_keys[ $name ]       = true;
				self::$meta_keys[ '_' . $name ] = true;
			}
			if ( ! isset( self::$values[ $key ][ $name ] ) ) {
				self::$values[ $key ][ $name ] = array( acf_get_metadata( $post_id, $name ), null, isset( $field['label'] ) ? (string) $field['label'] : '', isset( $field['type'] ) ? (string) $field['type'] : '' );
			}
			self::$values[ $key ][ $name ][1] = $value;
			if ( ! isset( self::$value_source[ $key ] ) ) {
				self::$value_source[ $key ] = MDWL_Forms::attribution( self::$source );
			}
		} catch ( Throwable $e ) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement -- never break a save.
		}
		return $value;
	}

	/** acf/delete_value (before the delete). */
	public static function value_deleted( $post_id, $name, $field ) {
		self::value( null, $post_id, $field );
	}

	/**
	 * @param string $key ACF post id.
	 * @return array [ object type, object id, display name ]
	 */
	private static function object_of( $key ) {
		if ( is_numeric( $key ) ) {
			$post = get_post( (int) $key );
			return $post ? array( $post->post_type, $key, $post->post_title ) : array( 'post', $key, '#' . $key );
		}
		if ( preg_match( '/^(user|term|comment)_(\d+)$/', $key, $m ) ) {
			if ( 'term' === $m[1] ) {
				$term = get_term( (int) $m[2] );
				return $term instanceof WP_Term ? array( $term->taxonomy, $m[2], $term->name ) : array( 'term', $m[2], '#' . $m[2] );
			}
			if ( 'user' === $m[1] ) {
				$user = get_userdata( (int) $m[2] );
				return array( 'user', $m[2], $user ? $user->user_login : '#' . $m[2] );
			}
			return array( 'comment', $m[2], '#' . $m[2] );
		}
		return array( 'acf_options', $key, $key );
	}

	/* ================================================================ Shutdown. */

	public static function flush() {
		foreach ( self::$touched as $id => $t ) {
			$post = get_post( $id );
			if ( ! $post || ! isset( self::TYPES[ $post->post_type ] ) || in_array( $post->post_status, array( 'trash', 'auto-draft' ), true ) ) {
				continue;
			}
			$after = self::snapshot( $id );
			$label = self::label( $post->post_type );
			if ( null === $t[0] ) {
				/* translators: 1: kind, 2: title */
				self::log_structure( $post, 'created', sprintf( __( '%1$s "%2$s" created', 'manpreetdev-web-logs' ), $label, $post->post_title ), null, $after, 'success', $t[1] );
			} elseif ( $t[0] !== $after ) {
				list( $old, $new ) = MDWL_Logger::diff( $t[0], $after );
				/* translators: 1: kind, 2: title */
				self::log_structure( $post, 'updated', sprintf( __( '%1$s "%2$s" updated', 'manpreetdev-web-logs' ), $label, $post->post_title ), $old, $new, 'success', $t[1] );
			}
		}
		foreach ( self::$values as $key => $fields ) {
			$old = array();
			$new = array();
			foreach ( $fields as $name => $f ) {
				if ( $f[0] == $f[1] ) { // phpcs:ignore Universal.Operators.StrictComparisons -- stored '5' equals saved 5.
					continue;
				}
				$secret       = 'password' === $f[3];
				$old[ $name ] = $secret && null !== $f[0] ? '[masked]' : MDWL_Generic_Monitor::summarize( $f[0] );
				$new[ $name ] = $secret && null !== $f[1] ? '[masked]' : MDWL_Generic_Monitor::summarize( $f[1] );
			}
			if ( ! $old ) {
				continue;
			}
			list( $type, $id, $name ) = self::object_of( (string) $key );
			$labels = array();
			foreach ( array_keys( $old ) as $n ) {
				$labels[] = '' !== $fields[ $n ][2] ? $fields[ $n ][2] : $n;
			}
			MDWL_Logger::log(
				array(
					'event_key'   => 'acf.values_updated',
					'object_type' => $type,
					'object_id'   => (string) $id,
					/* translators: 1: object name, 2: number of fields */
					'description' => sprintf( _n( 'Custom field changed on "%1$s" (%2$d field)', 'Custom fields changed on "%1$s" (%2$d fields)', count( $old ), 'manpreetdev-web-logs' ), $name, count( $old ) ),
					'old_values'  => $old,
					'new_values'  => $new,
					'meta'        => array(
						'object_owner' => self::$source,
						'fields'       => MDWL_Forms::names( $labels ),
					),
				),
				self::$value_source[ $key ]
			);
		}
		self::$touched      = array();
		self::$values       = array();
		self::$value_source = array();
	}
}
