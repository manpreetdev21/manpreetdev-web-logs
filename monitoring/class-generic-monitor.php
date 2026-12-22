<?php
/**
 * Content, taxonomy and settings monitoring through WordPress APIs only, for
 * WordPress core objects and for plugins without a dedicated integration:
 *  - posts: core types (posts, pages, media, reusable blocks, templates, global
 *    styles, navigation, custom CSS) and plugin types that have an admin UI
 *    (create, update, publish, unpublish, trash, restore, delete)
 *  - their post meta (grouped into one event per post per request; includes the featured image)
 *  - terms of core taxonomies (categories, tags, menus, pattern categories) and of
 *    plugin taxonomies with an admin UI, and term assignments
 *  - core settings (general, writing, reading, discussion, media, permalinks,
 *    privacy, widgets), theme modifications (Customizer) and options a plugin
 *    registered with register_setting()
 *  - REST write requests (POST/PUT/PATCH/DELETE) handled by plugin code
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Generic_Monitor {

	/** Bookkeeping meta written by core on every edit; never interesting. */
	const IGNORED_META = array(
		'_edit_lock', '_edit_last', '_wp_old_slug', '_wp_old_date', '_encloseme', '_pingme',
		'_wp_trash_meta_status', '_wp_trash_meta_time', '_wp_trash_meta_comments_status', '_wp_desired_post_slug',
	);

	/** Built-in post types monitored. Revisions, menu items, changesets, caches and requests are not. */
	const CORE_POST_TYPES = array( 'post', 'page', 'attachment', 'wp_block', 'wp_template', 'wp_template_part', 'wp_global_styles', 'wp_navigation', 'custom_css' );

	/** Built-in taxonomies monitored. */
	const CORE_TAXONOMIES = array( 'category', 'post_tag', 'nav_menu', 'link_category', 'wp_pattern_category' );

	/** Core settings monitored => settings screen. Active theme and plugins have their own events. */
	const CORE_OPTIONS = array(
		'blogname' => 'general', 'blogdescription' => 'general', 'siteurl' => 'general', 'home' => 'general',
		'admin_email' => 'general', 'new_admin_email' => 'general', 'users_can_register' => 'general', 'default_role' => 'general',
		'WPLANG' => 'general', 'timezone_string' => 'general', 'gmt_offset' => 'general', 'date_format' => 'general',
		'time_format' => 'general', 'start_of_week' => 'general', 'site_icon' => 'general',
		'default_category' => 'writing', 'default_post_format' => 'writing', 'default_email_category' => 'writing',
		'mailserver_url' => 'writing', 'mailserver_port' => 'writing', 'mailserver_login' => 'writing', 'mailserver_pass' => 'writing', 'ping_sites' => 'writing',
		'show_on_front' => 'reading', 'page_on_front' => 'reading', 'page_for_posts' => 'reading', 'posts_per_page' => 'reading',
		'posts_per_rss' => 'reading', 'rss_use_excerpt' => 'reading', 'blog_public' => 'reading',
		'default_pingback_flag' => 'discussion', 'default_ping_status' => 'discussion', 'default_comment_status' => 'discussion',
		'require_name_email' => 'discussion', 'comment_registration' => 'discussion', 'close_comments_for_old_posts' => 'discussion',
		'close_comments_days_old' => 'discussion', 'show_comments_cookies_opt_in' => 'discussion', 'thread_comments' => 'discussion',
		'thread_comments_depth' => 'discussion', 'page_comments' => 'discussion', 'comments_per_page' => 'discussion',
		'default_comments_page' => 'discussion', 'comment_order' => 'discussion', 'comments_notify' => 'discussion',
		'moderation_notify' => 'discussion', 'comment_moderation' => 'discussion', 'comment_previously_approved' => 'discussion',
		'comment_max_links' => 'discussion', 'moderation_keys' => 'discussion', 'disallowed_keys' => 'discussion',
		'show_avatars' => 'discussion', 'avatar_rating' => 'discussion', 'avatar_default' => 'discussion',
		'thumbnail_size_w' => 'media', 'thumbnail_size_h' => 'media', 'thumbnail_crop' => 'media', 'medium_size_w' => 'media',
		'medium_size_h' => 'media', 'large_size_w' => 'media', 'large_size_h' => 'media', 'uploads_use_yearmonth_folders' => 'media',
		'upload_path' => 'media', 'upload_url_path' => 'media',
		'permalink_structure' => 'permalinks', 'category_base' => 'permalinks', 'tag_base' => 'permalinks',
		'wp_page_for_privacy_policy' => 'privacy',
		'sidebars_widgets' => 'widgets',
	);

	/** Core settings whose change deserves attention (site takeover, account takeover, open registration). */
	const SENSITIVE_OPTIONS = array( 'siteurl', 'home', 'admin_email', 'new_admin_email', 'users_can_register', 'default_role' );

	/** Values longer than this are stored as a size + fingerprint, not as content. */
	const MAX_VALUE_BYTES = 2000;

	/** @var array post_id => meta_key => [ old, new ]; flushed at shutdown. */
	private static $meta = array();
	/** @var array post_id => [ source, method ] captured at the first change. */
	private static $meta_source = array();
	/** @var array meta_id => old value, between update_post_meta and updated_post_meta. */
	private static $meta_old = array();
	/** @var array Posts being permanently deleted: their meta deletions are not logged. */
	private static $deleting = array();
	/** @var array term_id => snapshot before edit. */
	private static $term_before = array();
	/** @var array option => value before delete. */
	private static $option_before = array();
	/** @var array Attachments uploaded in this request: their generated file metadata is part of the upload. */
	private static $uploaded = array();

	public static function init() {
		MDWL_Logger::register_events( array( __CLASS__, 'register_events' ) );

		add_action( 'wp_after_insert_post', array( __CLASS__, 'after_insert_post' ), 10, 4 );
		// wp_insert_post() returns early for attachments, before wp_after_insert_post.
		add_action( 'add_attachment', array( __CLASS__, 'add_attachment' ) );
		add_action( 'attachment_updated', array( __CLASS__, 'attachment_updated' ), 10, 3 );
		add_action( 'trashed_post', array( __CLASS__, 'trashed_post' ), 10, 2 );
		add_action( 'untrashed_post', array( __CLASS__, 'untrashed_post' ), 10, 2 );
		add_action( 'before_delete_post', array( __CLASS__, 'before_delete_post' ), 10, 2 );
		add_action( 'delete_attachment', array( __CLASS__, 'before_delete_post' ), 10, 2 ); // wp_delete_attachment() fires no before_delete_post.

		add_action( 'added_post_meta', array( __CLASS__, 'added_meta' ), 10, 4 );
		add_action( 'update_post_meta', array( __CLASS__, 'before_update_meta' ), 10, 2 );
		add_action( 'updated_post_meta', array( __CLASS__, 'updated_meta' ), 10, 4 );
		add_action( 'delete_post_meta', array( __CLASS__, 'before_delete_meta' ), 10, 3 );
		add_action( 'shutdown', array( __CLASS__, 'flush_meta' ), 1 );

		add_action( 'created_term', array( __CLASS__, 'created_term' ), 10, 3 );
		add_action( 'edit_terms', array( __CLASS__, 'before_edit_term' ), 10, 2 );
		add_action( 'edited_term', array( __CLASS__, 'edited_term' ), 10, 3 );
		add_action( 'delete_term', array( __CLASS__, 'deleted_term' ), 10, 4 );
		add_action( 'set_object_terms', array( __CLASS__, 'set_object_terms' ), 10, 6 );

		add_action( 'added_option', array( __CLASS__, 'added_option' ), 10, 2 );
		add_action( 'updated_option', array( __CLASS__, 'updated_option' ), 10, 3 );
		add_action( 'delete_option', array( __CLASS__, 'before_delete_option' ) );
		add_action( 'deleted_option', array( __CLASS__, 'deleted_option' ) );

		add_filter( 'rest_request_after_callbacks', array( __CLASS__, 'rest_write' ), 10, 3 );
	}

	public static function register_events() {
		$events = array(
			'post.created'       => array( 'content', __( 'Post created', 'manpreetdev-web-logs' ) ),
			'post.updated'       => array( 'content', __( 'Post updated', 'manpreetdev-web-logs' ) ),
			'post.published'     => array( 'content', __( 'Post published', 'manpreetdev-web-logs' ) ),
			'post.unpublished'   => array( 'content', __( 'Post unpublished', 'manpreetdev-web-logs' ) ),
			'post.trashed'       => array( 'content', __( 'Post moved to trash', 'manpreetdev-web-logs' ) ),
			'post.restored'      => array( 'content', __( 'Post restored from trash', 'manpreetdev-web-logs' ) ),
			'post.deleted'       => array( 'content', __( 'Post permanently deleted', 'manpreetdev-web-logs' ) ),
			'post.meta_updated'  => array( 'content', __( 'Post metadata changed', 'manpreetdev-web-logs' ) ),
			'post.terms_changed' => array( 'content', __( 'Post terms changed', 'manpreetdev-web-logs' ) ),
			'term.created'       => array( 'taxonomy', __( 'Term created', 'manpreetdev-web-logs' ) ),
			'term.updated'       => array( 'taxonomy', __( 'Term updated', 'manpreetdev-web-logs' ) ),
			'term.deleted'       => array( 'taxonomy', __( 'Term deleted', 'manpreetdev-web-logs' ) ),
			'media.uploaded'     => array( 'media', __( 'Media uploaded', 'manpreetdev-web-logs' ) ),
			'media.updated'      => array( 'media', __( 'Media details updated', 'manpreetdev-web-logs' ) ),
			'media.trashed'      => array( 'media', __( 'Media moved to trash', 'manpreetdev-web-logs' ) ),
			'media.restored'     => array( 'media', __( 'Media restored from trash', 'manpreetdev-web-logs' ) ),
			'media.deleted'      => array( 'media', __( 'Media permanently deleted', 'manpreetdev-web-logs' ) ),
			'media.meta_updated' => array( 'media', __( 'Media file or metadata changed', 'manpreetdev-web-logs' ) ),
			'option.added'       => array( 'settings', __( 'Setting added', 'manpreetdev-web-logs' ) ),
			'option.updated'     => array( 'settings', __( 'Setting changed', 'manpreetdev-web-logs' ) ),
			'option.deleted'     => array( 'settings', __( 'Setting deleted', 'manpreetdev-web-logs' ) ),
			'rest.write'         => array( 'rest', __( 'REST API write request to a plugin route', 'manpreetdev-web-logs' ) ),
		);
		foreach ( $events as $key => $e ) {
			MDWL_Logger::register_event( $key, array( 'event_category' => $e[0], 'label' => $e[1] ) );
		}
	}

	/* ------------------------------------------------------------ Scope. */

	/**
	 * A core post type from CORE_POST_TYPES, or a plugin post type with an admin
	 * UI whose owner is not disabled. Internal plugin post types (show_ui false)
	 * are usually queues or caches and are not monitored.
	 *
	 * @param string $post_type Post type.
	 */
	public static function watches_post_type( $post_type ) {
		$obj = $post_type ? get_post_type_object( $post_type ) : null;
		if ( ! $obj ) {
			return false;
		}
		$watch = $obj->_builtin
			? in_array( $post_type, self::CORE_POST_TYPES, true )
			: $obj->show_ui && ! MDWL_Discovery::is_disabled( MDWL_Discovery::owner_of( $post_type ) );
		if ( ! $watch ) {
			return false;
		}
		/**
		 * Whether the generic monitor watches a post type. Integrations return false for types they cover.
		 *
		 * @param bool   $watch     Default true.
		 * @param string $post_type Post type.
		 */
		return (bool) apply_filters( 'mdwl_generic_watch_post_type', true, $post_type );
	}

	/** @param string $taxonomy Taxonomy. */
	public static function watches_taxonomy( $taxonomy ) {
		$obj = $taxonomy ? get_taxonomy( $taxonomy ) : null;
		if ( ! $obj ) {
			return false;
		}
		$watch = $obj->_builtin
			? in_array( $taxonomy, self::CORE_TAXONOMIES, true )
			: $obj->show_ui && ! MDWL_Discovery::is_disabled( MDWL_Discovery::owner_of( $taxonomy ) );
		if ( ! $watch ) {
			return false;
		}
		/** This filter is documented above for post types. */
		return (bool) apply_filters( 'mdwl_generic_watch_taxonomy', true, $taxonomy );
	}

	/* ------------------------------------------------------------ Posts. */

	/**
	 * @param int          $post_id     Post ID.
	 * @param WP_Post      $post        Post after save.
	 * @param bool         $update      Whether this was an update.
	 * @param WP_Post|null $post_before Post before save.
	 */
	public static function after_insert_post( $post_id, $post, $update, $post_before ) {
		if ( ! self::watches_post_type( $post->post_type ) || 'auto-draft' === $post->post_status ) {
			return;
		}
		// Trash and restore also run through wp_update_post(); trashed_post/untrashed_post log them.
		if ( 'trash' === $post->post_status || ( $post_before && 'trash' === $post_before->post_status ) ) {
			return;
		}
		$created = ! $update || ! $post_before || 'auto-draft' === $post_before->post_status;
		if ( $created ) {
			if ( 'attachment' === $post->post_type ) {
				self::$uploaded[ $post_id ] = true;
			}
			self::log_post( 'post.created', $post, null, self::post_snapshot( $post ), __( '%1$s "%2$s" created', 'manpreetdev-web-logs' ) );
			return;
		}
		$old = self::post_snapshot( $post_before );
		$new = self::post_snapshot( $post );
		if ( $old === $new ) {
			return;
		}
		if ( 'publish' === $new['post_status'] && 'publish' !== $old['post_status'] ) {
			self::log_post( 'post.published', $post, $old, $new, __( '%1$s "%2$s" published', 'manpreetdev-web-logs' ) );
		} elseif ( 'publish' === $old['post_status'] && 'publish' !== $new['post_status'] ) {
			self::log_post( 'post.unpublished', $post, $old, $new, __( '%1$s "%2$s" unpublished', 'manpreetdev-web-logs' ) );
		} else {
			self::log_post( 'post.updated', $post, $old, $new, __( '%1$s "%2$s" updated', 'manpreetdev-web-logs' ) );
		}
	}

	/** add_attachment */
	public static function add_attachment( $post_id ) {
		$post = get_post( $post_id );
		if ( $post ) {
			self::after_insert_post( $post_id, $post, false, null );
		}
	}

	/** attachment_updated */
	public static function attachment_updated( $post_id, $post_after, $post_before ) {
		self::after_insert_post( $post_id, $post_after, true, $post_before );
	}

	/**
	 * @param int    $post_id         Post ID.
	 * @param string $previous_status Status before trashing.
	 */
	public static function trashed_post( $post_id, $previous_status = '' ) {
		$post = get_post( $post_id );
		if ( $post && self::watches_post_type( $post->post_type ) ) {
			self::log_post( 'post.trashed', $post, array( 'post_status' => $previous_status ), array( 'post_status' => 'trash' ), __( '%1$s "%2$s" moved to trash', 'manpreetdev-web-logs' ) );
		}
	}

	/**
	 * @param int    $post_id         Post ID.
	 * @param string $previous_status Status the post was restored to.
	 */
	public static function untrashed_post( $post_id, $previous_status = '' ) {
		$post = get_post( $post_id );
		if ( $post && self::watches_post_type( $post->post_type ) ) {
			self::log_post( 'post.restored', $post, array( 'post_status' => 'trash' ), array( 'post_status' => $post->post_status ), __( '%1$s "%2$s" restored from trash', 'manpreetdev-web-logs' ) );
		}
	}

	/**
	 * @param int     $post_id Post ID.
	 * @param WP_Post $post    Post about to be deleted.
	 */
	public static function before_delete_post( $post_id, $post = null ) {
		$post = $post ? $post : get_post( $post_id );
		unset( self::$meta[ $post_id ], self::$meta_source[ $post_id ] );
		self::$deleting[ $post_id ] = true;
		if ( $post && 'auto-draft' !== $post->post_status && self::watches_post_type( $post->post_type ) ) {
			self::log_post( 'post.deleted', $post, self::post_snapshot( $post ), null, __( '%1$s "%2$s" permanently deleted', 'manpreetdev-web-logs' ) );
		}
	}

	/**
	 * @param WP_Post $post Post.
	 * @return array Fields worth auditing. Content is recorded as length + fingerprint, never as text.
	 */
	private static function post_snapshot( $post ) {
		return array(
			'post_title'   => $post->post_title,
			'post_status'  => $post->post_status,
			'post_name'    => $post->post_name,
			'post_author'  => (int) $post->post_author,
			'post_parent'  => (int) $post->post_parent,
			'post_excerpt' => self::summarize( $post->post_excerpt ),
			'menu_order'   => (int) $post->menu_order,
			'content'      => self::summarize( $post->post_content, 0 ),
		);
	}

	/**
	 * @param string     $key    Event key.
	 * @param WP_Post    $post   Post.
	 * @param array|null $old    Before.
	 * @param array|null $new    After.
	 * @param string     $format Description with %1$s type label, %2$s title.
	 */
	private static function log_post( $key, $post, $old, $new, $format ) {
		$type = get_post_type_object( $post->post_type );
		MDWL_Logger::log(
			array(
				'event_key'   => self::post_event_key( $key, $post->post_type ),
				'object_type' => $post->post_type,
				'object_id'   => $post->ID,
				'description' => sprintf( $format, $type ? $type->labels->singular_name : $post->post_type, $post->post_title ),
				'old_values'  => $old,
				'new_values'  => $new,
				'meta'        => self::owner_meta( $post->post_type ),
			)
		);
	}

	/**
	 * Media has its own event keys: post.created → media.uploaded, post.trashed → media.trashed, ...
	 *
	 * @param string $key       post.* event key.
	 * @param string $post_type Post type.
	 */
	private static function post_event_key( $key, $post_type ) {
		if ( 'attachment' !== $post_type ) {
			return $key;
		}
		return 'post.created' === $key ? 'media.uploaded' : 'media.' . substr( $key, 5 );
	}

	/* ------------------------------------------------------------ Post meta. */

	/** added_post_meta */
	public static function added_meta( $meta_id, $post_id, $key, $value ) {
		self::record_meta( $post_id, $key, null, $value );
	}

	/** update_post_meta (before the write): remember the old value. */
	public static function before_update_meta( $meta_id, $post_id ) {
		$meta = get_metadata_by_mid( 'post', $meta_id );
		self::$meta_old[ $meta_id ] = $meta ? $meta->meta_value : null;
	}

	/** updated_post_meta */
	public static function updated_meta( $meta_id, $post_id, $key, $value ) {
		$old = array_key_exists( $meta_id, self::$meta_old ) ? self::$meta_old[ $meta_id ] : null;
		unset( self::$meta_old[ $meta_id ] );
		self::record_meta( $post_id, $key, $old, $value );
	}

	/** delete_post_meta (before the delete): old values are still readable. */
	public static function before_delete_meta( $meta_ids, $post_id, $key ) {
		if ( isset( self::$deleting[ $post_id ] ) ) {
			return;
		}
		foreach ( (array) $meta_ids as $meta_id ) {
			$meta = get_metadata_by_mid( 'post', $meta_id );
			self::record_meta( $post_id, $key, $meta ? $meta->meta_value : null, null );
		}
	}

	/**
	 * Group meta changes per post; the first old value and the last new value win.
	 *
	 * @param int    $post_id Post ID.
	 * @param string $key     Meta key.
	 * @param mixed  $old     Value before.
	 * @param mixed  $new     Value after.
	 */
	private static function record_meta( $post_id, $key, $old, $new ) {
		/**
		 * Meta keys the generic monitor ignores.
		 *
		 * @param string[] $keys Meta keys.
		 */
		$ignored = (array) apply_filters( 'mdwl_ignored_meta_keys', self::IGNORED_META );
		if ( in_array( $key, $ignored, true ) || isset( self::$deleting[ $post_id ] ) || isset( self::$uploaded[ $post_id ] ) ) {
			return;
		}
		$type = get_post_type( $post_id );
		if ( ! self::watches_post_type( $type ) ) {
			return;
		}
		if ( ! isset( self::$meta_source[ $post_id ] ) ) {
			// Attribution is resolved now, while the responsible code is on the call stack.
			self::$meta_source[ $post_id ] = MDWL_Logger::resolve_source( array( 'event_key' => 'post.meta_updated', 'object_type' => $type, 'object_id' => $post_id ) );
		}
		if ( isset( self::$meta[ $post_id ][ $key ] ) ) {
			self::$meta[ $post_id ][ $key ][1] = self::summarize( $new );
		} else {
			self::$meta[ $post_id ][ $key ] = array( self::summarize( $old ), self::summarize( $new ) );
		}
	}

	/** At shutdown: one event per post whose meta changed in this request. */
	public static function flush_meta() {
		foreach ( self::$meta as $post_id => $changes ) {
			$post = get_post( $post_id );
			if ( ! $post ) {
				continue;
			}
			$old = array();
			$new = array();
			foreach ( $changes as $key => $pair ) {
				$old[ $key ] = $pair[0];
				$new[ $key ] = $pair[1];
			}
			$type = get_post_type_object( $post->post_type );
			MDWL_Logger::log(
				array(
					'event_key'   => self::post_event_key( 'post.meta_updated', $post->post_type ),
					'object_type' => $post->post_type,
					'object_id'   => $post_id,
					/* translators: 1: post type label, 2: title, 3: number of fields */
					'description' => sprintf( __( '%1$s "%2$s": %3$d metadata field(s) changed', 'manpreetdev-web-logs' ), $type ? $type->labels->singular_name : $post->post_type, $post->post_title, count( $changes ) ),
					'old_values'  => $old,
					'new_values'  => $new,
					'meta'        => self::owner_meta( $post->post_type ),
				),
				self::$meta_source[ $post_id ]
			);
		}
		self::$meta        = array();
		self::$meta_source = array();
	}

	/* ------------------------------------------------------------ Terms. */

	/** created_term */
	public static function created_term( $term_id, $tt_id, $taxonomy ) {
		if ( self::watches_taxonomy( $taxonomy ) ) {
			$term = get_term( $term_id, $taxonomy );
			if ( $term instanceof WP_Term ) {
				self::log_term( 'term.created', $term, null, self::term_snapshot( $term ), __( '%1$s "%2$s" created', 'manpreetdev-web-logs' ) );
			}
		}
	}

	/** edit_terms (before the update) */
	public static function before_edit_term( $term_id, $taxonomy ) {
		if ( self::watches_taxonomy( $taxonomy ) ) {
			$term = get_term( $term_id, $taxonomy );
			if ( $term instanceof WP_Term ) {
				self::$term_before[ $term_id ] = self::term_snapshot( $term );
			}
		}
	}

	/** edited_term */
	public static function edited_term( $term_id, $tt_id, $taxonomy ) {
		if ( ! isset( self::$term_before[ $term_id ] ) ) {
			return;
		}
		$old = self::$term_before[ $term_id ];
		unset( self::$term_before[ $term_id ] );
		clean_term_cache( $term_id, $taxonomy );
		$term = get_term( $term_id, $taxonomy );
		if ( $term instanceof WP_Term && self::term_snapshot( $term ) !== $old ) {
			self::log_term( 'term.updated', $term, $old, self::term_snapshot( $term ), __( '%1$s "%2$s" updated', 'manpreetdev-web-logs' ) );
		}
	}

	/** delete_term */
	public static function deleted_term( $term_id, $tt_id, $taxonomy, $deleted_term ) {
		if ( self::watches_taxonomy( $taxonomy ) && $deleted_term instanceof WP_Term ) {
			self::log_term( 'term.deleted', $deleted_term, self::term_snapshot( $deleted_term ), null, __( '%1$s "%2$s" deleted', 'manpreetdev-web-logs' ) );
		}
	}

	/**
	 * set_object_terms: log only when the set of terms actually changed.
	 */
	public static function set_object_terms( $object_id, $terms, $tt_ids, $taxonomy, $append, $old_tt_ids ) {
		if ( ! self::watches_taxonomy( $taxonomy ) ) {
			return;
		}
		$new_ids = array_map( 'intval', (array) $tt_ids );
		$old_ids = array_map( 'intval', (array) $old_tt_ids );
		sort( $new_ids );
		sort( $old_ids );
		if ( $new_ids === $old_ids ) {
			return;
		}
		$post_type = get_post_type( $object_id );
		MDWL_Logger::log(
			array(
				'event_key'   => 'post.terms_changed',
				'object_type' => $post_type ? $post_type : 'object',
				'object_id'   => $object_id,
				/* translators: 1: taxonomy name, 2: object ID */
				'description' => sprintf( __( '%1$s changed on #%2$d', 'manpreetdev-web-logs' ), get_taxonomy( $taxonomy )->labels->name, $object_id ),
				'old_values'  => array( $taxonomy => self::term_names( $old_ids, $taxonomy ) ),
				'new_values'  => array( $taxonomy => self::term_names( $new_ids, $taxonomy ) ),
				'meta'        => self::owner_meta( $taxonomy ),
			)
		);
	}

	/** @param WP_Term $term Term. */
	private static function term_snapshot( $term ) {
		return array(
			'name'        => $term->name,
			'slug'        => $term->slug,
			'parent'      => (int) $term->parent,
			'description' => self::summarize( $term->description ),
		);
	}

	/**
	 * @param int[]  $tt_ids   Term taxonomy IDs.
	 * @param string $taxonomy Taxonomy.
	 * @return string[]
	 */
	private static function term_names( $tt_ids, $taxonomy ) {
		if ( ! $tt_ids ) {
			return array();
		}
		$names = get_terms( array( 'taxonomy' => $taxonomy, 'term_taxonomy_id' => $tt_ids, 'fields' => 'names', 'hide_empty' => false ) );
		return is_array( $names ) ? array_values( $names ) : array();
	}

	/**
	 * @param string     $key    Event key.
	 * @param WP_Term    $term   Term.
	 * @param array|null $old    Before.
	 * @param array|null $new    After.
	 * @param string     $format Description with %1$s taxonomy label, %2$s name.
	 */
	private static function log_term( $key, $term, $old, $new, $format ) {
		$tax = get_taxonomy( $term->taxonomy );
		MDWL_Logger::log(
			array(
				'event_key'   => $key,
				'object_type' => $term->taxonomy,
				'object_id'   => $term->term_id,
				'description' => sprintf( $format, $tax ? $tax->labels->singular_name : $term->taxonomy, $term->name ),
				'old_values'  => $old,
				'new_values'  => $new,
				'meta'        => self::owner_meta( $term->taxonomy ),
			)
		);
	}

	/* ------------------------------------------------------------ Options. */

	/** added_option */
	public static function added_option( $option, $value ) {
		self::log_option( 'option.added', $option, null, $value );
	}

	/** updated_option */
	public static function updated_option( $option, $old, $new ) {
		self::log_option( 'option.updated', $option, $old, $new );
	}

	/** delete_option (before the delete) */
	public static function before_delete_option( $option ) {
		if ( self::option_owner( $option ) ) {
			self::$option_before[ $option ] = get_option( $option );
		}
	}

	/** deleted_option */
	public static function deleted_option( $option ) {
		$old = array_key_exists( $option, self::$option_before ) ? self::$option_before[ $option ] : null;
		unset( self::$option_before[ $option ] );
		self::log_option( 'option.deleted', $option, $old, null );
	}

	/**
	 * Who owns a monitored option: "core" for core settings and core widgets,
	 * "theme:<slug>" for theme modifications, or the plugin, theme or mu-plugin
	 * that registered it (if monitoring is on for it). Empty = not monitored.
	 *
	 * @param string $option Option name.
	 */
	private static function option_owner( $option ) {
		$option = (string) $option;
		if ( 0 === strpos( $option, '_transient_' ) || 0 === strpos( $option, '_site_transient_' ) || 0 === strpos( $option, 'mdwl_' ) ) {
			return '';
		}
		if ( isset( self::CORE_OPTIONS[ $option ] ) ) {
			return 'core';
		}
		if ( 0 === strpos( $option, 'theme_mods_' ) ) {
			return 'theme:' . sanitize_key( substr( $option, 11 ) );
		}
		$owner = MDWL_Discovery::owner_of( 'option', $option );
		if ( $owner ) {
			return MDWL_Discovery::is_disabled( $owner ) ? '' : $owner;
		}
		// Widget instances; a plugin widget whose option was captured is attributed above.
		if ( 0 === strpos( $option, 'widget_' ) ) {
			return 'core';
		}
		/**
		 * Owner of an option no registration covers, for integrations that recognise
		 * their plugin's settings (e.g. WooCommerce settings screens). '' = not monitored.
		 *
		 * @param string $owner  ''.
		 * @param string $option Option name.
		 */
		return (string) apply_filters( 'mdwl_option_owner', '', $option );
	}

	/** @param string $option Option name. */
	private static function option_group( $option ) {
		if ( isset( self::CORE_OPTIONS[ $option ] ) ) {
			return self::CORE_OPTIONS[ $option ];
		}
		if ( 0 === strpos( $option, 'theme_mods_' ) ) {
			return 'customizer';
		}
		return 0 === strpos( $option, 'widget_' ) ? 'widgets' : 'plugin';
	}

	/**
	 * @param string $key    Event key.
	 * @param string $option Option name.
	 * @param mixed  $old    Before.
	 * @param mixed  $new    After.
	 */
	private static function log_option( $key, $option, $old, $new ) {
		$owner = self::option_owner( $option );
		if ( ! $owner ) {
			return;
		}
		$group = self::option_group( $option );
		if ( in_array( $option, array( 'admin_email', 'new_admin_email' ), true ) ) {
			$old = null === $old ? null : MDWL_Privacy::redact_email( $old );
			$new = null === $new ? null : MDWL_Privacy::redact_email( $new );
		}
		// Arrays are diffed field by field by the logger. Scalars, and options whose
		// name marks them as secret, are keyed by the option name so the logger's
		// key-based masking applies (e.g. mailserver_pass) and they diff too.
		$secret = MDWL_Privacy::is_sensitive_key( $option );
		$wrap   = function ( $v ) use ( $option, $secret ) {
			if ( null === $v ) {
				return null;
			}
			return is_array( $v ) && ! $secret ? array_map( array( __CLASS__, 'summarize' ), $v ) : array( $option => self::summarize( $v ) );
		};
		if ( 'customizer' === $group ) {
			$key    = 'theme.mods_updated';
			/* translators: %s: theme directory */
			$desc   = sprintf( __( 'Theme customization changed for "%s"', 'manpreetdev-web-logs' ), substr( $option, 11 ) );
		} else {
			/* translators: 1: option name, 2: settings screen */
			$desc = sprintf( __( 'Setting "%1$s" changed (%2$s)', 'manpreetdev-web-logs' ), $option, $group );
		}
		MDWL_Logger::log(
			array(
				'event_key'   => $key,
				'object_type' => 'option',
				'object_id'   => $option,
				'description' => $desc,
				'old_values'  => $wrap( $old ),
				'new_values'  => $wrap( $new ),
				'status'      => in_array( $option, self::SENSITIVE_OPTIONS, true ) ? 'warning' : 'success',
				'meta'        => array( 'object_owner' => $owner, 'settings_group' => $group ),
			)
		);
	}

	/* ------------------------------------------------------------ REST. */

	/**
	 * Log REST writes handled by plugin or theme code. Core routes are left to
	 * the core modules. Request bodies are never stored.
	 *
	 * @param mixed           $response Response.
	 * @param array           $handler  Route handler.
	 * @param WP_REST_Request $request  Request.
	 * @return mixed Unchanged response.
	 */
	public static function rest_write( $response, $handler, $request ) {
		if ( ! $request instanceof WP_REST_Request || ! in_array( $request->get_method(), array( 'POST', 'PUT', 'PATCH', 'DELETE' ), true ) ) {
			return $response;
		}
		$source = isset( $handler['callback'] ) ? MDWL_Logger::source_from_callable( $handler['callback'] ) : '';
		if ( ! MDWL_Discovery::is_component( $source ) || 'plugin:manpreetdev-web-logs' === $source || MDWL_Discovery::is_disabled( $source ) ) {
			return $response;
		}
		if ( is_wp_error( $response ) ) {
			$data = $response->get_error_data();
			$code = is_array( $data ) && isset( $data['status'] ) ? (int) $data['status'] : 500;
		} elseif ( $response instanceof WP_HTTP_Response ) {
			$code = $response->get_status();
		} else {
			$code = 200;
		}
		MDWL_Logger::log(
			array(
				'event_key'   => 'rest.write',
				'object_type' => 'rest_route',
				'object_id'   => $request->get_route(),
				/* translators: 1: HTTP method, 2: route, 3: status code */
				'description' => sprintf( __( '%1$s %2$s → %3$d', 'manpreetdev-web-logs' ), $request->get_method(), $request->get_route(), $code ),
				'status'      => $code < 400 ? 'success' : 'failure',
				'meta'        => array( 'http_method' => $request->get_method(), 'http_status' => $code ),
				'dedupe'      => false,
			),
			array( $source, 'request' )
		);
		return $response;
	}

	/* ------------------------------------------------------------ Helpers. */

	/**
	 * Keep audit values small: long text or large structures become a size + fingerprint.
	 *
	 * @param mixed $value Value.
	 * @param int   $max   Max bytes kept as-is (0 = always summarize non-empty strings).
	 * @return mixed
	 */
	public static function summarize( $value, $max = self::MAX_VALUE_BYTES ) {
		if ( is_string( $value ) ) {
			$len = strlen( $value );
			if ( ( 0 === $max && $len > 0 ) || $len > $max ) {
				return sprintf( '[%d bytes, fingerprint %s]', $len, substr( md5( $value ), 0, 12 ) );
			}
			return $value;
		}
		if ( is_array( $value ) || is_object( $value ) ) {
			$encoded = wp_json_encode( $value );
			if ( false === $encoded || strlen( $encoded ) > 10 * self::MAX_VALUE_BYTES ) {
				$encoded = false === $encoded ? serialize( $value ) : $encoded; // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions
				return sprintf( '[%d bytes, fingerprint %s]', strlen( $encoded ), substr( md5( $encoded ), 0, 12 ) );
			}
		}
		return $value;
	}

	/**
	 * @param string $object_type Post type or taxonomy.
	 * @return array Meta recording which component owns the object.
	 */
	private static function owner_meta( $object_type ) {
		$owner = MDWL_Discovery::owner_of( $object_type );
		if ( ! $owner && ( in_array( $object_type, self::CORE_POST_TYPES, true ) || in_array( $object_type, self::CORE_TAXONOMIES, true ) ) ) {
			$owner = 'core';
		}
		return $owner ? array( 'object_owner' => $owner ) : array();
	}
}
