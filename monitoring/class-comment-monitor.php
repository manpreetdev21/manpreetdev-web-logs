<?php
/**
 * Comments: create, edit, approve, unapprove, spam, trash, restore, delete.
 *
 * Stores the author's display name, the post and the status. The author's
 * email and IP and the comment text are not copied: text is recorded as size
 * and fingerprint only.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Comment_Monitor {

	/** Comment types monitored. Internal types (e.g. WooCommerce order notes) are left to their integrations. */
	const TYPES = array( 'comment', 'pingback', 'trackback', 'review', 'note' );

	/** @var array comment_id => snapshot before edit. */
	private static $before = array();

	public static function init() {
		MDWL_Logger::register_events( array( __CLASS__, 'register_events' ) );

		add_action( 'wp_insert_comment', array( __CLASS__, 'inserted' ), 10, 2 );
		add_filter( 'wp_update_comment_data', array( __CLASS__, 'before_edit' ), 10, 2 );
		add_action( 'edit_comment', array( __CLASS__, 'edited' ) );
		add_action( 'transition_comment_status', array( __CLASS__, 'transition' ), 10, 3 );
		add_action( 'delete_comment', array( __CLASS__, 'deleted' ), 10, 2 );
	}

	/** Event types and their translated labels (run once translations may load). */
	public static function register_events() {
		$events = array(
			'comment.created'     => __( 'Comment created', 'manpreetdev-web-logs' ),
			'comment.updated'     => __( 'Comment edited', 'manpreetdev-web-logs' ),
			'comment.approved'    => __( 'Comment approved', 'manpreetdev-web-logs' ),
			'comment.unapproved'  => __( 'Comment unapproved', 'manpreetdev-web-logs' ),
			'comment.spammed'     => __( 'Comment marked as spam', 'manpreetdev-web-logs' ),
			'comment.trashed'     => __( 'Comment moved to trash', 'manpreetdev-web-logs' ),
			'comment.restored'    => __( 'Comment restored from spam or trash', 'manpreetdev-web-logs' ),
			'comment.deleted'     => __( 'Comment permanently deleted', 'manpreetdev-web-logs' ),
		);
		foreach ( $events as $key => $label ) {
			MDWL_Logger::register_event( $key, array( 'event_category' => 'comments', 'label' => $label ) );
		}
	}

	/**
	 * @param WP_Comment|object|null $comment Comment.
	 */
	private static function watched( $comment ) {
		if ( ! $comment ) {
			return false;
		}
		$type = '' === $comment->comment_type ? 'comment' : $comment->comment_type;
		/**
		 * Comment types to monitor.
		 *
		 * @param string[] $types Comment types.
		 */
		return in_array( $type, (array) apply_filters( 'mdwl_comment_types', self::TYPES ), true );
	}

	/** wp_insert_comment */
	public static function inserted( $id, $comment ) {
		if ( self::watched( $comment ) ) {
			self::log( 'comment.created', $comment, null, self::snapshot( $comment ) + array( 'status' => wp_get_comment_status( $comment ) ) );
		}
	}

	/**
	 * wp_update_comment_data: remember the comment before it is edited.
	 *
	 * @param array $data    New data (returned unchanged).
	 * @param array $comment Comment before the edit, as an array.
	 */
	public static function before_edit( $data, $comment ) {
		if ( is_array( $comment ) && ! empty( $comment['comment_ID'] ) ) {
			$obj = get_comment( $comment['comment_ID'] );
			if ( self::watched( $obj ) ) {
				self::$before[ (int) $comment['comment_ID'] ] = self::snapshot( $obj );
			}
		}
		return $data;
	}

	/** edit_comment. Status changes are logged by transition(), so status is not part of this diff. */
	public static function edited( $id ) {
		if ( ! isset( self::$before[ $id ] ) ) {
			return;
		}
		$old = self::$before[ $id ];
		unset( self::$before[ $id ] );
		$comment = get_comment( $id );
		if ( $comment && self::snapshot( $comment ) !== $old ) {
			self::log( 'comment.updated', $comment, $old, self::snapshot( $comment ) );
		}
	}

	/**
	 * @param string     $new     New status: approved, unapproved, spam, trash, delete.
	 * @param string     $old     Old status.
	 * @param WP_Comment $comment Comment.
	 */
	public static function transition( $new, $old, $comment ) {
		if ( $new === $old || 'delete' === $new || ! self::watched( $comment ) ) {
			return;
		}
		if ( in_array( $old, array( 'spam', 'trash' ), true ) && in_array( $new, array( 'approved', 'unapproved' ), true ) ) {
			$key = 'comment.restored';
		} else {
			$map = array( 'approved' => 'comment.approved', 'unapproved' => 'comment.unapproved', 'spam' => 'comment.spammed', 'trash' => 'comment.trashed' );
			if ( ! isset( $map[ $new ] ) ) {
				return;
			}
			$key = $map[ $new ];
		}
		self::log( $key, $comment, array( 'status' => $old ), array( 'status' => $new ) );
	}

	/** delete_comment (before deletion) */
	public static function deleted( $id, $comment ) {
		if ( self::watched( $comment ) ) {
			self::log( 'comment.deleted', $comment, self::snapshot( $comment ) + array( 'status' => wp_get_comment_status( $comment ) ), null );
		}
	}

	/** @param WP_Comment $comment Comment. */
	private static function snapshot( $comment ) {
		return array(
			'author'  => $comment->comment_author,
			'post_id' => (int) $comment->comment_post_ID,
			'parent'  => (int) $comment->comment_parent,
			'type'    => '' === $comment->comment_type ? 'comment' : $comment->comment_type,
			'content' => MDWL_Generic_Monitor::summarize( $comment->comment_content, 0 ),
		);
	}

	/**
	 * @param string     $key     Event key.
	 * @param WP_Comment $comment Comment.
	 * @param array|null $old     Before.
	 * @param array|null $new     After.
	 */
	private static function log( $key, $comment, $old, $new ) {
		$labels = array(
			'comment.created'    => __( 'Comment #%1$d on "%2$s" created', 'manpreetdev-web-logs' ),
			'comment.updated'    => __( 'Comment #%1$d on "%2$s" edited', 'manpreetdev-web-logs' ),
			'comment.approved'   => __( 'Comment #%1$d on "%2$s" approved', 'manpreetdev-web-logs' ),
			'comment.unapproved' => __( 'Comment #%1$d on "%2$s" unapproved', 'manpreetdev-web-logs' ),
			'comment.spammed'    => __( 'Comment #%1$d on "%2$s" marked as spam', 'manpreetdev-web-logs' ),
			'comment.trashed'    => __( 'Comment #%1$d on "%2$s" moved to trash', 'manpreetdev-web-logs' ),
			'comment.restored'   => __( 'Comment #%1$d on "%2$s" restored', 'manpreetdev-web-logs' ),
			'comment.deleted'    => __( 'Comment #%1$d on "%2$s" permanently deleted', 'manpreetdev-web-logs' ),
		);
		MDWL_Logger::log(
			array(
				'event_key'   => $key,
				'object_type' => 'comment',
				'object_id'   => $comment->comment_ID,
				'description' => sprintf( $labels[ $key ], $comment->comment_ID, get_the_title( $comment->comment_post_ID ) ),
				'old_values'  => $old,
				'new_values'  => $new,
				'meta'        => array( 'post_id' => (int) $comment->comment_post_ID ),
			)
		);
	}
}
