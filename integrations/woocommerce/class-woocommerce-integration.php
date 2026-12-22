<?php
/**
 * WooCommerce integration: products, variations, stock, orders, payments,
 * refunds, order notes, coupons, customer addresses, reviews, product
 * categories / tags / attributes, tax rates, shipping zones and methods, and
 * WooCommerce settings (including payment gateways).
 *
 * Only WooCommerce's CRUD objects and documented action hooks are used, so it
 * works the same with High-Performance Order Storage (custom order tables) and
 * with posts storage. Before / after values come from the object itself
 * (WC_Data keeps loaded data and pending changes apart until save), so no
 * extra queries are needed.
 *
 * Personal data (names, street addresses, phone numbers, emails, customer
 * notes) is never stored: events record which of those fields changed, not
 * their values. Order keys, IP addresses, user agents and passwords are never
 * logged at all.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_WooCommerce {

	const SOURCE = 'plugin:woocommerce';

	/** WooCommerce post types: the generic monitor leaves these to this integration. */
	const POST_TYPES = array( 'product', 'product_variation', 'shop_order', 'shop_order_refund', 'shop_coupon', 'shop_order_placehold' );

	/** Order statuses that are not orders yet (admin "Add order" screen, block checkout in progress). */
	const DRAFT_STATUSES = array( 'auto-draft', 'checkout-draft' );

	/** Properties never logged: bookkeeping that changes on every save, secrets, and values covered by other events. */
	const IGNORED_PROPS = array(
		'date_modified', 'version', 'cart_hash', 'order_key', 'customer_ip_address', 'customer_user_agent',
		'password', 'username', 'role', 'meta_data', 'total_sales', 'rating_counts', 'average_rating', 'review_count',
		'price', // Derived from regular / sale price.
		'category_ids', 'tag_ids', 'shipping_class_id', // Logged as term assignments (post.terms_changed).
		'usage_count', 'used_by', 'date_paid', 'date_completed',
		'recorded_sales', 'recorded_coupon_usage_counts', 'order_stock_reduced', 'download_permissions_granted', 'new_order_email_sent', 'is_paying_customer', // Bookkeeping flags.
	);

	/** Billing / shipping fields kept as values; every other address field is personal data. */
	const ADDRESS_FIELDS_KEPT = array( 'country', 'state' );

	/** Other personal data fields: which changed is logged, never the value. */
	const PERSONAL_PROPS = array( 'customer_note', 'email', 'first_name', 'last_name', 'display_name', 'email_restrictions' );

	/** @var array spl_object_id => [ type, created, old, new ] between before and after save. */
	private static $saving = array();
	/** @var array "type:id" => pending change, merged per object per request and logged at shutdown. */
	private static $pending = array();
	/** @var array product id => stock before wc_update_product_stock(). */
	private static $stock_before = array();
	/** @var array order id => reason from the status note WooCommerce adds just before woocommerce_order_status_changed. */
	private static $transition_notes = array();
	/** @var array option => field title, for options saved through WooCommerce settings screens. */
	private static $setting_ids = array();

	public static function init() {
		MDWL_Logger::register_events( array( __CLASS__, 'register_events' ) );
		add_filter( 'mdwl_implemented_integrations', array( __CLASS__, 'implemented' ) );
		add_action( 'before_woocommerce_init', array( __CLASS__, 'declare_compatibility' ) );
		add_action( 'plugins_loaded', array( __CLASS__, 'maybe_hook' ) );
	}

	/** @param string[] $keys Implemented integration keys. */
	public static function implemented( $keys ) {
		$keys[] = 'woocommerce';
		return $keys;
	}

	/** Only WooCommerce CRUD and hooks are used, so custom order tables are supported. */
	public static function declare_compatibility() {
		if ( class_exists( '\Automattic\WooCommerce\Utilities\FeaturesUtil' ) ) {
			\Automattic\WooCommerce\Utilities\FeaturesUtil::declare_compatibility( 'custom_order_tables', MDWL_FILE, true );
		}
	}

	/** Hook in once all plugins are loaded, and only when WooCommerce is. */
	public static function maybe_hook() {
		if ( ! class_exists( 'WooCommerce' ) || ! function_exists( 'wc_get_order' ) ) {
			return;
		}
		add_filter( 'mdwl_generic_watch_post_type', array( __CLASS__, 'generic_watch' ), 10, 2 );
		add_filter( 'mdwl_option_owner', array( __CLASS__, 'option_owner' ), 10, 2 );
		add_filter( 'mdwl_pre_log_event', array( __CLASS__, 'recategorize' ) );

		// WC_Coupon declares no object type, so its hooks use the default "data"; type_of() ignores other objects.
		foreach ( array( 'product', 'product_variation', 'order', 'order_refund', 'coupon', 'data', 'customer', 'shipping_zone' ) as $t ) {
			add_action( "woocommerce_before_{$t}_object_save", array( __CLASS__, 'before_save' ), PHP_INT_MAX );
			add_action( "woocommerce_after_{$t}_object_save", array( __CLASS__, 'after_save' ), PHP_INT_MAX );
		}
		add_action( 'wp_after_insert_post', array( __CLASS__, 'after_insert_post' ), 10, 4 );
		add_action( 'trashed_post', array( __CLASS__, 'trashed_post' ) );
		add_action( 'untrashed_post', array( __CLASS__, 'untrashed_post' ) );
		add_action( 'before_delete_post', array( __CLASS__, 'before_delete_post' ), 10, 2 );
		add_action( 'woocommerce_trash_order', array( __CLASS__, 'trashed_post' ) );
		add_action( 'woocommerce_untrash_order', array( __CLASS__, 'untrashed_post' ) );
		add_action( 'woocommerce_before_delete_order', array( __CLASS__, 'before_delete_post' ) );

		add_action( 'woocommerce_product_before_set_stock', array( __CLASS__, 'before_set_stock' ) );
		add_action( 'woocommerce_variation_before_set_stock', array( __CLASS__, 'before_set_stock' ) );
		add_action( 'woocommerce_product_set_stock', array( __CLASS__, 'set_stock' ) );
		add_action( 'woocommerce_variation_set_stock', array( __CLASS__, 'set_stock' ) );

		add_action( 'woocommerce_order_status_changed', array( __CLASS__, 'order_status_changed' ), 10, 3 );
		add_action( 'woocommerce_checkout_order_processed', array( __CLASS__, 'payment_initiated' ), 10, 3 );
		add_action( 'woocommerce_store_api_checkout_order_processed', array( __CLASS__, 'payment_initiated' ) );
		add_action( 'woocommerce_payment_complete', array( __CLASS__, 'payment_complete' ), 10, 2 );
		add_action( 'woocommerce_order_refunded', array( __CLASS__, 'refund_created' ), 10, 2 );
		add_action( 'woocommerce_refund_deleted', array( __CLASS__, 'refund_deleted' ), 10, 2 );
		add_action( 'woocommerce_order_note_added', array( __CLASS__, 'note_added' ), 10, 2 );
		add_action( 'woocommerce_order_note_deleted', array( __CLASS__, 'note_deleted' ), 10, 2 );

		add_action( 'woocommerce_update_option', array( __CLASS__, 'settings_field' ) );
		add_action( 'woocommerce_tax_rate_added', array( __CLASS__, 'tax_rate_added' ), 10, 2 );
		add_action( 'woocommerce_tax_rate_updated', array( __CLASS__, 'tax_rate_updated' ), 10, 2 );
		add_action( 'woocommerce_tax_rate_deleted', array( __CLASS__, 'tax_rate_deleted' ) );
		add_action( 'woocommerce_delete_shipping_zone', array( __CLASS__, 'shipping_zone_deleted' ) );
		add_action( 'woocommerce_shipping_zone_method_added', array( __CLASS__, 'shipping_method_added' ), 10, 3 );
		add_action( 'woocommerce_shipping_zone_method_deleted', array( __CLASS__, 'shipping_method_deleted' ), 10, 3 );
		add_action( 'woocommerce_shipping_zone_method_status_toggled', array( __CLASS__, 'shipping_method_toggled' ), 10, 4 );
		add_action( 'woocommerce_attribute_added', array( __CLASS__, 'attribute_added' ), 10, 2 );
		add_action( 'woocommerce_attribute_updated', array( __CLASS__, 'attribute_updated' ), 10, 3 );
		add_action( 'woocommerce_attribute_deleted', array( __CLASS__, 'attribute_deleted' ), 10, 3 );

		add_action( 'shutdown', array( __CLASS__, 'flush' ), 1 );
	}

	public static function register_events() {
		$events = array(
			'product_created'                  => __( 'Product created', 'manpreetdev-web-logs' ),
			'product_updated'                  => __( 'Product updated', 'manpreetdev-web-logs' ),
			'product_price_changed'            => __( 'Product price changed', 'manpreetdev-web-logs' ),
			'product_stock_changed'            => __( 'Product stock changed', 'manpreetdev-web-logs' ),
			'product_status_changed'           => __( 'Product status changed', 'manpreetdev-web-logs' ),
			'product_trashed'                  => __( 'Product moved to trash', 'manpreetdev-web-logs' ),
			'product_restored'                 => __( 'Product restored from trash', 'manpreetdev-web-logs' ),
			'product_deleted'                  => __( 'Product permanently deleted', 'manpreetdev-web-logs' ),
			'order_created'                    => __( 'Order created', 'manpreetdev-web-logs' ),
			'order_updated'                    => __( 'Order updated', 'manpreetdev-web-logs' ),
			'order_customer_updated'           => __( 'Order customer or address details changed', 'manpreetdev-web-logs' ),
			'order_status_changed'             => __( 'Order status changed', 'manpreetdev-web-logs' ),
			'order_cancelled'                  => __( 'Order cancelled', 'manpreetdev-web-logs' ),
			'order_trashed'                    => __( 'Order moved to trash', 'manpreetdev-web-logs' ),
			'order_restored'                   => __( 'Order restored from trash', 'manpreetdev-web-logs' ),
			'order_deleted'                    => __( 'Order permanently deleted', 'manpreetdev-web-logs' ),
			'order_note_added'                 => __( 'Order note added', 'manpreetdev-web-logs' ),
			'order_note_deleted'               => __( 'Order note deleted', 'manpreetdev-web-logs' ),
			'payment_initiated'                => __( 'Checkout payment started', 'manpreetdev-web-logs' ),
			'payment_completed'                => __( 'Payment completed', 'manpreetdev-web-logs' ),
			'payment_failed'                   => __( 'Payment failed', 'manpreetdev-web-logs' ),
			'refund_created'                   => __( 'Refund created', 'manpreetdev-web-logs' ),
			'refund_updated'                   => __( 'Refund updated', 'manpreetdev-web-logs' ),
			'refund_deleted'                   => __( 'Refund deleted', 'manpreetdev-web-logs' ),
			'coupon_created'                   => __( 'Coupon created', 'manpreetdev-web-logs' ),
			'coupon_updated'                   => __( 'Coupon updated', 'manpreetdev-web-logs' ),
			'coupon_trashed'                   => __( 'Coupon moved to trash', 'manpreetdev-web-logs' ),
			'coupon_restored'                  => __( 'Coupon restored from trash', 'manpreetdev-web-logs' ),
			'coupon_deleted'                   => __( 'Coupon permanently deleted', 'manpreetdev-web-logs' ),
			'customer_updated'                 => __( 'Customer details changed', 'manpreetdev-web-logs' ),
			'review_created'                   => __( 'Product review created', 'manpreetdev-web-logs' ),
			'review_updated'                   => __( 'Product review edited', 'manpreetdev-web-logs' ),
			'review_approved'                  => __( 'Product review approved', 'manpreetdev-web-logs' ),
			'review_unapproved'                => __( 'Product review unapproved', 'manpreetdev-web-logs' ),
			'review_spammed'                   => __( 'Product review marked as spam', 'manpreetdev-web-logs' ),
			'review_trashed'                   => __( 'Product review moved to trash', 'manpreetdev-web-logs' ),
			'review_restored'                  => __( 'Product review restored', 'manpreetdev-web-logs' ),
			'review_deleted'                   => __( 'Product review permanently deleted', 'manpreetdev-web-logs' ),
			'settings_changed'                 => __( 'WooCommerce setting changed', 'manpreetdev-web-logs' ),
			'tax_settings_changed'             => __( 'Tax setting changed', 'manpreetdev-web-logs' ),
			'shipping_settings_changed'        => __( 'Shipping setting changed', 'manpreetdev-web-logs' ),
			'payment_gateway_settings_changed' => __( 'Payment gateway settings changed', 'manpreetdev-web-logs' ),
			'tax_rate_added'                   => __( 'Tax rate added', 'manpreetdev-web-logs' ),
			'tax_rate_updated'                 => __( 'Tax rate updated', 'manpreetdev-web-logs' ),
			'tax_rate_deleted'                 => __( 'Tax rate deleted', 'manpreetdev-web-logs' ),
			'shipping_zone_created'            => __( 'Shipping zone created', 'manpreetdev-web-logs' ),
			'shipping_zone_updated'            => __( 'Shipping zone updated', 'manpreetdev-web-logs' ),
			'shipping_zone_deleted'            => __( 'Shipping zone deleted', 'manpreetdev-web-logs' ),
			'shipping_method_added'            => __( 'Shipping method added to zone', 'manpreetdev-web-logs' ),
			'shipping_method_deleted'          => __( 'Shipping method removed from zone', 'manpreetdev-web-logs' ),
			'shipping_method_toggled'          => __( 'Shipping method enabled or disabled', 'manpreetdev-web-logs' ),
			'attribute_created'                => __( 'Product attribute created', 'manpreetdev-web-logs' ),
			'attribute_updated'                => __( 'Product attribute updated', 'manpreetdev-web-logs' ),
			'attribute_deleted'                => __( 'Product attribute deleted', 'manpreetdev-web-logs' ),
		);
		foreach ( $events as $key => $label ) {
			MDWL_Logger::register_event( 'woocommerce.' . $key, array( 'event_category' => 'woocommerce', 'label' => $label ) );
		}
	}

	/** Monitoring switched off for WooCommerce in Plugin Monitor. */
	private static function off() {
		return MDWL_Discovery::is_disabled( self::SOURCE );
	}

	/* ------------------------------------------------------------ Hand-over from the generic monitor. */

	/**
	 * @param bool   $watch     Whether the generic monitor watches the type.
	 * @param string $post_type Post type.
	 */
	public static function generic_watch( $watch, $post_type ) {
		return in_array( $post_type, self::POST_TYPES, true ) ? false : $watch;
	}

	/**
	 * WooCommerce settings for the generic option monitor: options saved through
	 * WooCommerce settings screens in this request, and settings arrays of
	 * gateways, shipping methods, emails and integrations (woocommerce_*_settings).
	 * WooCommerce's internal bookkeeping options are not settings and stay unlogged.
	 *
	 * @param string $owner  Owner found so far ('').
	 * @param string $option Option name.
	 */
	public static function option_owner( $owner, $option ) {
		if ( $owner ) {
			return $owner;
		}
		$wc = isset( self::$setting_ids[ $option ] ) || ( 0 === strpos( $option, 'woocommerce_' ) && preg_match( '/^woocommerce_[a-z0-9_-]+_settings$/', $option ) );
		return $wc && ! self::off() ? self::SOURCE : $owner;
	}

	/** woocommerce_update_option: fired for each field before WooCommerce saves its settings form. */
	public static function settings_field( $field ) {
		if ( is_array( $field ) && ! empty( $field['id'] ) && is_string( $field['id'] ) ) {
			$name                         = strtok( $field['id'], '[' );
			self::$setting_ids[ $name ] = isset( $field['title'] ) && is_string( $field['title'] ) && '' !== $field['title'] ? wp_strip_all_tags( $field['title'] ) : $name;
		}
	}

	/** @param string $option Option name. */
	private static function settings_group( $option ) {
		if ( preg_match( '/^woocommerce_(.+)_settings$/', $option, $m ) ) {
			// Gateways are checked only once WooCommerce has loaded them: loading them here would run their code.
			if ( did_action( 'wc_payment_gateways_initialized' ) && array_key_exists( $m[1], (array) WC_Payment_Gateways::instance()->payment_gateways() ) ) {
				return 'payment_gateway';
			}
			if ( preg_match( '/_\d+$/', $m[1] ) ) {
				return 'shipping'; // Shipping method instance settings, e.g. woocommerce_flat_rate_3_settings.
			}
		}
		if ( false !== strpos( $option, 'tax' ) ) {
			return 'tax';
		}
		return false !== strpos( $option, 'shipping' ) || false !== strpos( $option, 'ship_to' ) ? 'shipping' : 'general';
	}

	/**
	 * File events other monitors record about WooCommerce objects under
	 * WooCommerce: settings, product categories / tags / attribute terms and
	 * their assignment to products, and product reviews.
	 *
	 * @param array|false $event Raw event.
	 */
	public static function recategorize( $event ) {
		if ( ! is_array( $event ) || empty( $event['event_key'] ) || ! is_string( $event['event_key'] ) ) {
			return $event;
		}
		$key  = $event['event_key'];
		$type = isset( $event['object_type'] ) ? (string) $event['object_type'] : '';
		if ( 'option' === $type && 0 === strpos( $key, 'option.' ) && isset( $event['meta']['object_owner'] ) && self::SOURCE === $event['meta']['object_owner'] ) {
			$option = (string) $event['object_id'];
			$group  = self::settings_group( $option );
			$event['event_key']              = 'woocommerce.' . ( 'general' === $group ? '' : $group . '_' ) . 'settings_changed';
			$event['meta']['settings_group'] = $group;
			/* translators: %s: setting title or option name */
			$event['description'] = sprintf( __( 'WooCommerce setting "%s" changed', 'manpreetdev-web-logs' ), isset( self::$setting_ids[ $option ] ) ? self::$setting_ids[ $option ] : $option );
			if ( 'payment_gateway' === $group ) {
				$event['status'] = 'warning';
			}
			foreach ( array( 'old_values', 'new_values' ) as $side ) {
				if ( isset( $event[ $side ] ) && is_array( $event[ $side ] ) ) {
					array_walk_recursive(
						$event[ $side ],
						function ( &$v ) {
							if ( is_string( $v ) && is_email( $v ) ) {
								$v = MDWL_Privacy::redact_email( $v );
							}
						}
					);
				}
			}
		} elseif ( ( 0 === strpos( $key, 'term.' ) && self::is_wc_taxonomy( $type ) ) || ( 'post.terms_changed' === $key && in_array( $type, self::POST_TYPES, true ) ) ) {
			$event['event_category'] = 'woocommerce';
		} elseif ( 'comment' === $type && 0 === strpos( $key, 'comment.' ) ) {
			$comment = get_comment( (int) $event['object_id'] );
			if ( $comment && ( 'review' === $comment->comment_type || 'product' === get_post_type( $comment->comment_post_ID ) ) ) {
				$event['event_key'] = 'woocommerce.review_' . substr( $key, 8 );
			}
		}
		return $event;
	}

	/** @param string $taxonomy Taxonomy. */
	private static function is_wc_taxonomy( $taxonomy ) {
		return in_array( $taxonomy, array( 'product_cat', 'product_tag', 'product_shipping_class', 'product_brand' ), true ) || 0 === strpos( $taxonomy, 'pa_' );
	}

	/* ------------------------------------------------------------ CRUD objects. */

	/** @param object $obj WooCommerce data object. */
	private static function type_of( $obj ) {
		if ( $obj instanceof WC_Order_Refund ) {
			return 'refund';
		}
		if ( $obj instanceof WC_Order ) {
			return 'order';
		}
		if ( $obj instanceof WC_Product_Variation ) {
			return 'variation';
		}
		if ( $obj instanceof WC_Product ) {
			return 'product';
		}
		if ( $obj instanceof WC_Coupon ) {
			return 'coupon';
		}
		if ( $obj instanceof WC_Customer ) {
			return 'customer';
		}
		return $obj instanceof WC_Shipping_Zone ? 'shipping_zone' : '';
	}

	/**
	 * woocommerce_before_{type}_object_save: the object still holds its stored
	 * data and its pending changes separately.
	 *
	 * @param WC_Data $obj Object being saved.
	 */
	public static function before_save( $obj ) {
		$type = self::type_of( $obj );
		if ( ! $type || self::off() || ( 'customer' === $type && ! $obj->get_id() ) ) { // Guest sessions are not accounts.
			return;
		}
		$changes = $obj->get_changes();
		$data    = $obj->get_data();
		$created = ! $obj->get_id();
		if ( 'order' === $type ) {
			$old_status = isset( $data['status'] ) ? $data['status'] : '';
			$new_status = isset( $changes['status'] ) ? $changes['status'] : $old_status;
			if ( in_array( $new_status, self::DRAFT_STATUSES, true ) ) {
				return;
			}
			$created = $created || in_array( $old_status, self::DRAFT_STATUSES, true );
			unset( $changes['status'] ); // Status changes have their own event.
		}
		$old = array();
		$new = array();
		foreach ( $changes as $k => $v ) {
			if ( in_array( $k, self::IGNORED_PROPS, true ) ) {
				continue;
			}
			if ( in_array( $k, array( 'billing', 'shipping' ), true ) && is_array( $v ) ) {
				foreach ( $v as $field => $fv ) {
					$old[ $k . '_' . $field ] = isset( $data[ $k ][ $field ] ) ? $data[ $k ][ $field ] : '';
					$new[ $k . '_' . $field ] = $fv;
				}
				continue;
			}
			if ( array_key_exists( $k, $new ) ) {
				continue; // Flat copy of a billing / shipping field already taken from its address array.
			}
			$old[ $k ] = array_key_exists( $k, $data ) ? self::plain( $data[ $k ] ) : null;
			$new[ $k ] = self::plain( $v );
		}
		self::$saving[ spl_object_id( $obj ) ] = array( $type, $created, $old, $new );
	}

	/** @param WC_Data $obj Object saved. */
	public static function after_save( $obj ) {
		$oid = spl_object_id( $obj );
		if ( ! isset( self::$saving[ $oid ] ) ) {
			return;
		}
		list( $type, $created, $old, $new ) = self::$saving[ $oid ];
		unset( self::$saving[ $oid ] );
		if ( 'order' === $type && $created ) {
			// Logged at once (not at shutdown) so it precedes the status and payment events that follow.
			self::log_object( $type, $obj->get_id(), 'created', null, self::summary( $type, $obj ), self::label( $type, $obj ), array(), self::attribution() );
			return;
		}
		self::queue( $type, $obj->get_id(), $created, $old, $new, self::label( $type, $obj ) );
	}

	/**
	 * Products and coupons edited on their post screens: WordPress saves title,
	 * content and status itself, outside the WooCommerce object.
	 *
	 * @param int          $post_id     Post ID.
	 * @param WP_Post      $post        Post after save.
	 * @param bool         $update      Update or insert.
	 * @param WP_Post|null $post_before Post before save.
	 */
	public static function after_insert_post( $post_id, $post, $update, $post_before ) {
		$maps = array(
			'product'     => array( 'post_title' => 'name', 'post_status' => 'status', 'post_content' => 'description', 'post_excerpt' => 'short_description', 'post_name' => 'slug', 'menu_order' => 'menu_order' ),
			'shop_coupon' => array( 'post_title' => 'code', 'post_status' => 'status', 'post_excerpt' => 'description' ),
		);
		if ( ! isset( $maps[ $post->post_type ] ) || 'auto-draft' === $post->post_status || self::off() ) {
			return;
		}
		$created = ! $update || ( $post_before && 'auto-draft' === $post_before->post_status );
		$old     = array();
		$new     = array();
		if ( ! $created && $post_before ) {
			foreach ( $maps[ $post->post_type ] as $field => $prop ) {
				if ( (string) $post_before->$field !== (string) $post->$field ) {
					$old[ $prop ] = MDWL_Generic_Monitor::summarize( $post_before->$field );
					$new[ $prop ] = MDWL_Generic_Monitor::summarize( $post->$field );
				}
			}
		}
		if ( $created || $new ) {
			self::queue( 'product' === $post->post_type ? 'product' : 'coupon', $post_id, $created, $old, $new, '"' . $post->post_title . '"' );
		}
	}

	/**
	 * @param string $type    Object type.
	 * @param int    $id      Object ID.
	 * @param bool   $created Created in this request.
	 * @param array  $old     Before.
	 * @param array  $new     After.
	 * @param string $label   Display label.
	 */
	private static function queue( $type, $id, $created, $old, $new, $label ) {
		$k = $type . ':' . (int) $id;
		if ( ! isset( self::$pending[ $k ] ) ) {
			self::$pending[ $k ] = array( 'created' => false, 'old' => array(), 'new' => array(), 'label' => '', 'by' => null );
		}
		$p            = &self::$pending[ $k ];
		$p['created'] = $p['created'] || $created;
		$p['old']     = $p['old'] + $old; // The first value seen in this request is the real "before".
		$p['new']     = array_merge( $p['new'], $new );
		$p['label']   = '' !== $label && '""' !== $label ? $label : $p['label'];
		$p['by']      = $p['by'] ? $p['by'] : self::attribution();
	}

	/** shutdown: one event per changed object per request. Public for tests. */
	public static function flush() {
		$pending       = self::$pending;
		self::$pending = array();
		foreach ( $pending as $k => $p ) {
			list( $type, $id ) = explode( ':', $k );
			if ( $p['created'] && in_array( $type, array( 'refund', 'customer' ), true ) ) {
				continue; // Refunds: woocommerce_order_refunded has the details. New customers: the user monitor logs the account.
			}
			$obj = self::load( $type, (int) $id );
			if ( $p['created'] ) {
				self::log_object( $type, $id, 'created', null, $obj ? self::summary( $type, $obj ) : $p['new'], $obj ? self::label( $type, $obj ) : $p['label'], array(), $p['by'] );
				continue;
			}
			foreach ( $p['new'] as $field => $v ) {
				if ( isset( $p['old'][ $field ] ) && is_numeric( $v ) && is_numeric( $p['old'][ $field ] ) && (float) $v === (float) $p['old'][ $field ] ) {
					unset( $p['old'][ $field ], $p['new'][ $field ] ); // 0 and "0.00" are the same amount.
				}
			}
			list( $old, $new ) = MDWL_Logger::diff( $p['old'], $p['new'] );
			$personal          = array();
			foreach ( array_keys( $old + $new ) as $field ) {
				if ( self::is_personal( $field ) ) {
					$personal[] = $field;
					unset( $old[ $field ], $new[ $field ] );
				}
			}
			if ( ! $old && ! $new && ! $personal ) {
				continue;
			}
			$meta = $personal ? array( 'personal_fields_changed' => implode( ', ', $personal ) ) : array();
			self::log_object( $type, $id, self::update_action( $type, array_keys( $old + $new ), $personal ), $old, $new, $obj ? self::label( $type, $obj ) : $p['label'], $meta, $p['by'] );
		}
	}

	/**
	 * @param string $type     Object type.
	 * @param array  $fields   Changed fields.
	 * @param array  $personal Changed personal data fields.
	 */
	private static function update_action( $type, $fields, $personal ) {
		if ( 'product' === $type || 'variation' === $type ) {
			if ( in_array( 'status', $fields, true ) ) {
				return 'status_changed';
			}
			if ( array_intersect( $fields, array( 'regular_price', 'sale_price', 'date_on_sale_from', 'date_on_sale_to' ) ) ) {
				return 'price_changed';
			}
			return array_intersect( $fields, array( 'stock_quantity', 'stock_status', 'manage_stock', 'backorders', 'low_stock_amount' ) ) ? 'stock_changed' : 'updated';
		}
		if ( 'order' === $type && ( $personal || preg_grep( '/^(customer_id|billing_|shipping_)/', $fields ) ) ) {
			return 'customer_updated';
		}
		return 'updated';
	}

	/** @param string $field Flattened property name. */
	private static function is_personal( $field ) {
		if ( preg_match( '/^(billing|shipping)_(.+)$/', $field, $m ) ) {
			return ! in_array( $m[2], self::ADDRESS_FIELDS_KEPT, true );
		}
		return in_array( $field, self::PERSONAL_PROPS, true );
	}

	/**
	 * @param string     $type   Object type.
	 * @param int|string $id     Object ID.
	 * @param string     $action created, updated, price_changed, ...
	 * @param array|null $old    Before.
	 * @param array|null $new    After.
	 * @param string     $label  Display label.
	 * @param array      $meta   Extra meta.
	 * @param array|null $by     Attribution.
	 */
	private static function log_object( $type, $id, $action, $old, $new, $label, $meta, $by ) {
		$prefix = array( 'variation' => 'product', 'shipping_zone' => 'shipping_zone' );
		$otype  = array( 'product' => 'product', 'variation' => 'product_variation', 'order' => 'shop_order', 'refund' => 'shop_order_refund', 'coupon' => 'shop_coupon', 'customer' => 'user', 'shipping_zone' => 'shipping_zone' );
		MDWL_Logger::log(
			array(
				'event_key'   => 'woocommerce.' . ( isset( $prefix[ $type ] ) ? $prefix[ $type ] : $type ) . '_' . $action,
				'object_type' => $otype[ $type ],
				'object_id'   => $id,
				'description' => self::describe( $type, $action, $label ),
				'old_values'  => $old,
				'new_values'  => $new,
				'meta'        => $meta,
			),
			$by
		);
	}

	/**
	 * @param string $type   Object type.
	 * @param string $action Action.
	 * @param string $label  Quoted name, or #number for orders and refunds.
	 */
	private static function describe( $type, $action, $label ) {
		/* translators: %s: product, variation or coupon name in quotes, or an order / refund number like #123 */
		$f = array(
			'product:created'         => __( 'Product %s created', 'manpreetdev-web-logs' ),
			'product:updated'         => __( 'Product %s updated', 'manpreetdev-web-logs' ),
			'product:price_changed'   => __( 'Price of product %s changed', 'manpreetdev-web-logs' ),
			'product:stock_changed'   => __( 'Stock of product %s changed', 'manpreetdev-web-logs' ),
			'product:status_changed'  => __( 'Status of product %s changed', 'manpreetdev-web-logs' ),
			'product:trashed'         => __( 'Product %s moved to trash', 'manpreetdev-web-logs' ),
			'product:restored'        => __( 'Product %s restored from trash', 'manpreetdev-web-logs' ),
			'product:deleted'         => __( 'Product %s permanently deleted', 'manpreetdev-web-logs' ),
			'variation:created'       => __( 'Variation %s created', 'manpreetdev-web-logs' ),
			'variation:updated'       => __( 'Variation %s updated', 'manpreetdev-web-logs' ),
			'variation:price_changed' => __( 'Price of variation %s changed', 'manpreetdev-web-logs' ),
			'variation:stock_changed' => __( 'Stock of variation %s changed', 'manpreetdev-web-logs' ),
			'variation:status_changed' => __( 'Status of variation %s changed', 'manpreetdev-web-logs' ),
			'variation:trashed'       => __( 'Variation %s moved to trash', 'manpreetdev-web-logs' ),
			'variation:restored'      => __( 'Variation %s restored from trash', 'manpreetdev-web-logs' ),
			'variation:deleted'       => __( 'Variation %s permanently deleted', 'manpreetdev-web-logs' ),
			'order:created'           => __( 'Order %s created', 'manpreetdev-web-logs' ),
			'order:updated'           => __( 'Order %s updated', 'manpreetdev-web-logs' ),
			'order:customer_updated'  => __( 'Customer or address details of order %s changed', 'manpreetdev-web-logs' ),
			'order:trashed'           => __( 'Order %s moved to trash', 'manpreetdev-web-logs' ),
			'order:restored'          => __( 'Order %s restored from trash', 'manpreetdev-web-logs' ),
			'order:deleted'           => __( 'Order %s permanently deleted', 'manpreetdev-web-logs' ),
			'refund:updated'          => __( 'Refund %s updated', 'manpreetdev-web-logs' ),
			'coupon:created'          => __( 'Coupon %s created', 'manpreetdev-web-logs' ),
			'coupon:updated'          => __( 'Coupon %s updated', 'manpreetdev-web-logs' ),
			'coupon:trashed'          => __( 'Coupon %s moved to trash', 'manpreetdev-web-logs' ),
			'coupon:restored'         => __( 'Coupon %s restored from trash', 'manpreetdev-web-logs' ),
			'coupon:deleted'          => __( 'Coupon %s permanently deleted', 'manpreetdev-web-logs' ),
			'customer:updated'        => __( 'WooCommerce details of customer %s changed', 'manpreetdev-web-logs' ),
			'shipping_zone:created'   => __( 'Shipping zone %s created', 'manpreetdev-web-logs' ),
			'shipping_zone:updated'   => __( 'Shipping zone %s updated', 'manpreetdev-web-logs' ),
		);
		$k = $type . ':' . $action;
		return isset( $f[ $k ] ) ? sprintf( $f[ $k ], $label ) : $k . ' ' . $label;
	}

	/**
	 * @param string $type Object type.
	 * @param int    $id   Object ID.
	 */
	private static function load( $type, $id ) {
		try {
			switch ( $type ) {
				case 'product':
				case 'variation':
					return wc_get_product( $id ) ?: null;
				case 'order':
				case 'refund':
					return wc_get_order( $id ) ?: null;
				case 'coupon':
					$c = new WC_Coupon( $id );
					return $c->get_id() ? $c : null;
				case 'customer':
					$c = new WC_Customer( $id );
					return $c->get_id() ? $c : null;
				case 'shipping_zone':
					$z = new WC_Shipping_Zone( $id );
					return $z->get_id() ? $z : null;
			}
		} catch ( Exception $e ) {
			return null; // Deleted later in the same request.
		}
		return null;
	}

	/**
	 * @param string  $type Object type.
	 * @param WC_Data $obj  Object.
	 */
	private static function label( $type, $obj ) {
		switch ( $type ) {
			case 'order':
				return '#' . $obj->get_order_number();
			case 'refund':
				return '#' . $obj->get_id();
			case 'coupon':
				return '"' . $obj->get_code() . '"';
			case 'customer':
				return '"' . $obj->get_username() . '"';
			case 'shipping_zone':
				return '"' . $obj->get_zone_name() . '"';
		}
		return '"' . $obj->get_name() . '"';
	}

	/**
	 * What a new object looks like, without personal data.
	 *
	 * @param string  $type Object type.
	 * @param WC_Data $obj  Object.
	 */
	private static function summary( $type, $obj ) {
		switch ( $type ) {
			case 'order':
				return array(
					'status'         => $obj->get_status(),
					'currency'       => $obj->get_currency(),
					'total'          => $obj->get_total(),
					'payment_method' => $obj->get_payment_method_title(),
					'customer_id'    => $obj->get_customer_id(),
					'created_via'    => $obj->get_created_via(),
					'items'          => $obj->get_item_count(),
					'billing_country' => $obj->get_billing_country(),
				);
			case 'coupon':
				return array(
					'code'           => $obj->get_code(),
					'discount_type'  => $obj->get_discount_type(),
					'amount'         => $obj->get_amount(),
					'date_expires'   => self::plain( $obj->get_date_expires() ),
					'usage_limit'    => $obj->get_usage_limit(),
					'individual_use' => $obj->get_individual_use(),
					'free_shipping'  => $obj->get_free_shipping(),
				);
			case 'shipping_zone':
				return array(
					'zone_name'      => $obj->get_zone_name(),
					'zone_locations' => wp_list_pluck( $obj->get_zone_locations(), 'code' ),
				);
		}
		$s = array(
			'name'           => $obj->get_name(),
			'type'           => $obj->get_type(),
			'status'         => $obj->get_status(),
			'sku'            => $obj->get_sku(),
			'regular_price'  => $obj->get_regular_price(),
			'sale_price'     => $obj->get_sale_price(),
			'manage_stock'   => $obj->get_manage_stock(),
			'stock_quantity' => $obj->get_stock_quantity(),
			'stock_status'   => $obj->get_stock_status(),
		);
		if ( 'variation' === $type ) {
			$s['parent_id']  = $obj->get_parent_id();
			$s['attributes'] = $obj->get_attributes();
		}
		return $s;
	}

	/**
	 * Loggable form of a WooCommerce value.
	 *
	 * @param mixed $v Value.
	 */
	private static function plain( $v ) {
		if ( $v instanceof DateTimeInterface ) {
			return $v->format( DATE_ATOM );
		}
		if ( $v instanceof WC_Product_Attribute ) {
			return $v->get_name() . ': ' . implode( ', ', array_map( 'strval', $v->get_options() ) );
		}
		if ( $v instanceof WC_Product_Download ) {
			return $v->get_name(); // File URLs can carry access tokens.
		}
		if ( $v instanceof stdClass ) {
			return self::plain( (array) $v );
		}
		if ( is_object( $v ) ) {
			return get_class( $v );
		}
		if ( is_array( $v ) ) {
			return array_map( array( __CLASS__, 'plain' ), $v );
		}
		return is_string( $v ) ? MDWL_Generic_Monitor::summarize( $v ) : $v;
	}

	/**
	 * Who made WooCommerce act: the nearest plugin or theme outside WooCommerce
	 * in the call stack (e.g. a payment gateway or a stock sync plugin), else
	 * WooCommerce itself when its code ran, else null (the logger decides:
	 * WordPress core or unknown).
	 *
	 * @return array|null [ source, method ]
	 */
	private static function attribution() {
		$source = MDWL_Logger::caller_of( self::SOURCE );
		return $source ? array( $source, 'call_stack' ) : null;
	}

	/* ------------------------------------------------------------ Trash, restore, delete. */

	/** @param int $id Post or order ID. */
	public static function trashed_post( $id ) {
		self::removal( $id, 'trashed' );
	}

	/** @param int $id Post or order ID. */
	public static function untrashed_post( $id ) {
		self::removal( $id, 'restored' );
	}

	/** @param int $id Post or order ID. */
	public static function before_delete_post( $id ) {
		self::removal( $id, 'deleted' );
	}

	/**
	 * Fired by both WordPress post hooks and WooCommerce order hooks (posts or
	 * custom order tables); identical events in one request are stored once.
	 *
	 * @param int    $id     ID.
	 * @param string $action trashed, restored or deleted.
	 */
	private static function removal( $id, $action ) {
		if ( self::off() ) {
			return;
		}
		$post_type = get_post_type( $id );
		$type      = array( 'product' => 'product', 'product_variation' => 'variation', 'shop_coupon' => 'coupon', 'shop_order' => 'order', 'shop_order_placehold' => 'order' );
		if ( $post_type && ! isset( $type[ $post_type ] ) ) {
			return;
		}
		$t   = $post_type ? $type[ $post_type ] : 'order'; // No post: an order in custom order tables.
		$obj = self::load( $t, (int) $id );
		if ( ! $obj || ( 'order' === $t && ( ! $obj instanceof WC_Order || in_array( $obj->get_status(), self::DRAFT_STATUSES, true ) ) ) ) {
			return;
		}
		unset( self::$pending[ $t . ':' . (int) $id ] );
		self::log_object( $t, (int) $id, $action, null, null, self::label( $t, $obj ), array(), self::attribution() );
	}

	/* ------------------------------------------------------------ Stock. */

	/** @param WC_Product $product Product before wc_update_product_stock(). */
	public static function before_set_stock( $product ) {
		if ( $product instanceof WC_Product && ! array_key_exists( $product->get_id(), self::$stock_before ) ) {
			$data = $product->get_data(); // Stored value: during a product save the object already holds the new one.
			self::$stock_before[ $product->get_id() ] = isset( $data['stock_quantity'] ) ? $data['stock_quantity'] : null;
		}
	}

	/**
	 * Stock changed through wc_update_product_stock() (orders, refunds, other
	 * plugins). Changes saved on the product itself are in its update event.
	 *
	 * @param WC_Product $product Product after the change.
	 */
	public static function set_stock( $product ) {
		if ( ! $product instanceof WC_Product || ! array_key_exists( $product->get_id(), self::$stock_before ) || self::off() ) {
			return;
		}
		$id  = $product->get_id();
		$old = self::$stock_before[ $id ];
		unset( self::$stock_before[ $id ] );
		$type = $product instanceof WC_Product_Variation ? 'variation' : 'product';
		self::queue( $type, $id, false, array( 'stock_quantity' => $old ), array( 'stock_quantity' => $product->get_stock_quantity() ), self::label( $type, $product ) );
	}

	/* ------------------------------------------------------------ Orders and payments. */

	/**
	 * @param int    $order_id Order ID.
	 * @param string $from     Old status (without wc-).
	 * @param string $to       New status.
	 */
	public static function order_status_changed( $order_id, $from, $to ) {
		$skip = array_merge( self::DRAFT_STATUSES, array( 'trash' ) ); // Creation and trashing have their own events.
		if ( self::off() || in_array( $from, $skip, true ) || in_array( $to, $skip, true ) ) {
			return;
		}
		$order  = wc_get_order( $order_id );
		$keys   = array( 'failed' => 'payment_failed', 'cancelled' => 'order_cancelled' );
		$reason = isset( self::$transition_notes[ $order_id ] ) ? self::$transition_notes[ $order_id ] : '';
		unset( self::$transition_notes[ $order_id ] );
		self::log(
			isset( $keys[ $to ] ) ? $keys[ $to ] : 'order_status_changed',
			$order_id,
			/* translators: 1: order number, 2: old status, 3: new status */
			sprintf( __( 'Order #%1$s status changed from %2$s to %3$s', 'manpreetdev-web-logs' ), $order ? $order->get_order_number() : $order_id, wc_get_order_status_name( $from ), wc_get_order_status_name( $to ) ),
			array( 'status' => $from ),
			array( 'status' => $to ) + ( '' !== $reason ? array( 'note' => MDWL_Generic_Monitor::summarize( $reason ) ) : array() ),
			'failed' === $to ? 'failure' : ( 'cancelled' === $to ? 'warning' : 'success' ),
			$order ? array( 'payment_method' => $order->get_payment_method() ) : array()
		);
	}

	/**
	 * Checkout placed an order and hands it to the payment gateway (classic and block checkout).
	 *
	 * @param int|WC_Order $order Order or order ID.
	 */
	public static function payment_initiated( $order ) {
		$order = $order instanceof WC_Order ? $order : wc_get_order( $order );
		if ( ! $order || self::off() ) {
			return;
		}
		$free = ! $order->needs_payment() && 0.0 === (float) $order->get_total();
		self::log(
			'payment_initiated',
			$order->get_id(),
			$free
				/* translators: %s: order number */
				? sprintf( __( 'Checkout placed order #%s (no payment required)', 'manpreetdev-web-logs' ), $order->get_order_number() )
				/* translators: 1: order number, 2: payment method title */
				: sprintf( __( 'Checkout placed order #%1$s, payment via %2$s', 'manpreetdev-web-logs' ), $order->get_order_number(), $order->get_payment_method_title() ),
			null,
			array( 'total' => $order->get_total(), 'currency' => $order->get_currency(), 'payment_method' => $order->get_payment_method(), 'created_via' => $order->get_created_via() ),
			'info'
		);
	}

	/**
	 * @param int    $order_id       Order ID.
	 * @param string $transaction_id Gateway transaction reference (not a credential).
	 */
	public static function payment_complete( $order_id, $transaction_id = '' ) {
		$order = wc_get_order( $order_id );
		if ( ! $order || self::off() ) {
			return;
		}
		// The transaction ID is recorded here; it is not repeated as an order update.
		unset( self::$pending[ 'order:' . $order_id ]['old']['transaction_id'], self::$pending[ 'order:' . $order_id ]['new']['transaction_id'] );
		self::log(
			'payment_completed',
			$order_id,
			/* translators: 1: order number, 2: payment method title or ID */
			sprintf( __( 'Payment for order #%1$s completed (%2$s)', 'manpreetdev-web-logs' ), $order->get_order_number(), $order->get_payment_method_title() ? $order->get_payment_method_title() : ( $order->get_payment_method() ? $order->get_payment_method() : __( 'no payment method', 'manpreetdev-web-logs' ) ) ),
			null,
			array( 'total' => $order->get_total(), 'currency' => $order->get_currency(), 'payment_method' => $order->get_payment_method(), 'transaction_id' => (string) $transaction_id )
		);
	}

	/**
	 * @param int $order_id  Order ID.
	 * @param int $refund_id Refund ID.
	 */
	public static function refund_created( $order_id, $refund_id ) {
		$refund = wc_get_order( $refund_id );
		$order  = wc_get_order( $order_id );
		if ( ! $refund instanceof WC_Order_Refund || ! $order || self::off() ) {
			return;
		}
		self::log(
			'refund_created',
			$order_id,
			/* translators: 1: amount with currency code, 2: order number */
			sprintf( __( 'Refund of %1$s created for order #%2$s', 'manpreetdev-web-logs' ), $refund->get_amount() . ' ' . $order->get_currency(), $order->get_order_number() ),
			null,
			array(
				'refund_id'         => $refund_id,
				'amount'            => $refund->get_amount(),
				'currency'          => $order->get_currency(),
				'reason'            => MDWL_Generic_Monitor::summarize( $refund->get_reason() ),
				'refunded_by'       => $refund->get_refunded_by(),
				'through_gateway'   => $refund->get_refunded_payment(),
				'order_total'       => $order->get_total(),
				'order_refunded'    => $order->get_total_refunded(),
			),
			'warning',
			array( 'payment_method' => $order->get_payment_method() )
		);
	}

	/**
	 * @param int $refund_id Refund ID.
	 * @param int $order_id  Order ID.
	 */
	public static function refund_deleted( $refund_id, $order_id ) {
		if ( self::off() ) {
			return;
		}
		$order = wc_get_order( $order_id );
		/* translators: 1: refund ID, 2: order number */
		self::log( 'refund_deleted', $order_id, sprintf( __( 'Refund #%1$d of order #%2$s deleted', 'manpreetdev-web-logs' ), $refund_id, $order ? $order->get_order_number() : $order_id ), array( 'refund_id' => (int) $refund_id ), null, 'warning' );
	}

	/**
	 * Order notes include payment gateway messages (e.g. declined payments).
	 *
	 * @param int      $note_id Comment ID of the note.
	 * @param WC_Order $order   Order.
	 */
	public static function note_added( $note_id, $order ) {
		$note = get_comment( $note_id );
		if ( ! $note || ! $order instanceof WC_Order || self::off() || in_array( $order->get_status(), self::DRAFT_STATUSES, true ) ) {
			return;
		}
		$reason = self::transition_reason( $order, $note->comment_content );
		if ( null !== $reason ) {
			self::$transition_notes[ $order->get_id() ] = $reason; // Recorded with the status change.
			return;
		}
		$customer = (bool) get_comment_meta( $note_id, 'is_customer_note', true );
		self::log(
			'order_note_added',
			$order->get_id(),
			/* translators: 1: "Customer" or "Private", 2: order number */
			sprintf( __( '%1$s note added to order #%2$s', 'manpreetdev-web-logs' ), $customer ? __( 'Customer', 'manpreetdev-web-logs' ) : __( 'Private', 'manpreetdev-web-logs' ), $order->get_order_number() ),
			null,
			array( 'note_id' => (int) $note_id, 'note' => MDWL_Generic_Monitor::summarize( $note->comment_content ), 'customer_note' => $customer, 'added_by' => $note->comment_author ),
			'info'
		);
	}

	/**
	 * WooCommerce's own status note ("Order status changed from A to B.", after
	 * any reason the caller gave, e.g. a gateway's decline message). Matched
	 * against WooCommerce's translated text, so it works in any site language.
	 *
	 * @param WC_Order $order Order (already in its new status).
	 * @param string   $text  Note text.
	 * @return string|null The reason ('' if none), or null when it is not a status note.
	 */
	private static function transition_reason( $order, $text ) {
		$to = wc_get_order_status_name( $order->get_status() );
		// WooCommerce's own strings, translated the way WooCommerce wrote them, to recognise its notes.
		// translate() rather than __(): they are not this plugin's strings and must not be extracted for translation.
		$endings = array( sprintf( translate( 'Order status set to %s.', 'woocommerce' ), $to ) ); // phpcs:ignore WordPress.WP.I18n.LowLevelTranslationFunction
		foreach ( array_merge( array_keys( wc_get_order_statuses() ), array( 'trash' ) ) as $from ) {
			$endings[] = sprintf( translate( 'Order status changed from %1$s to %2$s.', 'woocommerce' ), wc_get_order_status_name( $from ), $to ); // phpcs:ignore WordPress.WP.I18n.LowLevelTranslationFunction
		}
		foreach ( $endings as $end ) {
			if ( substr( $text, -strlen( $end ) ) === $end ) {
				return trim( substr( $text, 0, -strlen( $end ) ) );
			}
		}
		return null;
	}

	/**
	 * @param int    $note_id Note ID.
	 * @param object $note    Note as returned by wc_get_order_note().
	 */
	public static function note_deleted( $note_id, $note ) {
		if ( self::off() || ! is_object( $note ) ) {
			return;
		}
		$order_id = isset( $note->order_id ) ? (int) $note->order_id : 0;
		/* translators: %s: order number */
		self::log( 'order_note_deleted', $order_id, sprintf( __( 'Note deleted from order #%s', 'manpreetdev-web-logs' ), $order_id ), array( 'note_id' => (int) $note_id, 'note' => isset( $note->content ) ? MDWL_Generic_Monitor::summarize( (string) $note->content ) : '' ), null );
	}

	/* ------------------------------------------------------------ Tax, shipping, attributes. */

	/**
	 * @param int   $id   Tax rate ID.
	 * @param array $rate Tax rate.
	 */
	public static function tax_rate_added( $id, $rate ) {
		self::tax_rate( 'tax_rate_added', $id, $rate );
	}

	/**
	 * @param int   $id   Tax rate ID.
	 * @param array $rate New tax rate (WooCommerce does not expose the previous one).
	 */
	public static function tax_rate_updated( $id, $rate ) {
		self::tax_rate( 'tax_rate_updated', $id, $rate );
	}

	/** @param int $id Tax rate ID. */
	public static function tax_rate_deleted( $id ) {
		/* translators: %d: tax rate ID */
		self::off() || self::log( 'tax_rate_deleted', $id, sprintf( __( 'Tax rate #%d deleted', 'manpreetdev-web-logs' ), $id ), null, null, 'success', array(), 'tax_rate' );
	}

	/**
	 * @param string $key  Event.
	 * @param int    $id   Tax rate ID.
	 * @param array  $rate Rate fields.
	 */
	private static function tax_rate( $key, $id, $rate ) {
		if ( self::off() ) {
			return;
		}
		$rate   = (array) $rate;
		$fields = array();
		foreach ( array( 'tax_rate_country', 'tax_rate_state', 'tax_rate', 'tax_rate_name', 'tax_rate_priority', 'tax_rate_compound', 'tax_rate_shipping', 'tax_rate_class' ) as $f ) {
			if ( array_key_exists( $f, $rate ) ) {
				$fields[ substr( $f, 4 ) ] = $rate[ $f ];
			}
		}
		$name = isset( $rate['tax_rate_name'] ) ? $rate['tax_rate_name'] : '';
		/* translators: 1: tax rate ID, 2: tax rate name */
		$desc = 'tax_rate_added' === $key ? __( 'Tax rate #%1$d "%2$s" added', 'manpreetdev-web-logs' ) : __( 'Tax rate #%1$d "%2$s" updated', 'manpreetdev-web-logs' );
		self::log( $key, $id, sprintf( $desc, $id, $name ), null, $fields, 'success', array(), 'tax_rate' );
	}

	/** @param int $zone_id Zone ID. */
	public static function shipping_zone_deleted( $zone_id ) {
		if ( self::off() ) {
			return;
		}
		unset( self::$pending[ 'shipping_zone:' . (int) $zone_id ] );
		/* translators: %d: shipping zone ID */
		self::log( 'shipping_zone_deleted', $zone_id, sprintf( __( 'Shipping zone #%d deleted', 'manpreetdev-web-logs' ), $zone_id ), null, null, 'success', array(), 'shipping_zone' );
	}

	/**
	 * @param int    $instance_id Method instance.
	 * @param string $method_id   Method type, e.g. flat_rate.
	 * @param int    $zone_id     Zone.
	 */
	public static function shipping_method_added( $instance_id, $method_id, $zone_id ) {
		/* translators: 1: shipping method, 2: zone name */
		self::shipping_method( 'shipping_method_added', __( 'Shipping method "%1$s" added to zone "%2$s"', 'manpreetdev-web-logs' ), $instance_id, $method_id, $zone_id, null, array( 'method' => $method_id, 'instance_id' => (int) $instance_id ) );
	}

	/**
	 * @param int    $instance_id Method instance.
	 * @param string $method_id   Method type.
	 * @param int    $zone_id     Zone.
	 */
	public static function shipping_method_deleted( $instance_id, $method_id, $zone_id ) {
		/* translators: 1: shipping method, 2: zone name */
		self::shipping_method( 'shipping_method_deleted', __( 'Shipping method "%1$s" removed from zone "%2$s"', 'manpreetdev-web-logs' ), $instance_id, $method_id, $zone_id, array( 'method' => $method_id, 'instance_id' => (int) $instance_id ), null );
	}

	/**
	 * @param int    $instance_id Method instance.
	 * @param string $method_id   Method type.
	 * @param int    $zone_id     Zone.
	 * @param bool   $enabled     New state.
	 */
	public static function shipping_method_toggled( $instance_id, $method_id, $zone_id, $enabled ) {
		$desc = $enabled
			/* translators: 1: shipping method, 2: zone name */
			? __( 'Shipping method "%1$s" enabled in zone "%2$s"', 'manpreetdev-web-logs' )
			/* translators: 1: shipping method, 2: zone name */
			: __( 'Shipping method "%1$s" disabled in zone "%2$s"', 'manpreetdev-web-logs' );
		self::shipping_method( 'shipping_method_toggled', $desc, $instance_id, $method_id, $zone_id, array( 'enabled' => ! $enabled ), array( 'enabled' => (bool) $enabled ) );
	}

	/**
	 * @param string     $key         Event.
	 * @param string     $format      Description.
	 * @param int        $instance_id Instance.
	 * @param string     $method_id   Method.
	 * @param int        $zone_id     Zone.
	 * @param array|null $old         Before.
	 * @param array|null $new         After.
	 */
	private static function shipping_method( $key, $format, $instance_id, $method_id, $zone_id, $old, $new ) {
		if ( self::off() ) {
			return;
		}
		$zone = WC_Shipping_Zones::get_zone( (int) $zone_id );
		self::log( $key, $zone_id, sprintf( $format, $method_id, $zone ? $zone->get_zone_name() : '#' . $zone_id ), $old, $new, 'success', array( 'instance_id' => (int) $instance_id ), 'shipping_zone' );
	}

	/**
	 * @param int   $id   Attribute ID.
	 * @param array $data Attribute fields.
	 */
	public static function attribute_added( $id, $data ) {
		/* translators: %s: attribute name */
		self::off() || self::log( 'attribute_created', $id, sprintf( __( 'Product attribute "%s" created', 'manpreetdev-web-logs' ), isset( $data['attribute_label'] ) ? $data['attribute_label'] : $id ), null, (array) $data, 'success', array(), 'product_attribute' );
	}

	/**
	 * @param int    $id       Attribute ID.
	 * @param array  $data     New fields.
	 * @param string $old_slug Previous slug.
	 */
	public static function attribute_updated( $id, $data, $old_slug ) {
		/* translators: %s: attribute name */
		self::off() || self::log( 'attribute_updated', $id, sprintf( __( 'Product attribute "%s" updated', 'manpreetdev-web-logs' ), isset( $data['attribute_label'] ) ? $data['attribute_label'] : $id ), array( 'attribute_name' => $old_slug ), (array) $data, 'success', array(), 'product_attribute' );
	}

	/**
	 * @param int    $id       Attribute ID.
	 * @param string $name     Attribute slug.
	 * @param string $taxonomy Taxonomy.
	 */
	public static function attribute_deleted( $id, $name, $taxonomy ) {
		/* translators: %s: attribute slug */
		self::off() || self::log( 'attribute_deleted', $id, sprintf( __( 'Product attribute "%s" deleted', 'manpreetdev-web-logs' ), $name ), array( 'attribute_name' => $name, 'taxonomy' => $taxonomy ), null, 'success', array(), 'product_attribute' );
	}

	/**
	 * @param string     $key         Event (without "woocommerce.").
	 * @param int|string $id          Object ID.
	 * @param string     $description Description.
	 * @param array|null $old         Before.
	 * @param array|null $new         After.
	 * @param string     $status      Status.
	 * @param array      $meta        Meta.
	 * @param string     $object_type Object type (orders by default).
	 */
	private static function log( $key, $id, $description, $old, $new, $status = 'success', $meta = array(), $object_type = 'shop_order' ) {
		MDWL_Logger::log(
			array(
				'event_key'   => 'woocommerce.' . $key,
				'object_type' => $object_type,
				'object_id'   => $id,
				'description' => $description,
				'old_values'  => $old,
				'new_values'  => $new,
				'status'      => $status,
				'meta'        => $meta,
			),
			self::attribution()
		);
	}
}
