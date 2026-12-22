<?php
/**
 * WooCommerce Bookings: bookings placed, status changes, other changes (dates, persons,
 * resource, customer, order), moved to trash and deleted. Booking emails are related to
 * the booking in the email log.
 *
 * NOT YET TESTED against a real WooCommerce Bookings install. Written from the
 * WooCommerce Bookings action and filter reference (woocommerce_new_booking,
 * woocommerce_before_booking_object_save, woocommerce_trash_booking,
 * woocommerce_delete_booking) and WooCommerce's WC_Data API (get_data, get_changes).
 *
 * Bookings in a shopping cart ("in-cart", "was-in-cart") are not logged: a booking is
 * logged as placed when it leaves the cart.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_WC_Bookings {

	const POST_TYPE = 'wc_booking';
	const CART      = array( 'in-cart', 'was-in-cart' );

	/** @var string */
	private static $source = '';

	public static function init() {
		MDWL_Logger::register_events( array( __CLASS__, 'register_events' ) );
		add_filter(
			'mdwl_implemented_integrations',
			function ( $list ) {
				$list[] = 'woocommerce-bookings';
				return $list;
			}
		);
		add_action( 'plugins_loaded', array( __CLASS__, 'maybe_hook' ), 20 );
	}

	/** Event types and their translated labels (run once translations may load). */
	public static function register_events() {
		$events = array(
			'created'        => __( 'Booking placed', 'manpreetdev-web-logs' ),
			'status_changed' => __( 'Booking status changed', 'manpreetdev-web-logs' ),
			'updated'        => __( 'Booking updated', 'manpreetdev-web-logs' ),
			'trashed'        => __( 'Booking moved to trash', 'manpreetdev-web-logs' ),
			'deleted'        => __( 'Booking deleted', 'manpreetdev-web-logs' ),
		);
		foreach ( $events as $action => $label ) {
			MDWL_Logger::register_event( 'bookings.' . $action, array( 'event_category' => 'bookings', 'label' => $label ) );
		}
	}

	public static function maybe_hook() {
		if ( ! class_exists( 'WC_Booking' ) || ! function_exists( 'get_wc_booking' ) ) {
			return;
		}
		self::$source = MDWL_Logger::source_of( 'WC_Booking' );
		add_filter(
			'mdwl_generic_watch_post_type',
			function ( $watch, $post_type ) {
				return self::POST_TYPE === $post_type ? false : $watch;
			},
			10,
			2
		);
		add_action( 'woocommerce_new_booking', array( __CLASS__, 'created' ) );
		add_action( 'woocommerce_before_booking_object_save', array( __CLASS__, 'saving' ), PHP_INT_MAX );
		add_action( 'woocommerce_trash_booking', array( __CLASS__, 'trashed' ) );
		add_action( 'woocommerce_delete_booking', array( __CLASS__, 'deleted' ) );
	}

	private static function off() {
		return ! self::$source || MDWL_Discovery::is_disabled( self::$source );
	}

	/**
	 * @param mixed  $v Booking data value.
	 * @param string $k Its key: start and end are timestamps.
	 * @return mixed Loggable value.
	 */
	private static function plain( $v, $k = '' ) {
		if ( ( 'start' === $k || 'end' === $k ) && is_numeric( $v ) ) {
			return gmdate( 'Y-m-d H:i', (int) $v );
		}
		if ( $v instanceof DateTimeInterface ) {
			return $v->format( 'Y-m-d H:i' );
		}
		return is_scalar( $v ) || null === $v ? $v : MDWL_Generic_Monitor::summarize( $v );
	}

	/** @return array What a booking is: product, dates, persons, resource, customer, order, status. */
	private static function summary( $booking ) {
		$out = array( 'status' => $booking->get_status() );
		foreach ( array( 'product_id', 'start', 'end', 'all_day', 'persons', 'resource_id', 'customer_id', 'order_id' ) as $k ) {
			$m = 'all_day' === $k ? 'is_all_day' : 'get_' . $k;
			if ( method_exists( $booking, $m ) ) {
				$v         = $booking->$m();
				$out[ $k ] = self::plain( $v, $k );
			}
		}
		return $out;
	}

	private static function log( $booking_id, $action, $description, $old, $new, $status = 'success' ) {
		MDWL_Logger::log(
			array(
				'event_key'   => 'bookings.' . $action,
				'object_type' => self::POST_TYPE,
				'object_id'   => (string) $booking_id,
				'description' => $description,
				'old_values'  => $old,
				'new_values'  => $new,
				'status'      => $status,
				'meta'        => array( 'object_owner' => self::$source ),
			),
			MDWL_Forms::attribution( self::$source )
		);
	}

	/** woocommerce_new_booking: logged unless it only sits in a cart. */
	public static function created( $booking_id ) {
		$booking = self::off() ? null : get_wc_booking( $booking_id );
		if ( ! is_object( $booking ) || in_array( $booking->get_status(), self::CART, true ) ) {
			return;
		}
		/* translators: %d: booking id */
		self::log( $booking_id, 'created', sprintf( __( 'Booking #%d placed', 'manpreetdev-web-logs' ), $booking_id ), null, self::summary( $booking ) );
	}

	/**
	 * woocommerce_before_booking_object_save: compare stored data with pending changes.
	 *
	 * @param WC_Booking $booking Booking about to be saved.
	 */
	public static function saving( $booking ) {
		try {
			if ( self::off() || ! is_object( $booking ) || ! method_exists( $booking, 'get_changes' ) || ! $booking->get_id() ) {
				return; // New bookings: woocommerce_new_booking.
			}
			$changes = (array) $booking->get_changes();
			$data    = (array) $booking->get_data();
			unset( $changes['date_modified'], $changes['date_created'] );
			if ( ! $changes ) {
				return;
			}
			$from = isset( $data['status'] ) ? (string) $data['status'] : '';
			$to   = isset( $changes['status'] ) ? (string) $changes['status'] : $from;
			if ( in_array( $to, self::CART, true ) ) {
				return; // Still in, or dropped from, a cart.
			}
			$id = $booking->get_id();
			if ( in_array( $from, self::CART, true ) ) {
				/* translators: %d: booking id */
				self::log( $id, 'created', sprintf( __( 'Booking #%d placed', 'manpreetdev-web-logs' ), $id ), null, array_merge( self::summary( $booking ), array( 'status' => $to ) ) );
				return;
			}
			$old = array();
			$new = array();
			foreach ( $changes as $k => $v ) {
				$old[ $k ] = array_key_exists( $k, $data ) ? self::plain( $data[ $k ], $k ) : null;
				$new[ $k ] = self::plain( $v, $k );
			}
			if ( $from !== $to ) {
				/* translators: 1: booking id, 2: old status, 3: new status */
				self::log( $id, 'status_changed', sprintf( __( 'Booking #%1$d status changed from %2$s to %3$s', 'manpreetdev-web-logs' ), $id, $from, $to ), $old, $new, 'cancelled' === $to ? 'warning' : 'success' );
			} else {
				/* translators: %d: booking id */
				self::log( $id, 'updated', sprintf( __( 'Booking #%d updated', 'manpreetdev-web-logs' ), $id ), $old, $new );
			}
		} catch ( Throwable $e ) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement -- never break a save.
		}
	}

	/** woocommerce_trash_booking */
	public static function trashed( $booking_id ) {
		if ( ! self::off() ) {
			/* translators: %d: booking id */
			self::log( $booking_id, 'trashed', sprintf( __( 'Booking #%d moved to trash', 'manpreetdev-web-logs' ), $booking_id ), null, null, 'warning' );
		}
	}

	/** woocommerce_delete_booking */
	public static function deleted( $booking_id ) {
		if ( ! self::off() ) {
			/* translators: %d: booking id */
			self::log( $booking_id, 'deleted', sprintf( __( 'Booking #%d deleted', 'manpreetdev-web-logs' ), $booking_id ), null, null, 'warning' );
		}
	}
}
