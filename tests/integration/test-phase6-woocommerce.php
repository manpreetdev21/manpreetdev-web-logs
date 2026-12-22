<?php
/**
 * Phase 6 integration checks: WooCommerce products, variations, stock, orders,
 * payments, refunds, notes, coupons, customers, reviews, categories,
 * attributes, settings, tax rates and shipping, in a throwaway WordPress with
 * WooCommerce active (see tests/sandbox.php). Run once per order storage:
 *
 *   MDWL_SB_WP=... MDWL_SB_PLUGINS=... MDWL_SB_TMP=... MDWL_SB_HPOS=yes php tests/integration/test-phase6-woocommerce.php
 *   ... MDWL_SB_HPOS=no ...
 *
 * @package ManpreetDevWebLogs
 */

// phpcs:disable

require dirname( __DIR__ ) . '/sandbox.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once MDWL_PATH . 'admin/class-logs-table.php';
require_once MDWL_PATH . 'admin/class-plugin-monitor-page.php';
include_once WC_ABSPATH . 'includes/admin/class-wc-admin-settings.php';

use Automattic\WooCommerce\Utilities\OrderUtil;

global $wpdb;
add_filter( 'pre_wp_mail', '__return_true' ); // No mail leaves the sandbox; WooCommerce sees a success (a failure would add order notes).

$GLOBALS['mdwl_php_errors'] = array();
set_error_handler( function ( $no, $str, $file, $line ) {
	$f = str_replace( '\\', '/', $file );
	if ( false !== strpos( $f, '/manpreetdev-web-logs/' ) && false === strpos( $f, '/tests/' ) ) {
		$GLOBALS['mdwl_php_errors'][] = "$str @ " . basename( $file ) . ":$line";
	}
	return false;
} );

$hpos = 'no' !== getenv( 'MDWL_SB_HPOS' );
echo '--- order storage: ' . ( $hpos ? 'HPOS (custom order tables)' : 'posts' ) . " ---\n";

MDWL_Activator::activate( false );
MDWL_Plugin_Scanner::scan();
$admin = get_user_by( 'login', 'sbadmin' );
wp_set_current_user( $admin->ID );
$logs = MDWL_Database::table( 'logs' );
$meta = MDWL_Database::table( 'log_meta' );

$mark = function () use ( $wpdb, $logs ) {
	return (int) $wpdb->get_var( "SELECT COALESCE(MAX(id),0) FROM $logs" );
};
/** Events after $m, optionally only one key, oldest first; values decoded. */
$since = function ( $m, $key = null ) use ( $wpdb, $logs, $meta ) {
	$sql  = $key ? $wpdb->prepare( "SELECT * FROM $logs WHERE id > %d AND event_key = %s ORDER BY id", $m, $key ) : $wpdb->prepare( "SELECT * FROM $logs WHERE id > %d ORDER BY id", $m );
	$rows = $wpdb->get_results( $sql, ARRAY_A );
	foreach ( $rows as &$r ) {
		$r['old']  = json_decode( (string) $r['old_values'], true );
		$r['new']  = json_decode( (string) $r['new_values'], true );
		$r['meta'] = $wpdb->get_results( $wpdb->prepare( "SELECT meta_key, meta_value FROM $meta WHERE log_id = %d", $r['id'] ), OBJECT_K );
	}
	return $rows;
};
$keys = function ( $rows ) {
	return array_column( $rows, 'event_key' );
};
/** Check the event keys, printing what was logged when they differ. */
$seq = function ( $label, $want, $rows, $filter = null ) use ( $keys ) {
	$got = $keys( $rows );
	if ( $filter ) {
		$got = array_values( preg_grep( $filter, $got ) );
	}
	check( $label, $want === $got );
	if ( $want !== $got ) {
		echo '    got: ' . implode( ', ', $got ) . "\n";
	}
};
$flush = function () {
	MDWL_WooCommerce::flush();
	MDWL_Generic_Monitor::flush_meta();
};
/** Whether a string appears in any stored log column or meta value. */
$stored = function ( $needle ) use ( $wpdb, $logs, $meta ) {
	$like = '%' . $wpdb->esc_like( $needle ) . '%';
	return (bool) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $logs WHERE CONCAT_WS(' ', description, old_values, new_values, object_id, username) LIKE %s", $like ) )
		|| (bool) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $meta WHERE meta_value LIKE %s", $like ) );
};

// ================================================================ Integration.
// Logging must never make WooCommerce run code it would not run anyway (here: loading every payment gateway).
$gw_loaded = did_action( 'wc_payment_gateways_initialized' );
update_option( 'woocommerce_flat_rate_99_settings', array( 'cost' => '1' ) );
check( 'classifying a WooCommerce setting does not load payment gateways', 0 === $gw_loaded && 0 === did_action( 'wc_payment_gateways_initialized' ) && 1 === count( $since( 0, 'woocommerce.shipping_settings_changed' ) ) );
check( 'storage mode as requested', $hpos === OrderUtil::custom_orders_table_usage_is_enabled() );
check( 'integration listed as implemented', in_array( 'woocommerce', apply_filters( 'mdwl_implemented_integrations', array() ), true ) );
$mode = $wpdb->get_var( "SELECT monitoring_mode FROM " . MDWL_Database::table( 'plugins' ) . " WHERE plugin_file = 'woocommerce/woocommerce.php'" );
check( 'Plugin Monitor: WooCommerce in specialized monitoring', 'specialized' === $mode );
$compat = wc_get_container()->get( \Automattic\WooCommerce\Internal\Features\FeaturesController::class )->get_compatible_plugins_for_feature( 'custom_order_tables' );
check( 'declared compatible with custom order tables (HPOS)', in_array( MDWL_BASENAME, $compat['compatible'], true ) );
check( 'generic monitor hands WooCommerce post types over, keeps others', ! MDWL_Generic_Monitor::watches_post_type( 'product' ) && ! MDWL_Generic_Monitor::watches_post_type( 'shop_order' ) && ! MDWL_Generic_Monitor::watches_post_type( 'shop_coupon' ) && MDWL_Generic_Monitor::watches_post_type( 'post' ) );

// ================================================================ Products.
$m = $mark();
$p = new WC_Product_Simple();
$p->set_name( 'MDWL Shirt' );
$p->set_sku( 'MDWL-SH-1' );
$p->set_regular_price( '20' );
$p->set_manage_stock( true );
$p->set_stock_quantity( 10 );
$p->save();
$pid = $p->get_id();
$flush();
$e = $since( $m );
$seq( 'product created: one product event', array( 'woocommerce.product_created' ), $e, '/^woocommerce\./' );
$seq( 'product created: no generic post events', array( 'post.terms_changed' ), $e, '/^post\./' );
$e = $since( $m, 'woocommerce.product_created' );
check( 'product created: summary and category', 'woocommerce' === $e[0]['event_category'] && 'MDWL Shirt' === $e[0]['new']['name'] && 'MDWL-SH-1' === $e[0]['new']['sku'] && '20' === (string) $e[0]['new']['regular_price'] && 10 === (int) $e[0]['new']['stock_quantity'] && 'product' === $e[0]['object_type'] && (string) $pid === $e[0]['object_id'] );
check( 'product created: attributed to WooCommerce (call stack)', 'plugin:woocommerce' === $e[0]['source'] && 'call_stack' === $e[0]['source_method'] );

$m = $mark();
$p->set_regular_price( '25' );
$p->set_sale_price( '19' );
$p->save();
$flush();
$e = $since( $m );
check( 'price change: product_price_changed with before / after', array( 'woocommerce.product_price_changed' ) === $keys( $e ) && '20' === (string) $e[0]['old']['regular_price'] && '25' === (string) $e[0]['new']['regular_price'] && '19' === (string) $e[0]['new']['sale_price'] );
check( 'price change: derived price and bookkeeping not logged', ! isset( $e[0]['new']['price'] ) && ! isset( $e[0]['new']['date_modified'] ) );

$m = $mark();
$p->set_name( 'Step one' );
$p->save();
$p->set_name( 'MDWL Shirt v2' );
$p->save();
$flush();
$e = $since( $m );
check( 'several saves in one request: one event, first before, last after', array( 'woocommerce.product_updated' ) === $keys( $e ) && 'MDWL Shirt' === $e[0]['old']['name'] && 'MDWL Shirt v2' === $e[0]['new']['name'] );

$m = $mark();
$p->set_status( 'draft' );
$p->save();
$flush();
$e = $since( $m );
check( 'status change: product_status_changed', array( 'woocommerce.product_status_changed' ) === $keys( $e ) && 'publish' === $e[0]['old']['status'] && 'draft' === $e[0]['new']['status'] );

$m = $mark();
wc_update_product_stock( $pid, 7 );
$flush();
$e = $since( $m );
check( 'stock set through wc_update_product_stock: one product_stock_changed 10 → 7', array( 'woocommerce.product_stock_changed' ) === $keys( $e ) && 10 === (int) $e[0]['old']['stock_quantity'] && 7 === (int) $e[0]['new']['stock_quantity'] );
$m = $mark();
$p = wc_get_product( $pid );
$p->set_stock_quantity( 0 );
$p->save();
$flush();
$e = $since( $m );
check( 'stock saved on the product (admin edit): one event with quantity 7 → 0 and stock status', array( 'woocommerce.product_stock_changed' ) === $keys( $e ) && isset( $e[0]['old']['stock_quantity'], $e[0]['new'] ) && 7 === (int) $e[0]['old']['stock_quantity'] && array_key_exists( 'stock_quantity', $e[0]['new'] ) && 0 === $e[0]['new']['stock_quantity'] && 'outofstock' === $e[0]['new']['stock_status'] );

// Admin screen flow: auto-draft post, WordPress saves the post, WooCommerce saves its fields.
$m    = $mark();
$apid = wp_insert_post( array( 'post_type' => 'product', 'post_status' => 'auto-draft', 'post_title' => 'Auto Draft' ) );
check( 'auto-draft product: nothing logged', ! $since( $m ) );
wp_update_post( array( 'ID' => $apid, 'post_status' => 'publish', 'post_title' => 'Admin Product' ) );
$ap = wc_get_product( $apid );
$ap->set_regular_price( '9' );
$ap->save();
$flush();
$e = $since( $m );
check( 'product created on the edit screen: one product_created with final values', array( 'woocommerce.product_created' ) === $keys( $e ) && 'Admin Product' === $e[0]['new']['name'] && '9' === (string) $e[0]['new']['regular_price'] );
$m = $mark();
wp_update_post( array( 'ID' => $apid, 'post_title' => 'Admin Product Renamed', 'post_content' => 'New description' ) );
$flush();
$e = $since( $m );
check( 'title and description edited by WordPress: product_updated', array( 'woocommerce.product_updated' ) === $keys( $e ) && 'Admin Product' === $e[0]['old']['name'] && 'Admin Product Renamed' === $e[0]['new']['name'] && 'New description' === $e[0]['new']['description'] );

// Variations.
$m  = $mark();
$vp   = new WC_Product_Variable();
$attr = new WC_Product_Attribute();
$attr->set_name( 'size' );
$attr->set_options( array( 'large', 'small' ) );
$attr->set_variation( true );
$vp->set_attributes( array( $attr ) );
$vp->set_name( 'MDWL Hoodie' );
$vp->save();
$v = new WC_Product_Variation();
$v->set_parent_id( $vp->get_id() );
$v->set_attributes( array( 'size' => 'large' ) );
$v->set_regular_price( '30' );
$v->save();
$flush();
$e = $since( $m, 'woocommerce.product_created' );
$ve = array_values( array_filter( $e, function ( $r ) { return 'product_variation' === $r['object_type']; } ) );
check( 'variation created: own object type, parent and attributes', 1 === count( $ve ) && $vp->get_id() === (int) $ve[0]['new']['parent_id'] && 'large' === $ve[0]['new']['attributes']['size'] && 0 === strpos( $ve[0]['description'], 'Variation' ) );
$m = $mark();
$v->set_regular_price( '35' );
$v->save();
$flush();
$e = $since( $m );
check( 'variation price change', array( 'woocommerce.product_price_changed' ) === $keys( $e ) && 'product_variation' === $e[0]['object_type'] && '35' === (string) $e[0]['new']['regular_price'] );

// Categories, tags and their assignment.
$m   = $mark();
$cat = wp_insert_term( 'MDWL Cat', 'product_cat' );
$e   = $since( $m );
check( 'product category created: term.created filed under WooCommerce', array( 'term.created' ) === $keys( $e ) && 'woocommerce' === $e[0]['event_category'] );
$m = $mark();
$p = wc_get_product( $pid );
$p->set_category_ids( array( $cat['term_id'] ) );
$p->save();
$flush();
$e = $since( $m );
check( 'category assigned: post.terms_changed under WooCommerce, no duplicate product event', in_array( 'post.terms_changed', $keys( $e ), true ) && 'woocommerce' === $e[ array_search( 'post.terms_changed', $keys( $e ), true ) ]['event_category'] && ! array_intersect( $keys( $e ), array( 'woocommerce.product_updated' ) ) );
$m = $mark();
wp_insert_term( 'MDWL Plain', 'category' );
$e = $since( $m );
check( 'post categories stay under taxonomy', 'taxonomy' === $e[0]['event_category'] );

// Attributes.
$m   = $mark();
$aid = wc_create_attribute( array( 'name' => 'MDWL Size', 'slug' => 'mdwl-size' ) );
wc_update_attribute( $aid, array( 'name' => 'MDWL Size 2', 'slug' => 'mdwl-size' ) );
wc_delete_attribute( $aid );
check( 'attributes: created, updated, deleted', array( 'woocommerce.attribute_created', 'woocommerce.attribute_updated', 'woocommerce.attribute_deleted' ) === $keys( $since( $m ) ) );

// Reviews.
$m   = $mark();
$rid = wp_insert_comment( array( 'comment_post_ID' => $pid, 'comment_type' => 'review', 'comment_content' => 'Great shirt', 'comment_author' => 'Reviewer', 'comment_approved' => 0 ) );
wp_set_comment_status( $rid, 'approve' );
$e = $since( $m );
check( 'product review: created and approved, under WooCommerce', array( 'woocommerce.review_created', 'woocommerce.review_approved' ) === $keys( $e ) && 'woocommerce' === $e[0]['event_category'] );

// Trash, restore, delete.
$m = $mark();
wp_trash_post( $apid );
wp_untrash_post( $apid );
wc_get_product( $apid )->delete( true );
$flush();
$e = $since( $m );
check( 'product trashed, restored, deleted (one event each)', array( 'woocommerce.product_trashed', 'woocommerce.product_restored', 'woocommerce.product_deleted' ) === array_values( array_filter( $keys( $e ), function ( $k ) { return 0 === strpos( $k, 'woocommerce.product_' ) && false === strpos( $k, 'status' ); } ) ) && false !== strpos( end( $e )['description'], 'Admin Product Renamed' ) );

// ================================================================ Orders.
$cust_id = wp_insert_user( array( 'user_login' => 'mdwl_customer', 'user_pass' => wp_generate_password(), 'user_email' => 'mdwl.customer@example.test', 'role' => 'customer' ) );
$m       = $mark();
$o       = new WC_Order();
$o->set_status( 'checkout-draft' );
$o->save();
check( 'block checkout draft order: nothing logged', ! $since( $m ) );
$o->set_customer_id( $cust_id );
$o->add_product( wc_get_product( $pid ), 2 );
$o->set_billing_first_name( 'Priya' );
$o->set_billing_address_1( '12 Secret Lane' );
$o->set_billing_phone( '9999911111' );
$o->set_billing_email( 'priya.secret@example.test' );
$o->set_billing_country( 'IN' );
$o->set_billing_state( 'MH' );
$o->set_customer_ip_address( '203.0.113.77' );
$o->set_customer_note( 'Leave at the blue door' );
$o->set_payment_method( 'bacs' );
$o->set_payment_method_title( 'Direct bank transfer' );
$o->calculate_totals();
$o->set_status( 'pending' );
$o->save();
$oid = $o->get_id();
$e   = $since( $m );
$seq( 'order leaving draft: order_created at once, nothing else', array( 'woocommerce.order_created' ), $e );
check( 'order created: object', 'shop_order' === $e[0]['object_type'] && (string) $oid === $e[0]['object_id'] );
check( 'order created: summary with total, method, customer, country', (float) $o->get_total() > 0 && (float) $o->get_total() === (float) $e[0]['new']['total'] && 'Direct bank transfer' === $e[0]['new']['payment_method'] && $cust_id === (int) $e[0]['new']['customer_id'] && 'IN' === $e[0]['new']['billing_country'] && 2 === (int) $e[0]['new']['items'] );

$m = $mark();
do_action( 'woocommerce_checkout_order_processed', $oid, array(), $o );
$e = $since( $m );
check( 'checkout: payment_initiated with method and total', array( 'woocommerce.payment_initiated' ) === $keys( $e ) && 'bacs' === $e[0]['new']['payment_method'] && false !== strpos( $e[0]['description'], 'Direct bank transfer' ) );

$m = $mark();
$o = wc_get_order( $oid );
$o->set_billing_address_1( '99 Other Street' );
$o->set_billing_phone( '8888822222' );
$o->set_billing_country( 'DE' );
$o->set_billing_state( '' );
$o->save();
$flush();
$e = $since( $m );
$seq( 'billing change: order_customer_updated', array( 'woocommerce.order_customer_updated' ), $e );
check( 'billing change: country and state values kept', 'IN' === $e[0]['old']['billing_country'] && 'DE' === $e[0]['new']['billing_country'] );
check( 'billing change: personal fields named, values not stored', isset( $e[0]['meta']['personal_fields_changed'] ) && 'billing_address_1, billing_phone' === $e[0]['meta']['personal_fields_changed']->meta_value && ! isset( $e[0]['new']['billing_address_1'] ) );
$o->set_customer_ip_address( '203.0.113.88' );
$o->set_customer_user_agent( 'MDWL-Agent/9.9' );
$o->set_order_key( 'wc_order_mdwlSecretKey42' );
$o->save();
$flush();
check( 'IP, user agent and order key changes are not even recorded', ! $since( $m + count( $e ) ) || ! array_intersect( array( 'customer_ip_address', 'customer_user_agent', 'order_key' ), array_keys( (array) end( $since( $m ) )['new'] ) ) );
$leaks = array( '203.0.113.88', 'MDWL-Agent/9.9', 'wc_order_mdwlSecretKey42', 'Priya', '12 Secret Lane', '99 Other Street', '9999911111', '8888822222', 'priya.secret@example.test', 'priya.secret', 'Leave at the blue door', '203.0.113.77', $o->get_order_key() );
check( 'no name, address, phone, email, customer note, IP or order key stored anywhere', ! array_filter( $leaks, $stored ) );

$m = $mark();
$o->payment_complete( 'TXN-MDWL-123' );
$flush();
$e = $since( $m );
$notes = array_column( array_column( $since( $m, 'woocommerce.order_note_added' ), 'new' ), 'note' );
check( 'payment complete: WooCommerce\'s own notes logged, its status note folded into the status event', $notes && ! preg_grep( '/Order status changed/', $notes ) );
$e = array_values( array_filter( $e, function ( $r ) { return 'woocommerce.order_note_added' !== $r['event_key']; } ) );
$seq( 'payment complete: status change then payment_completed; no order update', array( 'woocommerce.order_status_changed', 'woocommerce.payment_completed', 'woocommerce.product_stock_changed' ), $e );
check( 'payment complete: transaction id and statuses', 'TXN-MDWL-123' === $e[1]['new']['transaction_id'] && 'processing' === $e[0]['new']['status'] && 'pending' === $e[0]['old']['status'] );

$m = $mark();
$o = wc_get_order( $oid );
$o->update_status( 'failed', 'Card declined (code 51).' );
$e = $since( $m );
$seq( 'failed: one payment_failed event (status note folded in), stock restored', array( 'woocommerce.payment_failed' ), $e, '/^woocommerce\.(payment|order_status)/' );
$e = $since( $m, 'woocommerce.payment_failed' );
check( 'failed: failure status, gateway reason kept, statuses', 'failure' === $e[0]['status'] && 'Card declined (code 51).' === $e[0]['new']['note'] && 'failed' === $e[0]['new']['status'] && 'processing' === $e[0]['old']['status'] );
$m = $mark();
$o->update_status( 'cancelled' );
$e = $since( $m, 'woocommerce.order_cancelled' );
check( 'cancelled: order_cancelled as warning', 1 === count( $e ) && 'warning' === $e[0]['status'] );

$m   = $mark();
$nid = $o->add_order_note( 'Parcel handed to courier', true, true );
$e   = $since( $m );
$e = array_values( array_filter( $e, function ( $r ) { return 'Parcel handed to courier' === $r['new']['note']; } ) );
check( 'customer note added: one event', 1 === count( $e ) );
check( 'customer note added: text and flags', 'Parcel handed to courier' === $e[0]['new']['note'] && true === $e[0]['new']['customer_note'] && false !== strpos( $e[0]['description'], 'Customer note' ) );
$m = $mark();
wc_delete_order_note( $nid );
$e = $since( $m );
check( 'order note deleted', array( 'woocommerce.order_note_deleted' ) === $keys( $e ) && (string) $oid === $e[0]['object_id'] );

// Refunds.
$o = wc_get_order( $oid );
$o->set_status( 'processing' );
$o->save();
$m      = $mark();
$refund = wc_create_refund( array( 'order_id' => $oid, 'amount' => '5', 'reason' => 'Damaged on arrival', 'refund_payment' => false ) );
$flush();
$e = $since( $m, 'woocommerce.refund_created' );
check( 'refund created: amount, reason, not through gateway, warning', 1 === count( $e ) && '5' === (string) $e[0]['new']['amount'] && 'Damaged on arrival' === $e[0]['new']['reason'] && false === $e[0]['new']['through_gateway'] && 'warning' === $e[0]['status'] );
$seq( 'refund created: one refund event, no refund object update', array( 'woocommerce.refund_created' ), $since( $m ), '/^woocommerce\.refund_/' );
$m   = $mark();
$rfd = $refund->get_id();
$refund->delete( true );
do_action( 'woocommerce_refund_deleted', $rfd, $oid ); // As WooCommerce's refund screen does.
check( 'refund deleted', array( 'woocommerce.refund_deleted' ) === $keys( $since( $m ) ) );

// Trash, restore, delete (posts storage fires both WordPress and WooCommerce hooks: still one event each).
$o2 = wc_create_order();
$o2->set_status( 'on-hold' );
$o2->save();
$o2id = $o2->get_id();
$m    = $mark();
$o2->delete( false );
$o2 = wc_get_order( $o2id );
if ( $hpos ) {
	wc_get_container()->get( \Automattic\WooCommerce\Internal\DataStores\Orders\OrdersTableDataStore::class )->untrash_order( $o2 );
} else {
	wp_untrash_post( $o2id );
}
wc_get_order( $o2id )->delete( true );
$flush();
$e = $since( $m );
$seq( 'order trashed, restored, deleted: one event each, no status events', array( 'woocommerce.order_trashed', 'woocommerce.order_restored', 'woocommerce.order_deleted' ), $e, '/^woocommerce\.order_/' );

check( 'order link points to the order editor for this storage', false !== strpos( MDWL_Admin::object_html( 'shop_order', (string) $oid ), $hpos ? 'page=wc-orders&#038;action=edit&#038;id=' . $oid : 'post.php?post=' . $oid . '&#038;action=edit' ) );

// ================================================================ Coupons.
$m = $mark();
$c = new WC_Coupon();
$c->set_code( 'mdwl10' );
$c->set_amount( 10 );
$c->set_discount_type( 'percent' );
$c->save();
$flush();
$e = $since( $m );
check( 'coupon created', array( 'woocommerce.coupon_created' ) === $keys( $e ) && 'mdwl10' === $e[0]['new']['code'] && 'percent' === $e[0]['new']['discount_type'] );
$m = $mark();
$c->set_amount( 15 );
$c->set_email_restrictions( array( 'vip.secret@example.test' ) );
$c->save();
$flush();
$e = $since( $m );
$seq( 'coupon updated', array( 'woocommerce.coupon_updated' ), $e );
check( 'coupon updated: amount kept, restricted emails only named', '15' === (string) $e[0]['new']['amount'] && 'email_restrictions' === $e[0]['meta']['personal_fields_changed']->meta_value && ! $stored( 'vip.secret' ) );
$m = $mark();
wp_trash_post( $c->get_id() );
$c->delete( true );
check( 'coupon trashed and deleted', array( 'woocommerce.coupon_trashed', 'woocommerce.coupon_deleted' ) === $keys( $since( $m ) ) );
$m    = $mark();
$acid = wp_insert_post( array( 'post_type' => 'shop_coupon', 'post_status' => 'auto-draft', 'post_title' => 'Auto Draft' ) );
wp_update_post( array( 'ID' => $acid, 'post_status' => 'publish', 'post_title' => 'admin20' ) );
$flush();
$e = $since( $m );
check( 'coupon created on the edit screen: one coupon_created', array( 'woocommerce.coupon_created' ) === $keys( $e ) && 'admin20' === $e[0]['new']['code'] );

// ================================================================ Customers.
$m  = $mark();
$wc = new WC_Customer( $cust_id );
$wc->set_billing_address_1( '7 Hidden Road' );
$wc->set_billing_city( 'Secretville' );
$wc->set_shipping_country( 'FR' );
$wc->set_password( 'Sup3r-Secret-Pass!' );
$wc->save();
$flush();
$e = $since( $m, 'woocommerce.customer_updated' );
check( 'customer address change: customer_updated on the user, country kept', 1 === count( $e ) && 'user' === $e[0]['object_type'] && (string) $cust_id === $e[0]['object_id'] && 'FR' === $e[0]['new']['shipping_country'] );
// WC_Customer keeps passwords outside its tracked changes; the ignore list is a second guard.
check( 'customer: a password change is not even recorded', ! array_key_exists( 'password', (array) $e[0]['new'] ) && ! array_key_exists( 'password', (array) $e[0]['old'] ) );
check( 'customer: address fields named only; password never stored', 'billing_address_1, billing_city' === $e[0]['meta']['personal_fields_changed']->meta_value && ! $stored( '7 Hidden Road' ) && ! $stored( 'Secretville' ) && ! $stored( 'Sup3r-Secret-Pass!' ) );
$m     = $mark();
$guest = new WC_Customer();
$guest->set_billing_city( 'Guest Town' );
MDWL_WooCommerce::before_save( $guest );
MDWL_WooCommerce::after_save( $guest );
$flush();
check( 'guest session customer (no account): ignored', ! $since( $m, 'woocommerce.customer_updated' ) );

// ================================================================ Settings.
$m = $mark();
WC_Admin_Settings::save_fields(
	array(
		array( 'id' => 'woocommerce_store_city', 'title' => 'City', 'type' => 'text' ),
		array( 'id' => 'woocommerce_calc_taxes', 'title' => 'Enable taxes', 'type' => 'checkbox' ),
		array( 'id' => 'woocommerce_ship_to_countries', 'title' => 'Shipping location(s)', 'type' => 'select', 'options' => array( '' => 'Default', 'all' => 'All', 'disabled' => 'Disabled' ) ),
	),
	array( 'woocommerce_store_city' => 'Pune', 'woocommerce_calc_taxes' => 'yes', 'woocommerce_ship_to_countries' => 'all' )
);
$e = $since( $m );
$by = array_combine( array_column( $e, 'object_id' ), $e );
check( 'settings screen: general, tax and shipping settings each logged', isset( $by['woocommerce_store_city'], $by['woocommerce_calc_taxes'], $by['woocommerce_ship_to_countries'] ) && 'woocommerce.settings_changed' === $by['woocommerce_store_city']['event_key'] && 'woocommerce.tax_settings_changed' === $by['woocommerce_calc_taxes']['event_key'] && 'woocommerce.shipping_settings_changed' === $by['woocommerce_ship_to_countries']['event_key'] );
check( 'settings: field title in description, value before / after', 'WooCommerce setting "City" changed' === $by['woocommerce_store_city']['description'] && 'Pune' === $by['woocommerce_store_city']['new']['woocommerce_store_city'] && 'woocommerce' === $by['woocommerce_store_city']['event_category'] );
$m = $mark();
update_option( 'woocommerce_admin_notices', array( 'mdwl_test_notice' ) );
update_option( 'woocommerce_db_version', '0.0.1-mdwl' );
update_option( 'woocommerce_store_postcode', '411001' ); // A store setting, but not saved through a settings screen.
check( 'WooCommerce bookkeeping options and settings changed outside settings screens are not logged', ! $since( $m ) );
$m  = $mark();
$gw = WC()->payment_gateways()->payment_gateways()['bacs'];
$gw->update_option( 'enabled', 'yes' );
$e = $since( $m );
$seq( 'payment gateway settings', array( 'woocommerce.payment_gateway_settings_changed' ), $e );
check( 'payment gateway settings: warning, value', 'warning' === $e[0]['status'] && 'yes' === $e[0]['new']['enabled'] );
$m = $mark();
update_option( 'woocommerce_bacs_settings', array_merge( get_option( 'woocommerce_bacs_settings', array() ), array( 'api_secret' => 'GatewaySecretValue123' ) ) );
check( 'gateway secrets masked', ! $stored( 'GatewaySecretValue123' ) && 1 === count( $since( $m ) ) );
$m = $mark();
update_option( 'woocommerce_paypal_settings', array_merge( (array) get_option( 'woocommerce_paypal_settings', array() ), array( 'email' => 'merchant.secret@example.test' ) ) );
$e = $since( $m );
check( 'emails in WooCommerce settings redacted', 1 === count( $e ) && ! $stored( 'merchant.secret@example.test' ) && 'm***@example.test' === $e[0]['new']['email'] );
$m = $mark();
update_option( 'woocommerce_flat_rate_7_settings', array( 'title' => 'Flat', 'cost' => '10' ) );
check( 'shipping method instance settings: shipping_settings_changed', array( 'woocommerce.shipping_settings_changed' ) === $keys( $since( $m ) ) );

// ================================================================ Tax and shipping.
$m     = $mark();
$tax   = WC_Tax::_insert_tax_rate( array( 'tax_rate_country' => 'IN', 'tax_rate' => '18.0000', 'tax_rate_name' => 'GST', 'tax_rate_priority' => 1, 'tax_rate_class' => '' ) );
WC_Tax::_update_tax_rate( $tax, array( 'tax_rate' => '12.0000' ) );
WC_Tax::_delete_tax_rate( $tax );
$e = $since( $m );
$seq( 'tax rates: added, updated, deleted', array( 'woocommerce.tax_rate_added', 'woocommerce.tax_rate_updated', 'woocommerce.tax_rate_deleted' ), $e );
check( 'tax rate fields', 'IN' === $e[0]['new']['rate_country'] && '18.0000' === $e[0]['new']['rate'] && 'tax_rate' === $e[0]['object_type'] );

$m    = $mark();
$zone = new WC_Shipping_Zone();
$zone->set_zone_name( 'MDWL Zone' );
$zone->add_location( 'IN', 'country' );
$zone->save();
$flush();
$inst = $zone->add_shipping_method( 'flat_rate' );
do_action( 'woocommerce_shipping_zone_method_status_toggled', $inst, 'flat_rate', $zone->get_id(), false ); // As WooCommerce's zone screen does.
$zone->set_zone_name( 'MDWL Zone 2' );
$zone->save();
$flush();
$zone->delete_shipping_method( $inst );
$zone->delete();
$e = $since( $m );
$seq( 'shipping: zone created / updated / deleted, method added / toggled / removed', array( 'woocommerce.shipping_zone_created', 'woocommerce.shipping_method_added', 'woocommerce.shipping_method_toggled', 'woocommerce.shipping_zone_updated', 'woocommerce.shipping_method_deleted', 'woocommerce.shipping_zone_deleted' ), $e );
check( 'shipping: zone locations and rename recorded', array( 'IN' ) === $e[0]['new']['zone_locations'] && 'MDWL Zone' === $e[3]['old']['zone_name'] && 'MDWL Zone 2' === $e[3]['new']['zone_name'] && false !== strpos( $e[1]['description'], 'flat_rate' ) );

// ================================================================ Attribution.
$fx_dir = WP_PLUGIN_DIR . '/mdwl-fx-sync';
wp_mkdir_p( $fx_dir );
file_put_contents( $fx_dir . '/mdwl-fx-sync.php', "<?php\n/* Plugin Name: MDWL Fixture Stock Sync */\nfunction mdwl_fx_sync_stock( \$id, \$qty ) { wc_update_product_stock( \$id, \$qty ); }\nfunction mdwl_fx_complete( \$id ) { wc_get_order( \$id )->payment_complete( 'FX-1' ); }\n" );
require $fx_dir . '/mdwl-fx-sync.php';
$m = $mark();
mdwl_fx_sync_stock( $pid, 3 );
$flush();
$e = $since( $m );
check( 'stock changed by another plugin through WooCommerce: attributed to that plugin', 1 === count( $e ) && 'plugin:mdwl-fx-sync' === $e[0]['source'] && 'call_stack' === $e[0]['source_method'] );
$o3 = wc_create_order();
$o3->set_status( 'pending' );
$o3->save();
$m = $mark();
mdwl_fx_complete( $o3->get_id() );
$e = $since( $m, 'woocommerce.payment_completed' );
check( 'payment completed by a gateway plugin: attributed to the gateway, not WooCommerce', 1 === count( $e ) && 'plugin:mdwl-fx-sync' === $e[0]['source'] );

// ================================================================ Monitoring switched off.
MDWL_Plugin_Scanner::set_monitoring_enabled( 'woocommerce/woocommerce.php', false );
$m = $mark();
$p = wc_get_product( $pid );
$p->set_regular_price( '99' );
$p->save();
wc_get_order( $oid )->update_status( 'completed' );
WC_Admin_Settings::save_fields( array( array( 'id' => 'woocommerce_store_city', 'title' => 'City', 'type' => 'text' ) ), array( 'woocommerce_store_city' => 'Delhi' ) );
wp_insert_term( 'MDWL Off Cat', 'product_cat' );
$flush();
wp_update_post( array( 'ID' => $pid, 'post_title' => 'Renamed while off' ) ); // Separate request, through WordPress core only.
$flush();
mdwl_fx_sync_stock( $pid, 1 ); // Another plugin changing a WooCommerce object.
$flush();
$e = array_filter( $since( $m ), function ( $r ) { return 'system.plugin_monitoring_changed' !== $r['event_key']; } );
check( 'WooCommerce monitoring disabled in Plugin Monitor: nothing about WooCommerce objects logged, whoever changes them', ! $e );
MDWL_Plugin_Scanner::set_monitoring_enabled( 'woocommerce/woocommerce.php', true );

// ================================================================ Screens.
set_current_screen( 'web-logs_page_mdwl-woocommerce' );
$render = function ( $page, $extra = array() ) {
	$_GET = $_REQUEST = array_merge( array( 'page' => $page ), $extra );
	ob_start();
	MDWL_Admin::render();
	return ob_get_clean();
};
$GLOBALS['mdwl_php_errors'] = array();
$html = $render( 'mdwl-woocommerce' );
check( 'WooCommerce screen: events listed, no "not active" or phase notice', false !== strpos( $html, 'Payment completed' ) && false === strpos( $html, 'not active' ) && false === strpos( $html, 'Planned for development phase' ) );
check( 'WooCommerce screen: action filter offers WooCommerce events', false !== strpos( $html, 'value="refund_created"' ) );
$html = $render( 'mdwl-woocommerce', array( 'event_action' => 'refund_created' ) );
check( 'WooCommerce screen: filter by action', false !== strpos( $html, 'Damaged' ) || false !== strpos( $html, 'Refund of 5' ) );
$html = $render( 'mdwl-overview' );
check( 'overview: recent WooCommerce activity panel filled', false !== strpos( $html, 'Recent WooCommerce activity' ) && false === strpos( $html, 'WooCommerce is not active' ) );
$html = $render( 'mdwl-integrations' );
check( 'Integrations: WooCommerce specialized, active', false !== strpos( $html, 'Fully supported (tested)' ) && false !== strpos( $html, 'WooCommerce ' . WC_VERSION ) );
$detail = $since( 0, 'woocommerce.order_customer_updated' );
$html   = $render( 'mdwl-woocommerce', array( 'log' => $detail[0]['id'] ) );
check( 'detail view: personal fields listed in additional details', false !== strpos( $html, 'personal_fields_changed' ) && false !== strpos( $html, 'billing_address_1' ) );
check( 'screens: no PHP warnings or notices from plugin files', ! $GLOBALS['mdwl_php_errors'] );
if ( $GLOBALS['mdwl_php_errors'] ) {
	echo '    ' . implode( "\n    ", array_slice( array_unique( $GLOBALS['mdwl_php_errors'] ), 0, 5 ) ) . "\n";
}

// ================================================================ Performance.
// The integration's own work per save (before + after hooks), without WooCommerce's database work around it.
$p = wc_get_product( $pid );
$t = microtime( true );
for ( $i = 0; $i < 500; $i++ ) {
	$p->set_regular_price( (string) ( 100 + $i ) );
	$p->set_stock_quantity( $i );
	MDWL_WooCommerce::before_save( $p );
	MDWL_WooCommerce::after_save( $p );
}
$per = ( microtime( true ) - $t ) / 500;
$m   = $mark();
$t   = microtime( true );
$flush();
$fl = microtime( true ) - $t;
printf( "INFO integration cost: %.3f ms per object save, %.2f ms to write the merged event at shutdown\n", $per * 1000, $fl * 1000 );
check( 'performance: under 0.5 ms per save; 500 saves of one product still give one event', $per < 0.0005 && 1 === count( $since( $m ) ) );
check( 'no PHP warnings or notices from plugin files during the run', ! $GLOBALS['mdwl_php_errors'] );

@unlink( $fx_dir . '/mdwl-fx-sync.php' );
@rmdir( $fx_dir );
$_GET = $_REQUEST = array();
mdwl_test_finish();
