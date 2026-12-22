<?php
/**
 * Deactivation: stop scheduled work. Never deletes logs or settings.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Deactivator {

	/**
	 * Deactivation hook callback.
	 *
	 * @param bool $network_wide True when network-deactivated on multisite.
	 */
	public static function deactivate( $network_wide = false ) {
		if ( ! is_multisite() || ! $network_wide ) {
			self::clear_scheduled_events();
			return;
		}
		foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $site_id ) {
			switch_to_blog( $site_id );
			self::clear_scheduled_events();
			restore_current_blog();
		}
	}

	/** Unschedule every WP-Cron event whose hook starts with mdwl_ on the current site. */
	public static function clear_scheduled_events() {
		if ( function_exists( 'as_unschedule_all_actions' ) ) {
			as_unschedule_all_actions( 'mdwl_send_alerts', array(), 'mdwl' ); // Alert sends queued with Action Scheduler.
			as_unschedule_all_actions( 'mdwl_scan_batch' ); // By hook: with a group, Action Scheduler would only match actions without arguments. Scan batches; a running scan can be resumed after reactivation.
		}
		$crons = _get_cron_array();
		if ( empty( $crons ) ) {
			return;
		}
		$hooks = array();
		foreach ( $crons as $events ) {
			foreach ( array_keys( (array) $events ) as $hook ) {
				if ( 0 === strpos( $hook, 'mdwl_' ) ) {
					$hooks[ $hook ] = true;
				}
			}
		}
		foreach ( array_keys( $hooks ) as $hook ) {
			wp_unschedule_hook( $hook );
		}

	}
}
