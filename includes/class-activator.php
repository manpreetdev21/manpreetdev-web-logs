<?php
/**
 * Activation: create tables and default settings, per site.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Activator {

	/**
	 * Activation hook callback.
	 *
	 * @param bool $network_wide True when network-activated on multisite.
	 */
	public static function activate( $network_wide = false ) {
		if ( ! is_multisite() || ! $network_wide ) {
			self::activate_site();
			return;
		}

		// ponytail: activates every site in one request; on very large networks
		// the per-request MDWL_Database::maybe_upgrade() finishes any site this misses.
		foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $site_id ) {
			switch_to_blog( $site_id );
			self::activate_site();
			restore_current_blog();
		}
	}

	/** Set up the current site. Safe to run repeatedly. */
	public static function activate_site() {
		add_option( MDWL_Database::SETTINGS_OPTION, MDWL_Plugin::DEFAULTS );
		MDWL_Permissions::add_caps();
		delete_transient( MDWL_Database::FAILED_TRANSIENT );
		MDWL_Database::maybe_upgrade();
		// Other plugins' registrations are not captured in the activation request; scan on the next admin page.
		MDWL_Discovery::flag_rescan();
		MDWL_Plugin::schedule();
		if ( ! wp_next_scheduled( MDWL_Discovery::CRON_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', MDWL_Discovery::CRON_HOOK );
		}
	}

	/**
	 * Set up a site created after network activation.
	 *
	 * @param WP_Site $site New site.
	 */
	public static function initialize_site( $site ) {
		if ( ! function_exists( 'is_plugin_active_for_network' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		if ( ! is_plugin_active_for_network( MDWL_BASENAME ) ) {
			return;
		}
		switch_to_blog( $site->blog_id );
		self::activate_site();
		restore_current_blog();
	}

	/**
	 * Drop this plugin's tables together with a deleted site's own tables.
	 *
	 * @param string[] $tables Tables WordPress will drop.
	 * @return string[]
	 */
	public static function drop_site_tables( $tables ) {
		foreach ( MDWL_Database::TABLES as $name ) {
			$tables[] = MDWL_Database::table( $name );
		}
		return $tables;
	}
}
