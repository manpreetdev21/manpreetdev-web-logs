<?php
/**
 * Plugin bootstrap: settings and hook wiring. Later phases register their modules here.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Plugin {

	/** Hourly background work: alert digests and retries, retention cleanup. */
	const HOURLY_HOOK = 'mdwl_hourly';

	/** Settings defaults. Stored values in the mdwl_settings option override these. */
	const DEFAULTS = array(
		'delete_data_on_uninstall' => false,
		'ip_tracking'              => 'full', // full | anonymized | off.
		'store_user_agent'         => true,
		'mask_keys'                => array(), // Extra field names to mask.
		'excluded_events'          => array(), // Event key patterns never stored, e.g. "comment.*".
		'failed_login_threshold'   => 5,       // Failed logins from one client that raise security.repeated_login_failures.
		'failed_login_window'      => 15,      // Minutes.
		'email_body_preview'       => false,   // Store a short sanitized preview of each email body.
		'retention_days'           => 0,       // Activity log retention; 0 = unlimited.
		'email_retention_days'     => 0,       // Email log retention; 0 = unlimited.
	);

	public static function init() {
		add_action( 'plugins_loaded', array( 'MDWL_Database', 'maybe_upgrade' ) );
		add_action( 'wp_initialize_site', array( 'MDWL_Activator', 'initialize_site' ), 100 );
		add_filter( 'wpmu_drop_tables', array( 'MDWL_Activator', 'drop_site_tables' ) );
		add_action( 'admin_notices', array( __CLASS__, 'database_error_notice' ) );
		add_action( 'admin_init', array( __CLASS__, 'schedule' ) );

		// Public API for other plugins; safe to call even when this plugin is inactive.
		add_action( 'mdwl_log', array( 'MDWL_Logger', 'log' ) );
		add_action( 'mdwl_register_event', array( 'MDWL_Logger', 'register_event' ), 10, 2 );

		MDWL_Discovery::init();
		MDWL_Generic_Monitor::init();
		MDWL_User_Monitor::init();
		MDWL_Comment_Monitor::init();
		MDWL_System_Monitor::init();
		MDWL_WooCommerce::init();
		MDWL_Email_Monitor::init();
		MDWL_Contact_Form_7::init();
		MDWL_Forms::init();
		MDWL_ACF::init();
		MDWL_Elementor::init();
		MDWL_WPForms::init();
		MDWL_Gravity_Forms::init();
		MDWL_WC_Bookings::init();
		MDWL_Exporter::init();
		MDWL_Alerts::init();
		MDWL_Log_Cleanup::init();
		MDWL_Adapters::init();
		MDWL_Scanner::init();
		MDWL_Threats::init();
		MDWL_Admin::init();
		MDWL_Scanner_Page::init();
		if ( is_multisite() ) {
			MDWL_Network_Page::init();
		}
		add_action( 'admin_post_mdwl_scan_plugins', array( 'MDWL_Plugin_Scanner', 'handle_scan_request' ) );
		add_action( 'admin_post_mdwl_toggle_plugin_monitoring', array( 'MDWL_Plugin_Scanner', 'handle_toggle_request' ) );
	}

	/** Self-healing schedule for the hourly job (also set on activation). */
	public static function schedule() {
		if ( ! wp_next_scheduled( self::HOURLY_HOOK ) ) {
			wp_schedule_event( time() + 5 * MINUTE_IN_SECONDS, 'hourly', self::HOURLY_HOOK );
		}
	}

	/** @return array Settings merged over defaults. */
	public static function settings() {
		$stored = get_option( MDWL_Database::SETTINGS_OPTION, array() );
		return array_merge( self::DEFAULTS, is_array( $stored ) ? $stored : array() );
	}

	/**
	 * @param string $key Setting name.
	 * @return mixed Null for unknown keys.
	 */
	public static function setting( $key ) {
		$settings = self::settings();
		return isset( $settings[ $key ] ) ? $settings[ $key ] : null;
	}

	/** Tell administrators when the tables could not be created. */
	public static function database_error_notice() {
		if ( ! current_user_can( 'manage_options' ) || ! get_transient( MDWL_Database::FAILED_TRANSIENT ) ) {
			return;
		}
		printf(
			'<div class="notice notice-error"><p>%s</p></div>',
			esc_html__( 'Web Logs could not create its database tables, so activity is not being recorded. It will retry automatically within an hour. Check that the database user can create tables.', 'manpreetdev-web-logs' )
		);
	}
}
