<?php
/**
 * Plugin capabilities. Granted to the administrator role of each site;
 * super admins on multisite pass every capability check automatically.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Permissions {

	const VIEW_LOGS           = 'mdwl_view_logs';
	const VIEW_SENSITIVE_LOGS = 'mdwl_view_sensitive_logs';
	const EXPORT_LOGS         = 'mdwl_export_logs';
	const MANAGE_SETTINGS     = 'mdwl_manage_settings';
	const MANAGE_ALERTS       = 'mdwl_manage_alerts';
	const DELETE_LOGS         = 'mdwl_delete_logs';
	const RUN_SCANS           = 'mdwl_run_scans';
	const MANAGE_THREATS      = 'mdwl_manage_threats';

	const CAPS = array(
		self::VIEW_LOGS,
		self::VIEW_SENSITIVE_LOGS,
		self::EXPORT_LOGS,
		self::MANAGE_SETTINGS,
		self::MANAGE_ALERTS,
		self::DELETE_LOGS,
		self::RUN_SCANS,
		self::MANAGE_THREATS,
	);

	/** Grant every plugin capability to the administrator role on the current site. Idempotent. */
	public static function add_caps() {
		$role = get_role( 'administrator' );
		if ( ! $role ) {
			return;
		}
		foreach ( self::CAPS as $cap ) {
			if ( ! $role->has_cap( $cap ) ) {
				$role->add_cap( $cap );
			}
		}
	}

	/** Remove plugin capabilities from every role on the current site (opt-in uninstall only). */
	public static function remove_caps() {
		foreach ( wp_roles()->role_objects as $role ) {
			foreach ( self::CAPS as $cap ) {
				if ( $role->has_cap( $cap ) ) {
					$role->remove_cap( $cap );
				}
			}
		}
	}
}
