<?php
/**
 * Uninstall. Logs are preserved by default; a site's data is deleted only if
 * an administrator enabled "delete all data on uninstall" for that site.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

require_once __DIR__ . '/includes/class-database.php';
require_once __DIR__ . '/includes/class-deactivator.php';
require_once __DIR__ . '/includes/class-permissions.php';
require_once __DIR__ . '/scanner/class-scan-paths.php';
require_once __DIR__ . '/scanner/class-threats.php'; // Removes the quarantine folder on full deletion.

if ( is_multisite() ) {
	foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $mdwl_site_id ) {
		switch_to_blog( $mdwl_site_id );
		MDWL_Database::uninstall_site();
		restore_current_blog();
	}
} else {
	MDWL_Database::uninstall_site();
}
