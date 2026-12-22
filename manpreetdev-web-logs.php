<?php
/**
 * Plugin Name:       ManpreetDev Web Logs
 * Description:       Activity monitoring and audit logging for WordPress Core, plugins, themes, WooCommerce, forms and email.
 * Version:           1.1.0
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            Manpreet Singh
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       manpreetdev-web-logs
 * WC tested up to:   11.1.2
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

define( 'MDWL_VERSION', '1.1.0' );
define( 'MDWL_FILE', __FILE__ );
define( 'MDWL_PATH', plugin_dir_path( __FILE__ ) );
define( 'MDWL_BASENAME', plugin_basename( __FILE__ ) );

require_once MDWL_PATH . 'includes/class-database.php';
require_once MDWL_PATH . 'includes/class-permissions.php';
require_once MDWL_PATH . 'includes/class-privacy.php';
require_once MDWL_PATH . 'includes/class-logger.php';
require_once MDWL_PATH . 'includes/class-log-query.php';
require_once MDWL_PATH . 'includes/class-exporter.php';
require_once MDWL_PATH . 'includes/class-alerts.php';
require_once MDWL_PATH . 'includes/class-log-cleanup.php';
require_once MDWL_PATH . 'includes/class-adapters.php';
require_once MDWL_PATH . 'integrations/action-scheduler/class-action-scheduler-adapter.php';
require_once MDWL_PATH . 'discovery/class-log-detector.php';
require_once MDWL_PATH . 'includes/class-activator.php';
require_once MDWL_PATH . 'includes/class-deactivator.php';
require_once MDWL_PATH . 'includes/class-plugin.php';
require_once MDWL_PATH . 'discovery/class-discovery.php';
require_once MDWL_PATH . 'discovery/class-plugin-scanner.php';
require_once MDWL_PATH . 'monitoring/class-generic-monitor.php';
require_once MDWL_PATH . 'monitoring/class-user-monitor.php';
require_once MDWL_PATH . 'monitoring/class-comment-monitor.php';
require_once MDWL_PATH . 'monitoring/class-system-monitor.php';
require_once MDWL_PATH . 'monitoring/class-email-monitor.php';
require_once MDWL_PATH . 'integrations/woocommerce/class-woocommerce-integration.php';
require_once MDWL_PATH . 'integrations/contact-form-7/class-contact-form-7-integration.php';
require_once MDWL_PATH . 'integrations/class-forms.php';
require_once MDWL_PATH . 'integrations/acf/class-acf-integration.php';
require_once MDWL_PATH . 'integrations/elementor/class-elementor-integration.php';
require_once MDWL_PATH . 'integrations/wpforms/class-wpforms-integration.php';
require_once MDWL_PATH . 'integrations/gravity-forms/class-gravity-forms-integration.php';
require_once MDWL_PATH . 'integrations/woocommerce-bookings/class-woocommerce-bookings-integration.php';
require_once MDWL_PATH . 'scanner/class-scan-paths.php';
require_once MDWL_PATH . 'scanner/class-file-walker.php';
require_once MDWL_PATH . 'scanner/class-file-hashes.php';
require_once MDWL_PATH . 'scanner/class-signatures.php';
require_once MDWL_PATH . 'scanner/class-php-analyzer.php';
require_once MDWL_PATH . 'scanner/class-js-analyzer.php';
require_once MDWL_PATH . 'scanner/class-file-rules.php';
require_once MDWL_PATH . 'scanner/class-detector.php';
require_once MDWL_PATH . 'scanner/class-integrity.php';
require_once MDWL_PATH . 'scanner/class-scanner.php';
require_once MDWL_PATH . 'scanner/class-threats.php';
require_once MDWL_PATH . 'admin/class-admin.php';
require_once MDWL_PATH . 'admin/class-scanner-page.php';
require_once MDWL_PATH . 'admin/class-network-page.php';
if ( is_admin() ) {
	require_once MDWL_PATH . 'admin/class-logs-table.php';
	require_once MDWL_PATH . 'admin/class-email-table.php';
	require_once MDWL_PATH . 'admin/class-plugin-monitor-page.php';
}

register_activation_hook( __FILE__, array( 'MDWL_Activator', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'MDWL_Deactivator', 'deactivate' ) );

MDWL_Plugin::init();
