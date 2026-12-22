<?php
/**
 * Child process of test-phase10-performance.php: boots the sandbox that test
 * installed (MDWL_SB_REUSE=1, MDWL_SB_SAVEQUERIES=1), runs a front-end main
 * query, and prints the queries made by Web Logs code as JSON.
 *
 * @package ManpreetDevWebLogs
 */

// phpcs:disable

require dirname( __DIR__ ) . '/sandbox.php';
global $wpdb;
wp();
$mine = array();
foreach ( (array) $wpdb->queries as $q ) {
	if ( preg_match( '/\bMDWL_/', (string) $q[2] ) ) {
		$mine[] = $q[0] . '  ← ' . substr( (string) $q[2], -120 );
	}
}
echo wp_json_encode( array( 'total' => count( (array) $wpdb->queries ), 'mdwl' => $mine ) ) . "\n";
exit( 0 );
