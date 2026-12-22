<?php
/**
 * Child process of test-phase10-performance.php: boots the sandbox that test
 * installed (MDWL_SB_REUSE=1, MDWL_SB_SAVEQUERIES=1), runs a front-end main
 * query, and prints the queries made by Web Logs code as JSON.
 *
 * @package ManpreetDevWebLogs
 */

// phpcs:disable

// Count this plugin's translations made before after_setup_theme: WordPress 6.7+ warns about them.
$GLOBALS['mdwl_early'] = 0;
$GLOBALS['wp_filter']  = array(
	'gettext_manpreetdev-web-logs' => array(
		10 => array(
			'mdwl_probe' => array(
				'function'      => function ( $t ) {
					$GLOBALS['mdwl_early'] += did_action( 'after_setup_theme' ) ? 0 : 1;
					return $t;
				},
				'accepted_args' => 1,
			),
		),
	),
);
require dirname( __DIR__ ) . '/sandbox.php';
global $wpdb;
wp();
$mine = array();
foreach ( (array) $wpdb->queries as $q ) {
	if ( preg_match( '/\bMDWL_/', (string) $q[2] ) ) {
		$mine[] = $q[0] . '  ← ' . substr( (string) $q[2], -120 );
	}
}
echo wp_json_encode( array( 'total' => count( (array) $wpdb->queries ), 'mdwl' => $mine, 'early' => $GLOBALS['mdwl_early'] ) ) . "\n";
exit( 0 );
