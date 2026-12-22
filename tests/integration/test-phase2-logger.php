<?php
/**
 * Phase 2 integration checks: logger, normalization, deduplication, source
 * attribution, masking, exclusions, permissions, schema 1.1.0 upgrade.
 *
 * Run: php tests/integration/test-phase2-logger.php [path/to/wp-load.php]
 *
 * @package ManpreetDevWebLogs
 */

// phpcs:disable

require dirname( __DIR__ ) . '/bootstrap.php';

global $wpdb;
MDWL_Activator::activate( false );
$logs = MDWL_Database::table( 'logs' );

function last_row() {
	global $wpdb;
	return $wpdb->get_row( 'SELECT * FROM ' . MDWL_Database::table( 'logs' ) . ' ORDER BY id DESC LIMIT 1', ARRAY_A );
}
function row( $id ) {
	global $wpdb;
	return $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . MDWL_Database::table( 'logs' ) . ' WHERE id = %d', $id ), ARRAY_A );
}
function set_setting( $key, $value ) {
	$s         = get_option( MDWL_Database::SETTINGS_OPTION );
	$s[ $key ] = $value;
	update_option( MDWL_Database::SETTINGS_OPTION, $s );
}
$M = MDWL_Privacy::MASK;

// ---------------------------------------------------------------- Privacy: keys.
foreach ( array( 'user_pass', 'password', 'pass1', 'api_key', 'apiKey', 'stripe_secret_key', '_wpnonce', 'user_activation_key', 'session_tokens', 'mailserver_pass', 'Authorization', 'oauth_token', 'card_number', 'cvv', 'smtp_auth', 'license_key' ) as $k ) {
	check( "sensitive key: $k", MDWL_Privacy::is_sensitive_key( $k ) );
}
foreach ( array( 'post_author', 'post_title', 'shipping_address', 'meta_key', 'compass_heading', 'description', 'author_email', 'cc', 'passage' ) as $k ) {
	check( "not sensitive key: $k", ! MDWL_Privacy::is_sensitive_key( $k ) );
}

// ---------------------------------------------------------------- Privacy: values.
$masked = MDWL_Privacy::mask( array( 'user' => 'bob', 'user_pass' => 'hunter2', 'nested' => array( 'api_key' => 'abc', 'ok' => 1 ), 'password_empty' => '' ) );
check( 'mask: nested sensitive keys masked', $M === $masked['user_pass'] && $M === $masked['nested']['api_key'] );
check( 'mask: non-sensitive kept', 'bob' === $masked['user'] && 1 === $masked['nested']['ok'] );
check( 'mask: empty sensitive value left empty', '' === $masked['password_empty'] );

// Fake credentials are assembled at runtime so no secret-shaped literal is committed.
$fake_stripe = 'sk_' . 'live_51HabcdefGHIJKLMN';
$cases = array(
	'Bearer token'      => array( 'Authorization: Bearer abcDEF123456789xyz', 'abcDEF123456789xyz' ),
	'JWT'               => array( 'tok eyJhbGciOiJIUzI1NiJ9.' . 'eyJzdWIiOiIxMjM0NTY3ODkwIn0.' . 'dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U end', 'eyJhbGciOiJIUzI1NiJ9' ),
	'card (Luhn)'       => array( 'card 4111 1111 1111 1111 used', '4111 1111 1111 1111' ),
	'phpass hash'       => array( '$P$BxH1mAlL6ZqzSxKkq5Q1lYm8XyZQvO.', '$P$BxH1mAlL6ZqzSxKkq5Q1lYm8XyZQvO.' ),
	'bcrypt hash'       => array( '$wp$2y$10$abcdefghijklmnopqrstuuOQjh2ysqA2YJ6Xm3NPHvTxDpK1Zf5Wa', 'abcdefghijklmnopqrstuu' ),
	'Stripe secret'     => array( 'key ' . $fake_stripe, $fake_stripe ),
	'reset link key'    => array( 'https://x.test/wp-login.php?action=rp&key=Zx9KeyAbc123&login=bob', 'Zx9KeyAbc123' ),
	'private key block' => array( '-----BEGIN RSA PRIVATE ' . "KEY-----\nMIIabc\n-----END RSA PRIVATE " . 'KEY-----', 'MIIabc' ),
);
foreach ( $cases as $label => $c ) {
	$out = MDWL_Privacy::mask_string( $c[0] );
	check( "mask value: $label", is_string( $out ) && false === strpos( $out, $c[1] ) );
}
check( 'mask value: card keeps last 4', false !== strpos( MDWL_Privacy::mask_string( '4111 1111 1111 1111' ), 'ending 1111' ) );
foreach ( array( 'Token expired for Bob', 'Basic plan for members', 'Order 1733900000000 placed', 'id 4111111111111112', 'The quick brown fox' ) as $plain ) {
	check( "mask value: plain text untouched ($plain)", $plain === MDWL_Privacy::mask_string( $plain ) );
}
$ser = MDWL_Privacy::mask_string( serialize( array( 'host' => 'smtp.x', 'smtp_password' => 'p@ss' ) ) );
check( 'mask: serialized string decoded and masked', is_array( $ser ) && $M === $ser['smtp_password'] && 'smtp.x' === $ser['host'] );
$obj = MDWL_Privacy::mask( MDWL_Privacy::mask_string( 'O:8:"stdClass":1:{s:8:"password";s:6:"secret";}' ) );
check( 'mask: serialized object not instantiated, secret not leaked', false === strpos( (string) wp_json_encode( $obj ), 'secret' ) );
$json = MDWL_Privacy::mask_string( '{"client_secret":"zzz","name":"x"}' );
check( 'mask: JSON string decoded and masked', is_array( $json ) && $M === $json['client_secret'] );
$long = MDWL_Privacy::mask_string( str_repeat( 'a', 5000 ) );
check( 'mask: long string truncated', strlen( $long ) < 1100 && false !== strpos( $long, '[truncated]' ) );
set_setting( 'mask_keys', array( 'Internal_Ref' ) );
check( 'mask: configured extra key masked', MDWL_Privacy::is_sensitive_key( 'internal_ref' ) );
set_setting( 'mask_keys', array() );

// ---------------------------------------------------------------- Logger: basics.
$_SERVER['REMOTE_ADDR']     = '203.0.113.45';
$_SERVER['HTTP_USER_AGENT'] = 'TestAgent/1.0 <script>';
$admin                      = get_users( array( 'role' => 'administrator', 'number' => 1 ) );
$admin                      = $admin ? $admin[0] : null;

$id = MDWL_Logger::log( array( 'event_key' => 'test.thing_done', 'object_type' => 'post', 'object_id' => 42, 'description' => '<b>Hello</b> world' ) );
$r  = row( $id );
check( 'log: returns id', is_int( $id ) && $id > 0 );
check( 'log: category/action derived from key', 'test' === $r['event_category'] && 'thing_done' === $r['event_action'] );
check( 'log: object stored as string', 'post' === $r['object_type'] && '42' === $r['object_id'] );
check( 'log: HTML stripped from description', 'Hello world' === $r['description'] );
check( 'log: default status success', 'success' === $r['status'] );
check( 'log: IP stored', '203.0.113.45' === $r['ip_address'] );
check( 'log: user agent sanitized', 'TestAgent/1.0' === $r['user_agent'] );
check( 'log: request_id is uuid', (bool) preg_match( '/^[0-9a-f-]{36}$/', $r['request_id'] ) );
check( 'log: blog_id', get_current_blog_id() === (int) $r['blog_id'] );
check( 'log: created_at is UTC now', abs( strtotime( $r['created_at'] . ' UTC' ) - time() ) < 10 );
check( 'log: anonymous user 0', 0 === (int) $r['user_id'] && '' === $r['username'] );

$r = row( MDWL_Logger::log( array( 'event_key' => 'test.string_id', 'object_type' => 'plugin', 'object_id' => 'woocommerce/woocommerce.php' ) ) );
check( 'log: non-numeric object_id kept (not cast by $wpdb field_types)', 'woocommerce/woocommerce.php' === $r['object_id'] );

foreach ( array( 'missing key' => array( 'description' => 'x' ), 'empty key' => array( 'event_key' => '..' ), 'non-string key' => array( 'event_key' => array( 'x' ) ) ) as $label => $bad ) {
	check( "log: invalid event rejected ($label)", false === MDWL_Logger::log( $bad ) );
}
check( 'log: non-array rejected', false === MDWL_Logger::log( 'nope' ) );
$r = row( MDWL_Logger::log( array( 'event_key' => 'Test.Weird Key!', 'status' => 'bogus' ) ) );
check( 'log: key normalized', 'test.weird_key_' === $r['event_key'] );
check( 'log: unknown status becomes info', 'info' === $r['status'] );

if ( $admin ) {
	$r = row( MDWL_Logger::log( array( 'event_key' => 'test.by_user', 'user_id' => $admin->ID, 'username' => 'spoofed' ) ) );
	check( 'log: real username wins for existing user', $admin->user_login === $r['username'] && (int) $admin->ID === (int) $r['user_id'] );
}
$r = row( MDWL_Logger::log( array( 'event_key' => 'user.login_failed', 'user_id' => 0, 'username' => 'ghost<script>' ) ) );
check( 'log: attempted username kept and sanitized', 'ghost' === $r['username'] );

// ---------------------------------------------------------------- Logger: before/after.
$r   = row( MDWL_Logger::log( array(
	'event_key'  => 'test.updated',
	'old_values' => array( 'title' => 'A', 'status' => 'draft', 'count' => 5, 'user_pass' => 'old' ),
	'new_values' => array( 'title' => 'B', 'status' => 'draft', 'count' => '5', 'user_pass' => 'new' ),
) ) );
$old = json_decode( $r['old_values'], true );
$new = json_decode( $r['new_values'], true );
check( 'diff: unchanged fields dropped', ! isset( $old['status'] ) && ! isset( $new['count'] ) );
check( 'diff: changed field kept', 'A' === $old['title'] && 'B' === $new['title'] );
check( 'diff: password change recorded but masked', $M === $old['user_pass'] && $M === $new['user_pass'] );
check( 'diff: plaintext never stored', false === strpos( $r['old_values'] . $r['new_values'], 'old"' ) && false === strpos( $r['new_values'], '"new"' ) );
$r = row( MDWL_Logger::log( array( 'event_key' => 'test.big', 'new_values' => array_fill( 0, 5000, str_repeat( 'x', 900 ) ) ) ) );
check( 'values: oversized JSON capped', strlen( $r['new_values'] ) < 200 && false !== strpos( $r['new_values'], '_truncated' ) );
$r = row( MDWL_Logger::log( array( 'event_key' => 'test.desc', 'description' => 'Reset link https://x.test/?key=SECRETKEY99&login=a' ) ) );
check( 'description: secrets masked', false === strpos( $r['description'], 'SECRETKEY99' ) );

// ---------------------------------------------------------------- Logger: meta.
$id   = MDWL_Logger::log( array( 'event_key' => 'test.meta', 'meta' => array( 'gateway' => 'stripe', 'api_token' => 'tok_123', 'extra' => array( 'a' => 1 ) ) ) );
$meta = $wpdb->get_results( $wpdb->prepare( 'SELECT meta_key, meta_value FROM ' . MDWL_Database::table( 'log_meta' ) . ' WHERE log_id = %d', $id ), OBJECT_K );
check( 'meta: stored', isset( $meta['gateway'] ) && 'stripe' === $meta['gateway']->meta_value );
check( 'meta: sensitive masked', $M === $meta['api_token']->meta_value );
check( 'meta: arrays JSON-encoded', '{"a":1}' === $meta['extra']->meta_value );

// ---------------------------------------------------------------- Deduplication.
$e  = array( 'event_key' => 'test.dupe', 'object_id' => 7, 'new_values' => array( 'v' => 1 ) );
$a  = MDWL_Logger::log( $e );
$b  = MDWL_Logger::log( $e );
$c  = MDWL_Logger::log( array_merge( $e, array( 'new_values' => array( 'v' => 2 ) ) ) );
$d  = MDWL_Logger::log( array_merge( $e, array( 'dedupe' => false ) ) );
$n  = (int) $wpdb->get_var( "SELECT COUNT(*) FROM $logs WHERE event_key = 'test.dupe'" );
check( 'dedupe: identical event returns original id', $a === $b );
check( 'dedupe: different values stored separately', $c !== $a );
check( 'dedupe: dedupe=false always stores', $d !== $a && $d !== $c );
check( 'dedupe: 3 rows stored', 3 === $n );

// ---------------------------------------------------------------- Exclusions and settings.
set_setting( 'excluded_events', array( 'noise.*' ) );
check( 'exclude: wildcard pattern drops event', false === MDWL_Logger::log( array( 'event_key' => 'noise.heartbeat' ) ) );
check( 'exclude: other events kept', false !== MDWL_Logger::log( array( 'event_key' => 'signal.kept' ) ) );
set_setting( 'excluded_events', array() );
set_setting( 'ip_tracking', 'anonymized' );
check( 'ip: anonymized', '203.0.113.0' === row( MDWL_Logger::log( array( 'event_key' => 'test.ip1' ) ) )['ip_address'] );
set_setting( 'ip_tracking', 'off' );
check( 'ip: off', '' === row( MDWL_Logger::log( array( 'event_key' => 'test.ip2' ) ) )['ip_address'] );
set_setting( 'ip_tracking', 'full' );
$_SERVER['REMOTE_ADDR'] = 'not-an-ip';
check( 'ip: invalid ignored', '' === row( MDWL_Logger::log( array( 'event_key' => 'test.ip3' ) ) )['ip_address'] );
$_SERVER['REMOTE_ADDR'] = '203.0.113.45';
set_setting( 'store_user_agent', false );
check( 'user agent: can be disabled', '' === row( MDWL_Logger::log( array( 'event_key' => 'test.ua' ) ) )['user_agent'] );
set_setting( 'store_user_agent', true );

// ---------------------------------------------------------------- Source attribution.
$src = function ( $e ) {
	$r = row( MDWL_Logger::log( $e + array( 'dedupe' => false ) ) );
	return $r['source'] . '|' . $r['source_method'];
};
check( 'source: no evidence in core context → core|fallback', 'core|fallback' === $src( array( 'event_key' => 'test.src1' ) ) );
check( 'source: explicit', 'plugin:woocommerce|explicit' === $src( array( 'event_key' => 'test.src2', 'source' => 'plugin:woocommerce' ) ) );
check( 'source: bare slug treated as plugin', 'plugin:my-plugin|explicit' === $src( array( 'event_key' => 'test.src3', 'source' => 'my-plugin' ) ) );
check( 'source: invalid explicit ignored', 'core|fallback' === $src( array( 'event_key' => 'test.src4', 'source' => '<script>x</script>' ) ) );
MDWL_Logger::register_event( 'acme.widget_made', array( 'source' => 'acme-widgets', 'event_category' => 'widgets' ) );
check( 'source: registered event source', 'plugin:acme-widgets|registered' === $src( array( 'event_key' => 'acme.widget_made' ) ) );
check( 'registry: category from registration', 'widgets' === last_row()['event_category'] );
check( 'source: explicit beats registered', 'theme:twentyx|explicit' === $src( array( 'event_key' => 'acme.widget_made', 'source' => 'theme:twentyx' ) ) );
MDWL_Logger::push_source( 'plugin:gravityforms' );
check( 'source: integration context', 'plugin:gravityforms|context' === $src( array( 'event_key' => 'test.src5' ) ) );
MDWL_Logger::pop_source();
check( 'source: context popped', 'core|fallback' === $src( array( 'event_key' => 'test.src6' ) ) );
$f = function () { return 'plugin:owner-plugin'; };
add_filter( 'mdwl_attribute_source', $f );
check( 'source: request/ownership filter', 'plugin:owner-plugin|request' === $src( array( 'event_key' => 'test.src7' ) ) );
remove_filter( 'mdwl_attribute_source', $f );

// Call stack: a real file inside wp-content/plugins/ that calls the logger.
$fixture_dir = WP_PLUGIN_DIR . '/mdwl-test-fixture';
$GLOBALS['mdwl_cleanup'][] = function () use ( $fixture_dir ) {
	@unlink( $fixture_dir . '/fixture.php' );
	@rmdir( $fixture_dir );
};
wp_mkdir_p( $fixture_dir );
file_put_contents( $fixture_dir . '/fixture.php', "<?php\nfunction mdwl_fixture_log( \$e ) { return MDWL_Logger::log( \$e ); }\n" );
require $fixture_dir . '/fixture.php';
$r = row( mdwl_fixture_log( array( 'event_key' => 'test.src8', 'dedupe' => false ) ) );
check( 'source: plugin code in call stack', 'plugin:mdwl-test-fixture' === $r['source'] && 'call_stack' === $r['source_method'] );
MDWL_Logger::push_source( 'plugin:woocommerce' );
$r = row( mdwl_fixture_log( array( 'event_key' => 'test.src9', 'dedupe' => false ) ) );
check( 'source: integration context beats call stack', 'plugin:woocommerce' === $r['source'] );
MDWL_Logger::pop_source();

// ---------------------------------------------------------------- Hooks and public API.
do_action( 'mdwl_log', array( 'event_key' => 'external.via_action', 'source' => 'external-plugin' ) );
check( 'public action mdwl_log stores event', 'external.via_action' === last_row()['event_key'] );
do_action( 'mdwl_register_event', 'external.registered', array( 'source' => 'ext-two' ) );
check( 'public action mdwl_register_event', isset( MDWL_Logger::registered_events()['external.registered'] ) );

$drop = function ( $e ) { return 'test.dropme' === $e['event_key'] ? false : $e; };
add_filter( 'mdwl_pre_log_event', $drop );
check( 'filter: mdwl_pre_log_event can drop', false === MDWL_Logger::log( array( 'event_key' => 'test.dropme' ) ) );
remove_filter( 'mdwl_pre_log_event', $drop );
$inject = function ( $e ) { $e['new_values'] = array( 'password' => 'injected' ); return $e; };
add_filter( 'mdwl_pre_log_event', $inject );
$r = row( MDWL_Logger::log( array( 'event_key' => 'test.inject' ) ) );
check( 'filter: values added by filter are still masked', false === strpos( $r['new_values'], 'injected' ) );
remove_filter( 'mdwl_pre_log_event', $inject );

$fired  = array();
$nested = null;
$hook   = function ( $log_id, $row ) use ( &$fired, &$nested ) {
	$fired[] = array( $log_id, $row['event_key'] );
	$nested  = MDWL_Logger::log( array( 'event_key' => 'test.nested' ) );
};
add_action( 'mdwl_event_logged', $hook, 10, 2 );
$id = MDWL_Logger::log( array( 'event_key' => 'test.fires' ) );
remove_action( 'mdwl_event_logged', $hook, 10 );
check( 'action: mdwl_event_logged fired with id', array( array( $id, 'test.fires' ) ) === $fired );
check( 'reentrancy: logging inside a log hook is ignored', false === $nested );

// ---------------------------------------------------------------- Failure handling.
$wpdb->query( "RENAME TABLE $logs TO {$logs}_hidden" );
$threw = false;
try {
	$res = MDWL_Logger::log( array( 'event_key' => 'test.db_down' ) );
} catch ( Throwable $t ) {
	$threw = true;
}
$wpdb->query( "RENAME TABLE {$logs}_hidden TO $logs" );
check( 'db failure: no exception', ! $threw );
check( 'db failure: returns false', isset( $res ) && false === $res );
$err = get_transient( MDWL_Logger::ERROR_TRANSIENT );
check( 'db failure: error recorded for admins', is_array( $err ) && '' !== $err['message'] );
check( 'db failure: logging resumes', false !== MDWL_Logger::log( array( 'event_key' => 'test.db_back' ) ) );
set_transient( MDWL_Database::FAILED_TRANSIENT, 1, 60 );
check( 'install back-off: logging skipped while tables unavailable', false === MDWL_Logger::log( array( 'event_key' => 'test.backoff' ) ) );
delete_transient( MDWL_Database::FAILED_TRANSIENT );

// ---------------------------------------------------------------- Permissions.
$admin_role  = get_role( 'administrator' );
$editor_role = get_role( 'editor' );
check( 'caps: administrator has every plugin capability', count( MDWL_Permissions::CAPS ) === count( array_filter( MDWL_Permissions::CAPS, array( $admin_role, 'has_cap' ) ) ) );
check( 'caps: editor has none', ! $editor_role || 0 === count( array_filter( MDWL_Permissions::CAPS, array( $editor_role, 'has_cap' ) ) ) );
if ( $admin ) {
	$u = new WP_User( $admin->ID );
	check( 'caps: admin user passes user_can', user_can( $u, MDWL_Permissions::VIEW_SENSITIVE_LOGS ) && user_can( $u, MDWL_Permissions::DELETE_LOGS ) );
}
MDWL_Permissions::remove_caps();
check( 'caps: remove_caps removes from all roles', ! get_role( 'administrator' )->has_cap( MDWL_Permissions::VIEW_LOGS ) );

// ---------------------------------------------------------------- Schema 1.1.0 upgrade from a 1.0.0 install.
$wpdb->query( "ALTER TABLE $logs DROP COLUMN source_method" );
update_option( MDWL_Database::VERSION_OPTION, '1.0.0' );
check( 'upgrade 1.0.0→current: succeeds', true === MDWL_Database::maybe_upgrade() );
check( 'upgrade: source_method column added', in_array( 'source_method', $wpdb->get_col( "SHOW COLUMNS FROM $logs" ), true ) );
check( 'upgrade: capabilities granted', get_role( 'administrator' )->has_cap( MDWL_Permissions::VIEW_LOGS ) );
check( 'upgrade: dbDelta idempotent after upgrade', array() === dbDelta( MDWL_Database::schema(), false ) );

// ---------------------------------------------------------------- Deferred registration and metadata (Phase 10).
$ast = $GLOBALS['wp_actions']['after_setup_theme'];
unset( $GLOBALS['wp_actions']['after_setup_theme'] ); // Pretend translations are not ready yet.
MDWL_Logger::register_events( function () { MDWL_Logger::register_event( 'early.thing_done', array( 'event_category' => 'registered_cat', 'label' => 'Early thing' ) ); } );
MDWL_Logger::log( array( 'event_key' => 'early.thing_done', 'object_id' => 'e1' ) );
$GLOBALS['wp_actions']['after_setup_theme'] = $ast;
check( 'event logged before translations load still gets its registered category', 'registered_cat' === $wpdb->get_var( "SELECT event_category FROM $logs WHERE event_key = 'early.thing_done' ORDER BY id DESC LIMIT 1" ) );
$mid = MDWL_Logger::log( array( 'event_key' => 'meta.types', 'object_id' => 'm1', 'meta' => array( 'nothing' => null, 'zero' => 0, 'list' => array( 1, 2 ) ) ) );
$mrows = $wpdb->get_results( $wpdb->prepare( "SELECT meta_key, meta_value FROM {$wpdb->prefix}mdwl_log_meta WHERE log_id = %d ORDER BY meta_key", $mid ), OBJECT_K );
check( 'metadata in one insert: NULL stays NULL, scalars and arrays kept', 3 === count( $mrows ) && null === $mrows['nothing']->meta_value && '0' === $mrows['zero']->meta_value && '[1,2]' === $mrows['list']->meta_value );

// ---------------------------------------------------------------- Throughput (informational).
$start = microtime( true );
for ( $i = 0; $i < 500; $i++ ) {
	MDWL_Logger::log( array( 'event_key' => 'perf.event', 'object_id' => $i, 'new_values' => array( 'i' => $i, 'title' => 'Post ' . $i ) ) );
}
$ms = ( microtime( true ) - $start ) * 1000;
printf( "INFO 500 events logged in %.0f ms (%.2f ms/event)\n", $ms, $ms / 500 );
check( 'perf: 500 events stored', 500 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $logs WHERE event_key = 'perf.event'" ) );

mdwl_test_finish();
