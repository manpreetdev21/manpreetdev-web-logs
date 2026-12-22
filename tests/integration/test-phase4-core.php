<?php
/**
 * Phase 4 integration checks: WordPress core monitoring. Users and security,
 * posts and pages, media, taxonomies, comments, core settings, theme
 * modifications, plugins, themes and core updates.
 *
 * Core tables (users, posts, terms, comments, options) are NOT isolated by
 * the bootstrap: every object created here is tracked and removed, and every
 * real option touched is restored. Outgoing mail is short-circuited for this
 * process only (core's pre_wp_mail filter) so profile, password and admin
 * email changes cannot send real notifications.
 *
 * Run: php tests/integration/test-phase4-core.php [path/to/wp-load.php]
 *
 * @package ManpreetDevWebLogs
 */

// phpcs:disable

require dirname( __DIR__ ) . '/bootstrap.php';
require_once ABSPATH . 'wp-admin/includes/user.php';
require_once ABSPATH . 'wp-admin/includes/file.php';

global $wpdb;
add_filter( 'pre_wp_mail', '__return_false' );

$created = array( 'users' => array(), 'posts' => array(), 'terms' => array(), 'plugin_dir' => '' );
$real_options = array();
foreach ( array( 'blogname', 'blogdescription', 'mailserver_pass', 'admin_email', 'users_can_register', 'default_role', 'active_plugins' ) as $o ) {
	$real_options[ $o ] = $wpdb->get_row( $wpdb->prepare( "SELECT option_value, autoload FROM {$wpdb->options} WHERE option_name = %s", $o ), ARRAY_A );
}
$GLOBALS['mdwl_cleanup'][] = function () use ( &$created, $real_options, $wpdb ) {
	foreach ( $created['posts'] as $id ) {
		wp_delete_post( $id, true );
	}
	foreach ( $created['terms'] as $t ) {
		wp_delete_term( $t[0], $t[1] );
	}
	foreach ( $created['users'] as $id ) {
		wp_delete_user( $id );
	}
	foreach ( $real_options as $name => $row ) {
		if ( $row ) {
			$wpdb->update( $wpdb->options, array( 'option_value' => $row['option_value'] ), array( 'option_name' => $name ) );
		} else {
			$wpdb->delete( $wpdb->options, array( 'option_name' => $name ) );
		}
	}
	remove_theme_mod( 'mdwl_test_mod' );
	$wpdb->delete( $wpdb->options, array( 'option_name' => 'widget_mdwltest' ) );
	if ( $created['plugin_dir'] ) {
		@unlink( $created['plugin_dir'] . '/mdwl-fixture-p4.php' );
		@rmdir( $created['plugin_dir'] );
	}
	wp_cache_flush();
};

MDWL_Activator::activate( false );
MDWL_Plugin_Scanner::scan();

function events( $key, $since_id ) {
	global $wpdb;
	return $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . MDWL_Database::table( 'logs' ) . ' WHERE event_key = %s AND id > %d ORDER BY id', $key, $since_id ), ARRAY_A );
}
function max_id() {
	global $wpdb;
	return (int) $wpdb->get_var( 'SELECT COALESCE(MAX(id),0) FROM ' . MDWL_Database::table( 'logs' ) );
}
function log_meta( $log_id, $key ) {
	global $wpdb;
	return $wpdb->get_var( $wpdb->prepare( 'SELECT meta_value FROM ' . MDWL_Database::table( 'log_meta' ) . ' WHERE log_id = %d AND meta_key = %s', $log_id, $key ) );
}
/** Whether a string appears anywhere in stored logs or log meta. */
function stored_anywhere( $needle ) {
	global $wpdb;
	$like = '%' . $wpdb->esc_like( $needle ) . '%';
	$logs = MDWL_Database::table( 'logs' );
	$meta = MDWL_Database::table( 'log_meta' );
	return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $logs WHERE description LIKE %s OR old_values LIKE %s OR new_values LIKE %s OR username LIKE %s", $like, $like, $like, $like ) )
		+ (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $meta WHERE meta_value LIKE %s", $like ) ) > 0;
}
function new_user( $login, $role, $pass = 'Pw-For-Tests-123!' ) {
	global $created;
	$id = wp_insert_user( array( 'user_login' => $login, 'user_pass' => $pass, 'user_email' => $login . '@example.com', 'role' => $role ) );
	if ( ! is_wp_error( $id ) ) {
		$created['users'][] = $id;
	}
	return $id;
}

$admins = get_users( array( 'role' => 'administrator', 'number' => 1 ) );
$admin  = $admins ? $admins[0] : null;
check( 'setup: site has an administrator to act as', (bool) $admin );
wp_set_current_user( $admin ? $admin->ID : 0 );
$rand = wp_rand( 1000, 9999 );
$_SERVER['REMOTE_ADDR'] = '198.51.100.7';

// ================================================================ Users.
$m   = max_id();
$sub = new_user( "mdwlt_sub_$rand", 'subscriber', 'Sub-Secret-Pass-991' );
$e   = events( 'user.created', $m );
check( 'user.created when an admin creates a user', 1 === count( $e ) && (string) $sub === $e[0]['object_id'] && (int) $admin->ID === (int) $e[0]['user_id'] );
check( 'user.created: category users', 'users' === $e[0]['event_category'] );
check( 'user.created: email partially redacted', false === strpos( $e[0]['new_values'], "mdwlt_sub_$rand@" ) && false !== strpos( $e[0]['new_values'], 'm***@example.com' ) );
check( 'user.created: no password_changed / role_changed noise', 0 === count( events( 'user.password_changed', $m ) ) && 0 === count( events( 'user.role_changed', $m ) ) );
check( 'user.created: subscriber is not an admin_created event', 0 === count( events( 'security.admin_created', $m ) ) );
check( 'password never stored (creation)', ! stored_anywhere( 'Sub-Secret-Pass-991' ) );

$m = max_id();
wp_set_current_user( 0 );
$self = new_user( "mdwlt_self_$rand", 'subscriber' );
wp_set_current_user( $admin->ID );
$e = events( 'user.registered', $m );
check( 'user.registered when created while logged out; actor is the new user', 1 === count( $e ) && (int) $self === (int) $e[0]['user_id'] );

$m = max_id();
wp_update_user( array( 'ID' => $sub, 'display_name' => 'Sub Renamed', 'user_email' => "changed_$rand@example.org" ) );
$e = events( 'user.updated', $m );
$n = $e ? json_decode( $e[0]['new_values'], true ) : array();
check( 'user.updated: display name diff', 1 === count( $e ) && 'Sub Renamed' === $n['display_name'] );
check( 'user.updated: email change recorded, redacted', ! empty( $n['email_changed'] ) && 'c***@example.org' === $n['user_email'] && ! stored_anywhere( "changed_$rand@" ) );

$m = max_id();
wp_update_user( array( 'ID' => $sub, 'user_pass' => 'New-Secret-Pass-552' ) );
$e = events( 'user.password_changed', $m );
check( 'user.password_changed logged', 1 === count( $e ) && (string) $sub === $e[0]['object_id'] );
check( 'password never stored (change)', ! stored_anywhere( 'New-Secret-Pass-552' ) );
check( 'password change does not produce an empty profile update', 0 === count( events( 'user.updated', $m ) ) );

$m = max_id();
$u = new WP_User( $sub );
$u->set_role( 'editor' );
$e = events( 'user.role_changed', $m );
check( 'user.role_changed subscriber → editor', 1 === count( $e ) && array( 'roles' => array( 'subscriber' ) ) === json_decode( $e[0]['old_values'], true ) && array( 'roles' => array( 'editor' ) ) === json_decode( $e[0]['new_values'], true ) );
check( 'editor is not a privilege escalation', 0 === count( events( 'security.privilege_escalation', $m ) ) );

$m = max_id();
$u->set_role( 'administrator' );
$e = events( 'security.privilege_escalation', $m );
check( 'security.privilege_escalation editor → administrator', 1 === count( $e ) && 'warning' === $e[0]['status'] && 'security' === $e[0]['event_category'] );
$u->set_role( 'subscriber' );

$m = max_id();
$u = new WP_User( $sub );
$u->add_cap( 'install_plugins' );
check( 'user.capabilities_changed on add_cap', 1 === count( events( 'user.capabilities_changed', $m ) ) );
check( 'direct privileged capability is an escalation', 1 === count( events( 'security.privilege_escalation', $m ) ) );
$u->remove_cap( 'install_plugins' );

$m   = max_id();
$adm = new_user( "mdwlt_adm_$rand", 'administrator' );
$e   = events( 'security.admin_created', $m );
check( 'security.admin_created for a new administrator', 1 === count( $e ) && 'warning' === $e[0]['status'] );
$m = max_id();
wp_delete_user( $adm );
$created['users'] = array_diff( $created['users'], array( $adm ) );
check( 'user.deleted logged with roles', 1 === count( events( 'user.deleted', $m ) ) );
check( 'security.admin_deleted logged', 1 === count( events( 'security.admin_deleted', $m ) ) );

// Sessions.
$m  = max_id();
$su = get_userdata( $sub );
do_action( 'wp_login', $su->user_login, $su ); // As wp_signon() fires it; wp_signon() would also send cookies.
do_action( 'wp_logout', $sub );
$e = events( 'user.login', $m );
check( 'user.login: actor is the user', 1 === count( $e ) && (int) $sub === (int) $e[0]['user_id'] );
check( 'user.logout logged for the user', 1 === count( events( 'user.logout', $m ) ) && (int) $sub === (int) events( 'user.logout', $m )[0]['user_id'] );

// Failed logins (through wp_authenticate(), the real path).
$m = max_id();
wp_authenticate( $su->user_login, 'wrong-password-x' );
$e = events( 'security.login_failed', $m );
check( 'login_failed: known user, reason recorded', 1 === count( $e ) && (string) $sub === $e[0]['object_id'] && 'incorrect_password' === log_meta( $e[0]['id'], 'reason' ) && 'failure' === $e[0]['status'] );
check( 'login_failed: attempted password never stored', ! stored_anywhere( 'wrong-password-x' ) );
check( 'login_failed: actor is nobody', 0 === (int) $e[0]['user_id'] );

$m = max_id();
wp_authenticate( 'Summer!2024pw', 'x' );
$e = events( 'security.login_failed', $m );
check( 'login_failed: unknown username that cannot be a username is not stored', 1 === count( $e ) && '' === $e[0]['object_id'] && ! stored_anywhere( 'Summer!2024pw' ) );
check( 'login_failed: unknown user flagged', '0' === log_meta( $e[0]['id'], 'known_user' ) );
$m = max_id();
wp_authenticate( "nobody_$rand@example.net", 'x' );
$e = events( 'security.login_failed', $m );
check( 'login_failed: unknown email partially redacted', 1 === count( $e ) && 'n***@example.net' === $e[0]['username'] );

$m = max_id();
$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
for ( $i = 0; $i < 6; $i++ ) {
	wp_authenticate( "ghost_$rand", 'x' );
}
$e = events( 'security.repeated_login_failures', $m );
check( 'repeated_login_failures: once at the threshold (5), not again at 6', 1 === count( $e ) && 'warning' === $e[0]['status'] && '5' === log_meta( $e[0]['id'], 'failures' ) );
check( 'repeated_login_failures: every attempt still logged', 6 === count( events( 'security.login_failed', $m ) ) );
$_SERVER['REMOTE_ADDR'] = '198.51.100.7';

// Password reset.
$m = max_id();
do_action( 'retrieve_password', $su->user_login ); // As retrieve_password() fires it, without building the email.
check( 'security.password_reset_requested logged', 1 === count( events( 'security.password_reset_requested', $m ) ) );
$m = max_id();
reset_password( get_userdata( $sub ), 'Reset-Secret-Pass-713' );
check( 'security.password_reset logged', 1 === count( events( 'security.password_reset', $m ) ) );
check( 'reset is not also a plain password change', 0 === count( events( 'user.password_changed', $m ) ) );
check( 'password never stored (reset)', ! stored_anywhere( 'Reset-Secret-Pass-713' ) );

// REST authentication.
$m   = max_id();
$err = new WP_Error( 'rest_cookie_invalid_nonce', 'Cookie check failed' );
check( 'rest_authentication_errors result passed through unchanged', $err === apply_filters( 'rest_authentication_errors', $err ) );
check( 'rest auth success passes through', null === apply_filters( 'rest_authentication_errors', null ) );
$e = events( 'security.rest_auth_failed', $m );
check( 'security.rest_auth_failed logged once with reason', 1 === count( $e ) && 'rest_cookie_invalid_nonce' === log_meta( $e[0]['id'], 'reason' ) );

// Registration into a privileged role.
$m = max_id();
update_option( 'users_can_register', 1 );
update_option( 'default_role', 'administrator' );
$e = events( 'security.privileged_registration', $m );
check( 'security.privileged_registration when anyone can register as administrator', 1 === count( $e ) && 'warning' === $e[0]['status'] );
$s = events( 'option.updated', $m );
check( 'registration settings logged as sensitive (warning) core settings', 2 === count( $s ) && 'warning' === $s[0]['status'] && 'general' === log_meta( $s[0]['id'], 'settings_group' ) );
update_option( 'default_role', 'subscriber' );
update_option( 'users_can_register', 0 );

// ================================================================ Posts and pages.
$m    = max_id();
$post = wp_insert_post( array( 'post_type' => 'post', 'post_title' => 'P4 Draft', 'post_status' => 'draft', 'post_content' => 'Private draft body' ) );
$created['posts'][] = $post;
$e = events( 'post.created', $m );
check( 'post.created for a core post', 1 === count( $e ) && 'post' === $e[0]['object_type'] && 'core' === log_meta( $e[0]['id'], 'object_owner' ) );
check( 'post content stored only as size + fingerprint', ! stored_anywhere( 'Private draft body' ) );

$m = max_id();
wp_publish_post( $post );
$e = events( 'post.published', $m );
check( 'post.published on draft → publish', 1 === count( $e ) && 'draft' === json_decode( $e[0]['old_values'], true )['post_status'] );
$m = max_id();
wp_update_post( array( 'ID' => $post, 'post_title' => 'P4 Live' ) );
check( 'post.updated on title change', 1 === count( events( 'post.updated', $m ) ) );
check( 'revision post type not logged', 0 === count( events( 'post.created', $m ) ) );
$m = max_id();
wp_update_post( array( 'ID' => $post, 'post_status' => 'draft' ) );
check( 'post.unpublished on publish → draft', 1 === count( events( 'post.unpublished', $m ) ) );
$m = max_id();
wp_trash_post( $post );
wp_untrash_post( $post );
check( 'post.trashed and post.restored', 1 === count( events( 'post.trashed', $m ) ) && 1 === count( events( 'post.restored', $m ) ) );

$m    = max_id();
$page = wp_insert_post( array( 'post_type' => 'page', 'post_title' => 'P4 Page', 'post_status' => 'publish' ) );
$created['posts'][] = $page;
$e = events( 'post.created', $m );
check( 'page created with object type page', 1 === count( $e ) && 'page' === $e[0]['object_type'] );

// ================================================================ Media.
$m   = max_id();
$att = wp_insert_attachment( array( 'post_title' => 'P4 Image', 'post_mime_type' => 'image/png', 'post_status' => 'inherit' ), false, $post );
$created['posts'][] = $att;
update_post_meta( $att, '_wp_attachment_metadata', array( 'width' => 10, 'height' => 10 ) ); // As generated on upload.
MDWL_Generic_Monitor::flush_meta();
$e = events( 'media.uploaded', $m );
check( 'media.uploaded for a new attachment', 1 === count( $e ) && 'media' === $e[0]['event_category'] && 'attachment' === $e[0]['object_type'] );
check( 'upload-time generated metadata is part of the upload (no separate event)', 0 === count( events( 'media.meta_updated', $m ) ) );
check( 'attachments never logged under post.created', 0 === count( events( 'post.created', $m ) ) );

$m = max_id();
update_post_meta( $post, '_thumbnail_id', $att ); // What set_post_thumbnail() writes; it refuses attachments without an image file.
MDWL_Generic_Monitor::flush_meta();
$e = events( 'post.meta_updated', $m );
check( 'featured image change recorded in post meta event', 1 === count( $e ) && (string) $att === (string) json_decode( $e[0]['new_values'], true )['_thumbnail_id'] );

$m = max_id();
wp_update_post( array( 'ID' => $att, 'post_title' => 'P4 Image Renamed' ) );
check( 'media.updated', 1 === count( events( 'media.updated', $m ) ) );
$m = max_id();
wp_delete_attachment( $att, true );
$created['posts'] = array_diff( $created['posts'], array( $att ) );
MDWL_Generic_Monitor::flush_meta();
$e = events( 'media.deleted', $m );
check( 'media.deleted (wp_delete_attachment fires no before_delete_post)', 1 === count( $e ) && 'P4 Image Renamed' === json_decode( $e[0]['old_values'], true )['post_title'] );
check( 'deleted attachment meta not logged separately', 0 === count( events( 'media.meta_updated', $m ) ) );

// ================================================================ Taxonomies.
$m   = max_id();
$cat = wp_insert_term( "P4 Cat $rand", 'category' );
$created['terms'][] = array( $cat['term_id'], 'category' );
check( 'term.created for a category', 1 === count( events( 'term.created', $m ) ) );
$m = max_id();
wp_update_term( $cat['term_id'], 'category', array( 'name' => "P4 Cat Renamed $rand" ) );
$e = events( 'term.updated', $m );
check( 'term.updated with name diff', 1 === count( $e ) && "P4 Cat Renamed $rand" === json_decode( $e[0]['new_values'], true )['name'] );
$m = max_id();
wp_set_post_categories( $post, array( $cat['term_id'] ) );
$e = events( 'post.terms_changed', $m );
check( 'post.terms_changed lists category names', 1 === count( $e ) && in_array( "P4 Cat Renamed $rand", json_decode( $e[0]['new_values'], true )['category'], true ) );
$m = max_id();
wp_set_post_categories( $post, array( $cat['term_id'] ) );
check( 'unchanged term assignment not logged', 0 === count( events( 'post.terms_changed', $m ) ) );
$m = max_id();
wp_set_post_tags( $post, array( "p4tag$rand" ) );
$tag = get_term_by( 'name', "p4tag$rand", 'post_tag' );
if ( $tag ) {
	$created['terms'][] = array( $tag->term_id, 'post_tag' );
}
check( 'tag created and assigned', 1 === count( events( 'term.created', $m ) ) && 1 === count( events( 'post.terms_changed', $m ) ) );
$m = max_id();
wp_delete_term( $cat['term_id'], 'category' );
check( 'term.deleted', 1 === count( events( 'term.deleted', $m ) ) );

// ================================================================ Comments.
$m  = max_id();
$cid = wp_insert_comment( array( 'comment_post_ID' => $post, 'comment_author' => 'Visitor', 'comment_author_email' => "visitor_$rand@example.com", 'comment_author_IP' => '192.0.2.44', 'comment_content' => 'Confidential comment text', 'comment_approved' => 1 ) );
$e = events( 'comment.created', $m );
check( 'comment.created', 1 === count( $e ) && 'comment' === $e[0]['object_type'] && 'comments' === $e[0]['event_category'] );
check( 'comment: author email, IP and text not stored', ! stored_anywhere( "visitor_$rand@" ) && ! stored_anywhere( '192.0.2.44' ) && ! stored_anywhere( 'Confidential comment text' ) );
$m = max_id();
wp_set_comment_status( $cid, 'hold' );
wp_set_comment_status( $cid, 'approve' );
wp_spam_comment( $cid );
wp_unspam_comment( $cid );
wp_trash_comment( $cid );
wp_untrash_comment( $cid );
check( 'comment.unapproved', 1 === count( events( 'comment.unapproved', $m ) ) );
check( 'comment.approved', 1 === count( events( 'comment.approved', $m ) ) );
check( 'comment.spammed', 1 === count( events( 'comment.spammed', $m ) ) );
check( 'comment.trashed', 1 === count( events( 'comment.trashed', $m ) ) );
check( 'comment.restored from spam and from trash', 2 === count( events( 'comment.restored', $m ) ) );
$m = max_id();
wp_update_comment( array( 'comment_ID' => $cid, 'comment_content' => 'Edited text' ) );
$e = events( 'comment.updated', $m );
check( 'comment.updated: content change as fingerprint', 1 === count( $e ) && false !== strpos( $e[0]['new_values'], 'fingerprint' ) && ! stored_anywhere( 'Edited text' ) );
$m = max_id();
wp_delete_comment( $cid, true );
check( 'comment.deleted', 1 === count( events( 'comment.deleted', $m ) ) );
$m    = max_id();
$note = wp_insert_comment( array( 'comment_post_ID' => $post, 'comment_type' => 'order_note', 'comment_content' => 'internal' ) );
check( 'internal comment types (order notes) left to integrations', 0 === count( events( 'comment.created', $m ) ) );
wp_delete_comment( $note, true );

// ================================================================ Core settings.
$m = max_id();
update_option( 'blogname', "P4 Site $rand" );
$e = events( 'option.updated', $m );
check( 'core setting change logged', 1 === count( $e ) && 'blogname' === $e[0]['object_id'] && 'core' === log_meta( $e[0]['id'], 'object_owner' ) && 'general' === log_meta( $e[0]['id'], 'settings_group' ) );
check( 'core setting: old and new value', "P4 Site $rand" === json_decode( $e[0]['new_values'], true )['blogname'] && 'success' === $e[0]['status'] );
$m = max_id();
update_option( 'mailserver_pass', "MailPw$rand" );
$e = events( 'option.updated', $m );
check( 'secret core setting masked', 1 === count( $e ) && ! stored_anywhere( "MailPw$rand" ) && false !== strpos( $e[0]['new_values'], MDWL_Privacy::MASK ) );
$m         = max_id();
$old_admin = get_option( 'admin_email' );
update_option( 'admin_email', "owner_$rand@example.com" );
$e = events( 'option.updated', $m );
check( 'admin_email change: warning, old and new address redacted', 1 === count( $e ) && 'warning' === $e[0]['status'] && ! stored_anywhere( "owner_$rand@" ) && ! stored_anywhere( $old_admin ) && MDWL_Privacy::redact_email( $old_admin ) === json_decode( $e[0]['old_values'], true )['admin_email'] );
$m = max_id();
update_option( 'cron', get_option( 'cron' ) );
update_option( 'rewrite_rules', get_option( 'rewrite_rules' ) );
update_option( 'mdwltest_unowned_option', 1 );
delete_option( 'mdwltest_unowned_option' );
check( 'unlisted core and unowned options not logged', 0 === count( events( 'option.updated', $m ) ) + count( events( 'option.added', $m ) ) );
$m = max_id();
update_option( 'widget_mdwltest', array( 2 => array( 'title' => 'Hi' ) ) );
$e = events( 'option.added', $m );
check( 'widget settings logged (group widgets)', 1 === count( $e ) && 'widgets' === log_meta( $e[0]['id'], 'settings_group' ) );
$m = max_id();
set_theme_mod( 'mdwl_test_mod', 'blue' );
$e = events( 'theme.mods_updated', $m );
check( 'theme.mods_updated for Customizer settings, owner is the theme', 1 === count( $e ) && 'theme:' . get_stylesheet() === log_meta( $e[0]['id'], 'object_owner' ) && 'blue' === json_decode( $e[0]['new_values'], true )['mdwl_test_mod'] );

// ================================================================ Plugins.
$pdir = WP_PLUGIN_DIR . '/mdwl-fixture-p4';
$pfile = 'mdwl-fixture-p4/mdwl-fixture-p4.php';
$created['plugin_dir'] = $pdir;
wp_mkdir_p( $pdir );
file_put_contents( $pdir . '/mdwl-fixture-p4.php', "<?php\n/**\n * Plugin Name: MDWL Fixture P4\n * Version: 2.0\n */\n" );
wp_clean_plugins_cache( false );

$m = max_id();
$r = activate_plugin( $pfile );
$e = events( 'plugin.activated', $m );
check( 'plugin.activated (real activate_plugin)', null === $r && 1 === count( $e ) && $pfile === $e[0]['object_id'] && 'plugins' === $e[0]['event_category'] );
check( 'actor plugin distinguished from object plugin', 'plugin:mdwl-fixture-p4' !== $e[0]['source'] );
$m = max_id();
deactivate_plugins( $pfile );
check( 'plugin.deactivated', 1 === count( events( 'plugin.deactivated', $m ) ) );
$m = max_id();
do_action( 'activated_plugin', $pfile, true );
check( 'plugin.network_activated', 1 === count( events( 'plugin.network_activated', $m ) ) );

// Install and update results, through the upgrader's own filters (no download).
$m = max_id();
apply_filters( 'upgrader_pre_install', true, array( 'plugin' => $pfile, 'type' => 'plugin', 'action' => 'update' ) );
file_put_contents( $pdir . '/mdwl-fixture-p4.php', "<?php\n/**\n * Plugin Name: MDWL Fixture P4\n * Version: 2.1\n */\n" );
$res = array( 'destination_name' => 'mdwl-fixture-p4' );
check( 'install result passed through unchanged', $res === apply_filters( 'upgrader_install_package_result', $res, array( 'plugin' => $pfile, 'type' => 'plugin', 'action' => 'update' ) ) );
$e = events( 'plugin.updated', $m );
check( 'plugin.updated with old and new version', 1 === count( $e ) && '2.0' === json_decode( $e[0]['old_values'], true )['version'] && '2.1' === json_decode( $e[0]['new_values'], true )['version'] );
$m = max_id();
apply_filters( 'upgrader_install_package_result', new WP_Error( 'copy_failed', 'Could not copy file.' ), array( 'plugin' => $pfile ) );
$e = events( 'plugin.update_failed', $m );
check( 'plugin.update_failed with error message', 1 === count( $e ) && 'failure' === $e[0]['status'] && false !== strpos( $e[0]['new_values'], 'Could not copy' ) );
$m = max_id();
apply_filters( 'upgrader_install_package_result', $res, array( 'type' => 'plugin', 'action' => 'install' ) );
$e = events( 'plugin.installed', $m );
check( 'plugin.installed resolves the main file and version', 1 === count( $e ) && $pfile === $e[0]['object_id'] && '2.1' === json_decode( $e[0]['new_values'], true )['version'] );
$m = max_id();
apply_filters( 'upgrader_install_package_result', new WP_Error( 'incompatible_archive', 'Bad zip' ), array( 'type' => 'plugin', 'action' => 'install' ) );
check( 'plugin.install_failed', 1 === count( events( 'plugin.install_failed', $m ) ) );

$m  = max_id();
$fs = WP_Filesystem();
$d  = $fs ? delete_plugins( array( $pfile ) ) : false;
$e  = events( 'plugin.deleted', $m );
check( 'plugin.deleted (real delete_plugins) keeps the plugin name', true === $d && 1 === count( $e ) && false !== strpos( $e[0]['description'], 'MDWL Fixture P4' ) && 'success' === $e[0]['status'] );
check( 'deleted plugin files are gone', ! file_exists( $pdir ) );

// ================================================================ Themes and core.
$current = wp_get_theme();
$other   = wp_get_theme( 'ipsum' );
$m = max_id();
do_action( 'switch_theme', $other->get( 'Name' ), $other, $current ); // As switch_theme() fires it; the real site's theme is not switched.
$e = events( 'theme.switched', $m );
check( 'theme.switched with old and new theme', 1 === count( $e ) && $current->get_stylesheet() === json_decode( $e[0]['old_values'], true )['stylesheet'] && 'ipsum' === $e[0]['object_id'] );
$m = max_id();
apply_filters( 'upgrader_pre_install', true, array( 'theme' => 'ipsum' ) );
apply_filters( 'upgrader_install_package_result', array( 'destination_name' => 'ipsum' ), array( 'theme' => 'ipsum', 'type' => 'theme', 'action' => 'update' ) );
$e = events( 'theme.updated', $m );
check( 'theme.updated (same version reinstalled: empty diff)', 1 === count( $e ) && 'success' === $e[0]['status'] && 'themes' === $e[0]['event_category'] );
$m = max_id();
apply_filters( 'upgrader_install_package_result', array( 'destination_name' => 'ipsum' ), array( 'type' => 'theme', 'action' => 'install' ) );
check( 'theme.installed', 1 === count( events( 'theme.installed', $m ) ) );
$m = max_id();
do_action( 'delete_theme', 'ipsum' );
do_action( 'deleted_theme', 'ipsum', false ); // Not actually deleted.
$e = events( 'theme.deleted', $m );
check( 'theme.deleted: failure status when deletion failed', 1 === count( $e ) && 'failure' === $e[0]['status'] );
$m = max_id();
remove_action( '_core_updated_successfully', '_redirect_to_about_wordpress' ); // Admin-only core callback, not loaded in CLI.
do_action( '_core_updated_successfully', '99.0' );
$e = events( 'core.updated', $m );
check( 'core.updated with new version', 1 === count( $e ) && 'system' === $e[0]['event_category'] && '99.0' === json_decode( $e[0]['new_values'], true )['version'] );

// ================================================================ Registry and exclusions.
$reg = $wpdb->get_results( 'SELECT event_key, event_category FROM ' . MDWL_Database::table( 'event_registry' ), OBJECT_K );
MDWL_Plugin_Scanner::scan();
$reg = $wpdb->get_results( 'SELECT event_key, event_category FROM ' . MDWL_Database::table( 'event_registry' ), OBJECT_K );
check( 'registry: core events synced with categories', isset( $reg['security.login_failed'], $reg['media.uploaded'], $reg['comment.spammed'], $reg['plugin.updated'] ) && 'security' === $reg['security.login_failed']->event_category && 'media' === $reg['media.uploaded']->event_category );
$settings = get_option( MDWL_Database::SETTINGS_OPTION );
$settings['excluded_events'] = array( 'comment.*' );
update_option( MDWL_Database::SETTINGS_OPTION, $settings );
$m   = max_id();
$cid = wp_insert_comment( array( 'comment_post_ID' => $post, 'comment_content' => 'x', 'comment_approved' => 1 ) );
wp_delete_comment( $cid, true );
check( 'excluded_events pattern suppresses core comment events', 0 === count( events( 'comment.created', $m ) ) + count( events( 'comment.deleted', $m ) ) );

mdwl_test_finish();
