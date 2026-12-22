<?php
/**
 * Users and security: registration, creation, profile changes, deletion,
 * roles and capabilities, passwords (never the password itself), logins,
 * logouts, failed and repeated failed logins, privilege escalation,
 * super admin grants and REST authentication failures.
 *
 * This is an audit trail, not a firewall: nothing here blocks a request.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_User_Monitor {

	/** Holding any of these makes an account privileged. */
	const PRIVILEGED_CAPS = array(
		'manage_options', 'promote_users', 'edit_users', 'create_users', 'delete_users',
		'activate_plugins', 'install_plugins', 'edit_plugins', 'edit_themes', 'unfiltered_upload', 'manage_network',
	);

	/** Profile fields compared on update. Passwords are handled by wp_set_password. */
	const PROFILE_FIELDS = array( 'user_login', 'user_email', 'display_name', 'user_nicename', 'user_url' );

	/**
	 * @var bool A new user is being inserted. wp_insert_user() writes the role
	 * and fires wp_set_password before user_register, so those are skipped
	 * until user_register clears this.
	 */
	private static $inserting = false;
	/** @var int[] Users whose password is being reset (reset is logged instead of a plain change). */
	private static $resetting = array();
	/** @var array meta_id => capabilities before update. */
	private static $caps_before = array();
	/** @var bool REST auth failure already logged this request. */
	private static $rest_failure_logged = false;

	public static function init() {
		MDWL_Logger::register_events( array( __CLASS__, 'register_events' ) );

		add_filter( 'wp_pre_insert_user_data', array( __CLASS__, 'before_insert_user' ), 10, 2 );
		add_action( 'user_register', array( __CLASS__, 'user_register' ), 10, 2 );
		add_action( 'profile_update', array( __CLASS__, 'profile_update' ), 10, 3 );
		add_action( 'delete_user', array( __CLASS__, 'delete_user' ), 10, 3 );
		add_action( 'remove_user_from_blog', array( __CLASS__, 'remove_user_from_blog' ), 10, 2 );

		add_action( 'update_user_meta', array( __CLASS__, 'before_caps_update' ), 10, 3 );
		add_action( 'updated_user_meta', array( __CLASS__, 'caps_updated' ), 10, 4 );
		add_action( 'added_user_meta', array( __CLASS__, 'caps_added' ), 10, 4 );
		add_action( 'update_option_users_can_register', array( __CLASS__, 'check_registration' ), 10, 0 );
		add_action( 'update_option_default_role', array( __CLASS__, 'check_registration' ), 10, 0 );
		add_action( 'granted_super_admin', array( __CLASS__, 'granted_super_admin' ) );
		add_action( 'revoked_super_admin', array( __CLASS__, 'revoked_super_admin' ) );

		add_action( 'wp_set_password', array( __CLASS__, 'password_set' ), 10, 2 );
		add_action( 'password_reset', array( __CLASS__, 'before_password_reset' ) );
		add_action( 'after_password_reset', array( __CLASS__, 'password_reset' ) );
		add_action( 'retrieve_password', array( __CLASS__, 'password_reset_requested' ) );

		add_action( 'wp_login', array( __CLASS__, 'login' ), 10, 2 );
		add_action( 'wp_logout', array( __CLASS__, 'logout' ) );
		add_action( 'wp_login_failed', array( __CLASS__, 'login_failed' ), 10, 2 );
		add_filter( 'rest_authentication_errors', array( __CLASS__, 'rest_auth' ), PHP_INT_MAX );
	}

	public static function register_events() {
		$u = 'users';
		$s = 'security';
		$events = array(
			'user.registered'                     => array( $u, __( 'User registered', 'manpreetdev-web-logs' ) ),
			'user.created'                        => array( $u, __( 'User created', 'manpreetdev-web-logs' ) ),
			'user.updated'                        => array( $u, __( 'User profile updated', 'manpreetdev-web-logs' ) ),
			'user.deleted'                        => array( $u, __( 'User deleted', 'manpreetdev-web-logs' ) ),
			'user.removed_from_site'              => array( $u, __( 'User removed from site', 'manpreetdev-web-logs' ) ),
			'user.role_changed'                   => array( $u, __( 'User role changed', 'manpreetdev-web-logs' ) ),
			'user.capabilities_changed'           => array( $u, __( 'User capabilities changed', 'manpreetdev-web-logs' ) ),
			'user.password_changed'               => array( $u, __( 'User password changed', 'manpreetdev-web-logs' ) ),
			'user.login'                          => array( $u, __( 'User logged in', 'manpreetdev-web-logs' ) ),
			'user.logout'                         => array( $u, __( 'User logged out', 'manpreetdev-web-logs' ) ),
			'security.login_failed'               => array( $s, __( 'Failed login', 'manpreetdev-web-logs' ) ),
			'security.repeated_login_failures'    => array( $s, __( 'Repeated failed logins', 'manpreetdev-web-logs' ) ),
			'security.password_reset_requested'   => array( $s, __( 'Password reset requested', 'manpreetdev-web-logs' ) ),
			'security.password_reset'             => array( $s, __( 'Password reset completed', 'manpreetdev-web-logs' ) ),
			'security.admin_created'              => array( $s, __( 'Administrator account created', 'manpreetdev-web-logs' ) ),
			'security.admin_deleted'              => array( $s, __( 'Administrator account deleted', 'manpreetdev-web-logs' ) ),
			'security.privilege_escalation'       => array( $s, __( 'User gained privileged access', 'manpreetdev-web-logs' ) ),
			'security.super_admin_granted'        => array( $s, __( 'Super admin granted', 'manpreetdev-web-logs' ) ),
			'security.super_admin_revoked'        => array( $s, __( 'Super admin revoked', 'manpreetdev-web-logs' ) ),
			'security.rest_auth_failed'           => array( $s, __( 'REST API authentication failed', 'manpreetdev-web-logs' ) ),
			'security.privileged_registration'    => array( $s, __( 'Open registration into a privileged role', 'manpreetdev-web-logs' ) ),
		);
		foreach ( $events as $key => $e ) {
			MDWL_Logger::register_event( $key, array( 'event_category' => $e[0], 'label' => $e[1] ) );
		}
	}

	/* ------------------------------------------------------------ Accounts. */

	/**
	 * @param array $data   User row about to be written.
	 * @param bool  $update Whether an existing user is being updated.
	 * @return array Unchanged.
	 */
	public static function before_insert_user( $data, $update ) {
		self::$inserting = ! $update;
		return $data;
	}

	/**
	 * @param int   $user_id  New user.
	 * @param array $userdata Raw data (contains the plain password: never read here).
	 */
	public static function user_register( $user_id, $userdata = array() ) {
		self::$inserting               = false;
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}
		$actor = get_current_user_id();
		$self  = ! $actor || $actor === (int) $user_id;
		self::log_user(
			$self ? 'user.registered' : 'user.created',
			$user,
			/* translators: %s: username */
			$self ? __( 'User "%s" registered', 'manpreetdev-web-logs' ) : __( 'User "%s" created', 'manpreetdev-web-logs' ),
			null,
			self::account_snapshot( $user ),
			$self ? $user_id : null
		);
		if ( self::is_privileged( $user->caps ) ) {
			self::log_user( 'security.admin_created', $user, __( 'Privileged account "%s" created', 'manpreetdev-web-logs' ), null, array( 'roles' => array_values( $user->roles ) ), null, 'warning' );
		}
	}

	/**
	 * @param int     $user_id  User.
	 * @param WP_User $old_user User before the update.
	 */
	public static function profile_update( $user_id, $old_user ) {
		$user = get_userdata( $user_id );
		if ( ! $user || ! $old_user instanceof WP_User ) {
			return;
		}
		$old = self::profile_snapshot( $old_user );
		$new = self::profile_snapshot( $user );
		// The redacted form can hide a change (j***@example.com → j***@example.com).
		if ( strtolower( $old_user->user_email ) !== strtolower( $user->user_email ) ) {
			$new['email_changed'] = true;
		}
		if ( $old !== $new ) {
			self::log_user( 'user.updated', $user, __( 'Profile of "%s" updated', 'manpreetdev-web-logs' ), $old, $new );
		}
	}

	/**
	 * @param int      $user_id  User being deleted.
	 * @param int|null $reassign User receiving their content.
	 * @param WP_User  $user     User object.
	 */
	public static function delete_user( $user_id, $reassign = null, $user = null ) {
		$user = $user instanceof WP_User ? $user : get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}
		$old = self::account_snapshot( $user ) + array( 'content_reassigned_to' => $reassign ? (int) $reassign : null );
		self::log_user( 'user.deleted', $user, __( 'User "%s" deleted', 'manpreetdev-web-logs' ), $old, null );
		if ( self::is_privileged( $user->caps ) ) {
			self::log_user( 'security.admin_deleted', $user, __( 'Privileged account "%s" deleted', 'manpreetdev-web-logs' ), array( 'roles' => array_values( $user->roles ) ), null, null, 'warning' );
		}
	}

	/** Multisite: user removed from the current site. */
	public static function remove_user_from_blog( $user_id, $blog_id ) {
		$user = get_userdata( $user_id );
		if ( $user ) {
			self::log_user( 'user.removed_from_site', $user, __( 'User "%s" removed from site', 'manpreetdev-web-logs' ), array( 'blog_id' => (int) $blog_id ), null );
		}
	}

	/* ------------------------------------------------------------ Roles and capabilities. */

	/**
	 * Roles and direct capabilities both live in the {prefix}capabilities user
	 * meta, so watching it catches set_role, add_role, remove_role, add_cap and
	 * remove_cap alike (WP_User fires no hooks for add_cap/remove_cap).
	 */
	public static function before_caps_update( $meta_id, $user_id, $key ) {
		if ( self::is_caps_key( $key ) ) {
			$meta = get_metadata_by_mid( 'user', $meta_id );
			self::$caps_before[ $meta_id ] = $meta && is_array( $meta->meta_value ) ? $meta->meta_value : array();
		}
	}

	/** updated_user_meta */
	public static function caps_updated( $meta_id, $user_id, $key, $value ) {
		if ( ! self::is_caps_key( $key ) ) {
			return;
		}
		$old = isset( self::$caps_before[ $meta_id ] ) ? self::$caps_before[ $meta_id ] : array();
		unset( self::$caps_before[ $meta_id ] );
		self::caps_changed( $user_id, $old, is_array( $value ) ? $value : array() );
	}

	/** added_user_meta: first capabilities for a user on this site (e.g. added to a multisite site). */
	public static function caps_added( $meta_id, $user_id, $key, $value ) {
		if ( self::is_caps_key( $key ) && ! self::$inserting ) {
			self::caps_changed( $user_id, array(), is_array( $value ) ? $value : array() );
		}
	}

	/**
	 * @param int   $user_id User.
	 * @param array $old     Capabilities meta before.
	 * @param array $new     Capabilities meta after.
	 */
	private static function caps_changed( $user_id, $old, $new ) {
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}
		list( $old_roles, $old_caps ) = self::split_caps( $old );
		list( $new_roles, $new_caps ) = self::split_caps( $new );
		if ( $old_roles !== $new_roles ) {
			self::log_user( 'user.role_changed', $user, __( 'Role of "%s" changed', 'manpreetdev-web-logs' ), array( 'roles' => $old_roles ), array( 'roles' => $new_roles ) );
		}
		if ( $old_caps !== $new_caps ) {
			self::log_user( 'user.capabilities_changed', $user, __( 'Capabilities of "%s" changed', 'manpreetdev-web-logs' ), array( 'capabilities' => $old_caps ), array( 'capabilities' => $new_caps ) );
		}
		if ( ! self::is_privileged( $old ) && self::is_privileged( $new ) ) {
			self::log_user( 'security.privilege_escalation', $user, __( '"%s" gained privileged access', 'manpreetdev-web-logs' ), array( 'roles' => $old_roles, 'capabilities' => $old_caps ), array( 'roles' => $new_roles, 'capabilities' => $new_caps ), null, 'warning' );
		}
	}

	/**
	 * After users_can_register or default_role changes: warn when anyone can now
	 * register into a role with privileged capabilities (a common takeover pattern).
	 */
	public static function check_registration() {
		$role_name = (string) get_option( 'default_role' );
		$role      = get_role( $role_name );
		if ( ! get_option( 'users_can_register' ) || ! $role || ! self::is_privileged( array( $role_name => true ) ) ) {
			return;
		}
		MDWL_Logger::log(
			array(
				'event_key'   => 'security.privileged_registration',
				'object_type' => 'option',
				'object_id'   => 'default_role',
				/* translators: %s: role */
				'description' => sprintf( __( 'Anyone can now register with the privileged role "%s"', 'manpreetdev-web-logs' ), $role_name ),
				'new_values'  => array( 'users_can_register' => 1, 'default_role' => $role_name ),
				'status'      => 'warning',
			)
		);
	}

	/** @param int $user_id User. */
	public static function granted_super_admin( $user_id ) {
		$user = get_userdata( $user_id );
		if ( $user ) {
			self::log_user( 'security.super_admin_granted', $user, __( '"%s" was granted super admin', 'manpreetdev-web-logs' ), null, null, null, 'warning' );
		}
	}

	/** @param int $user_id User. */
	public static function revoked_super_admin( $user_id ) {
		$user = get_userdata( $user_id );
		if ( $user ) {
			self::log_user( 'security.super_admin_revoked', $user, __( 'Super admin revoked from "%s"', 'manpreetdev-web-logs' ) );
		}
	}

	/* ------------------------------------------------------------ Passwords. The plain password argument is never read. */

	/**
	 * @param string $password Never used.
	 * @param int    $user_id  User.
	 */
	public static function password_set( $password, $user_id ) {
		if ( self::$inserting || isset( self::$resetting[ $user_id ] ) ) {
			return;
		}
		$user = get_userdata( $user_id );
		if ( $user ) {
			self::log_user( 'user.password_changed', $user, __( 'Password of "%s" changed', 'manpreetdev-web-logs' ) );
		}
	}

	/** @param WP_User $user User. */
	public static function before_password_reset( $user ) {
		if ( $user instanceof WP_User ) {
			self::$resetting[ $user->ID ] = true;
		}
	}

	/** @param WP_User $user User. */
	public static function password_reset( $user ) {
		if ( $user instanceof WP_User ) {
			self::log_user( 'security.password_reset', $user, __( 'Password of "%s" reset', 'manpreetdev-web-logs' ), null, null, $user->ID );
		}
	}

	/** @param string $user_login Username. */
	public static function password_reset_requested( $user_login ) {
		$user = get_user_by( 'login', $user_login );
		if ( $user ) {
			self::log_user( 'security.password_reset_requested', $user, __( 'Password reset requested for "%s"', 'manpreetdev-web-logs' ), null, null, 0 );
		}
	}

	/* ------------------------------------------------------------ Sessions. */

	/**
	 * @param string  $login Username.
	 * @param WP_User $user  User.
	 */
	public static function login( $login, $user ) {
		if ( $user instanceof WP_User ) {
			self::log_user( 'user.login', $user, __( '"%s" logged in', 'manpreetdev-web-logs' ), null, null, $user->ID );
		}
	}

	/** @param int $user_id User (the current user is already logged out when this fires). */
	public static function logout( $user_id = 0 ) {
		$user = $user_id ? get_userdata( $user_id ) : false;
		if ( $user ) {
			self::log_user( 'user.logout', $user, __( '"%s" logged out', 'manpreetdev-web-logs' ), null, null, $user->ID );
		}
	}

	/**
	 * @param string   $username Attempted username or email.
	 * @param WP_Error $error    Why it failed.
	 */
	public static function login_failed( $username, $error = null ) {
		$reason = $error instanceof WP_Error ? $error->get_error_code() : 'unknown';
		$user   = get_user_by( 'login', $username );
		$user   = $user ? $user : ( is_email( $username ) ? get_user_by( 'email', $username ) : false );

		// A non-existent "username" that WordPress could never accept as one
		// (strict sanitize_user changes it) is often a password typed into the wrong field.
		$stored = (string) $username;
		if ( ! $user && sanitize_user( $stored, true ) !== $stored ) {
			$stored = '[not a valid username]';
		} elseif ( ! $user && is_email( $stored ) ) {
			$stored = MDWL_Privacy::redact_email( $stored );
		}

		MDWL_Logger::log(
			array(
				'event_key'   => 'security.login_failed',
				'object_type' => 'user',
				'object_id'   => $user ? $user->ID : '',
				'user_id'     => 0,
				'username'    => $user ? $user->user_login : $stored,
				/* translators: %s: username */
				'description' => $user ? sprintf( __( 'Failed login for "%s"', 'manpreetdev-web-logs' ), $user->user_login ) : __( 'Failed login with an unknown username', 'manpreetdev-web-logs' ),
				'status'      => 'failure',
				'meta'        => array( 'reason' => $reason, 'known_user' => $user ? 1 : 0 ),
				'dedupe'      => false,
			)
		);
		self::count_failure( $user ? $user->user_login : $stored );
	}

	/**
	 * Count failures per client IP (or per username without an IP) and log once when the threshold is reached.
	 *
	 * @param string $username Username as stored.
	 */
	private static function count_failure( $username ) {
		$threshold = max( 2, (int) MDWL_Plugin::setting( 'failed_login_threshold' ) );
		$window    = max( 1, (int) MDWL_Plugin::setting( 'failed_login_window' ) ) * MINUTE_IN_SECONDS;
		$ip        = isset( $_SERVER['REMOTE_ADDR'] ) ? filter_var( wp_unslash( $_SERVER['REMOTE_ADDR'] ), FILTER_VALIDATE_IP ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		$key       = 'mdwl_lf_' . md5( $ip ? 'ip:' . $ip : 'user:' . $username );
		$count     = (int) get_transient( $key ) + 1;
		set_transient( $key, $count, $window ); // ponytail: the window restarts with each failure; a sliding log needs a table if exact windows matter.
		if ( $count !== $threshold ) {
			return;
		}
		MDWL_Logger::log(
			array(
				'event_key'   => 'security.repeated_login_failures',
				'user_id'     => 0,
				'username'    => $username,
				/* translators: 1: number of failures, 2: minutes */
				'description' => sprintf( __( '%1$d failed logins within %2$d minutes from the same client', 'manpreetdev-web-logs' ), $count, $window / MINUTE_IN_SECONDS ),
				'status'      => 'warning',
				'meta'        => array( 'failures' => $count, 'window_minutes' => $window / MINUTE_IN_SECONDS ),
				'dedupe'      => false,
			)
		);
	}

	/**
	 * Observe REST authentication; the result is returned unchanged.
	 *
	 * @param WP_Error|null|true $result Authentication result.
	 */
	public static function rest_auth( $result ) {
		if ( is_wp_error( $result ) && ! self::$rest_failure_logged ) {
			self::$rest_failure_logged = true;
			MDWL_Logger::log(
				array(
					'event_key'   => 'security.rest_auth_failed',
					'user_id'     => 0,
					/* translators: %s: error code */
					'description' => sprintf( __( 'REST API authentication failed (%s)', 'manpreetdev-web-logs' ), $result->get_error_code() ),
					'status'      => 'failure',
					'meta'        => array( 'reason' => $result->get_error_code() ),
					'dedupe'      => false,
				)
			);
		}
		return $result;
	}

	/* ------------------------------------------------------------ Helpers. */

	/**
	 * @param string     $key       Event key.
	 * @param WP_User    $user      Affected user.
	 * @param string     $format    Description with %s for the username.
	 * @param array|null $old       Before.
	 * @param array|null $new       After.
	 * @param int|null   $actor_id  Acting user when it is not the current user (null = current user).
	 * @param string     $status    Status.
	 */
	private static function log_user( $key, $user, $format, $old = null, $new = null, $actor_id = null, $status = 'success' ) {
		$event = array(
			'event_key'   => $key,
			'object_type' => 'user',
			'object_id'   => $user->ID,
			'description' => sprintf( $format, $user->user_login ),
			'old_values'  => $old,
			'new_values'  => $new,
			'status'      => $status,
		);
		if ( null !== $actor_id ) {
			$event['user_id'] = $actor_id;
		}
		MDWL_Logger::log( $event );
	}

	/** @param WP_User $user User. */
	private static function account_snapshot( $user ) {
		return array( 'user_login' => $user->user_login, 'user_email' => MDWL_Privacy::redact_email( $user->user_email ), 'roles' => array_values( (array) $user->roles ) );
	}

	/** @param WP_User $user User. Emails are partially redacted. */
	private static function profile_snapshot( $user ) {
		$out = array();
		foreach ( self::PROFILE_FIELDS as $field ) {
			$out[ $field ] = 'user_email' === $field ? MDWL_Privacy::redact_email( $user->$field ) : (string) $user->$field;
		}
		return $out;
	}

	/** @param string $key Meta key. */
	private static function is_caps_key( $key ) {
		global $wpdb;
		return $wpdb->get_blog_prefix() . 'capabilities' === $key;
	}

	/**
	 * @param array $caps Capabilities meta.
	 * @return array [ sorted roles, sorted direct capabilities granted ]
	 */
	private static function split_caps( $caps ) {
		$roles  = array();
		$direct = array();
		foreach ( (array) $caps as $cap => $granted ) {
			if ( ! $granted ) {
				continue;
			}
			if ( wp_roles()->is_role( $cap ) ) {
				$roles[] = $cap;
			} else {
				$direct[] = $cap;
			}
		}
		sort( $roles );
		sort( $direct );
		return array( $roles, $direct );
	}

	/**
	 * Whether a capabilities meta array (roles + direct caps) grants a privileged capability.
	 *
	 * @param array $caps Capabilities meta.
	 */
	public static function is_privileged( $caps ) {
		$all = array();
		foreach ( (array) $caps as $cap => $granted ) {
			if ( ! $granted ) {
				continue;
			}
			$role = wp_roles()->get_role( $cap );
			$all  = $role ? array_merge( $all, array_keys( array_filter( $role->capabilities ) ) ) : array_merge( $all, array( $cap ) );
		}
		return (bool) array_intersect( self::PRIVILEGED_CAPS, $all );
	}
}
