<?php
/**
 * Plugins and themes: install, activate, deactivate, update (with old and new
 * version), delete, install/update failures, theme switch.
 * Theme modifications (theme_mods) are logged by the settings code in
 * MDWL_Generic_Monitor; block theme templates and global styles as posts.
 *
 * Failures are reported when WordPress reports them for a package
 * (upgrader_install_package_result). A failure before that point, such as a
 * download error, fires no hook and cannot be observed.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_System_Monitor {

	/** @var array plugin file => header data, captured before deletion. */
	private static $deleting_plugins = array();
	/** @var array theme stylesheet => name, captured before deletion. */
	private static $deleting_themes = array();
	/** @var array "plugin:file" / "theme:slug" => version before an update. */
	private static $versions_before = array();

	public static function init() {
		MDWL_Logger::register_events( array( __CLASS__, 'register_events' ) );

		add_action( 'activated_plugin', array( __CLASS__, 'activated' ), 10, 2 );
		add_action( 'deactivated_plugin', array( __CLASS__, 'deactivated' ), 10, 2 );
		add_action( 'delete_plugin', array( __CLASS__, 'before_delete_plugin' ) );
		add_action( 'deleted_plugin', array( __CLASS__, 'deleted_plugin' ), 10, 2 );
		add_filter( 'upgrader_pre_install', array( __CLASS__, 'before_install' ), 10, 2 );
		add_filter( 'upgrader_install_package_result', array( __CLASS__, 'install_result' ), 10, 2 );

		add_action( 'switch_theme', array( __CLASS__, 'switched' ), 10, 3 );
		if ( is_multisite() ) {
			add_action( 'wp_initialize_site', array( __CLASS__, 'site_created' ), 200 );
			add_action( 'wp_delete_site', array( __CLASS__, 'site_deleted' ) );
		}
		add_action( 'delete_theme', array( __CLASS__, 'before_delete_theme' ) );
		add_action( 'deleted_theme', array( __CLASS__, 'deleted_theme' ), 10, 2 );
		add_action( '_core_updated_successfully', array( __CLASS__, 'core_updated' ) );
	}

	/** Event types and their translated labels (run once translations may load). */
	public static function register_events() {
		$events = array(
			'plugin.installed'           => array( 'plugins', __( 'Plugin installed', 'manpreetdev-web-logs' ) ),
			'plugin.install_failed'      => array( 'plugins', __( 'Plugin installation failed', 'manpreetdev-web-logs' ) ),
			'plugin.activated'           => array( 'plugins', __( 'Plugin activated', 'manpreetdev-web-logs' ) ),
			'plugin.deactivated'         => array( 'plugins', __( 'Plugin deactivated', 'manpreetdev-web-logs' ) ),
			'plugin.network_activated'   => array( 'plugins', __( 'Plugin network activated', 'manpreetdev-web-logs' ) ),
			'network.site_created'       => array( 'network', __( 'Site created', 'manpreetdev-web-logs' ) ),
			'network.site_deleted'       => array( 'network', __( 'Site deleted', 'manpreetdev-web-logs' ) ),
			'plugin.network_deactivated' => array( 'plugins', __( 'Plugin network deactivated', 'manpreetdev-web-logs' ) ),
			'plugin.updated'             => array( 'plugins', __( 'Plugin updated', 'manpreetdev-web-logs' ) ),
			'plugin.update_failed'       => array( 'plugins', __( 'Plugin update failed', 'manpreetdev-web-logs' ) ),
			'plugin.deleted'             => array( 'plugins', __( 'Plugin deleted', 'manpreetdev-web-logs' ) ),
			'theme.installed'            => array( 'themes', __( 'Theme installed', 'manpreetdev-web-logs' ) ),
			'theme.install_failed'       => array( 'themes', __( 'Theme installation failed', 'manpreetdev-web-logs' ) ),
			'theme.switched'             => array( 'themes', __( 'Theme switched', 'manpreetdev-web-logs' ) ),
			'theme.updated'              => array( 'themes', __( 'Theme updated', 'manpreetdev-web-logs' ) ),
			'theme.update_failed'        => array( 'themes', __( 'Theme update failed', 'manpreetdev-web-logs' ) ),
			'theme.deleted'              => array( 'themes', __( 'Theme deleted', 'manpreetdev-web-logs' ) ),
			'theme.mods_updated'         => array( 'themes', __( 'Theme customization changed', 'manpreetdev-web-logs' ) ),
			'core.updated'               => array( 'system', __( 'WordPress updated', 'manpreetdev-web-logs' ) ),
		);
		foreach ( $events as $key => $e ) {
			MDWL_Logger::register_event( $key, array( 'event_category' => $e[0], 'label' => $e[1] ) );
		}
	}

	/* ------------------------------------------------------------ Plugins. */

	/** activated_plugin */
	public static function activated( $plugin, $network_wide = false ) {
		self::log_plugin( $network_wide ? 'plugin.network_activated' : 'plugin.activated', $plugin, self::plugin_data( $plugin ), null, array( 'active' => true ) );
	}

	/** deactivated_plugin */
	public static function deactivated( $plugin, $network_wide = false ) {
		self::log_plugin( $network_wide ? 'plugin.network_deactivated' : 'plugin.deactivated', $plugin, self::plugin_data( $plugin ), array( 'active' => true ), array( 'active' => false ) );
	}

	/** delete_plugin (before): header data is gone after deletion. */
	public static function before_delete_plugin( $plugin ) {
		self::$deleting_plugins[ $plugin ] = self::plugin_data( $plugin );
	}

	/** deleted_plugin */
	public static function deleted_plugin( $plugin, $deleted ) {
		$data = isset( self::$deleting_plugins[ $plugin ] ) ? self::$deleting_plugins[ $plugin ] : array( 'Name' => $plugin, 'Version' => '' );
		unset( self::$deleting_plugins[ $plugin ] );
		self::log_plugin( 'plugin.deleted', $plugin, $data, array( 'version' => $data['Version'] ), null, $deleted ? 'success' : 'failure' );
	}

	/**
	 * upgrader_pre_install: remember the version being replaced.
	 *
	 * @param mixed $response   Returned unchanged.
	 * @param array $hook_extra Package context.
	 */
	public static function before_install( $response, $hook_extra ) {
		if ( ! empty( $hook_extra['plugin'] ) ) {
			self::$versions_before[ 'plugin:' . $hook_extra['plugin'] ] = self::plugin_data( $hook_extra['plugin'] )['Version'];
		} elseif ( ! empty( $hook_extra['theme'] ) ) {
			self::$versions_before[ 'theme:' . $hook_extra['theme'] ] = wp_get_theme( $hook_extra['theme'] )->get( 'Version' );
		}
		return $response;
	}

	/**
	 * upgrader_install_package_result: one call per package, success or failure,
	 * for single and bulk installs and updates (including automatic updates).
	 *
	 * @param array|WP_Error $result     Result, returned unchanged.
	 * @param array          $hook_extra Package context.
	 */
	public static function install_result( $result, $hook_extra ) {
		$hook_extra = (array) $hook_extra;
		$failed     = is_wp_error( $result );
		$error      = $failed ? array( 'error' => $result->get_error_message() ) : null;

		if ( ! empty( $hook_extra['plugin'] ) ) {
			$file   = $hook_extra['plugin'];
			$before = isset( self::$versions_before[ 'plugin:' . $file ] ) ? self::$versions_before[ 'plugin:' . $file ] : '';
			$data   = self::plugin_data( $file );
			self::log_plugin( $failed ? 'plugin.update_failed' : 'plugin.updated', $file, $data, array( 'version' => $before ), $failed ? $error : array( 'version' => $data['Version'] ), $failed ? 'failure' : 'success' );
		} elseif ( ! empty( $hook_extra['theme'] ) ) {
			$slug   = $hook_extra['theme'];
			$before = isset( self::$versions_before[ 'theme:' . $slug ] ) ? self::$versions_before[ 'theme:' . $slug ] : '';
			$theme  = wp_get_theme( $slug );
			self::log_theme( $failed ? 'theme.update_failed' : 'theme.updated', $slug, $theme->get( 'Name' ) ? $theme->get( 'Name' ) : $slug, array( 'version' => $before ), $failed ? $error : array( 'version' => $theme->get( 'Version' ) ), $failed ? 'failure' : 'success' );
		} elseif ( isset( $hook_extra['type'], $hook_extra['action'] ) && 'install' === $hook_extra['action'] ) {
			$dest = ! $failed && ! empty( $result['destination_name'] ) ? $result['destination_name'] : '';
			if ( 'plugin' === $hook_extra['type'] ) {
				$file = $dest ? self::plugin_file_in( $dest ) : '';
				$data = $file ? self::plugin_data( $file ) : array( 'Name' => $dest, 'Version' => '' );
				self::log_plugin( $failed ? 'plugin.install_failed' : 'plugin.installed', $file ? $file : $dest, $data, null, $failed ? $error : array( 'version' => $data['Version'] ), $failed ? 'failure' : 'success' );
			} elseif ( 'theme' === $hook_extra['type'] ) {
				$theme = $dest ? wp_get_theme( $dest ) : null;
				self::log_theme( $failed ? 'theme.install_failed' : 'theme.installed', $dest, $theme && $theme->exists() ? $theme->get( 'Name' ) : $dest, null, $failed ? $error : array( 'version' => $theme ? $theme->get( 'Version' ) : '' ), $failed ? 'failure' : 'success' );
			}
		}
		return $result;
	}

	/* ------------------------------------------------------------ Themes. */

	/**
	 * @param string   $new_name  New theme name.
	 * @param WP_Theme $new_theme New theme.
	 * @param WP_Theme $old_theme Previous theme.
	 */
	public static function switched( $new_name, $new_theme, $old_theme ) {
		$old = $old_theme instanceof WP_Theme ? array( 'theme' => $old_theme->get( 'Name' ), 'stylesheet' => $old_theme->get_stylesheet() ) : null;
		$new = $new_theme instanceof WP_Theme ? array( 'theme' => $new_theme->get( 'Name' ), 'stylesheet' => $new_theme->get_stylesheet() ) : array( 'theme' => $new_name );
		self::log_theme( 'theme.switched', $new['stylesheet'] ?? $new_name, $new_name, $old, $new );
	}

	/** delete_theme (before) */
	public static function before_delete_theme( $stylesheet ) {
		$theme = wp_get_theme( $stylesheet );
		self::$deleting_themes[ $stylesheet ] = array( $theme->exists() ? $theme->get( 'Name' ) : $stylesheet, $theme->get( 'Version' ) );
	}

	/** deleted_theme */
	public static function deleted_theme( $stylesheet, $deleted ) {
		$info = isset( self::$deleting_themes[ $stylesheet ] ) ? self::$deleting_themes[ $stylesheet ] : array( $stylesheet, '' );
		unset( self::$deleting_themes[ $stylesheet ] );
		self::log_theme( 'theme.deleted', $stylesheet, $info[0], array( 'version' => $info[1] ), null, $deleted ? 'success' : 'failure' );
	}

	/**
	 * _core_updated_successfully. Only the new version is passed; the old one is
	 * not reliably available at this point.
	 *
	 * @param string $version New WordPress version.
	 */
	public static function core_updated( $version ) {
		MDWL_Logger::log(
			array(
				'event_key'   => 'core.updated',
				'object_type' => 'core',
				'object_id'   => 'wordpress',
				/* translators: %s: version */
				'description' => sprintf( __( 'WordPress updated to %s', 'manpreetdev-web-logs' ), $version ),
				'new_values'  => array( 'version' => (string) $version ),
			)
		);
	}

	/* ------------------------------------------------------------ Helpers. */

	/**
	 * @param string $file Plugin file relative to the plugins directory.
	 * @return array Name and Version (Name falls back to the file).
	 */
	private static function plugin_data( $file ) {
		if ( ! function_exists( 'get_plugin_data' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$path = WP_PLUGIN_DIR . '/' . $file;
		$data = is_file( $path ) && 0 === validate_file( $file ) ? get_plugin_data( $path, false, false ) : array();
		return array(
			'Name'    => ! empty( $data['Name'] ) ? $data['Name'] : $file,
			'Version' => isset( $data['Version'] ) ? $data['Version'] : '',
		);
	}

	/**
	 * Main plugin file inside a freshly installed plugin directory.
	 *
	 * @param string $dir Directory name.
	 */
	private static function plugin_file_in( $dir ) {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$plugins = get_plugins( '/' . $dir );
		return $plugins ? $dir . '/' . key( $plugins ) : '';
	}

	/**
	 * @param string     $key    Event key.
	 * @param string     $file   Plugin file.
	 * @param array      $data   Name and Version.
	 * @param array|null $old    Before.
	 * @param array|null $new    After.
	 * @param string     $status Status.
	 */
	private static function log_plugin( $key, $file, $data, $old, $new, $status = 'success' ) {
		$labels = array(
			'plugin.installed'           => __( 'Plugin "%s" installed', 'manpreetdev-web-logs' ),
			'plugin.install_failed'      => __( 'Plugin "%s" could not be installed', 'manpreetdev-web-logs' ),
			'plugin.activated'           => __( 'Plugin "%s" activated', 'manpreetdev-web-logs' ),
			'plugin.deactivated'         => __( 'Plugin "%s" deactivated', 'manpreetdev-web-logs' ),
			'plugin.network_activated'   => __( 'Plugin "%s" network activated', 'manpreetdev-web-logs' ),
			'plugin.network_deactivated' => __( 'Plugin "%s" network deactivated', 'manpreetdev-web-logs' ),
			'plugin.updated'             => __( 'Plugin "%s" updated', 'manpreetdev-web-logs' ),
			'plugin.update_failed'       => __( 'Plugin "%s" could not be updated', 'manpreetdev-web-logs' ),
			'plugin.deleted'             => __( 'Plugin "%s" deleted', 'manpreetdev-web-logs' ),
		);
		MDWL_Logger::log(
			array(
				'event_key'   => $key,
				'object_type' => 'plugin',
				'object_id'   => $file,
				'description' => sprintf( $labels[ $key ], wp_strip_all_tags( $data['Name'] ) ),
				'old_values'  => $old,
				'new_values'  => $new,
				'status'      => $status,
				'dedupe'      => false,
			)
		);
	}

	/**
	 * @param string     $key        Event key.
	 * @param string     $stylesheet Theme directory.
	 * @param string     $name       Theme name.
	 * @param array|null $old        Before.
	 * @param array|null $new        After.
	 * @param string     $status     Status.
	 */
	private static function log_theme( $key, $stylesheet, $name, $old, $new, $status = 'success' ) {
		$labels = array(
			'theme.installed'      => __( 'Theme "%s" installed', 'manpreetdev-web-logs' ),
			'theme.install_failed' => __( 'Theme "%s" could not be installed', 'manpreetdev-web-logs' ),
			'theme.switched'       => __( 'Theme switched to "%s"', 'manpreetdev-web-logs' ),
			'theme.updated'        => __( 'Theme "%s" updated', 'manpreetdev-web-logs' ),
			'theme.update_failed'  => __( 'Theme "%s" could not be updated', 'manpreetdev-web-logs' ),
			'theme.deleted'        => __( 'Theme "%s" deleted', 'manpreetdev-web-logs' ),
		);
		MDWL_Logger::log(
			array(
				'event_key'   => $key,
				'object_type' => 'theme',
				'object_id'   => (string) $stylesheet,
				'description' => sprintf( $labels[ $key ], wp_strip_all_tags( (string) $name ) ),
				'old_values'  => $old,
				'new_values'  => $new,
				'status'      => $status,
				'dedupe'      => false,
			)
		);
	}

	/** @param WP_Site $site New site. */
	public static function site_created( $site ) {
		self::log_site( 'network.site_created', $site, __( 'Site "%s" created', 'manpreetdev-web-logs' ) );
	}

	/** @param WP_Site $site Deleted site. */
	public static function site_deleted( $site ) {
		self::log_site( 'network.site_deleted', $site, __( 'Site "%s" deleted', 'manpreetdev-web-logs' ) );
	}

	/** Network events go to the main site's log, wherever they happen. */
	private static function log_site( $key, $site, $format ) {
		if ( ! $site instanceof WP_Site ) {
			return;
		}
		$url = $site->domain . $site->path;
		switch_to_blog( get_main_site_id() );
		try {
			MDWL_Logger::log(
				array(
					'event_key'   => $key,
					'object_type' => 'site',
					'object_id'   => (string) $site->blog_id,
					'description' => sprintf( $format, $url ),
					'status'      => 'network.site_deleted' === $key ? 'warning' : 'success',
					'new_values'  => array( 'url' => $url ),
				)
			);
		} finally {
			restore_current_blog();
		}
	}
}
