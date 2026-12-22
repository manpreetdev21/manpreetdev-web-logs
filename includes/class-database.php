<?php
/**
 * Database schema, versioning and teardown.
 *
 * Table names are always derived from $wpdb->prefix at call time, so each
 * multisite site gets its own isolated set of tables.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Database {

	/** Bump when the schema changes; dbDelta() applies additive changes on upgrade. */
	const SCHEMA_VERSION = '1.5.0';

	const VERSION_OPTION  = 'mdwl_db_version';
	const SETTINGS_OPTION = 'mdwl_settings';

	/** Set after a failed install so a broken database is not retried on every request. */
	const FAILED_TRANSIENT = 'mdwl_db_install_failed';

	/** Short table names, without any prefix. */
	const TABLES = array(
		'logs',
		'log_meta',
		'alert_queue',
		'event_registry',
		'plugins',
		'plugin_capabilities',
		'email_logs',
		// Malware scanner (Section 23). ponytail: created on every site like the rest; only the main site uses them.
		'scan_jobs',
		'scan_results',
		'file_integrity',
		'trusted_files',
		'scan_exclusions',
		'malware_signatures',
		'scan_actions',
	);

	/**
	 * Full table name for the current site, e.g. wp_mdwl_logs or wp_2_mdwl_logs.
	 *
	 * @param string $name Short name from self::TABLES.
	 */
	/**
	 * Whether the current site has its tables. On a network, code can switch to a
	 * site where Web Logs is not activated; nothing is written there.
	 */
	public static function ready() {
		return ! is_multisite() || (bool) get_option( self::VERSION_OPTION );
	}

	public static function table( $name ) {
		global $wpdb;
		return $wpdb->prefix . 'mdwl_' . $name;
	}

	/**
	 * Create or update all tables for the current site.
	 *
	 * @return bool True when every table exists afterwards.
	 */
	public static function install() {
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		global $wpdb;
		$suppress = $wpdb->suppress_errors( true );
		dbDelta( self::schema() );
		$wpdb->suppress_errors( $suppress );

		return self::tables_exist();
	}

	/**
	 * Run install when the stored schema version is behind. Cheap on the normal
	 * path (one autoloaded option compare). Never throws: a database failure
	 * must not break the WordPress request that triggered it.
	 *
	 * @return bool True when the schema is current.
	 */
	public static function maybe_upgrade() {
		if ( get_option( self::VERSION_OPTION ) === self::SCHEMA_VERSION ) {
			return true;
		}
		if ( get_transient( self::FAILED_TRANSIENT ) ) {
			return false;
		}

		if ( ! self::install() ) {
			set_transient( self::FAILED_TRANSIENT, 1, HOUR_IN_SECONDS );
			return false;
		}

		// Versioned data migrations go here, keyed on the previous version.
		// 1.1.0: capabilities were introduced; add_caps() is idempotent, so it runs on every upgrade.
		MDWL_Permissions::add_caps();
		update_option( self::VERSION_OPTION, self::SCHEMA_VERSION, true );
		delete_transient( self::FAILED_TRANSIENT );
		return true;
	}

	/** Whether every plugin table exists for the current site. */
	public static function tables_exist() {
		global $wpdb;
		foreach ( self::TABLES as $name ) {
			$table = self::table( $name );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) ) !== $table ) {
				return false;
			}
		}
		return true;
	}

	/** Drop every plugin table for the current site. Only called on opted-in uninstall. */
	public static function drop_tables() {
		global $wpdb;
		foreach ( self::TABLES as $name ) {
			// Table name is built from $wpdb->prefix and a constant, never from input.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$wpdb->query( 'DROP TABLE IF EXISTS `' . esc_sql( self::table( $name ) ) . '`' );
		}
	}

	/**
	 * Uninstall cleanup for the current site. Logs are preserved unless an
	 * administrator enabled full data deletion for this site.
	 *
	 * @return bool True when data was deleted.
	 */
	public static function uninstall_site() {
		$settings = get_option( self::SETTINGS_OPTION, array() );
		if ( empty( $settings['delete_data_on_uninstall'] ) ) {
			return false;
		}

		global $wpdb;
		if ( class_exists( 'MDWL_Threats' ) ) {
			MDWL_Threats::destroy_vault(); // Before the options go: the folder name comes from one.
		}
		self::drop_tables();
		MDWL_Deactivator::clear_scheduled_events();
		MDWL_Permissions::remove_caps();

		// Every option and transient this plugin owns starts with mdwl_.
		foreach ( array( 'mdwl_', '_transient_mdwl_', '_transient_timeout_mdwl_' ) as $prefix ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( $prefix ) . '%' ) );
		}
		wp_cache_delete( 'alloptions', 'options' );
		return true;
	}

	/**
	 * dbDelta-formatted schema. dbDelta rules: one column per line, two spaces
	 * after PRIMARY KEY, KEY not INDEX, no backticks. All datetimes are UTC.
	 */
	public static function schema() {
		global $wpdb;
		$c = $wpdb->get_charset_collate();

		$logs        = self::table( 'logs' );
		$log_meta    = self::table( 'log_meta' );
		$alert_queue = self::table( 'alert_queue' );
		$registry    = self::table( 'event_registry' );
		$plugins     = self::table( 'plugins' );
		$plugin_caps = self::table( 'plugin_capabilities' );
		$email_logs  = self::table( 'email_logs' );
		$scan_jobs   = self::table( 'scan_jobs' );
		$results     = self::table( 'scan_results' );
		$integrity   = self::table( 'file_integrity' );
		$trusted     = self::table( 'trusted_files' );
		$exclusions  = self::table( 'scan_exclusions' );
		$signatures  = self::table( 'malware_signatures' );
		$actions     = self::table( 'scan_actions' );

		return array(
			"CREATE TABLE $logs (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  event_key varchar(100) NOT NULL,
  event_category varchar(50) NOT NULL,
  event_action varchar(50) NOT NULL,
  object_type varchar(50) NOT NULL DEFAULT '',
  object_id varchar(191) NOT NULL DEFAULT '',
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  username varchar(60) NOT NULL DEFAULT '',
  description text NOT NULL,
  old_values longtext NULL,
  new_values longtext NULL,
  source varchar(191) NOT NULL DEFAULT 'unknown',
  source_method varchar(20) NOT NULL DEFAULT '',
  status varchar(20) NOT NULL DEFAULT 'success',
  ip_address varchar(45) NOT NULL DEFAULT '',
  user_agent varchar(255) NOT NULL DEFAULT '',
  request_id varchar(36) NOT NULL DEFAULT '',
  blog_id bigint(20) unsigned NOT NULL DEFAULT 1,
  created_at datetime NOT NULL,
  PRIMARY KEY  (id),
  KEY created_at (created_at),
  KEY event_key_created (event_key,created_at),
  KEY category_created (event_category,created_at),
  KEY user_created (user_id,created_at),
  KEY source_created (source,created_at),
  KEY object (object_type,object_id),
  KEY request_id (request_id)
) $c;",
			"CREATE TABLE $log_meta (
  meta_id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  log_id bigint(20) unsigned NOT NULL,
  meta_key varchar(191) NOT NULL,
  meta_value longtext NULL,
  PRIMARY KEY  (meta_id),
  KEY log_id (log_id),
  KEY meta_key (meta_key)
) $c;",
			"CREATE TABLE $alert_queue (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  rule_key varchar(100) NOT NULL,
  log_id bigint(20) unsigned NOT NULL DEFAULT 0,
  dedupe_key varchar(191) NOT NULL DEFAULT '',
  recipients text NOT NULL,
  subject text NOT NULL,
  payload longtext NULL,
  status varchar(20) NOT NULL DEFAULT 'pending',
  attempts smallint(5) unsigned NOT NULL DEFAULT 0,
  last_error text NULL,
  scheduled_at datetime NOT NULL,
  sent_at datetime NULL DEFAULT NULL,
  created_at datetime NOT NULL,
  updated_at datetime NOT NULL,
  PRIMARY KEY  (id),
  KEY status_scheduled (status,scheduled_at),
  KEY dedupe_key (dedupe_key),
  KEY log_id (log_id)
) $c;",
			"CREATE TABLE $registry (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  event_key varchar(100) NOT NULL,
  event_category varchar(50) NOT NULL,
  event_action varchar(50) NOT NULL,
  label varchar(255) NOT NULL DEFAULT '',
  source varchar(191) NOT NULL DEFAULT 'core',
  support_level varchar(20) NOT NULL DEFAULT 'supported',
  is_enabled tinyint(1) NOT NULL DEFAULT 1,
  created_at datetime NOT NULL,
  updated_at datetime NOT NULL,
  PRIMARY KEY  (id),
  UNIQUE KEY event_key (event_key),
  KEY category (event_category),
  KEY source (source)
) $c;",
			"CREATE TABLE $plugins (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  plugin_file varchar(191) NOT NULL,
  plugin_slug varchar(191) NOT NULL,
  plugin_name varchar(255) NOT NULL DEFAULT '',
  plugin_version varchar(50) NOT NULL DEFAULT '',
  plugin_author varchar(255) NOT NULL DEFAULT '',
  is_active tinyint(1) NOT NULL DEFAULT 0,
  is_network_active tinyint(1) NOT NULL DEFAULT 0,
  monitoring_enabled tinyint(1) NOT NULL DEFAULT 1,
  monitoring_mode varchar(20) NOT NULL DEFAULT 'discovered',
  integration_key varchar(50) NOT NULL DEFAULT '',
  discovery_status varchar(20) NOT NULL DEFAULT 'present',
  last_scanned_at datetime NULL DEFAULT NULL,
  last_activity_at datetime NULL DEFAULT NULL,
  created_at datetime NOT NULL,
  updated_at datetime NOT NULL,
  PRIMARY KEY  (id),
  UNIQUE KEY plugin_file (plugin_file),
  KEY plugin_slug (plugin_slug),
  KEY monitoring_mode (monitoring_mode)
) $c;",
			"CREATE TABLE $plugin_caps (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  plugin_id bigint(20) unsigned NOT NULL,
  capability_type varchar(50) NOT NULL,
  capability_key varchar(191) NOT NULL,
  capability_label varchar(255) NOT NULL DEFAULT '',
  detection_method varchar(50) NOT NULL DEFAULT '',
  monitoring_status varchar(20) NOT NULL DEFAULT 'unsupported',
  integration_version varchar(20) NOT NULL DEFAULT '',
  last_verified_at datetime NULL DEFAULT NULL,
  created_at datetime NOT NULL,
  PRIMARY KEY  (id),
  UNIQUE KEY plugin_capability (plugin_id,capability_type,capability_key),
  KEY capability_type (capability_type)
) $c;",
			"CREATE TABLE $email_logs (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  source varchar(191) NOT NULL DEFAULT 'unknown',
  recipients text NOT NULL,
  sender varchar(255) NOT NULL DEFAULT '',
  subject text NOT NULL,
  headers longtext NULL,
  attachments text NULL,
  attachment_count smallint(5) unsigned NOT NULL DEFAULT 0,
  status varchar(20) NOT NULL DEFAULT 'attempted',
  error_message text NULL,
  body_preview text NULL,
  related_object_type varchar(50) NOT NULL DEFAULT '',
  related_object_id varchar(191) NOT NULL DEFAULT '',
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  request_id varchar(36) NOT NULL DEFAULT '',
  blog_id bigint(20) unsigned NOT NULL DEFAULT 1,
  details longtext NULL,
  created_at datetime NOT NULL,
  updated_at datetime NOT NULL,
  PRIMARY KEY  (id),
  KEY created_at (created_at),
  KEY status_created (status,created_at),
  KEY source_created (source,created_at),
  KEY related_object (related_object_type,related_object_id),
  KEY request_id (request_id)
) $c;",
			"CREATE TABLE $scan_jobs (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  scan_type varchar(20) NOT NULL,
  status varchar(20) NOT NULL DEFAULT 'queued',
  trigger_type varchar(20) NOT NULL DEFAULT 'manual',
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  roots longtext NULL,
  options longtext NULL,
  state longtext NULL,
  claimed_by varchar(32) NOT NULL DEFAULT '',
  files_scanned int(10) unsigned NOT NULL DEFAULT 0,
  files_analyzed int(10) unsigned NOT NULL DEFAULT 0,
  files_skipped int(10) unsigned NOT NULL DEFAULT 0,
  files_new int(10) unsigned NOT NULL DEFAULT 0,
  files_modified int(10) unsigned NOT NULL DEFAULT 0,
  files_deleted int(10) unsigned NOT NULL DEFAULT 0,
  detections int(10) unsigned NOT NULL DEFAULT 0,
  errors int(10) unsigned NOT NULL DEFAULT 0,
  bytes_scanned bigint(20) unsigned NOT NULL DEFAULT 0,
  batches int(10) unsigned NOT NULL DEFAULT 0,
  scanner_version varchar(20) NOT NULL DEFAULT '',
  last_error text NULL,
  started_at datetime NULL DEFAULT NULL,
  heartbeat_at datetime NULL DEFAULT NULL,
  finished_at datetime NULL DEFAULT NULL,
  created_at datetime NOT NULL,
  PRIMARY KEY  (id),
  KEY status (status),
  KEY created_at (created_at)
) $c;",
			"CREATE TABLE $results (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  job_id bigint(20) unsigned NOT NULL,
  path_hash char(40) NOT NULL,
  file_path text NOT NULL,
  file_type varchar(20) NOT NULL DEFAULT '',
  area varchar(20) NOT NULL DEFAULT '',
  category varchar(50) NOT NULL,
  signature_id varchar(100) NOT NULL DEFAULT '',
  threat_name varchar(255) NOT NULL DEFAULT '',
  severity varchar(20) NOT NULL DEFAULT 'info',
  match_type varchar(20) NOT NULL DEFAULT 'heuristic',
  reason text NOT NULL,
  line_number int(10) unsigned NOT NULL DEFAULT 0,
  snippet text NULL,
  file_size bigint(20) unsigned NOT NULL DEFAULT 0,
  file_mtime int(10) unsigned NOT NULL DEFAULT 0,
  file_hash char(64) NOT NULL DEFAULT '',
  fingerprint char(40) NOT NULL DEFAULT '',
  status varchar(20) NOT NULL DEFAULT 'open',
  scanner_version varchar(20) NOT NULL DEFAULT '',
  created_at datetime NOT NULL,
  updated_at datetime NOT NULL,
  PRIMARY KEY  (id),
  KEY job_id (job_id),
  KEY status_severity (status,severity),
  KEY path_hash (path_hash),
  KEY fingerprint (fingerprint)
) $c;",
			"CREATE TABLE $integrity (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  path_hash char(40) NOT NULL,
  file_path text NOT NULL,
  area varchar(20) NOT NULL DEFAULT '',
  component varchar(191) NOT NULL DEFAULT '',
  file_size bigint(20) unsigned NOT NULL DEFAULT 0,
  file_mtime int(10) unsigned NOT NULL DEFAULT 0,
  file_perms varchar(4) NOT NULL DEFAULT '',
  md5 char(32) NOT NULL DEFAULT '',
  sha256 char(64) NOT NULL DEFAULT '',
  status varchar(20) NOT NULL DEFAULT 'baseline',
  analyzed_with varchar(40) NOT NULL DEFAULT '',
  last_job_id bigint(20) unsigned NOT NULL DEFAULT 0,
  first_seen_at datetime NOT NULL,
  last_seen_at datetime NOT NULL,
  changed_at datetime NULL DEFAULT NULL,
  PRIMARY KEY  (id),
  UNIQUE KEY path_hash (path_hash),
  KEY area_component (area,component),
  KEY status (status),
  KEY last_job_id (last_job_id)
) $c;",
			"CREATE TABLE $trusted (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  path_hash char(40) NOT NULL,
  file_path text NOT NULL,
  sha256 char(64) NOT NULL DEFAULT '',
  reason text NULL,
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at datetime NOT NULL,
  PRIMARY KEY  (id),
  KEY path_hash (path_hash)
) $c;",
			"CREATE TABLE $exclusions (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  pattern varchar(255) NOT NULL,
  pattern_type varchar(20) NOT NULL DEFAULT 'path',
  reason text NULL,
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at datetime NOT NULL,
  PRIMARY KEY  (id),
  KEY pattern_type (pattern_type)
) $c;",
			"CREATE TABLE $signatures (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  signature_id varchar(100) NOT NULL,
  name varchar(255) NOT NULL,
  signature_type varchar(20) NOT NULL DEFAULT 'regex',
  pattern longtext NOT NULL,
  file_types varchar(255) NOT NULL DEFAULT '',
  category varchar(50) NOT NULL DEFAULT '',
  severity varchar(20) NOT NULL DEFAULT 'high',
  description text NULL,
  source varchar(50) NOT NULL DEFAULT 'bundled',
  version varchar(20) NOT NULL DEFAULT '',
  is_enabled tinyint(1) NOT NULL DEFAULT 1,
  updated_at datetime NOT NULL,
  PRIMARY KEY  (id),
  UNIQUE KEY signature_id (signature_id)
) $c;",
			"CREATE TABLE $actions (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  result_id bigint(20) unsigned NOT NULL DEFAULT 0,
  job_id bigint(20) unsigned NOT NULL DEFAULT 0,
  action varchar(30) NOT NULL,
  file_path text NULL,
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  details longtext NULL,
  created_at datetime NOT NULL,
  PRIMARY KEY  (id),
  KEY result_id (result_id),
  KEY created_at (created_at)
) $c;",
		);
	}
}
