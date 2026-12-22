<?php
/**
 * Adapter architecture: one standard shape for every plugin integration.
 *
 * An adapter identifies the plugins it supports, registers live hooks, can import
 * a plugin's existing logs through a documented interface, and reports what it
 * really covers. Everything it records goes through MDWL_Logger, so the central
 * privacy masking, exclusions, per-plugin disable switch and attribution always
 * apply. Its hook callbacks are guarded: an error is stored per adapter (not in
 * the activity log) and never reaches the plugin being monitored.
 *
 * Third-party adapters, without changing this plugin:
 *
 *   add_action( 'mdwl_register_adapters', function () {
 *       MDWL_Adapters::add( new My_Plugin_Web_Logs_Adapter() );
 *   } );
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

abstract class MDWL_Adapter {

	/** @return string Unique key, e.g. action-scheduler. */
	abstract public function key();

	/** @return string Readable name. */
	abstract public function label();

	/** @return string[] Slugs of the plugins it supports. */
	abstract public function plugins();

	/** Whether the plugin's documented interface is loaded in this request. */
	public function available() {
		return true;
	}

	/** Whether every declared event has been tested against the real plugin. */
	public function tested() {
		return false;
	}

	/** Add live hooks. Wrap callbacks with $this->guarded(). Called once, when available. */
	public function register() {}

	/**
	 * What the adapter covers.
	 *
	 * @return array supported / partial / unsupported: event key or description => note.
	 */
	public function coverage() {
		return array( 'supported' => array(), 'partial' => array(), 'unsupported' => array() );
	}

	/** @return array[] Documented log interfaces it uses: [ key, label ]. */
	public function log_interfaces() {
		return array();
	}

	/** Whether existing logs can be imported. */
	public function can_import() {
		return false;
	}

	/**
	 * One batch of historical records, oldest first.
	 *
	 * Each record is an event for MDWL_Logger plus created_at (UTC Y-m-d H:i:s, the
	 * original time), import_id (unique and stable, so re-runs never duplicate) and
	 * source (the responsible plugin, as plugin:slug).
	 *
	 * @param mixed $cursor Where the previous batch stopped (null at the start).
	 * @param int   $limit  Records wanted.
	 * @return array [ records, next cursor, done ].
	 */
	public function import_batch( $cursor, $limit ) {
		return array( array(), $cursor, true );
	}

	/** Default source of its events: the first plugin it supports. */
	public function source() {
		$plugins = $this->plugins();
		return $plugins ? 'plugin:' . $plugins[0] : '';
	}

	/**
	 * A hook callback that can never break the host plugin: errors are recorded
	 * for this adapter and the first argument (a filter's value) is returned.
	 *
	 * @param string $method Method of this adapter.
	 */
	public function guarded( $method ) {
		$adapter = $this;
		return function () use ( $adapter, $method ) {
			$args = func_get_args();
			return MDWL_Adapters::guard( $adapter->key(), array( $adapter, $method ), $args, isset( $args[0] ) ? $args[0] : null );
		};
	}
}

/**
 * The integrations built before the adapter interface, described as adapters so
 * their coverage is reported the same way. Their hooks are still registered by
 * their own classes in MDWL_Plugin::init().
 */
class MDWL_Builtin_Adapter extends MDWL_Adapter {

	/** @var array */
	private $d;

	/**
	 * @param array $d key, label, plugins, events (keys or prefix.*), unsupported (description => reason).
	 */
	public function __construct( $d ) {
		$this->d = $d;
	}

	public function key() {
		return $this->d['key'];
	}

	public function label() {
		return $this->d['label'];
	}

	public function plugins() {
		return $this->d['plugins'];
	}

	public function available() {
		return in_array( $this->d['key'], (array) apply_filters( 'mdwl_implemented_integrations', array() ), true );
	}

	public function tested() {
		return ! in_array( $this->d['key'], MDWL_Adapters::UNTESTED, true );
	}

	public function coverage() {
		$out = array( 'supported' => array(), 'partial' => array(), 'unsupported' => $this->d['unsupported'] );
		foreach ( MDWL_Logger::registered_events() as $key => $reg ) {
			foreach ( $this->d['events'] as $pattern ) {
				if ( $key === $pattern || ( '*' === substr( $pattern, -1 ) && 0 === strpos( $key, substr( $pattern, 0, -1 ) ) ) ) {
					if ( ! $this->tested() ) {
						$out['partial'][ $key ] = __( 'Written from the plugin\'s documentation; not yet tested with the plugin.', 'manpreetdev-web-logs' );
					} elseif ( 'supported' === $reg['support_level'] ) {
						$out['supported'][ $key ] = $reg['label'];
					} else {
						$out[ 'partial' === $reg['support_level'] ? 'partial' : 'unsupported' ][ $key ] = $reg['label'];
					}
					break;
				}
			}
		}
		return $out;
	}
}

class MDWL_Adapters {

	const IMPORT_HOOK    = 'mdwl_import_batch';
	const IMPORT_ACTION  = 'mdwl_import_logs';
	const IMPORT_OPTION  = 'mdwl_imports';
	const ERRORS_OPTION  = 'mdwl_adapter_errors';
	const LIVE_OPTION    = 'mdwl_adapter_live_since';
	const IMPORT_BATCH   = 100;
	const ERROR_WINDOW   = DAY_IN_SECONDS; // A plugin shows "Error" while its adapter failed within this window.

	/** Built-in integrations not yet tested with the real plugin (user decision, Phase 8). */
	const UNTESTED = array( 'wpforms', 'gravity-forms', 'woocommerce-bookings', 'elementor' );

	/** @var MDWL_Adapter[] key => adapter. */
	private static $adapters = array();

	/** @var bool */
	private static $registered = false;

	public static function init() {
		self::add( new MDWL_Action_Scheduler_Adapter() );
		MDWL_Logger::register_events( array( __CLASS__, 'register_events' ) );
		add_action( 'plugins_loaded', array( __CLASS__, 'register_all' ), 20 );
		add_action( self::IMPORT_HOOK, array( __CLASS__, 'run_import' ) );
		add_action( 'admin_post_' . self::IMPORT_ACTION, array( __CLASS__, 'handle_import_request' ) );
	}

	/** Event types and the built-in adapters, whose coverage notes are translated. */
	public static function register_events() {
		MDWL_Logger::register_event( 'system.logs_imported', array( 'event_category' => 'system', 'label' => __( 'Existing plugin logs imported', 'manpreetdev-web-logs' ) ) );
		self::add_builtins();
	}

	/** @param MDWL_Adapter $adapter Adapter. A later adapter with the same key replaces the earlier one. */
	public static function add( MDWL_Adapter $adapter ) {
		self::$adapters[ sanitize_key( $adapter->key() ) ] = $adapter;
		if ( self::$registered ) {
			self::register_one( $adapter );
		}
	}

	/** @return MDWL_Adapter[] */
	public static function all() {
		return self::$adapters;
	}

	/** @return MDWL_Adapter|null */
	public static function get( $key ) {
		return isset( self::$adapters[ $key ] ) ? self::$adapters[ $key ] : null;
	}

	/**
	 * @param string $slug Plugin slug.
	 * @return MDWL_Adapter[] Adapters that support it.
	 */
	public static function for_plugin( $slug ) {
		$out = array();
		foreach ( self::$adapters as $key => $a ) {
			$plugins = self::guard( $key, array( $a, 'plugins' ), array(), array() );
			if ( in_array( $slug, (array) $plugins, true ) ) {
				$out[ $key ] = $a;
			}
		}
		return $out;
	}

	/** plugins_loaded: let other plugins add adapters, then start the available ones. */
	public static function register_all() {
		do_action( 'mdwl_register_adapters' );
		self::$registered = true;
		foreach ( self::$adapters as $a ) {
			self::register_one( $a );
		}
	}

	private static function register_one( MDWL_Adapter $a ) {
		if ( self::guard( $a->key(), array( $a, 'available' ), array(), false ) ) {
			if ( self::guard( $a->key(), array( $a, 'can_import' ), array(), false ) ) {
				self::live_since( $a->key() ); // Only importers need to know where live capture began.
			}
			self::guard( $a->key(), array( $a, 'register' ), array(), null );
		}
	}

	/**
	 * When live monitoring through this adapter started. Imports stop there, so a
	 * record is never both captured live and imported.
	 *
	 * @param string $key Adapter key.
	 * @return int Unix time.
	 */
	public static function live_since( $key ) {
		$all = get_option( self::LIVE_OPTION, array() );
		$all = is_array( $all ) ? $all : array();
		if ( empty( $all[ $key ] ) ) {
			$all[ $key ] = time();
			update_option( self::LIVE_OPTION, $all, true ); // Read on every request where an adapter is available.
		}
		return (int) $all[ $key ];
	}

	/**
	 * Run adapter code; record any error for the adapter and return $default instead.
	 *
	 * @param string   $key      Adapter key.
	 * @param callable $callable Code.
	 * @param array    $args     Arguments.
	 * @param mixed    $default  Returned on error.
	 */
	public static function guard( $key, $callable, $args, $default ) {
		try {
			return call_user_func_array( $callable, $args );
		} catch ( Throwable $e ) {
			self::record_error( $key, $e->getMessage() );
			return $default;
		}
	}

	/** Adapter errors are kept apart from the activity log: last error and a count per adapter. */
	public static function record_error( $key, $message ) {
		$all = get_option( self::ERRORS_OPTION, array() );
		$all = is_array( $all ) ? $all : array();
		$all[ $key ] = array(
			'message' => mb_substr( (string) MDWL_Privacy::mask_string( wp_strip_all_tags( (string) $message ) ), 0, 500 ),
			'time'    => time(),
			'count'   => isset( $all[ $key ]['count'] ) ? (int) $all[ $key ]['count'] + 1 : 1,
		);
		update_option( self::ERRORS_OPTION, $all, false );
	}

	/** @return array key => [ message, time, count ]. */
	public static function errors() {
		$all = get_option( self::ERRORS_OPTION, array() );
		return is_array( $all ) ? $all : array();
	}

	/** Whether any adapter of the plugin failed recently. */
	public static function has_recent_error( $slug ) {
		$errors = self::errors();
		foreach ( array_keys( self::for_plugin( $slug ) ) as $key ) {
			if ( isset( $errors[ $key ] ) && time() - (int) $errors[ $key ]['time'] < self::ERROR_WINDOW ) {
				return true;
			}
		}
		return false;
	}

	/** Whether an available adapter of the plugin can import its existing logs. */
	public static function can_import( $slug ) {
		foreach ( self::for_plugin( $slug ) as $key => $a ) {
			if ( self::guard( $key, array( $a, 'available' ), array(), false ) && self::guard( $key, array( $a, 'can_import' ), array(), false ) ) {
				return true;
			}
		}
		return false;
	}

	/* ================================================================ Import. */

	/** @return array key => state ( status, cursor, imported, skipped, started, finished, error ). */
	public static function imports() {
		$all = get_option( self::IMPORT_OPTION, array() );
		return is_array( $all ) ? $all : array();
	}

	private static function save_import( $key, $state ) {
		$all         = self::imports();
		$all[ $key ] = $state;
		update_option( self::IMPORT_OPTION, $all, false );
	}

	/**
	 * Start (or restart from where it stopped) a background import. Callers check capability and nonce.
	 *
	 * @param string $key Adapter key.
	 * @return bool Started.
	 */
	public static function start_import( $key ) {
		$a = self::get( $key );
		if ( ! $a || ! self::guard( $key, array( $a, 'available' ), array(), false ) || ! self::guard( $key, array( $a, 'can_import' ), array(), false ) ) {
			return false;
		}
		$prev = self::imports();
		$prev = isset( $prev[ $key ] ) ? $prev[ $key ] : array();
		self::save_import(
			$key,
			array(
				'status'   => 'running',
				'cursor'   => isset( $prev['cursor'] ) && 'done' !== $prev['status'] ? $prev['cursor'] : null,
				'imported' => 0,
				'skipped'  => 0,
				'started'  => time(),
				'finished' => 0,
				'error'    => '',
			)
		);
		if ( ! wp_next_scheduled( self::IMPORT_HOOK, array( $key ) ) ) {
			wp_schedule_single_event( time(), self::IMPORT_HOOK, array( $key ) );
		}
		return true;
	}

	/**
	 * One import batch; schedules the next until done.
	 *
	 * @param string $key Adapter key.
	 */
	public static function run_import( $key ) {
		$a     = self::get( $key );
		$all   = self::imports();
		$state = isset( $all[ $key ] ) ? $all[ $key ] : null;
		if ( ! $a || ! $state || 'running' !== $state['status'] ) {
			return;
		}
		try {
			list( $records, $cursor, $done ) = $a->import_batch( $state['cursor'], self::IMPORT_BATCH );
			$seen = self::imported_ids( array_column( (array) $records, 'import_id' ) );
			foreach ( (array) $records as $r ) {
				if ( empty( $r['import_id'] ) || empty( $r['created_at'] ) || isset( $seen[ $r['import_id'] ] ) ) {
					$state['skipped']++;
					continue;
				}
				$source  = isset( $r['source'] ) ? $r['source'] : $a->source();
				$r       = array_merge( $r, array( 'meta' => array_merge( isset( $r['meta'] ) ? (array) $r['meta'] : array(), array( 'import_id' => $r['import_id'], 'imported_by' => $key ) ) ) );
				$created = $r['created_at'];
				unset( $r['import_id'], $r['created_at'], $r['source'] );
				if ( MDWL_Logger::import( $r, $created, $source ) ) {
					$state['imported']++;
				} else {
					$state['skipped']++; // Excluded event type, disabled plugin, or invalid.
				}
			}
			$state['cursor'] = $cursor;
		} catch ( Throwable $e ) {
			self::record_error( $key, $e->getMessage() );
			$state['status'] = 'error';
			$state['error']  = mb_substr( (string) MDWL_Privacy::mask_string( $e->getMessage() ), 0, 300 );
			self::save_import( $key, $state );
			return;
		}
		if ( ! $done ) {
			self::save_import( $key, $state );
			wp_schedule_single_event( time() + 5, self::IMPORT_HOOK, array( $key ) );
			return;
		}
		$state['status']   = 'done';
		$state['finished'] = time();
		self::save_import( $key, $state );
		MDWL_Logger::log(
			array(
				'event_key'   => 'system.logs_imported',
				'object_type' => 'adapter',
				'object_id'   => $key,
				/* translators: 1: number of records, 2: adapter name */
				'description' => sprintf( __( '%1$d existing log records imported from %2$s', 'manpreetdev-web-logs' ), $state['imported'], $a->label() ),
				'new_values'  => array( 'imported' => $state['imported'], 'skipped' => $state['skipped'] ),
				'source'      => MDWL_Alerts::SELF,
				'dedupe'      => false,
			)
		);
	}

	/** @return array import_id => true for ids already in the log. */
	private static function imported_ids( $ids ) {
		global $wpdb;
		$ids = array_values( array_filter( array_map( 'strval', (array) $ids ) ) );
		if ( ! $ids ) {
			return array();
		}
		$in = implode( ',', array_fill( 0, count( $ids ), '%s' ) );
		return array_fill_keys( $wpdb->get_col( $wpdb->prepare( 'SELECT meta_value FROM ' . MDWL_Database::table( 'log_meta' ) . " WHERE meta_key = 'import_id' AND meta_value IN ($in)", $ids ) ), true ); // phpcs:ignore WordPress.DB.PreparedSQL, WordPress.DB.PreparedSQLPlaceholders, WordPress.DB.DirectDatabaseQuery
	}

	/** admin-post: start an import. */
	public static function handle_import_request() {
		$nonce = isset( $_POST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ) : '';
		if ( ! current_user_can( MDWL_Permissions::MANAGE_SETTINGS ) || ! wp_verify_nonce( $nonce, self::IMPORT_ACTION ) ) {
			wp_die( esc_html__( 'You are not allowed to import logs.', 'manpreetdev-web-logs' ), 403 );
		}
		$key = isset( $_POST['adapter'] ) ? sanitize_key( wp_unslash( $_POST['adapter'] ) ) : '';
		$ok  = self::start_import( $key );
		wp_safe_redirect( add_query_arg( 'mdwl_import', $ok ? '1' : '0', wp_get_referer() ? wp_get_referer() : admin_url( 'admin.php?page=mdwl-plugins' ) ) );
		exit;
	}

	/* ================================================================ Built-in integrations. */

	private static function add_builtins() {
		$untested_forms = array( __( 'Submitted field values', 'manpreetdev-web-logs' ) => __( 'Never stored, by design: only field names or labels.', 'manpreetdev-web-logs' ) );
		$defs           = array(
			array(
				'key'         => 'woocommerce',
				'label'       => 'WooCommerce',
				'plugins'     => array( 'woocommerce' ),
				'events'      => array( 'woocommerce.*' ),
				'unsupported' => array(
					__( 'Order line items, fees and order meta changed one by one', 'manpreetdev-web-logs' ) => __( 'Seen through the order total and item count only.', 'manpreetdev-web-logs' ),
					__( 'Third-party meta on WooCommerce objects', 'manpreetdev-web-logs' ) => __( 'Needs that plugin\'s own adapter.', 'manpreetdev-web-logs' ),
					__( 'Settings saved only through the React admin\'s REST options', 'manpreetdev-web-logs' ) => __( 'Not a classic settings page.', 'manpreetdev-web-logs' ),
				),
			),
			array(
				'key'         => 'contact-form-7',
				'label'       => 'Contact Form 7',
				'plugins'     => array( 'contact-form-7' ),
				'events'      => array( 'forms.form_created', 'forms.form_updated', 'forms.form_deleted', 'forms.submission_sent', 'forms.submission_mail_failed', 'forms.validation_failed', 'forms.spam_blocked', 'forms.submission_aborted' ),
				'unsupported' => $untested_forms,
			),
			array(
				'key'         => 'acf',
				'label'       => 'Advanced Custom Fields',
				'plugins'     => array( 'advanced-custom-fields', 'advanced-custom-fields-pro' ),
				'events'      => array( 'acf.*' ),
				'unsupported' => array(),
			),
			array(
				'key'         => 'wpforms',
				'label'       => 'WPForms',
				'plugins'     => array( 'wpforms-lite', 'wpforms' ),
				'events'      => array( 'forms.form_created', 'forms.form_updated', 'forms.form_deleted', 'forms.submission_sent', 'forms.submission_mail_failed', 'forms.submission_rejected', 'forms.validation_failed', 'forms.spam_stored' ),
				'unsupported' => $untested_forms,
			),
			array(
				'key'         => 'gravity-forms',
				'label'       => 'Gravity Forms',
				'plugins'     => array( 'gravityforms' ),
				'events'      => array( 'forms.form_created', 'forms.form_updated', 'forms.form_trashed', 'forms.form_restored', 'forms.form_deleted', 'forms.submission_sent', 'forms.submission_mail_failed', 'forms.validation_failed', 'forms.spam_stored' ),
				'unsupported' => $untested_forms,
			),
			array(
				'key'         => 'elementor',
				'label'       => 'Elementor',
				'plugins'     => array( 'elementor', 'elementor-pro' ),
				'events'      => array( 'elementor.*', 'forms.submission_sent', 'forms.submission_mail_failed', 'forms.validation_failed' ),
				'unsupported' => $untested_forms,
			),
			array(
				'key'         => 'woocommerce-bookings',
				'label'       => 'WooCommerce Bookings',
				'plugins'     => array( 'woocommerce-bookings' ),
				'events'      => array( 'bookings.*' ),
				'unsupported' => array( __( 'Availability rules and resources', 'manpreetdev-web-logs' ) => __( 'No documented change hooks.', 'manpreetdev-web-logs' ) ),
			),
		);
		foreach ( $defs as $d ) {
			self::add( new MDWL_Builtin_Adapter( $d ) );
		}
	}
}
