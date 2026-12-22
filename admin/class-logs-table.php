<?php
/**
 * Activity log table (WordPress list table): search, filters, pagination,
 * links to the detail view and to the objects involved, export buttons.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

if ( ! class_exists( 'WP_List_Table' ) ) {
	require_once ABSPATH . 'wp-admin/includes/class-wp-list-table.php';
}

class MDWL_Logs_Table extends WP_List_Table {

	const PER_PAGE = 50;

	/** @var array Filters every query of this table includes (a screen's preset). */
	private $base;
	/** @var string Section slug, carried into exports. */
	private $section;
	/** @var array Query args kept in links and forms (page, tab, plugin...). */
	private $keep;
	/** @var array Sanitized filters from the request. */
	private $filters = array();

	/**
	 * @param array  $base    Preset filters ('categories' => string[], or any MDWL_Log_Query filter).
	 * @param string $section Section slug.
	 * @param array  $keep    Extra query args to keep (besides page).
	 */
	public function __construct( $base = array(), $section = '', $keep = array() ) {
		parent::__construct( array( 'singular' => 'log', 'plural' => 'logs', 'ajax' => false, 'screen' => get_current_screen() ? get_current_screen() : 'mdwl' ) );
		$this->base    = $base;
		$this->section = $section;
		$this->keep    = $keep;
	}

	/** @return array Filters in effect (request + preset; the preset wins). */
	public function filters() {
		return array_merge( $this->filters, $this->base );
	}

	public function get_columns() {
		$cols = array(
			'created_at'  => __( 'Date', 'manpreetdev-web-logs' ),
			'user'        => __( 'User', 'manpreetdev-web-logs' ),
			'event'       => __( 'Event', 'manpreetdev-web-logs' ),
			'description' => __( 'Description', 'manpreetdev-web-logs' ),
			'object'      => __( 'Object', 'manpreetdev-web-logs' ),
			'source'      => __( 'Source', 'manpreetdev-web-logs' ),
			'status'      => __( 'Status', 'manpreetdev-web-logs' ),
		);
		if ( current_user_can( MDWL_Permissions::VIEW_SENSITIVE_LOGS ) ) {
			$cols['ip_address'] = __( 'IP address', 'manpreetdev-web-logs' );
		}
		return $cols;
	}

	protected function get_primary_column_name() {
		return 'description';
	}

	public function prepare_items() {
		$this->filters = MDWL_Log_Query::sanitize_filters( $_GET ); // phpcs:ignore WordPress.Security.NonceVerification -- read-only view.
		$filters       = $this->filters();
		$page          = $this->get_pagenum();
		$this->items   = MDWL_Log_Query::rows( $filters, self::PER_PAGE, $page );
		MDWL_Admin::prime_users( wp_list_pluck( $this->items, 'user_id' ) );
		$total         = MDWL_Log_Query::count( $filters );
		$this->set_pagination_args( array( 'total_items' => $total, 'per_page' => self::PER_PAGE, 'total_pages' => (int) ceil( $total / self::PER_PAGE ) ) );
		$this->_column_headers = array( $this->get_columns(), array(), array(), $this->get_primary_column_name() );
	}

	public function no_items() {
		esc_html_e( 'No activity recorded that matches these filters.', 'manpreetdev-web-logs' );
	}

	/** @param array $item Row. */
	protected function column_created_at( $item ) {
		$ts = strtotime( $item['created_at'] . ' UTC' );
		printf(
			'<time datetime="%1$s" title="%2$s">%3$s</time><br><span class="mdwl-muted">%4$s</span>',
			esc_attr( gmdate( 'c', $ts ) ),
			esc_attr( wp_date( 'Y-m-d H:i:s T', $ts ) ),
			esc_html( wp_date( get_option( 'date_format' ), $ts ) ),
			esc_html( wp_date( get_option( 'time_format' ), $ts ) )
		);
	}

	/** @param array $item Row. */
	protected function column_user( $item ) {
		echo MDWL_Admin::user_html( (int) $item['user_id'], $item['username'] ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in user_html().
	}

	/** @param array $item Row. */
	protected function column_event( $item ) {
		printf(
			'%1$s<br><code class="mdwl-key">%2$s</code>%3$s',
			esc_html( MDWL_Admin::event_label( $item['event_key'] ) ),
			esc_html( $item['event_key'] ),
			isset( $item['source_method'] ) && 'import' === $item['source_method'] ? ' <span class="mdwl-badge mdwl-badge-info" title="' . esc_attr__( 'Imported from the plugin\'s own log; the date is the original one.', 'manpreetdev-web-logs' ) . '">' . esc_html__( 'Imported', 'manpreetdev-web-logs' ) . '</span>' : ''
		);
	}

	/** @param array $item Row. */
	protected function column_description( $item ) {
		$url = add_query_arg( 'log', (int) $item['id'], $this->base_url() );
		printf( '<a href="%1$s">%2$s</a>', esc_url( $url ), esc_html( '' !== $item['description'] ? $item['description'] : $item['event_key'] ) );
		echo $this->row_actions( array( 'view' => sprintf( '<a href="%1$s">%2$s</a>', esc_url( $url ), esc_html__( 'View details', 'manpreetdev-web-logs' ) ) ) ); // phpcs:ignore WordPress.Security.EscapeOutput
	}

	/** @param array $item Row. */
	protected function column_object( $item ) {
		echo MDWL_Admin::object_html( $item['object_type'], $item['object_id'] ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in object_html().
	}

	/** @param array $item Row. */
	protected function column_source( $item ) {
		echo esc_html( MDWL_Admin::source_label( $item['source'] ) );
	}

	/** @param array $item Row. */
	protected function column_status( $item ) {
		echo MDWL_Admin::status_badge( $item['status'] ); // phpcs:ignore WordPress.Security.EscapeOutput
	}

	/** @param array $item Row. */
	protected function column_ip_address( $item ) {
		echo esc_html( $item['ip_address'] );
	}

	/** URL of this screen with its kept args, without filters. */
	public function base_url() {
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : 'mdwl-logs'; // phpcs:ignore WordPress.Security.NonceVerification
		return add_query_arg( array_merge( array( 'page' => $page ), $this->keep ), admin_url( 'admin.php' ) );
	}

	/** Filter controls and export buttons above the table. */
	protected function extra_tablenav( $which ) {
		if ( 'top' !== $which ) {
			return;
		}
		$f    = $this->filters;
		$base = $this->base;
		echo '<div class="alignleft actions mdwl-filters">';

		printf(
			'<label><span class="screen-reader-text">%1$s</span><input type="date" name="date_from" value="%2$s" aria-label="%1$s" title="%1$s"></label>',
			esc_attr__( 'From date', 'manpreetdev-web-logs' ),
			esc_attr( isset( $f['date_from'] ) ? $f['date_from'] : '' )
		);
		printf(
			'<label><span class="screen-reader-text">%1$s</span><input type="date" name="date_to" value="%2$s" aria-label="%1$s" title="%1$s"></label>',
			esc_attr__( 'To date', 'manpreetdev-web-logs' ),
			esc_attr( isset( $f['date_to'] ) ? $f['date_to'] : '' )
		);

		$users = array();
		$ids   = MDWL_Log_Query::distinct( 'user_id', $base );
		$known = array();
		if ( array_filter( $ids ) ) { // One query for all names: deleted users would otherwise cost a lookup each.
			foreach ( get_users( array( 'include' => array_filter( array_map( 'absint', $ids ) ), 'fields' => array( 'ID', 'user_login' ), 'blog_id' => 0 ) ) as $u ) {
				$known[ (int) $u->ID ] = $u->user_login;
			}
		}
		foreach ( $ids as $id ) {
			$users[ $id ]   = $id ? ( isset( $known[ (int) $id ] ) ? $known[ (int) $id ] : sprintf( /* translators: %d: user ID */ __( 'Deleted user #%d', 'manpreetdev-web-logs' ), $id ) ) : __( 'Visitor / system', 'manpreetdev-web-logs' );
		}
		$this->select( 'user_id', __( 'All users', 'manpreetdev-web-logs' ), $users, isset( $f['user_id'] ) ? (string) $f['user_id'] : '' );

		$cats = array();
		foreach ( MDWL_Log_Query::distinct( 'event_category', $base ) as $c ) {
			$cats[ $c ] = MDWL_Admin::category_label( $c );
		}
		if ( count( $cats ) > 1 || isset( $f['category'] ) ) {
			$this->select( 'category', __( 'All categories', 'manpreetdev-web-logs' ), $cats, isset( $f['category'] ) ? $f['category'] : '' );
		}

		$actions = array();
		foreach ( MDWL_Logger::registered_events() as $key => $e ) {
			if ( empty( $base['categories'] ) || in_array( $e['event_category'], $base['categories'], true ) ) {
				$a             = '' !== $e['event_action'] ? $e['event_action'] : (string) substr( $key, strpos( $key, '.' ) + 1 );
				$actions[ $a ] = $a;
			}
		}
		ksort( $actions );
		$this->select( 'event_action', __( 'All actions', 'manpreetdev-web-logs' ), $actions, isset( $f['event_action'] ) ? $f['event_action'] : '' );

		if ( ! isset( $base['source'] ) ) {
			$sources = array();
			foreach ( MDWL_Log_Query::distinct( 'source', $base ) as $s ) {
				$sources[ $s ] = MDWL_Admin::source_label( $s );
			}
			asort( $sources );
			$this->select( 'source', __( 'All sources', 'manpreetdev-web-logs' ), $sources, isset( $f['source'] ) ? $f['source'] : '' );
		}

		$statuses = array();
		foreach ( MDWL_Log_Query::STATUSES as $s ) {
			$statuses[ $s ] = MDWL_Admin::status_label( $s );
		}
		$this->select( 'status', __( 'All statuses', 'manpreetdev-web-logs' ), $statuses, isset( $f['status'] ) ? $f['status'] : '' );

		submit_button( __( 'Filter', 'manpreetdev-web-logs' ), '', 'mdwl_filter', false );
		if ( $f ) {
			printf( ' <a class="button-link mdwl-reset" href="%1$s">%2$s</a>', esc_url( $this->base_url() ), esc_html__( 'Reset filters', 'manpreetdev-web-logs' ) );
		}
		echo '</div>';

		if ( current_user_can( MDWL_Permissions::EXPORT_LOGS ) && $this->get_pagination_arg( 'total_items' ) ) {
			$args = array_merge( $f, array_diff_key( $base, array( 'categories' => 1 ) ) );
			$url  = wp_nonce_url( add_query_arg( array_merge( $args, array( 'action' => MDWL_Exporter::ACTION, 'section' => $this->section ) ), admin_url( 'admin-post.php' ) ), MDWL_Exporter::ACTION );
			printf(
				'<div class="alignleft actions mdwl-export"><a class="button" href="%1$s">%2$s</a> <a class="button" href="%3$s">%4$s</a></div>',
				esc_url( add_query_arg( 'format', 'csv', $url ) ),
				esc_html__( 'Export CSV', 'manpreetdev-web-logs' ),
				esc_url( add_query_arg( 'format', 'json', $url ) ),
				esc_html__( 'Export JSON', 'manpreetdev-web-logs' )
			);
		}
	}

	/**
	 * @param string $name    Field name.
	 * @param string $all     Label of the empty option.
	 * @param array  $options value => label.
	 * @param string $current Selected value.
	 */
	private function select( $name, $all, $options, $current ) {
		printf( '<label class="screen-reader-text" for="mdwl-filter-%1$s">%2$s</label><select name="%1$s" id="mdwl-filter-%1$s"><option value="">%2$s</option>', esc_attr( $name ), esc_html( $all ) );
		foreach ( $options as $value => $label ) {
			printf( '<option value="%1$s"%2$s>%3$s</option>', esc_attr( $value ), selected( (string) $value, (string) $current, false ), esc_html( $label ) );
		}
		echo '</select>';
	}

	/** Render the whole table inside its GET form. */
	public function render() {
		$this->prepare_items();
		echo '<form method="get" class="mdwl-logs-form">';
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
		printf( '<input type="hidden" name="page" value="%s">', esc_attr( $page ) );
		foreach ( $this->keep as $k => $v ) {
			printf( '<input type="hidden" name="%1$s" value="%2$s">', esc_attr( $k ), esc_attr( $v ) );
		}
		$this->search_box( __( 'Search activity', 'manpreetdev-web-logs' ), 'mdwl-search' );
		$this->display();
		echo '</form>';
	}
}
