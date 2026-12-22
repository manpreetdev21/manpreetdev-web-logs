<?php
/**
 * Email log table: recipient, subject, date, source and status filters, pagination.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

if ( ! class_exists( 'WP_List_Table' ) ) {
	require_once ABSPATH . 'wp-admin/includes/class-wp-list-table.php';
}

class MDWL_Email_Table extends WP_List_Table {

	const PER_PAGE = 50;

	/** @var array Sanitized filters from the request. */
	private $filters = array();

	public function __construct() {
		parent::__construct( array( 'singular' => 'email', 'plural' => 'emails', 'ajax' => false, 'screen' => get_current_screen() ? get_current_screen() : 'mdwl-email' ) );
	}

	public function get_columns() {
		return array(
			'created_at' => __( 'Date', 'manpreetdev-web-logs' ),
			'subject'    => __( 'Subject', 'manpreetdev-web-logs' ),
			'recipients' => __( 'Recipients', 'manpreetdev-web-logs' ),
			'source'     => __( 'Sent by', 'manpreetdev-web-logs' ),
			'status'     => __( 'Status', 'manpreetdev-web-logs' ),
			'related'    => __( 'Related to', 'manpreetdev-web-logs' ),
		);
	}

	protected function get_primary_column_name() {
		return 'subject';
	}

	public function prepare_items() {
		$this->filters = MDWL_Email_Monitor::sanitize_filters( $_GET ); // phpcs:ignore WordPress.Security.NonceVerification -- read-only view.
		$this->items   = MDWL_Email_Monitor::rows( $this->filters, self::PER_PAGE, $this->get_pagenum() );
		$total         = MDWL_Email_Monitor::count( $this->filters );
		$this->set_pagination_args( array( 'total_items' => $total, 'per_page' => self::PER_PAGE, 'total_pages' => (int) ceil( $total / self::PER_PAGE ) ) );
		$this->_column_headers = array( $this->get_columns(), array(), array(), $this->get_primary_column_name() );
	}

	public function no_items() {
		esc_html_e( 'No emails recorded that match these filters.', 'manpreetdev-web-logs' );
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
	protected function column_subject( $item ) {
		$url = add_query_arg( array( 'page' => 'mdwl-email', 'email' => (int) $item['id'] ), admin_url( 'admin.php' ) );
		printf( '<a href="%1$s">%2$s</a>', esc_url( $url ), '' !== $item['subject'] ? esc_html( $item['subject'] ) : '<em>' . esc_html__( '(no subject)', 'manpreetdev-web-logs' ) . '</em>' );
		if ( 'failed' === $item['status'] && '' !== (string) $item['error_message'] ) {
			printf( '<br><span class="mdwl-error-text">%s</span>', esc_html( wp_html_excerpt( $item['error_message'], 120, '…' ) ) );
		}
		echo $this->row_actions( array( 'view' => sprintf( '<a href="%1$s">%2$s</a>', esc_url( $url ), esc_html__( 'View details', 'manpreetdev-web-logs' ) ) ) ); // phpcs:ignore WordPress.Security.EscapeOutput
	}

	/** @param array $item Row. */
	protected function column_recipients( $item ) {
		echo esc_html( MDWL_Admin::recipients_text( $item['recipients'], 3 ) );
	}

	/** @param array $item Row. */
	protected function column_source( $item ) {
		echo esc_html( MDWL_Admin::source_label( $item['source'] ) );
	}

	/** @param array $item Row. */
	protected function column_status( $item ) {
		echo MDWL_Admin::email_status_badge( $item['status'] ); // phpcs:ignore WordPress.Security.EscapeOutput
	}

	/** @param array $item Row. */
	protected function column_related( $item ) {
		echo '' !== $item['related_object_type'] ? MDWL_Admin::object_html( $item['related_object_type'], $item['related_object_id'] ) : '<span class="mdwl-muted">—</span>'; // phpcs:ignore WordPress.Security.EscapeOutput
	}

	/** Filters above the table. */
	protected function extra_tablenav( $which ) {
		if ( 'top' !== $which ) {
			return;
		}
		global $wpdb;
		$f = $this->filters;
		echo '<div class="alignleft actions mdwl-filters">';
		foreach ( array( 'date_from' => __( 'From date', 'manpreetdev-web-logs' ), 'date_to' => __( 'To date', 'manpreetdev-web-logs' ) ) as $k => $label ) {
			printf( '<input type="date" name="%1$s" value="%2$s" aria-label="%3$s" title="%3$s">', esc_attr( $k ), esc_attr( isset( $f[ $k ] ) ? $f[ $k ] : '' ), esc_attr( $label ) );
		}
		foreach ( array( 'recipient' => __( 'Recipient', 'manpreetdev-web-logs' ), 'subject' => __( 'Subject', 'manpreetdev-web-logs' ) ) as $k => $label ) {
			printf( '<input type="search" name="%1$s" value="%2$s" placeholder="%3$s" aria-label="%3$s">', esc_attr( $k ), esc_attr( isset( $f[ $k ] ) ? $f[ $k ] : '' ), esc_attr( $label ) );
		}
		$sources = array();
		foreach ( (array) $wpdb->get_col( 'SELECT DISTINCT source FROM ' . MDWL_Database::table( 'email_logs' ) . ' LIMIT 200' ) as $s ) { // phpcs:ignore WordPress.DB.PreparedSQL
			$sources[ $s ] = MDWL_Admin::source_label( $s );
		}
		asort( $sources );
		$this->select( 'source', __( 'All sources', 'manpreetdev-web-logs' ), $sources, isset( $f['source'] ) ? $f['source'] : '' );
		$statuses = array();
		foreach ( MDWL_Email_Monitor::STATUSES as $s ) {
			$statuses[ $s ] = MDWL_Admin::email_status_label( $s );
		}
		$this->select( 'status', __( 'All statuses', 'manpreetdev-web-logs' ), $statuses, isset( $f['status'] ) ? $f['status'] : '' );
		submit_button( __( 'Filter', 'manpreetdev-web-logs' ), '', 'mdwl_filter', false );
		if ( $f ) {
			printf( ' <a class="button-link mdwl-reset" href="%1$s">%2$s</a>', esc_url( admin_url( 'admin.php?page=mdwl-email' ) ), esc_html__( 'Reset filters', 'manpreetdev-web-logs' ) );
		}
		echo '</div>';
		if ( current_user_can( MDWL_Permissions::EXPORT_LOGS ) && $this->get_pagination_arg( 'total_items' ) ) {
			$url = wp_nonce_url( add_query_arg( array_merge( $f, array( 'action' => MDWL_Exporter::ACTION, 'log' => 'email' ) ), admin_url( 'admin-post.php' ) ), MDWL_Exporter::ACTION );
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
		printf( '<label class="screen-reader-text" for="mdwl-email-%1$s">%2$s</label><select name="%1$s" id="mdwl-email-%1$s"><option value="">%2$s</option>', esc_attr( $name ), esc_html( $all ) );
		foreach ( $options as $value => $label ) {
			printf( '<option value="%1$s"%2$s>%3$s</option>', esc_attr( $value ), selected( (string) $value, (string) $current, false ), esc_html( $label ) );
		}
		echo '</select>';
	}

	/** Render inside a GET form. */
	public function render() {
		$this->prepare_items();
		echo '<form method="get" class="mdwl-logs-form"><input type="hidden" name="page" value="mdwl-email">';
		$this->display();
		echo '</form>';
	}
}
