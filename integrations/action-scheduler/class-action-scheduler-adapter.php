<?php
/**
 * Action Scheduler adapter: live failures, and import of failed actions recorded
 * before monitoring started, through Action Scheduler's public API only
 * (as_get_scheduled_actions(), ActionScheduler::store()->fetch_action(),
 * ActionScheduler::logger()->get_logs()). Its tables are never queried directly
 * and its logs are never changed.
 *
 * Action Scheduler is a library bundled by WooCommerce and others: the adapter is
 * reported under the plugin whose copy is loaded. A failed action is attributed to
 * the plugin whose callback is hooked to the action, when that can be determined.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Action_Scheduler_Adapter extends MDWL_Adapter {

	const EVENT = 'action_scheduler.action_failed';

	public function key() {
		return 'action-scheduler';
	}

	public function label() {
		return 'Action Scheduler';
	}

	public function plugins() {
		$source = class_exists( 'ActionScheduler', false ) ? MDWL_Logger::source_of( 'ActionScheduler' ) : '';
		return 0 === strpos( $source, 'plugin:' ) ? array( substr( $source, 7 ) ) : array();
	}

	public function available() {
		return function_exists( 'as_get_scheduled_actions' ) && class_exists( 'ActionScheduler', false ) && class_exists( 'ActionScheduler_Store', false );
	}

	public function tested() {
		return true;
	}

	public function register() {
		MDWL_Logger::register_events(
			function () {
				MDWL_Logger::register_event( self::EVENT, array( 'event_category' => 'scheduler', 'event_action' => 'action_failed', 'label' => __( 'Scheduled action failed', 'manpreetdev-web-logs' ) ) );
			}
		);
		add_action( 'action_scheduler_failed_execution', $this->guarded( 'failed' ), 10, 2 );
		add_action( 'action_scheduler_failed_action', $this->guarded( 'timed_out' ), 10, 2 );
	}

	public function coverage() {
		return array(
			'supported'   => array( self::EVENT => __( 'Live: an action threw an error or timed out. Import: failed actions recorded before monitoring started, with their Action Scheduler log messages.', 'manpreetdev-web-logs' ) ),
			'partial'     => array(),
			'unsupported' => array(
				__( 'Completed, pending and canceled actions', 'manpreetdev-web-logs' ) => __( 'Not recorded: routine and high volume.', 'manpreetdev-web-logs' ),
			),
		);
	}

	public function log_interfaces() {
		return array(
			array( 'as_get_scheduled_actions', __( 'Action Scheduler public API: as_get_scheduled_actions() and the action log (ActionScheduler::logger()->get_logs())', 'manpreetdev-web-logs' ) ),
		);
	}

	public function can_import() {
		return true;
	}

	/** @param int $action_id Action. @param Throwable $e Error. */
	public function failed( $action_id, $e = null ) {
		$this->log_failure( $action_id, $e instanceof Throwable ? $e->getMessage() : '' );
	}

	/** @param int $action_id Action. @param int $timeout Seconds. */
	public function timed_out( $action_id, $timeout = 0 ) {
		/* translators: %d: seconds */
		$this->log_failure( $action_id, sprintf( __( 'timed out after %d seconds', 'manpreetdev-web-logs' ), (int) $timeout ) );
	}

	private function log_failure( $action_id, $message ) {
		$e = $this->event( (int) $action_id, $message, array() );
		if ( $e ) {
			MDWL_Logger::log( $e );
		}
	}

	/**
	 * @param int      $action_id Action.
	 * @param string   $message   Error.
	 * @param string[] $log       Action Scheduler log messages (imports).
	 * @return array|null Event.
	 */
	private function event( $action_id, $message, $log ) {
		$action = ActionScheduler::store()->fetch_action( $action_id );
		if ( ! $action || ! method_exists( $action, 'get_hook' ) ) {
			return null;
		}
		$hook  = (string) $action->get_hook();
		$owner = MDWL_Plugin_Scanner::hook_owner( $hook );
		$meta  = array( 'hook' => $hook, 'group' => (string) $action->get_group() );
		if ( $log ) {
			$meta['action_log'] = array_slice( $log, -5 );
		}
		return array(
			'event_key'   => self::EVENT,
			'object_type' => 'scheduled_action',
			'object_id'   => (string) $action_id,
			/* translators: 1: action hook, 2: error */
			'description' => '' !== $message ? sprintf( __( 'Scheduled action "%1$s" failed: %2$s', 'manpreetdev-web-logs' ), $hook, $message ) : sprintf( __( 'Scheduled action "%s" failed', 'manpreetdev-web-logs' ), $hook ),
			'status'      => 'failure',
			'source'      => $owner ? $owner : $this->source(),
			'user_id'     => 0,
			'meta'        => $meta,
			'dedupe'      => false,
		);
	}

	/**
	 * Failed actions last changed before live monitoring started, by action ID.
	 *
	 * @param int|null $cursor Offset into that fixed set.
	 * @param int      $limit  Batch size.
	 */
	public function import_batch( $cursor, $limit ) {
		$offset = (int) $cursor;
		// ponytail: offset paging over a fixed set; if Action Scheduler's own cleanup deletes rows mid-import
		// a few can be skipped. Re-running is safe (import IDs are de-duplicated). Key-set paging needs an ID filter the API lacks.
		$ids     = (array) as_get_scheduled_actions(
			array(
				'status'           => ActionScheduler_Store::STATUS_FAILED,
				'modified'         => MDWL_Adapters::live_since( $this->key() ),
				'modified_compare' => '<=',
				'orderby'          => 'action_id',
				'order'            => 'ASC',
				'per_page'         => $limit,
				'offset'           => $offset,
			),
			'ids'
		);
		$records = array();
		foreach ( $ids as $id ) {
			$messages = array();
			$when     = null;
			foreach ( (array) ActionScheduler::logger()->get_logs( $id ) as $entry ) {
				$messages[] = (string) $entry->get_message();
				$date       = $entry->get_date();
				$when       = $date instanceof DateTimeInterface ? $date->getTimestamp() : $when;
			}
			$last  = $messages ? end( $messages ) : '';
			$event = $this->event( (int) $id, $last, $messages );
			if ( ! $event ) {
				continue;
			}
			$event['description'] = sprintf( /* translators: 1: action hook, 2: last log message */ __( 'Scheduled action "%1$s" failed: %2$s', 'manpreetdev-web-logs' ), $event['meta']['hook'], $last );
			$event['created_at']  = gmdate( 'Y-m-d H:i:s', $when ? $when : time() );
			$event['import_id']   = 'action-scheduler:' . (int) $id;
			$records[]            = $event;
		}
		return array( $records, $offset + count( $ids ), count( $ids ) < $limit );
	}
}
