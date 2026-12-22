<?php
/**
 * Resumable directory walk. The whole position fits in a small array saved with
 * the scan job, so a scan continues in the next request, or after a crash, from
 * where it stopped. Symbolic links are reported, never followed.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_File_Walker {

	/**
	 * @param array $roots [ path, recursive ] pairs from MDWL_Scan_Paths::roots().
	 * @return array Walk state.
	 */
	public static function start( $roots ) {
		return array(
			'dirs'      => array_reverse( array_values( $roots ) ), // A stack: the first root is walked first.
			'dir'       => null,
			'recursive' => false,
			'offset'    => 0,
		);
	}

	/** Whether the walk has nothing left. */
	public static function done( $state ) {
		return null === $state['dir'] && ! $state['dirs'];
	}

	/**
	 * Next entries, at most $limit. Each is [ 'path' => ... ] plus 'link' => true
	 * for a symbolic link or 'error' => code for an unreadable directory.
	 *
	 * @param array    $state    Walk state, advanced in place.
	 * @param int      $limit    Maximum entries.
	 * @param callable $excluded Receives a path; true skips it (and, for a directory, everything inside).
	 */
	public static function next( array &$state, $limit, $excluded ) {
		$out = array();
		while ( count( $out ) < $limit ) {
			if ( null === $state['dir'] ) {
				if ( ! $state['dirs'] ) {
					break;
				}
				list( $state['dir'], $state['recursive'] ) = array_pop( $state['dirs'] );
				$state['offset']                           = 0;
			}
			// ponytail: the directory is listed again in each request that resumes it; a file added
			// or removed there between requests can shift the position by one entry until the next scan.
			$names = @scandir( $state['dir'] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- an unreadable directory is reported below.
			if ( false === $names ) {
				$out[]        = array( 'path' => $state['dir'], 'error' => 'unreadable_directory' );
				$state['dir'] = null;
				continue;
			}
			$names = array_values( array_diff( $names, array( '.', '..' ) ) );
			$count = count( $names );
			for ( ; $state['offset'] < $count && count( $out ) < $limit; $state['offset']++ ) {
				$path = $state['dir'] . '/' . $names[ $state['offset'] ];
				if ( call_user_func( $excluded, $path ) ) {
					continue;
				}
				if ( is_link( $path ) ) {
					$out[] = array( 'path' => $path, 'link' => true );
				} elseif ( is_dir( $path ) ) {
					if ( $state['recursive'] ) {
						$state['dirs'][] = array( $path, true );
					}
				} else {
					$out[] = array( 'path' => $path );
				}
			}
			if ( $state['offset'] >= $count ) {
				$state['dir'] = null;
			}
		}
		return $out;
	}
}
