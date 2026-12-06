<?php
/**
 * Creates a test backup with UpdraftPlus (database only: that is where the
 * synthetic customer and order data lives). Runs the backup in this process,
 * so it does not depend on WP-Cron.
 *
 * Run through: wp eval-file /scripts/make-backup.php  (the pilot does this).
 */

global $updraftplus;
if ( ! $updraftplus ) {
	WP_CLI::error( 'UpdraftPlus is not active.' );
}

$before = UpdraftPlus_Backup_History::get_history();
$ok     = $updraftplus->boot_backup( 0, 1, false, true );
UpdraftPlus_Backup_History::rebuild(); // pick up the new set even if the job's own history write lagged
$after = UpdraftPlus_Backup_History::get_history();

$new = array_diff( array_keys( $after ), array_keys( $before ) );
echo "CAAS-JSON-BEGIN\n" . wp_json_encode(
	array(
		'started'   => (bool) $ok,
		'new_sets'  => array_values( array_map( 'intval', $new ) ),
		'total_sets' => count( $after ),
	)
) . "\nCAAS-JSON-END\n";
