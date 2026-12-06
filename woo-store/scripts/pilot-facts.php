<?php
/**
 * Collects the permission settings and storage metadata the CaaS pilot uses
 * as evidence. Read-only. Prints JSON between CAAS-JSON markers.
 *
 * Never prints customer data, passwords, cookies or file contents: users are
 * listed by test login and role only, files by name, size, mode and a short
 * hash prefix.
 *
 * Run through: wp eval-file /scripts/pilot-facts.php  (the pilot does this).
 */

use Automattic\WooCommerce\Utilities\OrderUtil;

$caps = array(
	'edit_shop_orders',
	'edit_others_shop_orders',
	'read_private_shop_orders',
	'manage_woocommerce',
	'view_woocommerce_reports',
	'export_woocommerce_orders',
	'manage_options',
);

$users = array();
foreach ( array( 'ADMIN', 'MANAGER', 'EDITOR', 'CUSTOMER' ) as $key ) {
	$login = getenv( "WOO_{$key}_USER" );
	$u     = $login ? get_user_by( 'login', $login ) : false;
	if ( ! $u ) {
		continue;
	}
	$has = array();
	foreach ( $caps as $c ) {
		$has[ $c ] = user_can( $u, $c );
	}
	$users[] = array(
		'login' => $login,
		'roles' => array_values( $u->roles ),
		'caps'  => $has,
	);
}

// Every role on the site and whether it grants order or export access, so a
// role nobody expected (e.g. one added by another plugin) shows up.
$roles = array();
foreach ( wp_roles()->roles as $slug => $r ) {
	$granted = array();
	foreach ( $caps as $c ) {
		if ( ! empty( $r['capabilities'][ $c ] ) ) {
			$granted[] = $c;
		}
	}
	$roles[ $slug ] = $granted;
}

$synthetic = wc_get_orders(
	array(
		'limit'      => -1,
		'return'     => 'ids',
		'meta_query' => array( array( 'key' => '_caas_synthetic', 'value' => '1' ) ),
	)
);
sort( $synthetic );

if ( ! function_exists( 'get_plugins' ) ) {
	require_once ABSPATH . 'wp-admin/includes/plugin.php';
}
$plugins = array();
foreach ( get_plugins() as $file => $p ) {
	$slug = dirname( $file );
	if ( in_array( $slug, array( 'woocommerce', 'woo-order-export-lite', 'updraftplus' ), true ) ) {
		$plugins[ $slug ] = array( 'version' => $p['Version'], 'active' => is_plugin_active( $file ) );
	}
}

function caas_file_meta( $path ) {
	$st = @stat( $path );
	return array(
		'name'   => basename( $path ),
		'bytes'  => $st ? $st['size'] : null,
		'mode'   => $st ? substr( sprintf( '%o', $st['mode'] ), -4 ) : null,
		'uid'    => $st ? $st['uid'] : null,
		'mtime'  => $st ? gmdate( 'c', $st['mtime'] ) : null,
		'sha256' => is_file( $path ) ? substr( hash_file( 'sha256', $path ), 0, 12 ) : null,
	);
}

function caas_list_dir( $dir ) {
	$out = array();
	if ( ! is_dir( $dir ) ) {
		return $out;
	}
	foreach ( scandir( $dir ) as $f ) {
		if ( '.' === $f || '..' === $f ) {
			continue;
		}
		$out[] = caas_file_meta( "$dir/$f" );
	}
	return $out;
}

// Advanced Order Export: the export menu and its AJAX gate.
$export_tmp = WP_PLUGIN_DIR . '/woo-order-export-lite/tmp';
$export     = array(
	'menu_rule'   => 'manage_woocommerce, or export_woocommerce_orders, or view_woocommerce_reports (woe_current_user_can_export filter)',
	'filter_hook' => has_filter( 'woe_current_user_can_export' ) ? 'customised' : 'default',
	'plugin_tmp'  => caas_list_dir( $export_tmp ),
	'scheduled_jobs' => count( (array) get_option( 'woocommerce-order-export-cron', array() ) ),
);

// UpdraftPlus: capability, storage folder, protection files, encryption setting.
$updraft = null;
if ( class_exists( 'UpdraftPlus_Options' ) ) {
	global $updraftplus;
	$dir     = $updraftplus->backups_dir_location();
	$history = class_exists( 'UpdraftPlus_Backup_History' ) ? UpdraftPlus_Backup_History::get_history() : array();
	krsort( $history );
	$latest = null;
	foreach ( $history as $ts => $set ) {
		if ( ! empty( $set['db'] ) ) {
			$latest = array( 'timestamp' => (int) $ts, 'db_files' => array_values( (array) $set['db'] ) );
			break;
		}
	}
	$htaccess = is_file( "$dir/.htaccess" ) ? trim( file_get_contents( "$dir/.htaccess" ) ) : null;
	$updraft  = array(
		'capability'          => apply_filters( 'option_page_capability_updraft-options-group', 'manage_options' ),
		'can_manage_filter'   => has_filter( 'updraft_user_can_manage' ) ? 'customised' : 'default',
		'dir'                 => str_replace( ABSPATH, '', $dir ),
		'dir_under_webroot'   => 0 === strpos( $dir, ABSPATH ),
		'htaccess'            => $htaccess,
		'files'               => caas_list_dir( $dir ),
		'latest_db_backup'    => $latest,
		'encryption_phrase_set' => '' !== (string) UpdraftPlus_Options::get_updraft_option( 'updraft_encryptionphrase' ),
		'remote_storage'      => (array) UpdraftPlus_Options::get_updraft_option( 'updraft_service' ),
	);
}

// MariaDB data-at-rest encryption, as the server reports it.
global $wpdb;
$vars = array();
foreach ( (array) $wpdb->get_results( "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('innodb_encrypt_tables','innodb_encrypt_log','innodb_encrypt_temporary_tables','encrypt_binlog','encrypt_tmp_files','aria_encrypt_tables','file_key_management_filename','have_ssl','version')", ARRAY_A ) as $row ) {
	$vars[ $row['Variable_name'] ] = $row['Value'];
}
$key_plugins = $wpdb->get_col( "SELECT PLUGIN_NAME FROM information_schema.PLUGINS WHERE PLUGIN_TYPE = 'ENCRYPTION' AND PLUGIN_STATUS = 'ACTIVE'" );
$encrypted_ts = $wpdb->get_var( 'SELECT COUNT(*) FROM information_schema.INNODB_TABLESPACES_ENCRYPTION WHERE ENCRYPTION_SCHEME <> 0' );

$facts = array(
	'collected_at' => gmdate( 'c' ),
	'wordpress'    => get_bloginfo( 'version' ),
	'hpos'         => class_exists( OrderUtil::class ) && OrderUtil::custom_orders_table_usage_is_enabled(),
	'plugins'      => $plugins,
	'users'        => $users,
	'roles'        => $roles,
	'synthetic_order_ids' => array_map( 'intval', $synthetic ),
	'export'       => $export,
	'updraft'      => $updraft,
	'mariadb'      => array(
		'variables'             => $vars,
		'encryption_plugins'    => $key_plugins,
		'encrypted_tablespaces' => null === $encrypted_ts ? null : (int) $encrypted_ts,
	),
);

echo "CAAS-JSON-BEGIN\n" . wp_json_encode( $facts, JSON_PRETTY_PRINT ) . "\nCAAS-JSON-END\n";
