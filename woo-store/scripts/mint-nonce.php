<?php
/**
 * Test helper: mints a WordPress nonce for the account whose logged-in cookie
 * is in the CAAS_COOKIE environment variable, bound to that browser session.
 *
 * The pilot uses this to give a non-admin account a *valid* UpdraftPlus
 * download nonce, so the check proves the capability gate (not just the
 * missing nonce) is what blocks them.
 *
 * Usage: CAAS_COOKIE=<value> wp eval-file /scripts/mint-nonce.php <action>
 */

$cookie = getenv( 'CAAS_COOKIE' );
$action = isset( $args[0] ) ? $args[0] : '';
$parsed = $cookie ? wp_parse_auth_cookie( $cookie, 'logged_in' ) : false;
$user   = $parsed ? get_user_by( 'login', $parsed['username'] ) : false;

if ( ! $user || '' === $action ) {
	echo "CAAS-JSON-BEGIN\n" . wp_json_encode( array( 'error' => 'no valid cookie or action' ) ) . "\nCAAS-JSON-END\n";
	return;
}

$_COOKIE[ LOGGED_IN_COOKIE ] = $cookie; // wp_create_nonce() binds to this session token
wp_set_current_user( $user->ID );
echo "CAAS-JSON-BEGIN\n" . wp_json_encode( array( 'nonce' => wp_create_nonce( $action ) ) ) . "\nCAAS-JSON-END\n";
