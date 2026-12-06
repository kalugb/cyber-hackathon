<?php
/**
 * Seeds the pilot store with FICTIONAL products, customers and orders.
 * Run through: wp eval-file /scripts/seed.php  (setup.sh does this).
 *
 * Every record is synthetic: example.com emails, "Jalan Contoh" (Example
 * Street) addresses, +60 10-000 phone numbers, and each order is tagged with
 * the meta key _caas_synthetic so it can never be mistaken for real data.
 * Idempotent: does nothing if the store is already seeded.
 */

if ( get_option( 'caas_pilot_seeded' ) ) {
	WP_CLI::log( 'Already seeded; skipping.' );
	return;
}

mt_srand( 20261206 ); // same data on every machine
add_filter( 'pre_wp_mail', '__return_false' ); // no order emails to fictional customers (and no mail server)

$catalogue = array(
	array( 'Kopi O Pek Premium 1kg', '32.90' ),
	array( 'Sambal Bilis Homemade', '15.90' ),
	array( 'Kuih Bahulu Box (20 pcs)', '18.00' ),
	array( 'Teh Tarik 3-in-1 (30 sachets)', '24.50' ),
	array( 'Batik Scarf Terengganu', '89.00' ),
	array( 'Dodol Durian 500g', '22.00' ),
	array( 'Rempah Rendang Paste', '12.90' ),
	array( 'Keropok Lekor Frozen 1kg', '19.50' ),
);

$product_ids = array();
foreach ( $catalogue as $i => $item ) {
	$p = new WC_Product_Simple();
	$p->set_name( $item[0] );
	$p->set_regular_price( $item[1] );
	$p->set_sku( sprintf( 'KM-%03d', $i + 1 ) );
	$p->set_status( 'publish' );
	$p->set_manage_stock( true );
	$p->set_stock_quantity( 200 );
	$product_ids[] = $p->save();
}

$first = array( 'Aisyah', 'Ahmad', 'Mei Ling', 'Wei Jie', 'Kavitha', 'Arjun', 'Farah', 'Daniel', 'Priya', 'Jun Hao', 'Amirah', 'Ravi' );
$last  = array( 'Ismail', 'Rahman', 'Tan', 'Lim', 'Subramaniam', 'Yusof', 'Wong', 'Krishnan', 'Hassan', 'Chong' );
$towns = array(
	array( '43000', 'Kajang', 'SGR' ),
	array( '47301', 'Petaling Jaya', 'SGR' ),
	array( '50450', 'Kuala Lumpur', 'KUL' ),
	array( '10200', 'George Town', 'PNG' ),
	array( '80100', 'Johor Bahru', 'JHR' ),
);

function caas_fake_address( $towns ) {
	$t = $towns[ mt_rand( 0, count( $towns ) - 1 ) ];
	return array(
		'address_1' => sprintf( 'No. %d, Jalan Contoh %d', mt_rand( 1, 199 ), mt_rand( 1, 30 ) ),
		'address_2' => 'Taman Demo',
		'postcode'  => $t[0],
		'city'      => $t[1],
		'state'     => $t[2],
		'country'   => 'MY',
	);
}

// Customers: the pilot_customer login plus 12 fictional shoppers.
$customer_ids = array();
$pilot_customer = get_user_by( 'login', getenv( 'WOO_CUSTOMER_USER' ) ?: 'pilot_customer' );
if ( $pilot_customer ) {
	$customer_ids[] = $pilot_customer->ID;
}
for ( $i = 0; $i < 12; $i++ ) {
	$fn    = $first[ $i % count( $first ) ];
	$ln    = $last[ mt_rand( 0, count( $last ) - 1 ) ];
	$email = strtolower( preg_replace( '/[^a-z]+/i', '.', "$fn.$ln" ) ) . ".$i@example.com";
	$id    = wc_create_new_customer( $email, '', wp_generate_password( 24 ) );
	if ( is_wp_error( $id ) ) {
		WP_CLI::warning( $id->get_error_message() );
		continue;
	}
	$c    = new WC_Customer( $id );
	$addr = caas_fake_address( $towns );
	$c->set_first_name( $fn );
	$c->set_last_name( $ln );
	$c->set_billing_first_name( $fn );
	$c->set_billing_last_name( $ln );
	$c->set_billing_email( $email );
	$c->set_billing_phone( sprintf( '+60 10-000 %04d', mt_rand( 0, 9999 ) ) );
	foreach ( $addr as $k => $v ) {
		$c->{"set_billing_$k"}( $v );
		$c->{"set_shipping_$k"}( $v );
	}
	$c->save();
	$customer_ids[] = $id;
}

// Orders: 30 synthetic orders spread across those customers.
$statuses = array( 'processing', 'processing', 'completed', 'completed', 'on-hold', 'pending' );
for ( $i = 0; $i < 30; $i++ ) {
	$cid   = $customer_ids[ mt_rand( 0, count( $customer_ids ) - 1 ) ];
	$c     = new WC_Customer( $cid );
	$order = wc_create_order( array( 'customer_id' => $cid ) );
	$lines = mt_rand( 1, 3 );
	for ( $l = 0; $l < $lines; $l++ ) {
		$order->add_product( wc_get_product( $product_ids[ mt_rand( 0, count( $product_ids ) - 1 ) ] ), mt_rand( 1, 3 ) );
	}
	$addr = caas_fake_address( $towns );
	$billing = array_merge(
		$addr,
		array(
			'first_name' => $c->get_first_name() ?: 'Pilot',
			'last_name'  => $c->get_last_name() ?: 'Customer',
			'email'      => $c->get_email(),
			'phone'      => sprintf( '+60 10-000 %04d', mt_rand( 0, 9999 ) ),
		)
	);
	$order->set_address( $billing, 'billing' );
	$order->set_address( $addr, 'shipping' );
	$order->set_payment_method( 'cod' );
	$order->set_payment_method_title( 'Cash on delivery' );
	$order->set_customer_note( 'SYNTHETIC TEST ORDER - CaaS pilot' );
	$order->update_meta_data( '_caas_synthetic', '1' );
	$order->calculate_totals();
	$order->set_date_created( time() - mt_rand( 0, 60 ) * DAY_IN_SECONDS );
	$order->update_status( $statuses[ mt_rand( 0, count( $statuses ) - 1 ) ], 'Seeded by CaaS pilot.' );
	$order->save();
}

update_option( 'caas_pilot_seeded', gmdate( 'c' ) );
WP_CLI::success( sprintf( 'Seeded %d products, %d customers, 30 orders (all fictional).', count( $product_ids ), count( $customer_ids ) ) );
