#!/bin/sh
# Installs and configures the private pilot store. Runs inside the wpcli
# container (npm run store:setup). Idempotent: safe to rerun.
set -eu

log() { printf '\n==> %s\n' "$*"; }

log "Waiting for the WordPress files"
i=0
until [ -f /var/www/html/wp-config.php ]; do
  i=$((i + 1)); [ "$i" -gt 60 ] && { echo "wp-config.php never appeared"; exit 1; }
  sleep 2
done

if ! wp core is-installed 2>/dev/null; then
  log "Installing WordPress"
  wp core install \
    --url="$WOO_URL" \
    --title="KedaiMaju Woo Pilot (private test store)" \
    --admin_user="$WOO_ADMIN_USER" \
    --admin_password="$WOO_ADMIN_PASSWORD" \
    --admin_email="pilot-admin@example.com" \
    --skip-email
fi

log "Site settings"
wp option update blog_public 0            # discourage search engines
wp rewrite structure '/%postname%/' --hard
wp plugin delete akismet hello >/dev/null 2>&1 || true

log "Plugins: WooCommerce, Advanced Order Export (lite), UpdraftPlus"
for slug in woocommerce woo-order-export-lite updraftplus; do
  # The wordpress.org API occasionally answers "not found" for a real plugin; retry.
  n=0
  until wp plugin is-installed "$slug"; do
    n=$((n + 1)); [ "$n" -gt 3 ] && { echo "Could not install $slug"; exit 1; }
    wp plugin install "$slug" || sleep 3
  done
  wp plugin activate "$slug"
done

log "Store settings"
wp option update woocommerce_currency MYR
wp option update woocommerce_default_country "MY:SGR"
wp option update woocommerce_store_address "No. 1, Jalan Contoh 1"
wp option update woocommerce_store_city "Kajang"
wp option update woocommerce_store_postcode "43000"
wp option update woocommerce_coming_soon no
wp option update woocommerce_onboarding_profile '{"skipped":true}' --format=json
wp option update woocommerce_cod_settings '{"enabled":"yes","title":"Cash on delivery"}' --format=json

ensure_user() { # login role password email
  if wp user get "$1" --field=ID >/dev/null 2>&1; then
    wp user update "$1" --role="$2" --user_pass="$3" --skip-email >/dev/null
  else
    wp user create "$1" "$4" --role="$2" --user_pass="$3" --display_name="$1" >/dev/null
  fi
  echo "  $1 -> $2"
}

log "Test accounts (passwords from .env)"
wp user update "$WOO_ADMIN_USER" --user_pass="$WOO_ADMIN_PASSWORD" --skip-email >/dev/null
echo "  $WOO_ADMIN_USER -> administrator"
ensure_user "$WOO_MANAGER_USER"  shop_manager "$WOO_MANAGER_PASSWORD"  pilot-manager@example.com
ensure_user "$WOO_EDITOR_USER"   editor       "$WOO_EDITOR_PASSWORD"   pilot-editor@example.com
ensure_user "$WOO_CUSTOMER_USER" customer     "$WOO_CUSTOMER_PASSWORD" pilot-customer@example.com

log "Seeding fictional products, customers and orders"
wp eval-file /scripts/seed.php

log "Done. Store: $WOO_URL  (admin: $WOO_URL/wp-admin)"
