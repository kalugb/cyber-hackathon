-- KedaiMaju demo shop schema.
-- DELIBERATELY INSECURE: this database is the scan target for the CaaS demo.
-- Every weakness below is planted on purpose and listed in answer-key.json.

-- VULN-04: passwords are stored as plain text (no bcrypt / argon2).
CREATE TABLE users (
  id          SERIAL PRIMARY KEY,
  email       TEXT        NOT NULL UNIQUE,
  password    TEXT        NOT NULL,
  full_name   TEXT        NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- VULN-05: IC numbers, phone numbers and addresses are stored unencrypted.
CREATE TABLE customers (
  id          SERIAL PRIMARY KEY,
  user_id     INTEGER     REFERENCES users(id) ON DELETE SET NULL,
  full_name   TEXT        NOT NULL,
  ic_number   TEXT        NOT NULL,
  phone       TEXT        NOT NULL,
  address     TEXT        NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE products (
  id           SERIAL PRIMARY KEY,
  name         TEXT    NOT NULL,
  description  TEXT    NOT NULL,
  price_cents  INTEGER NOT NULL,
  emoji        TEXT    NOT NULL
);

-- Sequential integer ids make the IDOR in /api/orders/[id] trivial to walk.
CREATE TABLE orders (
  id                SERIAL PRIMARY KEY,
  user_id           INTEGER     REFERENCES users(id) ON DELETE SET NULL,
  customer_id       INTEGER     NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  status            TEXT        NOT NULL DEFAULT 'paid',
  total_cents       INTEGER     NOT NULL,
  shipping_address  TEXT        NOT NULL,
  notes             TEXT,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE order_items (
  id                SERIAL PRIMARY KEY,
  order_id          INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  product_id        INTEGER NOT NULL REFERENCES products(id),
  quantity          INTEGER NOT NULL,
  unit_price_cents  INTEGER NOT NULL
);

INSERT INTO products (name, description, price_cents, emoji) VALUES
  ('Kopi O Pek Premium 1kg',     'Kampung-roasted robusta, ground fine for the morning kopi.', 3290, '☕'),
  ('Sambal Bilis Homemade',      'Small-batch sambal with crispy anchovies. Pedas sederhana.',   1590, '🌶️'),
  ('Kuih Bahulu Box (20 pcs)',   'Golden, fluffy, baked fresh every Friday.',                   1800, '🧁'),
  ('Teh Tarik 3-in-1 (30 sachets)','Creamy pulled-tea premix. Just add hot water.',             2450, '🍵'),
  ('Batik Scarf Terengganu',     'Hand-drawn batik on soft cotton voile, 180 x 70 cm.',         8900, '🧣'),
  ('Dodol Durian 500g',          'Sticky, rich, made with D24 durian.',                        2200, '🍈'),
  ('Rempah Rendang Paste',       'Grandma''s rendang spice paste, enough for 1kg of meat.',     1290, '🥘'),
  ('Keropok Lekor Frozen 1kg',   'Terengganu fish crackers, ready to fry.',                     1950, '🐟');
