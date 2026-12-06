-- Fake data only. IC numbers use the unallocated state code 00, so none is a real MyKad.
CREATE TABLE users (
  id serial PRIMARY KEY,
  email text UNIQUE NOT NULL,
  password text NOT NULL -- planted: plain text
);
CREATE TABLE customers (
  id serial PRIMARY KEY,
  user_id int REFERENCES users(id),
  name text NOT NULL,
  ic_number text NOT NULL, -- planted: unencrypted
  address text NOT NULL    -- planted: unencrypted
);
CREATE TABLE orders (
  id serial PRIMARY KEY,
  user_id int REFERENCES users(id),
  total numeric(10,2) NOT NULL
);

INSERT INTO users (email, password)
SELECT 'user' || n || '@example.test', 'password' || n FROM generate_series(1, 50) n;

INSERT INTO customers (user_id, name, ic_number, address)
SELECT n, 'Customer ' || n,
       lpad((900101 + n)::text, 6, '0') || '-00-' || lpad((1000 + n)::text, 4, '0'),
       n || ' Jalan Contoh, 50000 Kuala Lumpur'
FROM generate_series(1, 50) n;

INSERT INTO orders (user_id, total) SELECT n, 10 + n FROM generate_series(1, 50) n;
