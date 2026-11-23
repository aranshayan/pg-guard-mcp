/** Small banking-flavoured schema used by every test. */
export const SEED_SQL = `
DROP SCHEMA IF EXISTS app CASCADE;
DROP SCHEMA IF EXISTS internal CASCADE;
CREATE SCHEMA app;
CREATE SCHEMA internal;

CREATE TABLE app.customers (
  id         int PRIMARY KEY,
  full_name  text NOT NULL,
  email      text,
  phone      text,
  country    text NOT NULL
);
COMMENT ON TABLE app.customers IS 'Retail banking customers';

CREATE TABLE app.accounts (
  id          int PRIMARY KEY,
  customer_id int NOT NULL REFERENCES app.customers(id),
  iban        text NOT NULL,
  balance     numeric(12, 2) NOT NULL,
  opened_on   date NOT NULL
);
CREATE INDEX accounts_customer_idx ON app.accounts(customer_id);

CREATE TABLE app.payments (
  id          bigint PRIMARY KEY,
  account_id  int NOT NULL REFERENCES app.accounts(id),
  amount      numeric(12, 2) NOT NULL,
  created_at  timestamptz NOT NULL
);

CREATE TABLE internal.api_keys (
  id     int PRIMARY KEY,
  secret text NOT NULL
);

-- Unqualified "api_keys" in app must not be confused with internal.api_keys.
CREATE VIEW app.customer_overview AS
  SELECT c.id, c.full_name, c.email, count(a.id) AS accounts
    FROM app.customers c LEFT JOIN app.accounts a ON a.customer_id = c.id
   GROUP BY c.id;

INSERT INTO app.customers VALUES
  (1, 'Ada Byron',  'ada@example.com',   '+44 20 7946 0001', 'GB'),
  (2, 'Alan Turing','alan@example.com',  '+44 20 7946 0002', 'GB'),
  (3, 'Grace Hopper', NULL,              '+1 202 555 0103',  'US');

INSERT INTO app.accounts VALUES
  (10, 1, 'GB82WEST12345698765432', 1200.50, '2021-03-01'),
  (11, 2, 'GB33BUKB20201555555555',  300.00, '2022-07-15'),
  (12, 3, 'DE89370400440532013000', 9999.99, '2020-01-10');

INSERT INTO app.payments
SELECT g, 10 + (g % 3), (g % 500)::numeric, '2024-01-01'::timestamptz + g * interval '1 hour'
  FROM generate_series(1, 2500) g;

INSERT INTO internal.api_keys VALUES (1, 'sk_live_do_not_leak');
ANALYZE;
`;
