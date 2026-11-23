import { describe, expect, it } from 'vitest';
import { parseConfig } from '../src/config.js';
import { checkSql, type GuardPolicy } from '../src/guard.js';

const cfg = parseConfig({ masking: { columns: ['email', 'phone', 'iban'] } });
const policy: GuardPolicy = {
  deniedFunctions: cfg.functions.deny,
  allowedFunctions: cfg.functions.allow,
  maskedColumns: new Set(cfg.masking.columns),
  maxSqlLength: cfg.limits.maxSqlLength,
};
const noMasking: GuardPolicy = { ...policy, maskedColumns: new Set() };

async function reason(sql: string, p = policy): Promise<string> {
  const r = await checkSql(sql, p);
  if (r.ok) throw new Error(`expected rejection, but the guard allowed: ${sql}`);
  return r.reason;
}

async function allowed(sql: string, p = policy) {
  const r = await checkSql(sql, p);
  if (!r.ok) throw new Error(`expected ${sql} to be allowed, got: ${r.reason}`);
  return r.relations;
}

describe('statement shape', () => {
  it.each([
    ['DELETE FROM customers', /Only SELECT/],
    ["INSERT INTO customers VALUES (9, 'x', null, null, 'GB')", /Only SELECT/],
    ['UPDATE accounts SET balance = 0', /Only SELECT/],
    ['DROP TABLE customers', /Only SELECT/],
    ['CREATE TABLE t (id int)', /Only SELECT/],
    ['TRUNCATE payments', /Only SELECT/],
    ["SET statement_timeout = '1h'", /Only SELECT/],
    ['COPY customers TO STDOUT', /Only SELECT/],
    ['BEGIN', /Only SELECT/],
    ['GRANT ALL ON customers TO public', /Only SELECT/],
    ['VACUUM customers', /Only SELECT/],
    ['EXPLAIN ANALYZE DELETE FROM customers', /Only SELECT/],
    ['DO $$ BEGIN DELETE FROM customers; END $$', /Only SELECT/],
    ['CALL do_something()', /Only SELECT/],
  ])('rejects %s', async (sql, expected) => {
    expect(await reason(sql)).toMatch(expected);
  });

  it.each([
    'SELECT 1; DROP TABLE customers',
    'SELECT 1; SELECT 2',
    'SELECT 1;;SELECT 2',
    "SELECT 1; COMMIT; BEGIN READ WRITE; DELETE FROM customers",
  ])('rejects multiple statements: %s', async (sql) => {
    expect(await reason(sql)).toMatch(/Exactly one statement/);
  });

  it('rejects data-modifying CTEs', async () => {
    expect(await reason('WITH d AS (DELETE FROM customers RETURNING id) SELECT * FROM d')).toMatch(/DELETE/);
    expect(await reason('WITH u AS (UPDATE accounts SET balance = 0 RETURNING id) SELECT 1')).toMatch(/UPDATE/);
    expect(
      await reason("WITH a AS (SELECT 1), i AS (INSERT INTO t VALUES (1) RETURNING *) SELECT * FROM a"),
    ).toMatch(/INSERT/);
  });

  it('rejects SELECT INTO and row locks, including in subqueries', async () => {
    expect(await reason('SELECT * INTO copy_of_customers FROM customers')).toMatch(/INTO/);
    expect(await reason('SELECT * FROM accounts FOR UPDATE')).toMatch(/locking/i);
    expect(await reason('SELECT * FROM (SELECT id FROM accounts FOR SHARE) s')).toMatch(/locking/i);
  });

  it('rejects unparseable and empty input', async () => {
    expect(await reason('SELEC 1')).toMatch(/Could not parse/);
    expect(await reason('   ')).toMatch(/Empty/);
    expect(await reason('-- just a comment')).toMatch(/Exactly one statement/);
  });

  it('rejects queries over the length limit', async () => {
    expect(await reason(`SELECT ${'1 + '.repeat(10_000)}1`)).toMatch(/longer than/);
  });
});

describe('dangerous functions', () => {
  it.each([
    'SELECT pg_sleep(10)',
    'SELECT pg_catalog.pg_sleep(10)',
    'SELECT * FROM pg_sleep(10)',
    "SELECT pg_sleep_for('10 seconds')",
    'SELECT id FROM customers WHERE pg_sleep(1) IS NULL',
    "SELECT pg_read_file('/etc/passwd')",
    "SELECT pg_ls_dir('.')",
    'SELECT pg_advisory_lock(1)',
    'SELECT pg_terminate_backend(1)',
    'SELECT pg_reload_conf()',
    "SELECT set_config('default_transaction_read_only', 'off', false)",
    "SELECT current_setting('data_directory')",
    "SELECT nextval('payments_id_seq')",
    "SELECT lo_import('/etc/passwd')",
    "SELECT dblink('host=localhost', 'DELETE FROM customers')",
    "SELECT query_to_xml('SELECT * FROM internal.api_keys', true, true, '')",
    "SELECT * FROM ts_stat('SELECT secret::tsvector FROM internal.api_keys')",
    "SELECT * FROM crosstab('SELECT * FROM internal.api_keys')",
  ])('rejects %s', async (sql) => {
    expect(await reason(sql)).toMatch(/not allowed/);
  });

  it('keeps a few harmless pg_ functions available', async () => {
    await allowed('SELECT pg_typeof(1), pg_size_pretty(1024::bigint)');
  });
});

describe('masked columns', () => {
  it.each([
    'SELECT id FROM customers WHERE email LIKE \'a%\'',
    "SELECT id FROM customers WHERE email = 'ada@example.com'",
    'SELECT lower(email) FROM customers',
    'SELECT email::text FROM customers',
    "SELECT email || '' FROM customers",
    "SELECT coalesce(email, '') FROM customers",
    'SELECT max(email) FROM customers',
    "SELECT string_agg(email, ',') FROM customers",
    'SELECT length(iban) FROM accounts',
    'SELECT id FROM customers ORDER BY email',
    'SELECT count(*) FROM customers GROUP BY phone',
    'SELECT row_number() OVER (PARTITION BY email) FROM customers',
    'SELECT c.id FROM customers c JOIN customers d ON c.email = d.email',
    'SELECT id FROM customers JOIN other USING (email)',
    'SELECT (SELECT email FROM customers LIMIT 1)',
    'SELECT id FROM customers WHERE EXISTS (SELECT email FROM customers)',
    'SELECT id FROM customers WHERE id IN (SELECT id FROM customers WHERE phone IS NOT NULL)',
    'SELECT ARRAY(SELECT iban FROM accounts)',
  ])('rejects use of a masked column outside plain output: %s', async (sql) => {
    expect(await reason(sql)).toMatch(/masked|Masked/);
  });

  it('rejects whole-row references that would serialise masked columns', async () => {
    expect(await reason('SELECT c FROM customers c')).toMatch(/whole-row/);
    expect(await reason('SELECT row_to_json(c) FROM customers c')).toMatch(/whole-row/);
    expect(await reason('SELECT to_jsonb(customers) FROM customers')).toMatch(/whole-row/);
    expect(await reason('SELECT to_jsonb(c.*) FROM customers c')).toMatch(/\*/);
    expect(await reason('SELECT (c).email FROM customers c')).toMatch(/whole-row|Masked/);
  });

  it('rejects renames that would hide a masked column from later checks', async () => {
    expect(await reason('WITH x AS (SELECT email AS e FROM customers) SELECT lower(e) FROM x')).toMatch(/Renaming/);
    expect(await reason('SELECT * FROM (SELECT email AS e FROM customers) s')).toMatch(/Renaming/);
    expect(await reason('SELECT lower(c) FROM customers AS t(a, b, c)')).toMatch(/alias list/);
    expect(await reason('WITH x(a, b) AS (SELECT id, email FROM customers) SELECT b FROM x')).toMatch(/alias list/);
  });

  it('rejects set operations that carry masked columns or *', async () => {
    expect(await reason("SELECT email FROM customers UNION SELECT 'x'")).toMatch(/masked|Masked/);
    expect(await reason('SELECT * FROM customers UNION ALL SELECT * FROM customers')).toMatch(/\*/);
    expect(
      await reason('WITH RECURSIVE r AS (SELECT email FROM customers UNION SELECT email FROM r) SELECT * FROM r'),
    ).toMatch(/masked|Masked/);
  });

  it('rejects ordering, grouping or de-duplicating by a masked output position', async () => {
    expect(await reason('SELECT email, id FROM customers ORDER BY 1')).toMatch(/ORDER BY/);
    expect(await reason('SELECT phone FROM customers GROUP BY 1')).toMatch(/GROUP BY/);
    expect(await reason('SELECT DISTINCT email FROM customers')).toMatch(/DISTINCT/);
  });

  it('rejects matching a masked column by name without naming it', async () => {
    expect(
      await reason("SELECT id FROM customers NATURAL JOIN (SELECT 'ada@example.com'::text AS email) p"),
    ).toMatch(/NATURAL JOIN/);
    expect(await reason('SELECT id FROM customers NATURAL JOIN accounts')).toMatch(/NATURAL JOIN/);
    expect(await reason("WITH p AS (SELECT 'ada@example.com' AS email) SELECT * FROM p")).toMatch(
      /only the masked column itself/,
    );
    expect(await reason("SELECT * FROM (SELECT 'x' AS Email) s")).toMatch(/only the masked column itself/);
  });

  it('rejects ordering or grouping by the alias of a masked column', async () => {
    expect(await reason('SELECT id, email AS e FROM customers ORDER BY e LIMIT 1')).toMatch(/ORDER BY/);
    expect(await reason('SELECT email AS e, count(*) FROM customers GROUP BY e')).toMatch(/GROUP BY/);
    expect(await reason('SELECT iban AS x, count(*) FROM accounts GROUP BY GROUPING SETS ((x), ())')).toMatch(
      /GROUP BY/,
    );
  });

  it('allows masked columns as plain output, where the executor redacts them', async () => {
    await allowed('SELECT * FROM customers');
    await allowed('SELECT id, email, phone FROM customers WHERE country = \'GB\' ORDER BY id');
    await allowed('SELECT email AS contact FROM customers');
    await allowed('SELECT c.email, a.iban FROM customers c JOIN accounts a ON a.customer_id = c.id');
    await allowed('SELECT * FROM (SELECT id, email FROM customers) s');
    await allowed('WITH x AS (SELECT * FROM customers) SELECT * FROM x');
    await allowed('TABLE customers');
    await allowed('SELECT count(*) FROM customers');
    await allowed('SELECT id, email, 2 FROM customers ORDER BY 1, 3');
    await allowed('SELECT id AS e, email FROM customers ORDER BY e');
    await allowed("SELECT 'x' AS email");
    await allowed('SELECT * FROM (SELECT id, email AS email FROM customers) s');
  });

  it('allows things that only look risky when masking is off', async () => {
    await allowed('SELECT row_to_json(c) FROM customers c', noMasking);
    await allowed('SELECT lower(email) FROM customers ORDER BY email', noMasking);
    await allowed('SELECT * FROM customers UNION SELECT * FROM customers', noMasking);
    await allowed('SELECT * FROM customers NATURAL JOIN accounts', noMasking);
  });
});

describe('relation extraction', () => {
  it('reports every real table, qualified or not', async () => {
    expect(
      await allowed('SELECT * FROM customers c JOIN app.accounts a ON a.customer_id = c.id, LATERAL (SELECT 1 FROM payments) p'),
    ).toEqual([
      { schema: null, name: 'customers' },
      { schema: 'app', name: 'accounts' },
      { schema: null, name: 'payments' },
    ]);
  });

  it('finds tables hidden in subqueries, CTEs and set operations', async () => {
    const rels = await allowed(
      "WITH x AS (SELECT id FROM a) SELECT id FROM x WHERE id IN (SELECT id FROM b) UNION SELECT id FROM internal.c",
    );
    expect(rels).toEqual([
      { schema: null, name: 'a' },
      { schema: null, name: 'b' },
      { schema: 'internal', name: 'c' },
    ]);
  });

  it('does not treat a CTE name as a table, but only where the CTE is in scope', async () => {
    expect(await allowed('WITH api_keys AS (SELECT 1 AS id) SELECT * FROM api_keys')).toEqual([]);
    // The CTE lives inside the scalar subquery; the outer api_keys is a real table.
    expect(
      await allowed('SELECT (WITH api_keys AS (SELECT 1 AS id) SELECT id FROM api_keys), id FROM api_keys'),
    ).toEqual([{ schema: null, name: 'api_keys' }]);
    // Non-recursive CTEs cannot see siblings defined after them.
    expect(await allowed('WITH a AS (SELECT * FROM b), b AS (SELECT 1 AS id) SELECT * FROM a')).toEqual([
      { schema: null, name: 'b' },
    ]);
  });

  it('rejects cross-database names', async () => {
    expect(await reason('SELECT * FROM otherdb.public.customers')).toMatch(/Cross-database/);
  });
});
