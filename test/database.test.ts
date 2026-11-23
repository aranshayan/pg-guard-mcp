import { readFile } from 'node:fs/promises';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parseConfig } from '../src/config.js';
import { runSelect, withReadOnly } from '../src/db.js';
import { BASE_CONFIG, makeHarness, type Harness } from './helpers.js';

let h: Harness;

beforeAll(async () => {
  h = await makeHarness();
});

afterAll(async () => {
  await h.close();
});

function pgCode(err: unknown): string | undefined {
  return (err as { code?: string }).code;
}

describe('database layer, with the SQL guard bypassed', () => {
  // These call the executor directly, so they prove the second line of
  // defence holds even if the parser checks had a hole.
  const cfg = parseConfig(BASE_CONFIG);

  it('refuses writes inside the READ ONLY transaction (SQLSTATE 25006)', async () => {
    const attempt = withReadOnly(h.pool, cfg, (c) => c.query("UPDATE app.accounts SET balance = 0"));
    await expect(attempt).rejects.toSatisfy((e) => pgCode(e) === '25006');
    const ddl = withReadOnly(h.pool, cfg, (c) => c.query('CREATE TABLE app.should_not_exist (id int)'));
    await expect(ddl).rejects.toSatisfy((e) => pgCode(e) === '25006');
  });

  it('cannot switch the transaction back to read-write', async () => {
    const attempt = withReadOnly(h.pool, cfg, async (c) => {
      await c.query('SET TRANSACTION READ WRITE');
    });
    await expect(attempt).rejects.toSatisfy((e) => pgCode(e) === '25001');
  });

  it('never commits: even a COMMIT inside the callback leaves nothing behind', async () => {
    await withReadOnly(h.pool, cfg, (c) => c.query('COMMIT')).catch(() => undefined);
    const { rows } = await h.pool.query<{ n: number }>('SELECT count(*)::int AS n FROM app.accounts WHERE balance = 0');
    expect(rows[0]?.n).toBe(0);
  });

  it('refuses multiple statements at the protocol level', async () => {
    const attempt = withReadOnly(h.pool, cfg, (c) => runSelect(c, cfg, 'SELECT 1; SELECT 2', 10));
    await expect(attempt).rejects.toSatisfy((e) => pgCode(e) === '42601');
  });

  it('cancels a slow query that the guard would allow (SQLSTATE 57014)', async () => {
    const started = performance.now();
    const attempt = withReadOnly(h.pool, cfg, (c) =>
      runSelect(c, cfg, 'SELECT count(*) FROM generate_series(1, 1000000000)', 10),
    );
    await expect(attempt).rejects.toSatisfy((e) => pgCode(e) === '57014');
    expect(performance.now() - started).toBeLessThan(5_000);
  });

  it('returns connections to the pool in a usable state after errors', async () => {
    for (let i = 0; i < 6; i++) {
      await withReadOnly(h.pool, cfg, (c) => c.query('SELECT 1/0')).catch(() => undefined);
    }
    const { rows } = await h.pool.query<{ transaction_read_only: string }>('SHOW transaction_read_only');
    expect(rows[0]?.transaction_read_only).toBe('on');
    expect(h.pool.totalCount).toBeLessThanOrEqual(4);
  });
});

describe('query tool', () => {
  it('runs a SELECT and returns typed columns', async () => {
    const r = await h.db.query('SELECT id, full_name, country FROM customers ORDER BY id');
    expect(r.rows).toEqual([
      { id: 1, full_name: 'Ada Byron', country: 'GB' },
      { id: 2, full_name: 'Alan Turing', country: 'GB' },
      { id: 3, full_name: 'Grace Hopper', country: 'US' },
    ]);
    expect(r.columns.map((c) => c.type)).toEqual(['integer', 'text', 'text']);
    expect(r.truncated).toBe(false);
  });

  it('caps rows and reports truncation', async () => {
    const byDefault = await h.db.query('SELECT id FROM payments');
    expect(byDefault.rowCount).toBe(50);
    expect(byDefault.truncated).toBe(true);

    const explicit = await h.db.query('SELECT id FROM payments ORDER BY id', 5);
    expect(explicit.rows.map((r) => r.id)).toEqual(['1', '2', '3', '4', '5']);

    const overMax = await h.db.query('SELECT id FROM payments', 10_000);
    expect(overMax.rowCount).toBe(200);
  });

  it('does not add LIMIT to the SQL, so trailing comments cannot break it', async () => {
    const r = await h.db.query('SELECT id FROM payments -- trailing comment', 3);
    expect(r.rowCount).toBe(3);
  });

  it('rejects pg_sleep before it reaches the database', async () => {
    const started = performance.now();
    await expect(h.db.query('SELECT pg_sleep(30)')).rejects.toThrow(/pg_sleep\(\) is not allowed/);
    expect(performance.now() - started).toBeLessThan(1_000);
  });

  it('rejects writes and multi-statement strings', async () => {
    await expect(h.db.query('DELETE FROM accounts')).rejects.toThrow(/Only SELECT/);
    await expect(h.db.query('SELECT 1; DROP TABLE accounts')).rejects.toThrow(/Exactly one statement/);
    await expect(h.db.query('WITH d AS (DELETE FROM accounts RETURNING *) SELECT * FROM d')).rejects.toThrow(
      /DELETE/,
    );
  });

  it('rejects superuser-only file access even though the test role is a superuser', async () => {
    await expect(h.db.query("SELECT pg_read_file('postgresql.conf')")).rejects.toThrow(/not allowed/);
    await expect(h.db.query("SELECT query_to_xml('SELECT * FROM internal.api_keys', true, true, '')")).rejects.toThrow(
      /not allowed/,
    );
  });
});

describe('table allow and deny lists', () => {
  it('resolves unqualified names through the configured search_path', async () => {
    const r = await h.db.query('SELECT count(*)::int AS n FROM accounts');
    expect(r.rows).toEqual([{ n: 3 }]);
  });

  it('refuses tables outside the allow list', async () => {
    await expect(h.db.query('SELECT * FROM internal.api_keys')).rejects.toThrow(/not on the allow list/);
  });

  it('refuses system catalogs, including ones reached without a schema', async () => {
    // pg_catalog is always searched first, so this would otherwise list every
    // session's current SQL.
    await expect(h.db.query('SELECT query FROM pg_stat_activity')).rejects.toThrow(
      /pg_catalog\.pg_stat_activity" is not on the allow list/,
    );
    await expect(h.db.query('SELECT * FROM pg_catalog.pg_roles')).rejects.toThrow(/not on the allow list/);
    await expect(h.db.query('SELECT * FROM information_schema.tables')).rejects.toThrow(/not on the allow list/);
  });

  it('refuses unknown tables without revealing anything else', async () => {
    await expect(h.db.query('SELECT * FROM nope')).rejects.toThrow(/does not exist/);
  });

  it('lets the deny list win over the allow list', async () => {
    const strict = await makeHarness({ tables: { allow: ['app.*'], deny: ['app.payments'] } });
    try {
      await expect(strict.db.query('SELECT * FROM payments')).rejects.toThrow(/not on the allow list/);
      await expect(strict.db.query('SELECT * FROM accounts a JOIN (SELECT 1 FROM app.payments) p ON true')).rejects.toThrow(
        /app\.payments/,
      );
      expect((await strict.db.listTables()).map((t) => t.name)).not.toContain('payments');
    } finally {
      await strict.close();
    }
  });
});

describe('column masking', () => {
  it('redacts masked columns in SELECT *, keeping NULLs as NULL', async () => {
    const r = await h.db.query('SELECT * FROM customers ORDER BY id');
    expect(r.rows[0]).toEqual({ id: 1, full_name: 'Ada Byron', email: '[masked]', phone: '[masked]', country: 'GB' });
    expect(r.rows[2]?.email).toBeNull();
    expect(r.columns.filter((c) => c.masked).map((c) => c.name)).toEqual(['email', 'phone']);
  });

  it('follows the source column through aliases, joins, subqueries and CTEs', async () => {
    const queries = [
      'SELECT email AS contact FROM customers',
      'SELECT c.email AS x, a.iban AS y FROM customers c JOIN accounts a ON a.customer_id = c.id',
      'SELECT * FROM (SELECT id, email FROM customers) s',
      'WITH x AS (SELECT * FROM accounts) SELECT iban AS account_number FROM x',
    ];
    for (const sql of queries) {
      const r = await h.db.query(sql);
      const text = JSON.stringify(r.rows);
      expect(text, sql).not.toMatch(/@example\.com|GB82|DE89|\+44/);
      expect(text, sql).toContain('[masked]');
    }
  });

  it('masks by column name in views, where the source table is not reported', async () => {
    const r = await h.db.query('SELECT * FROM customer_overview ORDER BY id');
    expect(r.rows[0]?.email).toBe('[masked]');
  });

  it('refuses to filter on a masked column, which would leak it through row counts', async () => {
    await expect(h.db.query("SELECT count(*) FROM customers WHERE email LIKE 'a%'")).rejects.toThrow(/masked/);
  });

  it('refuses an exact-match probe through NATURAL JOIN', async () => {
    // Without the NATURAL JOIN rule this returns Ada's id, confirming her email.
    await expect(
      h.db.query("SELECT id FROM customers NATURAL JOIN (SELECT 'ada@example.com'::text AS email) p"),
    ).rejects.toThrow(/NATURAL JOIN/);
    const unmasked = await makeHarness({ masking: { columns: [] } });
    try {
      const r = await unmasked.db.query(
        "SELECT id FROM customers NATURAL JOIN (SELECT 'ada@example.com'::text AS email) p",
      );
      expect(r.rows).toEqual([{ id: 1 }]);
    } finally {
      await unmasked.close();
    }
  });

  it('flags masked columns in describe_table and hides their defaults', async () => {
    const d = await h.db.describeTable('customers');
    expect(d.schema).toBe('app');
    expect(d.columns.filter((c) => c.masked).map((c) => c.name)).toEqual(['email', 'phone']);
    expect(d.primaryKey).toEqual(['id']);
  });
});

describe('catalog tools', () => {
  it('list_tables only shows allowed tables', async () => {
    const tables = await h.db.listTables();
    expect(tables.map((t) => `${t.schema}.${t.name}`)).toEqual([
      'app.accounts',
      'app.customer_overview',
      'app.customers',
      'app.payments',
    ]);
    expect(tables.find((t) => t.name === 'customers')?.comment).toBe('Retail banking customers');
  });

  it('describe_table reports keys and indexes', async () => {
    const d = await h.db.describeTable('app.accounts');
    expect(d.foreignKeys).toEqual([{ columns: ['customer_id'], references: 'app.customers(id)' }]);
    expect(d.indexes.map((i) => i.name)).toContain('accounts_customer_idx');
  });

  it('describe_table refuses tables outside the allow list', async () => {
    await expect(h.db.describeTable('internal.api_keys')).rejects.toThrow(/not on the allow list/);
    await expect(h.db.describeTable('pg_authid')).rejects.toThrow(/not on the allow list/);
    await expect(h.db.describeTable('a.b.c')).rejects.toThrow(/not a valid table name/);
  });

  it('explain returns a plan without running the query', async () => {
    const plan = (await h.db.explain('SELECT * FROM payments WHERE account_id = 10')) as { Plan: { 'Node Type': string } }[];
    expect(plan[0]?.Plan['Node Type']).toBeDefined();
    await expect(h.db.explain('SELECT * FROM internal.api_keys')).rejects.toThrow(/allow list/);
    await expect(h.db.explain('DELETE FROM payments')).rejects.toThrow(/Only SELECT/);
  });
});

describe('audit log', () => {
  it('records allowed, rejected and failed calls, one JSON object per line', async () => {
    const a = await makeHarness();
    try {
      await a.db.query('SELECT id, email FROM customers');
      await a.db.query('DELETE FROM customers').catch(() => undefined);
      await a.db.query('SELECT 1/0').catch(() => undefined);
      const entries = await a.readAudit();
      expect(entries.map((e) => [e.tool, e.decision])).toEqual([
        ['query', 'allowed'],
        ['query', 'rejected'],
        ['query', 'error'],
      ]);
      expect(entries[0]).toMatchObject({ tables: ['app.customers'], rowCount: 3, truncated: false });
      expect(entries[1]?.reason).toMatch(/Only SELECT/);
      expect(entries[2]?.errorCode).toBe('22012');
      for (const e of entries) expect(typeof e.ts).toBe('string');
    } finally {
      await a.close();
    }
  });

  it('never writes result values to the log', async () => {
    const a = await makeHarness({ masking: { columns: [] } });
    try {
      const r = await a.db.query('SELECT full_name, email FROM customers');
      expect(JSON.stringify(r.rows)).toContain('ada@example.com');
      const raw = await readFile(a.auditPath, 'utf8');
      expect(raw).not.toContain('ada@example.com');
      expect(raw).not.toContain('Ada Byron');
    } finally {
      await a.close();
    }
  });

  it('appends rather than overwrites', async () => {
    const a = await makeHarness();
    try {
      await Promise.all(Array.from({ length: 10 }, (_, i) => a.db.query(`SELECT ${i} AS n`)));
      expect(await a.readAudit()).toHaveLength(10);
    } finally {
      await a.close();
    }
  });
});
