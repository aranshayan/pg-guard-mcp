import pg from 'pg';
import Cursor from 'pg-cursor';
import { matchesPattern, type Config } from './config.js';
import type { RelationRef } from './guard.js';

// Schemas that are refused unless the allow list names them explicitly.
// pg_catalog alone exposes other sessions' SQL (pg_stat_activity), role
// names, settings and function sources.
const SYSTEM_SCHEMAS = ['pg_catalog', 'information_schema', 'pg_toast'];

export class PolicyError extends Error {}

export interface ResolvedRelation {
  oid: number;
  schema: string;
  name: string;
}

export interface QueryResult {
  columns: { name: string; type: string; masked: boolean }[];
  rows: Record<string, unknown>[];
  rowCount: number;
  truncated: boolean;
}

export function createPool(connectionString: string, cfg: Config): pg.Pool {
  return new pg.Pool({
    connectionString,
    max: 4,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 10_000,
    application_name: 'pg-guard-mcp',
    // A second read-only switch at the session level, in case anything ever
    // runs outside the explicit READ ONLY transaction below.
    options: `-c default_transaction_read_only=on -c statement_timeout=${cfg.limits.statementTimeoutMs}`,
  });
}

/** Decides whether a schema-qualified table is reachable under the config. */
export function isTableAllowed(cfg: Config, schema: string, name: string): boolean {
  const full = `${schema}.${name}`.toLowerCase();
  const matches = (pattern: string) =>
    matchesPattern(pattern.includes('.') ? pattern : `${cfg.searchPath[0] ?? 'public'}.${pattern}`, full);
  if (cfg.tables.deny.some(matches)) return false;
  if (SYSTEM_SCHEMAS.includes(schema.toLowerCase())) {
    // System schemas need an explicit, non-wildcard-schema allow entry.
    return cfg.tables.allow.some((p) => p.startsWith(`${schema.toLowerCase()}.`) && matches(p));
  }
  return cfg.tables.allow.some(matches);
}

/**
 * Runs `fn` inside a READ ONLY transaction with session limits applied, and
 * always rolls back. Nothing this server does is ever committed.
 */
export async function withReadOnly<T>(
  pool: pg.Pool,
  cfg: Config,
  fn: (client: pg.PoolClient) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN TRANSACTION READ ONLY');
    await client.query(
      `SELECT set_config('statement_timeout', $1, true),
              set_config('lock_timeout', $2, true),
              set_config('idle_in_transaction_session_timeout', $3, true),
              set_config('search_path', $4, true)`,
      [
        String(cfg.limits.statementTimeoutMs),
        String(Math.min(cfg.limits.statementTimeoutMs, 2_000)),
        String(cfg.limits.statementTimeoutMs * 2),
        cfg.searchPath.map((s) => `"${s.replace(/"/g, '""')}"`).join(', '),
      ],
    );
    return await fn(client);
  } finally {
    try {
      await client.query('ROLLBACK');
      client.release();
    } catch (rollbackErr) {
      // Passing an error destroys the connection instead of returning it.
      client.release(rollbackErr as Error);
    }
  }
}

/**
 * Resolves table names the way PostgreSQL would (search_path, implicit
 * pg_catalog) and checks each against the allow/deny lists.
 */
export async function resolveRelations(
  client: pg.PoolClient,
  cfg: Config,
  refs: RelationRef[],
): Promise<ResolvedRelation[]> {
  if (refs.length === 0) return [];
  const quote = (s: string) => `"${s.replace(/"/g, '""')}"`;
  const names = refs.map((r) => (r.schema ? `${quote(r.schema)}.${quote(r.name)}` : quote(r.name)));
  const { rows } = await client.query<{ input: string; oid: number | null; schema: string | null; name: string | null }>(
    `SELECT n.input, c.oid::int AS oid, ns.nspname AS schema, c.relname AS name
       FROM unnest($1::text[]) WITH ORDINALITY AS n(input, ord)
       LEFT JOIN pg_catalog.pg_class c ON c.oid = to_regclass(n.input)
       LEFT JOIN pg_catalog.pg_namespace ns ON ns.oid = c.relnamespace
      ORDER BY n.ord`,
    [names],
  );
  const resolved: ResolvedRelation[] = [];
  rows.forEach((row, i) => {
    const ref = refs[i];
    const label = ref?.schema ? `${ref.schema}.${ref.name}` : (ref?.name ?? row.input);
    if (row.oid === null || row.schema === null || row.name === null) {
      throw new PolicyError(`Table "${label}" does not exist or is not visible.`);
    }
    if (!isTableAllowed(cfg, row.schema, row.name)) {
      throw new PolicyError(`Table "${row.schema}.${row.name}" is not on the allow list.`);
    }
    resolved.push({ oid: row.oid, schema: row.schema, name: row.name });
  });
  return resolved;
}

/** (table oid, column number) pairs for every column whose name is masked. */
export async function maskedAttributes(client: pg.PoolClient, cfg: Config): Promise<Set<string>> {
  if (cfg.masking.columns.length === 0) return new Set();
  const { rows } = await client.query<{ attrelid: number; attnum: number }>(
    `SELECT attrelid::int AS attrelid, attnum::int AS attnum
       FROM pg_catalog.pg_attribute
      WHERE attnum > 0 AND NOT attisdropped AND lower(attname) = ANY($1::text[])`,
    [cfg.masking.columns],
  );
  return new Set(rows.map((r) => `${r.attrelid}:${r.attnum}`));
}

const typeNames = new Map<number, string>();

/** Readable type names for result columns, cached across queries. */
async function typeNamesFor(client: pg.PoolClient, oids: number[]): Promise<Map<number, string>> {
  const missing = [...new Set(oids)].filter((o) => !typeNames.has(o));
  if (missing.length > 0) {
    const { rows } = await client.query<{ oid: number; name: string }>(
      'SELECT t::int AS oid, format_type(t, NULL) AS name FROM unnest($1::oid[]) AS t',
      [missing],
    );
    for (const r of rows) typeNames.set(r.oid, r.name);
  }
  return typeNames;
}

/**
 * Executes an already-vetted SELECT through a cursor, so at most `limit + 1`
 * rows are ever pulled from the server. The extended query protocol used by
 * the cursor also refuses multi-statement strings on its own.
 */
export async function runSelect(
  client: pg.PoolClient,
  cfg: Config,
  sql: string,
  limit: number,
): Promise<QueryResult> {
  const masked = await maskedAttributes(client, cfg);
  const maskedNames = new Set(cfg.masking.columns);
  const cursor = client.query(new Cursor<unknown[]>(sql, [], { rowMode: 'array' }));
  let raw: unknown[][];
  let fields: pg.FieldDef[];
  try {
    [raw, fields] = await new Promise<[unknown[][], pg.FieldDef[]]>((resolve, reject) => {
      cursor.read(limit + 1, (err, rows, result) => {
        if (err) reject(err);
        else resolve([rows, result.fields]);
      });
    });
  } finally {
    await cursor.close().catch(() => undefined);
  }
  const truncated = raw.length > limit;
  if (truncated) raw = raw.slice(0, limit);

  const isMasked = fields.map(
    (f) => masked.has(`${f.tableID}:${f.columnID}`) || maskedNames.has(f.name.toLowerCase()),
  );
  const types = await typeNamesFor(client, fields.map((f) => f.dataTypeID));
  const columns = fields.map((f, i) => ({
    name: f.name,
    type: types.get(f.dataTypeID) ?? String(f.dataTypeID),
    masked: isMasked[i] ?? false,
  }));
  // Two columns can share a name (`SELECT a.id, b.id`); keep both.
  const seen = new Set<string>();
  const keys = fields.map((f) => {
    let key = f.name;
    for (let n = 2; seen.has(key); n++) key = `${f.name}_${n}`;
    seen.add(key);
    return key;
  });
  const rows = raw.map((r) => {
    const out: Record<string, unknown> = {};
    keys.forEach((key, i) => {
      const value = r[i];
      out[key] = isMasked[i] && value !== null && value !== undefined ? cfg.masking.replacement : value;
    });
    return out;
  });
  return {
    columns: columns.map((c, i) => ({ ...c, name: keys[i] ?? c.name })),
    rows,
    rowCount: rows.length,
    truncated,
  };
}
