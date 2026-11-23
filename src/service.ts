import type pg from 'pg';
import Cursor from 'pg-cursor';
import type { AuditEntry, AuditLog } from './audit.js';
import type { Config } from './config.js';
import {
  PolicyError,
  isTableAllowed,
  maskedAttributes,
  resolveRelations,
  runSelect,
  withReadOnly,
  type QueryResult,
} from './db.js';
import { checkSql, type GuardPolicy } from './guard.js';

export interface TableSummary {
  schema: string;
  name: string;
  kind: 'table' | 'view' | 'materialized view' | 'partitioned table' | 'foreign table';
  estimatedRows: number | null;
  comment: string | null;
}

export interface ColumnInfo {
  name: string;
  type: string;
  nullable: boolean;
  default: string | null;
  masked: boolean;
  comment: string | null;
}

export interface TableDescription {
  schema: string;
  name: string;
  kind: TableSummary['kind'];
  comment: string | null;
  columns: ColumnInfo[];
  primaryKey: string[];
  foreignKeys: { columns: string[]; references: string }[];
  indexes: { name: string; definition: string }[];
}

const KINDS: Record<string, TableSummary['kind']> = {
  r: 'table',
  v: 'view',
  m: 'materialized view',
  p: 'partitioned table',
  f: 'foreign table',
};

/** Ties the guard, the executor and the audit log together. One per server. */
export class GuardedDatabase {
  private readonly policy: GuardPolicy;

  constructor(
    private readonly pool: pg.Pool,
    private readonly cfg: Config,
    private readonly audit: AuditLog,
  ) {
    this.policy = {
      deniedFunctions: cfg.functions.deny,
      allowedFunctions: cfg.functions.allow,
      maskedColumns: new Set(cfg.masking.columns),
      maxSqlLength: cfg.limits.maxSqlLength,
    };
  }

  get config(): Config {
    return this.cfg;
  }

  async listTables(): Promise<TableSummary[]> {
    return this.audited('list_tables', undefined, async () => {
      const rows = await withReadOnly(this.pool, this.cfg, async (client) => {
        const res = await client.query<{
          schema: string;
          name: string;
          kind: string;
          estimated_rows: number | null;
          comment: string | null;
        }>(
          `SELECT n.nspname AS schema, c.relname AS name, c.relkind AS kind,
                  CASE WHEN c.reltuples < 0 THEN NULL ELSE c.reltuples::bigint END::float8 AS estimated_rows,
                  obj_description(c.oid, 'pg_class') AS comment
             FROM pg_catalog.pg_class c
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relkind IN ('r', 'v', 'm', 'p', 'f')
              AND NOT c.relispartition
              AND has_table_privilege(c.oid, 'SELECT')
            ORDER BY 1, 2`,
        );
        return res.rows;
      });
      const tables = rows
        .filter((r) => isTableAllowed(this.cfg, r.schema, r.name))
        .map((r) => ({
          schema: r.schema,
          name: r.name,
          kind: KINDS[r.kind] ?? 'table',
          estimatedRows: r.estimated_rows,
          comment: r.comment,
        }));
      return { value: tables, entry: { rowCount: tables.length } };
    });
  }

  async describeTable(table: string): Promise<TableDescription> {
    return this.audited('describe_table', undefined, async () => {
      const parsed = parseTableName(table);
      const description = await withReadOnly(this.pool, this.cfg, async (client) => {
        const [rel] = await resolveRelations(client, this.cfg, [parsed]);
        if (!rel) throw new PolicyError(`Table "${table}" does not exist.`);
        const masked = await maskedAttributes(client, this.cfg);
        const meta = await client.query<{ kind: string; comment: string | null }>(
          `SELECT relkind AS kind, obj_description(oid, 'pg_class') AS comment
             FROM pg_catalog.pg_class WHERE oid = $1`,
          [rel.oid],
        );
        const cols = await client.query<{
          attnum: number;
          name: string;
          type: string;
          nullable: boolean;
          default: string | null;
          comment: string | null;
        }>(
          `SELECT a.attnum::int AS attnum, a.attname AS name,
                  format_type(a.atttypid, a.atttypmod) AS type,
                  NOT a.attnotnull AS nullable,
                  pg_get_expr(d.adbin, d.adrelid) AS default,
                  col_description(a.attrelid, a.attnum) AS comment
             FROM pg_catalog.pg_attribute a
             LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
            WHERE a.attrelid = $1 AND a.attnum > 0 AND NOT a.attisdropped
            ORDER BY a.attnum`,
          [rel.oid],
        );
        const cons = await client.query<{ type: string; columns: string[]; references: string | null }>(
          `SELECT con.contype AS type,
                  ARRAY(SELECT attname FROM unnest(con.conkey) WITH ORDINALITY k(n, o)
                          JOIN pg_catalog.pg_attribute ON attrelid = con.conrelid AND attnum = k.n
                         ORDER BY k.o)::text[] AS columns,
                  CASE WHEN con.contype = 'f'
                       THEN (SELECT format('%I.%I', ns.nspname, rc.relname)
                               FROM pg_catalog.pg_class rc
                               JOIN pg_catalog.pg_namespace ns ON ns.oid = rc.relnamespace
                              WHERE rc.oid = con.confrelid) || '(' ||
                            array_to_string(ARRAY(SELECT attname FROM unnest(con.confkey) WITH ORDINALITY k(n, o)
                              JOIN pg_catalog.pg_attribute ON attrelid = con.confrelid AND attnum = k.n
                             ORDER BY k.o), ', ') || ')'
                  END AS references
             FROM pg_catalog.pg_constraint con
            WHERE con.conrelid = $1 AND con.contype IN ('p', 'f')
            ORDER BY con.conname`,
          [rel.oid],
        );
        const idx = await client.query<{ name: string; definition: string }>(
          `SELECT i.relname AS name, pg_get_indexdef(i.oid) AS definition
             FROM pg_catalog.pg_index x JOIN pg_catalog.pg_class i ON i.oid = x.indexrelid
            WHERE x.indrelid = $1 ORDER BY i.relname`,
          [rel.oid],
        );
        const maskedNames = new Set(this.cfg.masking.columns);
        return {
          schema: rel.schema,
          name: rel.name,
          kind: KINDS[meta.rows[0]?.kind ?? 'r'] ?? 'table',
          comment: meta.rows[0]?.comment ?? null,
          columns: cols.rows.map((c) => ({
            name: c.name,
            type: c.type,
            nullable: c.nullable,
            // Defaults can embed literals (e.g. a sample address); hide them for masked columns.
            default: masked.has(`${rel.oid}:${c.attnum}`) ? null : c.default,
            masked: masked.has(`${rel.oid}:${c.attnum}`) || maskedNames.has(c.name.toLowerCase()),
            comment: c.comment,
          })),
          primaryKey: cons.rows.find((c) => c.type === 'p')?.columns ?? [],
          foreignKeys: cons.rows
            .filter((c) => c.type === 'f')
            .map((c) => ({ columns: c.columns, references: c.references ?? '' })),
          indexes: idx.rows,
        };
      });
      return { value: description, entry: { tables: [`${description.schema}.${description.name}`] } };
    });
  }

  async query(sql: string, limit?: number): Promise<QueryResult> {
    const max = this.cfg.limits.maxRows;
    const rowLimit = Math.min(Math.max(1, Math.floor(limit ?? this.cfg.limits.defaultRows)), max);
    return this.audited('query', sql, async () => {
      const verdict = await checkSql(sql, this.policy);
      if (!verdict.ok) throw new PolicyError(verdict.reason);
      let tables: string[] = [];
      const result = await withReadOnly(this.pool, this.cfg, async (client) => {
        const rels = await resolveRelations(client, this.cfg, verdict.relations);
        tables = [...new Set(rels.map((r) => `${r.schema}.${r.name}`))];
        return runSelect(client, this.cfg, sql, rowLimit);
      });
      return {
        value: result,
        entry: { tables, rowCount: result.rowCount, truncated: result.truncated },
      };
    });
  }

  async explain(sql: string): Promise<unknown> {
    return this.audited('explain', sql, async () => {
      const verdict = await checkSql(sql, this.policy);
      if (!verdict.ok) throw new PolicyError(verdict.reason);
      let tables: string[] = [];
      const plan = await withReadOnly(this.pool, this.cfg, async (client) => {
        const rels = await resolveRelations(client, this.cfg, verdict.relations);
        tables = [...new Set(rels.map((r) => `${r.schema}.${r.name}`))];
        // The guard has already established that `sql` is one plain SELECT, so
        // prefixing it cannot turn it into EXPLAIN ANALYZE or anything else.
        // A cursor uses the extended protocol, which runs exactly one statement.
        const cursor = client.query(new Cursor<{ 'QUERY PLAN': unknown }>(`EXPLAIN (FORMAT JSON) ${sql}`));
        try {
          const rows = await cursor.read(1);
          return rows[0]?.['QUERY PLAN'];
        } finally {
          await cursor.close().catch(() => undefined);
        }
      });
      return { value: plan, entry: { tables } };
    });
  }

  private async audited<T>(
    tool: string,
    sql: string | undefined,
    fn: () => Promise<{ value: T; entry: Partial<AuditEntry> }>,
  ): Promise<T> {
    const started = performance.now();
    const ms = () => Math.round(performance.now() - started);
    let outcome: { value: T; entry: Partial<AuditEntry> };
    try {
      outcome = await fn();
    } catch (err) {
      const rejected = err instanceof PolicyError;
      await this.audit.write({
        tool,
        sql,
        decision: rejected ? 'rejected' : 'error',
        reason: (err as Error).message,
        errorCode: (err as { code?: string }).code,
        durationMs: ms(),
      });
      throw err;
    }
    await this.audit.write({ tool, sql, decision: 'allowed', durationMs: ms(), ...outcome.entry });
    return outcome.value;
  }
}

/** Accepts `table`, `schema.table` and quoted parts like `"My Schema"."Orders"`. */
export function parseTableName(input: string): { schema: string | null; name: string } {
  const parts: string[] = [];
  const re = /\s*(?:"((?:[^"]|"")*)"|([^."\s]+))\s*(\.|$)/y;
  let m: RegExpExecArray | null;
  while (re.lastIndex < input.length && (m = re.exec(input)) !== null) {
    parts.push(m[1] !== undefined ? m[1].replace(/""/g, '"') : (m[2] ?? '').toLowerCase());
    if (m[3] === '') break;
  }
  if (parts.length === 1 && parts[0]) return { schema: null, name: parts[0] };
  if (parts.length === 2 && parts[0] && parts[1]) return { schema: parts[0], name: parts[1] };
  throw new PolicyError(`"${input}" is not a valid table name. Use "table" or "schema.table".`);
}
