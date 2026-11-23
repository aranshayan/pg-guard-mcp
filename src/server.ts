import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { PolicyError } from './db.js';
import type { GuardedDatabase } from './service.js';

const VERSION = '0.1.0';

const readOnly = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
} as const;

function ok(value: unknown): CallToolResult {
  return { content: [{ type: 'text', text: JSON.stringify(value, jsonReplacer, 2) }] };
}

function failure(err: unknown): CallToolResult {
  const e = err as Error & { code?: string };
  const text =
    err instanceof PolicyError
      ? `Refused by pg-guard: ${e.message}`
      : `Query failed${e.code ? ` (SQLSTATE ${e.code})` : ''}: ${e.message}`;
  return { isError: true, content: [{ type: 'text', text }] };
}

// BigInt (from int8 type parsers) and Buffers (bytea) are not JSON-safe.
function jsonReplacer(_key: string, value: unknown): unknown {
  if (typeof value === 'bigint') return value.toString();
  if (value instanceof Uint8Array) return `\\x${Buffer.from(value).toString('hex')}`;
  return value;
}

async function run(fn: () => Promise<unknown>): Promise<CallToolResult> {
  try {
    return ok(await fn());
  } catch (err) {
    return failure(err);
  }
}

export function createServer(db: GuardedDatabase): McpServer {
  const cfg = db.config;
  const server = new McpServer(
    { name: 'pg-guard-mcp', version: VERSION },
    {
      instructions:
        'Read-only access to a PostgreSQL database. Start with list_tables and describe_table. ' +
        'query accepts exactly one SELECT (or WITH ... SELECT) statement. Columns marked masked ' +
        'can be selected but come back redacted, and cannot be filtered, sorted, grouped or used ' +
        'in expressions. Results are capped; check the "truncated" flag.',
    },
  );

  server.registerTool(
    'list_tables',
    {
      title: 'List tables',
      description: 'Lists the tables and views this server is allowed to read, with estimated row counts.',
      annotations: readOnly,
    },
    () => run(() => db.listTables()),
  );

  server.registerTool(
    'describe_table',
    {
      title: 'Describe table',
      description:
        'Columns, types, nullability, primary and foreign keys and indexes for one table. ' +
        'Columns with "masked": true are redacted in query results.',
      inputSchema: {
        table: z.string().min(1).max(200).describe('Table name, optionally schema-qualified, e.g. "public.orders".'),
      },
      annotations: readOnly,
    },
    ({ table }) => run(() => db.describeTable(table)),
  );

  server.registerTool(
    'query',
    {
      title: 'Run a read-only query',
      description:
        `Runs one SELECT statement in a read-only transaction and returns up to ${cfg.limits.maxRows} rows ` +
        `(default ${cfg.limits.defaultRows}). Times out after ${cfg.limits.statementTimeoutMs} ms. ` +
        'Writes, multiple statements, locking clauses and server-side functions such as pg_sleep are refused.',
      inputSchema: {
        // No .max() here: an oversized query or limit must reach the service
        // so that it is capped or refused there and written to the audit log.
        sql: z.string().min(1).describe('A single SELECT or WITH ... SELECT statement.'),
        limit: z
          .number()
          .int()
          .min(1)
          .optional()
          .describe(`Maximum rows to return (default ${cfg.limits.defaultRows}, capped at ${cfg.limits.maxRows}).`),
      },
      annotations: readOnly,
    },
    ({ sql, limit }) => run(() => db.query(sql, limit)),
  );

  server.registerTool(
    'explain',
    {
      title: 'Explain a query',
      description:
        'Returns the PostgreSQL query plan (EXPLAIN, FORMAT JSON) for one SELECT without running it. ' +
        'ANALYZE is not available.',
      inputSchema: {
        sql: z.string().min(1).describe('A single SELECT or WITH ... SELECT statement.'),
      },
      annotations: readOnly,
    },
    ({ sql }) => run(() => db.explain(sql)),
  );

  return server;
}
