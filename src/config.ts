import { readFile } from 'node:fs/promises';
import { z } from 'zod';

// Functions that are refused by default. A trailing `*` matches a prefix.
// Everything under `pg_*` is refused because that namespace holds the file,
// signal, lock, replication and statistics functions; the few harmless ones
// people actually reach for are re-allowed in DEFAULT_ALLOWED_FUNCTIONS.
export const DEFAULT_DENIED_FUNCTIONS = [
  'pg_*',
  'dblink*',
  'lo_*',
  'set_config',
  'current_setting',
  'nextval',
  'setval',
  'query_to_xml*',
  'table_to_xml*',
  'cursor_to_xml*',
  'schema_to_xml*',
  'database_to_xml*',
  'query_to_xmlschema',
  'ts_stat',
  'ts_rewrite',
  // tablefunc extension: both run a SQL string passed as text.
  'crosstab*',
  'connectby',
  'txid_current*',
  'xmlexists',
  'xpath*',
];

export const DEFAULT_ALLOWED_FUNCTIONS = [
  'pg_typeof',
  'pg_column_size',
  'pg_size_pretty',
  'pg_size_bytes',
];

const configSchema = z
  .object({
    tables: z
      .object({
        allow: z.array(z.string().min(1)).default(['public.*']),
        deny: z.array(z.string().min(1)).default([]),
      })
      .strict()
      .default({ allow: ['public.*'], deny: [] }),
    masking: z
      .object({
        columns: z.array(z.string().min(1)).default([]),
        replacement: z.string().default('[masked]'),
      })
      .strict()
      .default({ columns: [], replacement: '[masked]' }),
    functions: z
      .object({
        deny: z.array(z.string().min(1)).default([]),
        allow: z.array(z.string().min(1)).default([]),
      })
      .strict()
      .default({ deny: [], allow: [] }),
    limits: z
      .object({
        statementTimeoutMs: z.number().int().min(100).max(600_000).default(5_000),
        defaultRows: z.number().int().min(1).default(100),
        maxRows: z.number().int().min(1).max(100_000).default(1_000),
        maxSqlLength: z.number().int().min(100).default(20_000),
      })
      .strict()
      .default({ statementTimeoutMs: 5_000, defaultRows: 100, maxRows: 1_000, maxSqlLength: 20_000 }),
    searchPath: z.array(z.string().min(1)).min(1).default(['public']),
    audit: z
      .object({
        path: z.string().min(1).default('pg-guard-audit.jsonl'),
        includeSql: z.boolean().default(true),
      })
      .strict()
      .default({ path: 'pg-guard-audit.jsonl', includeSql: true }),
  })
  .strict()
  .refine((c) => c.limits.defaultRows <= c.limits.maxRows, {
    message: 'limits.defaultRows must not be larger than limits.maxRows',
    path: ['limits', 'defaultRows'],
  });

export type ConfigInput = z.input<typeof configSchema>;

export interface Config {
  tables: { allow: string[]; deny: string[] };
  masking: { columns: string[]; replacement: string };
  functions: { deny: string[]; allow: string[] };
  limits: { statementTimeoutMs: number; defaultRows: number; maxRows: number; maxSqlLength: number };
  searchPath: string[];
  audit: { path: string; includeSql: boolean };
}

export function parseConfig(input: unknown): Config {
  const parsed = configSchema.safeParse(input ?? {});
  if (!parsed.success) {
    const issues = parsed.error.issues
      .map((i) => `  ${i.path.join('.') || '(root)'}: ${i.message}`)
      .join('\n');
    throw new Error(`Invalid pg-guard config:\n${issues}`);
  }
  const c = parsed.data;
  return {
    ...c,
    // Column names and table patterns are compared case-insensitively so that
    // a quoted "Email" column cannot slip past a rule written as `email`.
    masking: { ...c.masking, columns: c.masking.columns.map((s) => s.toLowerCase()) },
    tables: {
      allow: c.tables.allow.map((s) => s.toLowerCase()),
      deny: c.tables.deny.map((s) => s.toLowerCase()),
    },
    functions: {
      deny: [...DEFAULT_DENIED_FUNCTIONS, ...c.functions.deny.map((s) => s.toLowerCase())],
      allow: [...DEFAULT_ALLOWED_FUNCTIONS, ...c.functions.allow.map((s) => s.toLowerCase())],
    },
  };
}

export async function loadConfig(path: string | undefined): Promise<Config> {
  if (!path) return parseConfig({});
  let raw: string;
  try {
    raw = await readFile(path, 'utf8');
  } catch (err) {
    throw new Error(`Could not read config file ${path}: ${(err as Error).message}`, { cause: err });
  }
  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Config file ${path} is not valid JSON: ${(err as Error).message}`, { cause: err });
  }
  return parseConfig(json);
}

/** Matches `name` against a pattern where `*` stands for any run of characters. */
export function matchesPattern(pattern: string, name: string): boolean {
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp(`^${escaped}$`).test(name);
}
