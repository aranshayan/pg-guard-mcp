import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type pg from 'pg';
import { inject } from 'vitest';
import { AuditLog } from '../src/audit.js';
import { parseConfig, type ConfigInput } from '../src/config.js';
import { createPool } from '../src/db.js';
import { GuardedDatabase } from '../src/service.js';

export const BASE_CONFIG: ConfigInput = {
  tables: { allow: ['app.*'], deny: [] },
  masking: { columns: ['email', 'phone', 'iban'] },
  searchPath: ['app'],
  limits: { statementTimeoutMs: 1_000, defaultRows: 50, maxRows: 200 },
};

export interface Harness {
  db: GuardedDatabase;
  pool: pg.Pool;
  auditPath: string;
  readAudit: () => Promise<Record<string, unknown>[]>;
  close: () => Promise<void>;
}

export async function makeHarness(overrides: Partial<ConfigInput> = {}): Promise<Harness> {
  const dir = await mkdtemp(join(tmpdir(), 'pg-guard-audit-'));
  const auditPath = join(dir, 'audit.jsonl');
  const cfg = parseConfig({ ...BASE_CONFIG, ...overrides, audit: { path: auditPath } });
  const pool = createPool(inject('databaseUrl'), cfg);
  const db = new GuardedDatabase(pool, cfg, new AuditLog(auditPath, cfg.audit.includeSql));
  return {
    db,
    pool,
    auditPath,
    readAudit: async () =>
      (await readFile(auditPath, 'utf8'))
        .trim()
        .split('\n')
        .map((l) => JSON.parse(l) as Record<string, unknown>),
    close: () => pool.end(),
  };
}
