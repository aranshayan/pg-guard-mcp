#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { AuditLog } from './audit.js';
import { loadConfig } from './config.js';
import { createPool } from './db.js';
import { createServer } from './server.js';
import { GuardedDatabase } from './service.js';

// stdout carries the MCP protocol. Everything human-readable goes to stderr.
const log = (msg: string) => process.stderr.write(`pg-guard-mcp: ${msg}\n`);

async function main(): Promise<void> {
  const { values } = parseArgs({
    options: {
      config: { type: 'string', short: 'c' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    process.stderr.write(
      'Usage: pg-guard-mcp [--config pg-guard.json]\n\n' +
        'Environment:\n' +
        '  DATABASE_URL       PostgreSQL connection string (required)\n' +
        '  PG_GUARD_CONFIG    Path to the config file, if --config is not given\n',
    );
    return;
  }

  const connectionString = process.env.DATABASE_URL;
  if (!connectionString) throw new Error('DATABASE_URL is not set.');

  const cfg = await loadConfig(values.config ?? process.env.PG_GUARD_CONFIG);
  const pool = createPool(connectionString, cfg);
  pool.on('error', (err) => {
    log(`idle connection error: ${err.message}`);
  });

  // Fail fast on a bad connection string rather than on the first tool call.
  const probe = await pool.connect();
  probe.release();

  const db = new GuardedDatabase(pool, cfg, new AuditLog(cfg.audit.path, cfg.audit.includeSql));
  const server = createServer(db);
  await server.connect(new StdioServerTransport());
  log(`ready; audit log at ${cfg.audit.path}`);

  const shutdown = async () => {
    await server.close().catch(() => undefined);
    await pool.end().catch(() => undefined);
    process.exit(0);
  };
  process.on('SIGINT', () => void shutdown());
  process.on('SIGTERM', () => void shutdown());
  process.stdin.on('close', () => void shutdown());
}

main().catch((err: unknown) => {
  log((err as Error).message);
  process.exit(1);
});
