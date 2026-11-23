import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import { BASE_CONFIG } from './helpers.js';

const root = resolve(import.meta.dirname, '..');
let client: Client;
let auditPath: string;

function text(result: unknown): string {
  const r = result as CallToolResult;
  const first = r.content[0];
  return first?.type === 'text' ? first.text : '';
}

beforeAll(async () => {
  execFileSync(process.execPath, [join(root, 'node_modules/typescript/bin/tsc'), '-p', 'tsconfig.build.json'], {
    cwd: root,
    stdio: 'inherit',
  });
  const dir = await mkdtemp(join(tmpdir(), 'pg-guard-e2e-'));
  auditPath = join(dir, 'audit.jsonl');
  const configPath = join(dir, 'pg-guard.json');
  await writeFile(configPath, JSON.stringify({ ...BASE_CONFIG, audit: { path: auditPath } }));

  client = new Client({ name: 'pg-guard-e2e', version: '0.0.0' });
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [join(root, 'dist/index.js'), '--config', configPath],
      env: { PATH: process.env.PATH ?? '', DATABASE_URL: inject('databaseUrl') },
      stderr: 'pipe',
    }),
  );
}, 120_000);

afterAll(async () => {
  await client.close();
});

describe('MCP over stdio', () => {
  it('advertises four read-only tools', async () => {
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual(['describe_table', 'explain', 'list_tables', 'query']);
    for (const t of tools) expect(t.annotations?.readOnlyHint).toBe(true);
  });

  it('answers a query with masked output', async () => {
    const result = await client.callTool({ name: 'query', arguments: { sql: 'SELECT id, email FROM customers ORDER BY id', limit: 2 } });
    expect(result.isError).toBeFalsy();
    const body = JSON.parse(text(result)) as { rows: unknown[]; truncated: boolean };
    expect(body.rows).toEqual([
      { id: 1, email: '[masked]' },
      { id: 2, email: '[masked]' },
    ]);
    expect(body.truncated).toBe(true);
  });

  it('returns refusals as tool errors rather than protocol errors', async () => {
    const result = await client.callTool({ name: 'query', arguments: { sql: 'DROP TABLE customers' } });
    expect(result.isError).toBe(true);
    expect(text(result)).toMatch(/^Refused by pg-guard: Only SELECT/);
  });

  it('reports database errors with their SQLSTATE', async () => {
    const result = await client.callTool({ name: 'query', arguments: { sql: 'SELECT 1/0' } });
    expect(result.isError).toBe(true);
    expect(text(result)).toMatch(/SQLSTATE 22012/);
  });

  it('caps an oversized limit in the service and logs it, instead of failing validation', async () => {
    const result = await client.callTool({ name: 'query', arguments: { sql: 'SELECT id FROM payments', limit: 100_000 } });
    expect(result.isError).toBeFalsy();
    const body = JSON.parse(text(result)) as { rowCount: number; truncated: boolean };
    expect(body).toMatchObject({ rowCount: 200, truncated: true });
    const last = (await readFile(auditPath, 'utf8')).trim().split('\n').at(-1) ?? '{}';
    expect(JSON.parse(last)).toMatchObject({ tool: 'query', decision: 'allowed', rowCount: 200 });
  });

  it('writes the audit log from the server process', async () => {
    await client.callTool({ name: 'list_tables', arguments: {} });
    const lines = (await readFile(auditPath, 'utf8')).trim().split('\n');
    expect(lines.length).toBeGreaterThanOrEqual(3);
    expect(JSON.parse(lines.at(-1) ?? '{}')).toMatchObject({ tool: 'list_tables', decision: 'allowed' });
  });
});
