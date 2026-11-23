import { appendFile, mkdir } from 'node:fs/promises';
import { dirname } from 'node:path';

export interface AuditEntry {
  tool: string;
  decision: 'allowed' | 'rejected' | 'error';
  sql?: string;
  reason?: string;
  tables?: string[];
  rowCount?: number;
  truncated?: boolean;
  durationMs: number;
  errorCode?: string;
}

/**
 * Append-only JSONL log. One line per tool call, written before the result is
 * returned, so a call that cannot be logged is not answered. Result rows are
 * never written here.
 */
export class AuditLog {
  private ready: Promise<void> | undefined;
  private queue: Promise<void> = Promise.resolve();

  constructor(
    private readonly path: string,
    private readonly includeSql: boolean,
  ) {}

  write(entry: AuditEntry): Promise<void> {
    const line = JSON.stringify({
      ts: new Date().toISOString(),
      ...entry,
      sql: this.includeSql ? entry.sql : undefined,
    });
    this.ready ??= mkdir(dirname(this.path), { recursive: true }).then(() => undefined);
    // Serialise writes so concurrent calls never interleave inside a line.
    const next = this.queue.then(async () => {
      await this.ready;
      await appendFile(this.path, `${line}\n`, { flag: 'a', mode: 0o600 });
    });
    this.queue = next.catch(() => undefined);
    return next;
  }
}
