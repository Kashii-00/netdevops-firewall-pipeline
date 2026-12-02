import type { Db } from '../db/database.js';
import { nowIso } from '../db/database.js';

export interface LockRow {
  environment: string;
  request_id: string;
  run_id: string | null;
  state: 'held' | 'frozen';
  reason: string | null;
  acquired_at: string;
}

/** Per-environment lock. One row per environment makes concurrent changes impossible by construction. */
export class LockService {
  constructor(private readonly db: Db) {}

  get(environment: string): LockRow | null {
    return (this.db.prepare('SELECT * FROM environment_locks WHERE environment = ?').get(environment) as LockRow | undefined) ?? null;
  }

  all(): LockRow[] {
    return this.db.prepare('SELECT * FROM environment_locks').all() as LockRow[];
  }

  /** Call inside a transaction. Returns false when anyone already holds (or has frozen) the environment. */
  tryAcquire(environment: string, requestId: string, runId: string | null, reason: string | null = null): boolean {
    const res = this.db
      .prepare('INSERT OR IGNORE INTO environment_locks (environment, request_id, run_id, state, reason, acquired_at) VALUES (?, ?, ?, ?, ?, ?)')
      .run(environment, requestId, runId, 'held', reason, nowIso());
    return res.changes === 1;
  }

  setRun(environment: string, requestId: string, runId: string): void {
    this.db.prepare("UPDATE environment_locks SET run_id = ?, state = 'held', reason = NULL WHERE environment = ? AND request_id = ?").run(runId, environment, requestId);
  }

  freeze(environment: string, requestId: string, reason: string): void {
    this.db.prepare("UPDATE environment_locks SET state = 'frozen', reason = ? WHERE environment = ? AND request_id = ?").run(reason.slice(0, 500), environment, requestId);
  }

  release(environment: string, requestId: string): boolean {
    return this.db.prepare('DELETE FROM environment_locks WHERE environment = ? AND request_id = ?').run(environment, requestId).changes === 1;
  }
}
