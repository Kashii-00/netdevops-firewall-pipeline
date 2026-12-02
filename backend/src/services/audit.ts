import { createHash } from 'node:crypto';
import { redactDeep, redact } from '@netdevops/pipeline';
import type { Db } from '../db/database.js';
import { nowIso } from '../db/database.js';

export interface Actor {
  id: string | null;
  name: string;
  role: string | null;
}

export const SYSTEM_ACTOR: Actor = { id: null, name: 'system', role: null };
export const RUNNER_ACTOR: Actor = { id: null, name: 'pipeline-runner', role: null };
export const ANON_ACTOR: Actor = { id: null, name: 'anonymous', role: null };

export interface AuditInput {
  actor: Actor;
  action: string;
  objectType: string;
  objectId?: string | null;
  correlationId: string;
  metadata?: Record<string, unknown>;
}

export interface AuditRow {
  id: number;
  ts: string;
  actor_id: string | null;
  actor_name: string;
  actor_role: string | null;
  action: string;
  object_type: string;
  object_id: string | null;
  correlation_id: string;
  metadata_json: string;
  prev_hash: string;
  hash: string;
}

const GENESIS = '0'.repeat(64);

function rowHash(prev: string, r: Omit<AuditRow, 'id' | 'hash' | 'prev_hash'>): string {
  return createHash('sha256')
    .update(JSON.stringify([prev, r.ts, r.actor_id, r.actor_name, r.actor_role, r.action, r.object_type, r.object_id, r.correlation_id, r.metadata_json]))
    .digest('hex');
}

/**
 * Append-only audit service. Must be called inside the same transaction as the state change it records
 * (better-sqlite3 is synchronous, so the hash-chain read/append below cannot interleave).
 */
export class AuditService {
  constructor(private readonly db: Db) {}

  record(input: AuditInput): void {
    const metadata = JSON.stringify(redactDeep(input.metadata ?? {})).slice(0, 20000);
    const prev = (this.db.prepare('SELECT hash FROM audit_events ORDER BY id DESC LIMIT 1').get() as { hash: string } | undefined)?.hash ?? GENESIS;
    const base = {
      ts: nowIso(),
      actor_id: input.actor.id,
      actor_name: redact(input.actor.name).slice(0, 100),
      actor_role: input.actor.role,
      action: input.action,
      object_type: input.objectType,
      object_id: input.objectId ?? null,
      correlation_id: input.correlationId,
      metadata_json: metadata,
    };
    this.db
      .prepare(
        `INSERT INTO audit_events (ts, actor_id, actor_name, actor_role, action, object_type, object_id, correlation_id, metadata_json, prev_hash, hash)
         VALUES (@ts, @actor_id, @actor_name, @actor_role, @action, @object_type, @object_id, @correlation_id, @metadata_json, @prev_hash, @hash)`,
      )
      .run({ ...base, prev_hash: prev, hash: rowHash(prev, base) });
  }

  list(filter: { objectType?: string; objectId?: string; action?: string; correlationId?: string; beforeId?: number; limit?: number }): AuditRow[] {
    const where: string[] = [];
    const params: Record<string, unknown> = {};
    if (filter.objectType) (where.push('object_type = @objectType'), (params.objectType = filter.objectType));
    if (filter.objectId) (where.push('object_id = @objectId'), (params.objectId = filter.objectId));
    if (filter.action) (where.push('action LIKE @action'), (params.action = `${filter.action}%`));
    if (filter.correlationId) (where.push('correlation_id = @corr'), (params.corr = filter.correlationId));
    if (filter.beforeId) (where.push('id < @beforeId'), (params.beforeId = filter.beforeId));
    params.limit = Math.min(Math.max(filter.limit ?? 100, 1), 5000);
    return this.db.prepare(`SELECT * FROM audit_events ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY id DESC LIMIT @limit`).all(params) as AuditRow[];
  }

  /** Recomputes the hash chain. Detects accidental or casual modification only. */
  verifyChain(): { ok: boolean; checked: number; brokenAtId: number | null } {
    let prev = GENESIS;
    let checked = 0;
    for (const r of this.db.prepare('SELECT * FROM audit_events ORDER BY id ASC').iterate() as Iterable<AuditRow>) {
      const expected = rowHash(prev, r);
      if (r.prev_hash !== prev || r.hash !== expected) return { ok: false, checked, brokenAtId: r.id };
      prev = r.hash;
      checked++;
    }
    return { ok: true, checked, brokenAtId: null };
  }
}

export function auditRowToJson(r: AuditRow): Record<string, unknown> {
  return {
    id: r.id,
    timestamp_utc: r.ts,
    actor: r.actor_name,
    actor_role: r.actor_role,
    action: r.action,
    object_type: r.object_type,
    object_id: r.object_id,
    correlation_id: r.correlation_id,
    metadata: JSON.parse(r.metadata_json) as unknown,
    hash: r.hash,
  };
}

const CSV_COLUMNS = ['id', 'timestamp_utc', 'actor', 'actor_role', 'action', 'object_type', 'object_id', 'correlation_id', 'metadata', 'hash'] as const;

function csvCell(v: unknown): string {
  let s = v === null || v === undefined ? '' : typeof v === 'string' ? v : JSON.stringify(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; // neutralise spreadsheet formula injection
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function auditToCsv(rows: AuditRow[]): string {
  const lines = [CSV_COLUMNS.join(',')];
  for (const r of rows) {
    const j = auditRowToJson(r);
    lines.push(CSV_COLUMNS.map((c) => csvCell(j[c])).join(','));
  }
  return lines.join('\r\n') + '\r\n';
}
