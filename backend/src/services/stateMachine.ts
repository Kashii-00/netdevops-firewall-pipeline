import { conflict, notFound } from '../util/errors.js';
import type { Db } from '../db/database.js';
import { nowIso } from '../db/database.js';

export const REQUEST_STATUSES = [
  'committing',
  'git_failed',
  'queued',
  'validating',
  'deploying_staging',
  'testing',
  'awaiting_approval',
  'approved',
  'deploying_target',
  'deployed',
  'rejected',
  'rollback_running',
  'rolled_back',
  'rollback_failed',
  'needs_reconciliation',
  'cancelled',
] as const;
export type RequestStatus = (typeof REQUEST_STATUSES)[number];

/** The only permitted request state transitions. Anything else is refused with HTTP 409. */
export const TRANSITIONS: Record<RequestStatus, readonly RequestStatus[]> = {
  committing: ['queued', 'git_failed'],
  git_failed: [],
  queued: ['validating', 'cancelled'],
  validating: ['deploying_staging', 'rejected', 'needs_reconciliation'],
  deploying_staging: ['testing', 'rejected', 'rollback_running', 'needs_reconciliation'],
  testing: ['awaiting_approval', 'rollback_running', 'needs_reconciliation'],
  awaiting_approval: ['approved', 'rollback_running', 'needs_reconciliation'],
  approved: ['deploying_target', 'rollback_running', 'needs_reconciliation'],
  deploying_target: ['deployed', 'approved', 'rollback_running', 'needs_reconciliation', 'rollback_failed'],
  deployed: [],
  rejected: [],
  rollback_running: ['rolled_back', 'rejected', 'cancelled', 'approved', 'rollback_failed', 'needs_reconciliation'],
  rolled_back: [],
  rollback_failed: ['rollback_running'],
  needs_reconciliation: ['rollback_running'],
  cancelled: [],
};

export const TERMINAL_STATUSES: ReadonlySet<RequestStatus> = new Set(['git_failed', 'deployed', 'rejected', 'rolled_back', 'cancelled']);
/** Requests in these states count as "active" for duplicate/conflict analysis. */
export const ACTIVE_STATUSES: readonly RequestStatus[] = REQUEST_STATUSES.filter((s) => !TERMINAL_STATUSES.has(s));

export const canTransition = (from: RequestStatus, to: RequestStatus): boolean => TRANSITIONS[from].includes(to);

/**
 * Transactional, optimistic transition. Call inside db.transaction(). The WHERE clause on the old status means two
 * racing writers cannot both succeed.
 */
export function transitionRequest(
  db: Db,
  id: string,
  to: RequestStatus,
  opts: { from?: RequestStatus | readonly RequestStatus[]; reason?: string | null } = {},
): RequestStatus {
  const row = db.prepare('SELECT status FROM requests WHERE id = ?').get(id) as { status: RequestStatus } | undefined;
  if (!row) throw notFound('Request');
  const allowedFrom = opts.from === undefined ? null : Array.isArray(opts.from) ? opts.from : [opts.from];
  if (allowedFrom && !allowedFrom.includes(row.status)) {
    throw conflict('invalid_state', `Request is "${row.status}"; this action requires ${allowedFrom.map((s) => `"${s}"`).join(' or ')}`);
  }
  if (!canTransition(row.status, to)) throw conflict('invalid_transition', `Transition ${row.status} -> ${to} is not permitted`);
  const res = db
    .prepare('UPDATE requests SET status = ?, status_reason = ?, updated_at = ? WHERE id = ? AND status = ?')
    .run(to, opts.reason ?? null, nowIso(), id, row.status);
  if (res.changes !== 1) throw conflict('concurrent_modification', 'The request changed concurrently; retry');
  return row.status;
}
