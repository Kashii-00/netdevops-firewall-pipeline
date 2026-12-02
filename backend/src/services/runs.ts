import { createHash, randomUUID } from 'node:crypto';
import { redactDeep, sanitizeOutput, type RuleSnapshot } from '@netdevops/pipeline';
import { z } from 'zod';
import type { AppConfig } from '../config.js';
import type { Db } from '../db/database.js';
import { nowIso } from '../db/database.js';
import { HttpError, badRequest, conflict, forbidden, notFound } from '../util/errors.js';
import { RUNNER_ACTOR, SYSTEM_ACTOR, type AuditService } from './audit.js';
import type { LockService } from './locks.js';
import { transitionRequest, type RequestStatus } from './stateMachine.js';

export type RunKind = 'staging' | 'rollback' | 'target';

export interface RunRow {
  id: string;
  request_id: string;
  kind: RunKind;
  environment: 'staging' | 'target';
  mode: 'local' | 'github';
  commit_sha: string;
  payload_hash: string;
  external_run_id: string | null;
  external_attempt: number | null;
  run_url: string | null;
  runner_name: string | null;
  status: 'running' | 'succeeded' | 'failed' | 'needs_reconciliation';
  stage: string;
  outcome: string | null;
  error: string | null;
  reason: string | null;
  mutation_started: number;
  idempotency_key: string;
  last_seq: number;
  last_event_at: string;
  started_at: string;
  finished_at: string | null;
}

interface RequestRow {
  id: string;
  revision: number;
  status: RequestStatus;
  payload_hash: string;
  commit_sha: string | null;
  pending_rollback_reason: string | null;
  pending_rollback_env: string | null;
  staging_lock_released_at: string | null;
}

export const startBodySchema = z
  .object({
    kind: z.enum(['staging', 'rollback', 'target']),
    request_id: z.string().uuid(),
    revision: z.number().int().min(1).max(999),
    payload_hash: z.string().regex(/^[0-9a-f]{64}$/),
    commit_sha: z.string().regex(/^[0-9a-f]{40}$/),
    mode: z.enum(['local', 'github']),
    external_run_id: z.string().max(100).regex(/^[A-Za-z0-9._:-]+$/).optional(),
    external_attempt: z.number().int().min(1).max(1000).optional(),
    run_url: z.string().max(300).optional(),
    runner_name: z.string().max(100).optional(),
    reason: z.string().max(200).optional(),
  })
  .strict();
export type StartBody = z.infer<typeof startBodySchema>;

const STAGES = ['validating', 'deploying_staging', 'testing', 'deploying_target', 'rollback_running'] as const;
const testResultSchema = z
  .object({
    key: z.string().max(100),
    phase: z.enum(['preflight', 'baseline', 'post_change', 'revocation', 'post_rollback']),
    environment: z.enum(['staging', 'target']),
    title: z.string().max(300),
    command: z.string().max(1000),
    expected: z.string().max(2000),
    observed: z.string().max(4000),
    status: z.enum(['pass', 'fail', 'inconclusive']),
    exit_status: z.number().int().nullable(),
    stdout: z.string().max(40000),
    stderr: z.string().max(40000),
    duration_ms: z.number().int().min(0),
    started_at: z.string().max(40),
    detail: z.record(z.string(), z.unknown()).optional(),
  })
  .strict();

const snapshotSchema = z
  .object({
    captured_at: z.string(),
    environment: z.enum(['staging', 'target']),
    target: z.record(z.string(), z.unknown()).nullable(),
    rules: z.array(z.record(z.string(), z.unknown())).max(2000),
  })
  .strict();

const base = { seq: z.number().int().min(1).max(1_000_000) };
export const eventSchema = z.discriminatedUnion('type', [
  z.object({ ...base, type: z.literal('stage'), stage: z.enum(STAGES), status: z.enum(['running', 'passed', 'failed', 'skipped']), detail: z.string().max(2000).optional(), error: z.string().max(4000).optional() }).strict(),
  z.object({ ...base, type: z.literal('mutation_begin'), before: snapshotSchema }).strict(),
  z.object({ ...base, type: z.literal('test_result'), result: testResultSchema }).strict(),
  z
    .object({
      ...base,
      type: z.literal('deployment'),
      deployment: z
        .object({
          action: z.enum(['apply', 'rollback', 'target_apply']),
          environment: z.enum(['staging', 'target']),
          before: snapshotSchema.nullable(),
          after: snapshotSchema.nullable(),
          result: z.enum(['success', 'failed', 'unknown']),
          error: z.string().max(4000).optional(),
          detail: z.record(z.string(), z.unknown()).optional(),
        })
        .strict(),
    })
    .strict(),
  z.object({ ...base, type: z.literal('log'), lines: z.array(z.object({ ts: z.string().max(40), stream: z.enum(['stdout', 'stderr']), text: z.string().max(2000) }).strict()).max(500) }).strict(),
  z.object({ ...base, type: z.literal('heartbeat') }).strict(),
  z.object({ ...base, type: z.literal('finish'), outcome: z.enum(['staging_passed', 'rejected_no_mutation', 'rolled_back', 'rollback_failed', 'deployed', 'needs_reconciliation']), error: z.string().max(8000).optional() }).strict(),
]);
export type RunEvent = z.infer<typeof eventSchema>;

const RUN_URL_RE = /^https:\/\/[A-Za-z0-9.-]+\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/actions\/runs\/\d+(?:\/attempts\/\d+)?$/;
const MAX_LOG_LINES_PER_RUN = 5000;

export class RunService {
  constructor(
    private readonly db: Db,
    private readonly audit: AuditService,
    private readonly locks: LockService,
    private readonly cfg: Pick<AppConfig, 'GITHUB_REPOSITORY' | 'GITHUB_SERVER_URL' | 'RUN_STALE_SECONDS'>,
  ) {}

  getRun(id: string): RunRow | null {
    return (this.db.prepare('SELECT * FROM pipeline_runs WHERE id = ?').get(id) as RunRow | undefined) ?? null;
  }

  findByExternalId(externalRunId: string): RunRow | null {
    return (this.db.prepare('SELECT * FROM pipeline_runs WHERE external_run_id = ? ORDER BY started_at DESC LIMIT 1').get(externalRunId) as RunRow | undefined) ?? null;
  }

  private validRunUrl(url: string | undefined): string | null {
    if (!url || !RUN_URL_RE.test(url)) return null;
    const host = new URL(this.cfg.GITHUB_SERVER_URL).host;
    if (new URL(url).host !== host) return null;
    if (this.cfg.GITHUB_REPOSITORY && !url.includes(`/${this.cfg.GITHUB_REPOSITORY}/actions/runs/`)) return null;
    return url;
  }

  // ---------------------------------------------------------------------------------------------
  start(body: StartBody): { run_id: string; duplicate: boolean } {
    return this.db.transaction(() => {
      const req = this.db.prepare('SELECT * FROM requests WHERE id = ?').get(body.request_id) as RequestRow | undefined;
      if (!req) throw notFound('Request');
      if (req.revision !== body.revision || req.payload_hash !== body.payload_hash) {
        this.audit.record({ actor: RUNNER_ACTOR, action: 'run.start_refused', objectType: 'request', objectId: req.id, correlationId: req.id, metadata: { reason: 'payload hash/revision mismatch', claimed_hash: body.payload_hash } });
        throw forbidden('Payload hash or revision does not match the recorded request', 'hash_mismatch');
      }
      if (!req.commit_sha || req.commit_sha !== body.commit_sha) {
        this.audit.record({ actor: RUNNER_ACTOR, action: 'run.start_refused', objectType: 'request', objectId: req.id, correlationId: req.id, metadata: { reason: 'commit mismatch', claimed_commit: body.commit_sha } });
        throw forbidden('Commit SHA does not match the commit recorded for this request', 'commit_mismatch');
      }
      const key = createHash('sha256')
        .update([body.kind, body.request_id, body.revision, body.commit_sha, body.mode, body.external_run_id ?? '', body.external_attempt ?? 0].join('|'))
        .digest('hex');
      const existing = this.db.prepare('SELECT * FROM pipeline_runs WHERE idempotency_key = ?').get(key) as RunRow | undefined;
      if (existing) {
        if (existing.status !== 'running') throw conflict('run_already_finished', `Run ${existing.id} already finished (${existing.outcome ?? existing.status})`);
        return { run_id: existing.id, duplicate: true };
      }

      const runId = randomUUID();
      const ts = nowIso();
      let environment: 'staging' | 'target' = 'staging';
      let reason: string | null = null;

      if (body.kind === 'staging') {
        if (req.status !== 'queued') throw conflict('invalid_state', `Request is "${req.status}", not "queued"; this revision cannot be started again`);
        if (!this.locks.tryAcquire('staging', req.id, runId)) {
          const l = this.locks.get('staging');
          throw conflict('environment_locked', `Staging is ${l?.state ?? 'locked'} by request ${l?.request_id}; changes are serialised`, { holder: l?.request_id, state: l?.state });
        }
        transitionRequest(this.db, req.id, 'validating', { from: 'queued' });
      } else if (body.kind === 'rollback') {
        if (req.status !== 'rollback_running' || !req.pending_rollback_reason || !req.pending_rollback_env) {
          throw conflict('invalid_state', `Request is "${req.status}"; no rollback has been authorised`);
        }
        environment = req.pending_rollback_env as 'staging' | 'target';
        reason = req.pending_rollback_reason;
        const lock = this.locks.get(environment);
        if (!lock || lock.request_id !== req.id) throw conflict('no_lock', `Request does not hold the ${environment} lock; nothing to roll back`);
        this.locks.setRun(environment, req.id, runId);
      } else {
        environment = 'target';
        if (req.status !== 'deploying_target') throw conflict('invalid_state', `Request is "${req.status}", not "deploying_target"; target deployment was not authorised`);
        const approved = this.db.prepare("SELECT 1 FROM approvals WHERE request_id = ? AND decision = 'approve' AND payload_hash = ?").get(req.id, req.payload_hash);
        const confirmed = this.db.prepare("SELECT 1 FROM approvals WHERE request_id = ? AND decision = 'deploy_confirm' AND payload_hash = ?").get(req.id, req.payload_hash);
        if (!approved || !confirmed) throw forbidden('No valid approval + deploy confirmation for this exact revision', 'not_approved');
        if (!this.locks.tryAcquire('target', req.id, runId)) throw conflict('environment_locked', 'Target is locked by another request');
      }

      const runUrl = body.mode === 'github' ? this.validRunUrl(body.run_url) : null;
      this.db
        .prepare(
          `INSERT INTO pipeline_runs (id, request_id, kind, environment, mode, commit_sha, payload_hash, external_run_id, external_attempt, run_url, runner_name, status, stage, reason, idempotency_key, last_event_at, started_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?, ?)`,
        )
        .run(runId, req.id, body.kind, environment, body.mode, body.commit_sha, body.payload_hash, body.external_run_id ?? null, body.external_attempt ?? null, runUrl, body.runner_name ?? null, body.kind === 'rollback' ? 'rollback_running' : body.kind === 'target' ? 'deploying_target' : 'validating', reason, key, ts, ts);
      this.audit.record({
        actor: RUNNER_ACTOR,
        action: 'run.started',
        objectType: 'request',
        objectId: req.id,
        correlationId: req.id,
        metadata: { run_id: runId, kind: body.kind, environment, mode: body.mode, commit_sha: body.commit_sha, github_run_url: runUrl, run_url_claimed_but_rejected: body.run_url !== undefined && runUrl === null && body.mode === 'github' },
      });
      return { run_id: runId, duplicate: false };
    })();
  }

  // ---------------------------------------------------------------------------------------------
  applyEvent(runId: string, raw: unknown): { duplicate: boolean } {
    const parsed = eventSchema.safeParse(raw);
    if (!parsed.success) throw badRequest('invalid_event', 'Event does not match the schema', parsed.error.issues.slice(0, 5).map((i) => `${i.path.join('.')}: ${i.message}`));
    const ev = parsed.data;
    const payloadHash = createHash('sha256').update(JSON.stringify(ev)).digest('hex');

    return this.db.transaction(() => {
      const run = this.getRun(runId);
      if (!run) throw notFound('Run');
      const seen = this.db.prepare('SELECT payload_hash FROM run_events WHERE run_id = ? AND seq = ?').get(runId, ev.seq) as { payload_hash: string } | undefined;
      if (seen) {
        if (seen.payload_hash === payloadHash) return { duplicate: true };
        throw conflict('seq_conflict', `Event sequence ${ev.seq} was already used with different content`);
      }
      if (run.status !== 'running') throw new HttpError(409, 'run_not_active', `Run ${runId} is ${run.status}; the backend no longer accepts events for it`);

      const ts = nowIso();
      this.db.prepare('INSERT INTO run_events (run_id, seq, type, payload_hash, received_at) VALUES (?, ?, ?, ?, ?)').run(runId, ev.seq, ev.type, payloadHash, ts);
      this.db.prepare('UPDATE pipeline_runs SET last_seq = MAX(last_seq, ?), last_event_at = ? WHERE id = ?').run(ev.seq, ts, runId);

      switch (ev.type) {
        case 'heartbeat':
          break;
        case 'log':
          this.appendLogs(run, ev.lines);
          break;
        case 'stage':
          this.onStage(run, ev, ts);
          break;
        case 'mutation_begin':
          this.onMutationBegin(run, ev.before as unknown as RuleSnapshot, ts);
          break;
        case 'test_result':
          this.onTestResult(run, ev.result, ts);
          break;
        case 'deployment':
          this.onDeployment(run, ev.deployment, ts);
          break;
        case 'finish':
          this.onFinish(run, ev.outcome, ev.error ?? null, ts);
          break;
      }
      return { duplicate: false };
    })();
  }

  private appendLogs(run: RunRow, lines: Array<{ ts: string; stream: 'stdout' | 'stderr'; text: string }>): void {
    const n = (this.db.prepare('SELECT COUNT(*) AS n FROM run_logs WHERE run_id = ?').get(run.id) as { n: number }).n;
    if (n >= MAX_LOG_LINES_PER_RUN) return;
    const ins = this.db.prepare('INSERT INTO run_logs (run_id, ts, stream, text) VALUES (?, ?, ?, ?)');
    for (const l of lines.slice(0, MAX_LOG_LINES_PER_RUN - n)) ins.run(run.id, l.ts, l.stream, sanitizeOutput(l.text, 2000));
  }

  private requestStatusForStage(run: RunRow, stage: (typeof STAGES)[number]): RequestStatus | null {
    if (run.kind === 'staging') {
      if (stage === 'deploying_target') throw conflict('invalid_stage', 'A staging run cannot report the deploying_target stage');
      return stage;
    }
    if (run.kind === 'target') return stage === 'rollback_running' ? 'rollback_running' : null;
    if (stage !== 'rollback_running') throw conflict('invalid_stage', 'A rollback run can only report the rollback_running stage');
    return null;
  }

  private onStage(run: RunRow, ev: Extract<RunEvent, { type: 'stage' }>, ts: string): void {
    const target = this.requestStatusForStage(run, ev.stage);
    if (ev.status === 'running') {
      this.db.prepare('INSERT INTO pipeline_stages (run_id, stage, status, detail, started_at) VALUES (?, ?, ?, ?, ?)').run(run.id, ev.stage, 'running', ev.detail ? sanitizeOutput(ev.detail, 2000) : null, ts);
      this.db.prepare('UPDATE pipeline_runs SET stage = ? WHERE id = ?').run(ev.stage, run.id);
      const cur = (this.db.prepare('SELECT status FROM requests WHERE id = ?').get(run.request_id) as { status: RequestStatus }).status;
      if (target && target !== cur) {
        transitionRequest(this.db, run.request_id, target);
        this.audit.record({ actor: RUNNER_ACTOR, action: 'request.status_changed', objectType: 'request', objectId: run.request_id, correlationId: run.request_id, metadata: { from: cur, to: target, run_id: run.id, stage: ev.stage } });
      }
      return;
    }
    const open = this.db.prepare("SELECT id, started_at FROM pipeline_stages WHERE run_id = ? AND stage = ? AND status = 'running' ORDER BY id DESC LIMIT 1").get(run.id, ev.stage) as { id: number; started_at: string } | undefined;
    if (open) {
      this.db
        .prepare('UPDATE pipeline_stages SET status = ?, error = ?, finished_at = ?, duration_ms = ? WHERE id = ?')
        .run(ev.status, ev.error ? sanitizeOutput(ev.error, 4000) : null, ts, Math.max(0, Date.parse(ts) - Date.parse(open.started_at)), open.id);
    } else {
      this.db.prepare('INSERT INTO pipeline_stages (run_id, stage, status, error, started_at, finished_at, duration_ms) VALUES (?, ?, ?, ?, ?, ?, 0)').run(run.id, ev.stage, ev.status, ev.error ? sanitizeOutput(ev.error, 4000) : null, ts, ts);
    }
  }

  private onMutationBegin(run: RunRow, before: RuleSnapshot, ts: string): void {
    if (run.kind === 'rollback') throw conflict('invalid_event', 'A rollback run does not report mutation_begin');
    this.db.prepare('UPDATE pipeline_runs SET mutation_started = 1 WHERE id = ?').run(run.id);
    this.db
      .prepare("INSERT INTO deployments (request_id, run_id, environment, action, before_json, result, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'unknown', ?, ?)")
      .run(run.request_id, run.id, run.environment, run.kind === 'staging' ? 'apply' : 'target_apply', JSON.stringify(redactDeep(before)), ts, ts);
    this.audit.record({ actor: RUNNER_ACTOR, action: 'deployment.mutation_begin', objectType: 'request', objectId: run.request_id, correlationId: run.request_id, metadata: { run_id: run.id, environment: run.environment, rules_in_snapshot: before.rules.length } });
  }

  private onTestResult(run: RunRow, r: z.infer<typeof testResultSchema>, ts: string): void {
    this.db
      .prepare(
        `INSERT INTO test_results (run_id, request_id, environment, phase, test_key, title, command, expected, observed, status, exit_status, stdout, stderr, duration_ms, started_at, detail_json, recorded_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(run.id, run.request_id, r.environment, r.phase, r.key, r.title, sanitizeOutput(r.command, 1000), sanitizeOutput(r.expected, 2000), sanitizeOutput(r.observed, 4000), r.status, r.exit_status, sanitizeOutput(r.stdout, 40000), sanitizeOutput(r.stderr, 40000), r.duration_ms, r.started_at, r.detail ? JSON.stringify(redactDeep(r.detail)) : null, ts);
  }

  private onDeployment(run: RunRow, d: z.infer<typeof eventSchema.options[3]>['deployment'], ts: string): void {
    const before = d.before ? JSON.stringify(redactDeep(d.before)) : null;
    const after = d.after ? JSON.stringify(redactDeep(d.after)) : null;
    const detail = d.detail ? JSON.stringify(redactDeep(d.detail)) : null;
    const error = d.error ? sanitizeOutput(d.error, 4000) : null;
    if (d.action !== 'rollback') {
      const open = this.db.prepare("SELECT id FROM deployments WHERE run_id = ? AND action = ? AND result = 'unknown' ORDER BY id DESC LIMIT 1").get(run.id, d.action) as { id: number } | undefined;
      if (open) {
        this.db.prepare('UPDATE deployments SET after_json = ?, result = ?, error = ?, detail_json = COALESCE(?, detail_json), updated_at = ? WHERE id = ?').run(after, d.result, error, detail, ts, open.id);
      } else {
        this.db.prepare('INSERT INTO deployments (request_id, run_id, environment, action, before_json, after_json, result, error, detail_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').run(run.request_id, run.id, run.environment, d.action, before, after, d.result, error, detail, ts, ts);
      }
    } else {
      this.db.prepare('INSERT INTO deployments (request_id, run_id, environment, action, before_json, after_json, result, error, detail_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').run(run.request_id, run.id, run.environment, 'rollback', before, after, d.result, error, detail, ts, ts);
    }
    this.audit.record({ actor: RUNNER_ACTOR, action: `deployment.${d.action}.${d.result}`, objectType: 'request', objectId: run.request_id, correlationId: run.request_id, metadata: { run_id: run.id, environment: run.environment, error } });
  }

  private onFinish(run: RunRow, outcome: Extract<RunEvent, { type: 'finish' }>['outcome'], error: string | null, ts: string): void {
    const req = this.db.prepare('SELECT * FROM requests WHERE id = ?').get(run.request_id) as RequestRow;
    const env = run.environment;
    const err = error ? sanitizeOutput(error, 4000) : null;
    let runStatus: RunRow['status'] = 'failed';
    const reqChange = (to: RequestStatus, reason: string | null): void => {
      transitionRequest(this.db, req.id, to, { reason });
      this.audit.record({ actor: RUNNER_ACTOR, action: 'request.status_changed', objectType: 'request', objectId: req.id, correlationId: req.id, metadata: { from: req.status, to, run_id: run.id, outcome, reason } });
    };
    const clearPending = (): void => void this.db.prepare('UPDATE requests SET pending_rollback_reason = NULL, pending_rollback_env = NULL WHERE id = ?').run(req.id);
    const bad = (): never => {
      throw conflict('invalid_finish', `Outcome "${outcome}" is not valid for a ${run.kind} run while the request is "${req.status}"`);
    };
    const mutated = run.mutation_started === 1;

    if (run.kind === 'staging') {
      switch (outcome) {
        case 'staging_passed':
          if (req.status !== 'testing') bad();
          reqChange('awaiting_approval', null);
          runStatus = 'succeeded';
          break;
        case 'rejected_no_mutation':
          if (mutated) throw conflict('invalid_finish', 'rejected_no_mutation is impossible after mutation_begin');
          reqChange('rejected', err ?? 'rejected by the pipeline before any mutation');
          this.locks.release(env, req.id);
          break;
        case 'rolled_back':
          if (req.status !== 'rollback_running') bad();
          reqChange('rolled_back', err);
          this.locks.release(env, req.id);
          break;
        case 'rollback_failed':
          reqChange('rollback_failed', err);
          this.locks.freeze(env, req.id, 'Rollback could not be verified; manual recovery required');
          break;
        case 'needs_reconciliation':
          reqChange('needs_reconciliation', err);
          this.locks.freeze(env, req.id, 'Pipeline ended in an unknown state');
          runStatus = 'needs_reconciliation';
          break;
        default:
          bad();
      }
    } else if (run.kind === 'rollback') {
      const reason = run.reason ?? 'reconcile';
      switch (outcome) {
        case 'rolled_back': {
          const finalStatus: RequestStatus = env === 'target' ? 'approved' : reason === 'rejected' ? 'rejected' : reason === 'cancelled' ? 'cancelled' : 'rolled_back';
          reqChange(finalStatus, `${reason}: restore verified${err ? ` (${err})` : ''}`);
          this.locks.release(env, req.id);
          clearPending();
          runStatus = 'succeeded';
          break;
        }
        case 'rollback_failed':
          reqChange('rollback_failed', err);
          this.locks.freeze(env, req.id, 'Rollback could not be verified; manual recovery required');
          break;
        case 'needs_reconciliation':
          reqChange('needs_reconciliation', err);
          this.locks.freeze(env, req.id, 'Rollback run ended in an unknown state');
          runStatus = 'needs_reconciliation';
          break;
        default:
          bad();
      }
    } else {
      switch (outcome) {
        case 'deployed':
          if (req.status !== 'deploying_target') bad();
          reqChange('deployed', null);
          this.locks.release('target', req.id);
          if (this.locks.get('staging')?.request_id === req.id) {
            this.locks.release('staging', req.id);
            this.db.prepare('UPDATE requests SET staging_lock_released_at = ? WHERE id = ?').run(ts, req.id);
          }
          runStatus = 'succeeded';
          break;
        case 'rejected_no_mutation':
          if (mutated) throw conflict('invalid_finish', 'rejected_no_mutation is impossible after mutation_begin');
          reqChange('approved', `target deployment refused before any mutation: ${err ?? ''}`.trim());
          this.locks.release('target', req.id);
          break;
        case 'rolled_back':
          if (req.status !== 'rollback_running') bad();
          reqChange('approved', `target deployment failed and was rolled back (verified): ${err ?? ''}`.trim());
          this.locks.release('target', req.id);
          break;
        case 'rollback_failed':
          reqChange('rollback_failed', err);
          this.locks.freeze('target', req.id, 'Target rollback could not be verified; manual recovery required');
          break;
        case 'needs_reconciliation':
          reqChange('needs_reconciliation', err);
          this.locks.freeze('target', req.id, 'Target pipeline ended in an unknown state');
          runStatus = 'needs_reconciliation';
          break;
        default:
          bad();
      }
    }
    this.db.prepare('UPDATE pipeline_runs SET status = ?, outcome = ?, error = ?, finished_at = ?, stage = ? WHERE id = ?').run(runStatus, outcome, err, ts, outcome, run.id);
    this.audit.record({ actor: RUNNER_ACTOR, action: `run.finished.${outcome}`, objectType: 'request', objectId: req.id, correlationId: req.id, metadata: { run_id: run.id, kind: run.kind, environment: env, error: err } });
  }

  // ---------------------------------------------------------------------------------------------
  /** A run that disappeared (crash, lost runner, restart). Never treated as success. */
  abandon(runId: string, why: string): boolean {
    return this.db.transaction(() => {
      const run = this.getRun(runId);
      if (!run || run.status !== 'running') return false;
      const req = this.db.prepare('SELECT * FROM requests WHERE id = ?').get(run.request_id) as RequestRow;
      const ts = nowIso();
      const mutated = run.mutation_started === 1;
      const env = run.environment;
      let to: RequestStatus;
      if (run.kind === 'staging') to = mutated ? 'needs_reconciliation' : 'rejected';
      else if (run.kind === 'target') to = mutated ? 'needs_reconciliation' : 'approved';
      else to = 'rollback_failed';
      try {
        transitionRequest(this.db, req.id, to, { reason: `run abandoned: ${why}` });
      } catch {
        // request is in a state from which `to` is not reachable (e.g. already terminal); leave it and just close the run
      }
      if (to === 'needs_reconciliation' || to === 'rollback_failed') this.locks.freeze(env, req.id, `run abandoned: ${why}`);
      else this.locks.release(env, req.id);
      this.db.prepare("UPDATE pipeline_runs SET status = 'needs_reconciliation', outcome = 'abandoned', error = ?, finished_at = ? WHERE id = ?").run(sanitizeOutput(why, 2000), ts, run.id);
      this.audit.record({ actor: SYSTEM_ACTOR, action: 'run.abandoned', objectType: 'request', objectId: req.id, correlationId: req.id, metadata: { run_id: run.id, kind: run.kind, mutation_started: mutated, why, request_status_now: to } });
      return true;
    })();
  }

  sweepStale(now = Date.now()): number {
    const cutoff = new Date(now - this.cfg.RUN_STALE_SECONDS * 1000).toISOString();
    const rows = this.db.prepare("SELECT id FROM pipeline_runs WHERE status = 'running' AND last_event_at < ?").all(cutoff) as Array<{ id: string }>;
    let n = 0;
    for (const r of rows) if (this.abandon(r.id, `no event received for more than ${this.cfg.RUN_STALE_SECONDS}s`)) n++;
    return n;
  }

  /** On startup, runs started by a previous process in local mode cannot still be supervised. */
  recoverLocalRuns(): number {
    const rows = this.db.prepare("SELECT id FROM pipeline_runs WHERE status = 'running' AND mode = 'local'").all() as Array<{ id: string }>;
    let n = 0;
    for (const r of rows) if (this.abandon(r.id, 'backend restarted while the local run was active')) n++;
    return n;
  }

  rollbackContext(runId: string): Record<string, unknown> {
    const run = this.getRun(runId);
    if (!run) throw notFound('Run');
    if (run.kind !== 'rollback' || run.status !== 'running') throw conflict('run_not_active', 'Rollback context is only available to an active rollback run');
    const dep = this.db
      .prepare("SELECT before_json, detail_json FROM deployments WHERE request_id = ? AND environment = ? AND action IN ('apply','target_apply') AND before_json IS NOT NULL ORDER BY id ASC LIMIT 1")
      .get(run.request_id, run.environment) as { before_json: string; detail_json: string | null } | undefined;
    const latestDep = this.db
      .prepare("SELECT detail_json FROM deployments WHERE request_id = ? AND environment = ? AND action IN ('apply','target_apply') ORDER BY id DESC LIMIT 1")
      .get(run.request_id, run.environment) as { detail_json: string | null } | undefined;
    const baselineRows = this.db
      .prepare("SELECT detail_json FROM test_results WHERE request_id = ? AND environment = ? AND phase = 'baseline' ORDER BY id DESC LIMIT 4")
      .all(run.request_id, run.environment) as Array<{ detail_json: string | null }>;
    let http: 'allow' | 'deny' | null = null;
    let ssh: 'allow' | 'deny' | null = null;
    for (const r of baselineRows) {
      const d = r.detail_json ? (JSON.parse(r.detail_json) as { baseline_http?: string; baseline_ssh?: string }) : {};
      if (!http && (d.baseline_http === 'allow' || d.baseline_http === 'deny')) http = d.baseline_http;
      if (!ssh && (d.baseline_ssh === 'allow' || d.baseline_ssh === 'deny')) ssh = d.baseline_ssh;
    }
    const created = (latestDep?.detail_json ? (JSON.parse(latestDep.detail_json) as { created_tracker?: string | null }) : {}).created_tracker ?? null;
    return {
      environment: run.environment,
      payload_hash: run.payload_hash,
      commit_sha: run.commit_sha,
      snapshot_before: dep ? (JSON.parse(dep.before_json) as unknown) : null,
      baseline: http && ssh ? { http, ssh } : null,
      created_tracker: created,
      reason: run.reason ?? 'reconcile',
    };
  }
}
