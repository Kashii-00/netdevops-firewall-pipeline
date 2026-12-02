import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { randomUUID } from 'node:crypto';
import { sanitizeOutput } from '@netdevops/pipeline';
import type { AppConfig } from '../config.js';
import type { Db } from '../db/database.js';
import { SYSTEM_ACTOR, type AuditService } from './audit.js';
import type { LockService } from './locks.js';
import type { RunService } from './runs.js';

export interface SpawnRequest {
  args: string[];
  token: string;
  /** Called once when the process ends, with its exit code and a sanitised tail of its stderr/stdout. */
  onExit: (exitCode: number | null, tail: string) => void;
}
export type Spawner = (req: SpawnRequest) => void;

interface QueuedRow {
  id: string;
  revision: number;
  commit_sha: string;
  git_path: string;
  pending_rollback_reason: string | null;
}

export class Orchestrator {
  private activeLocal = 0;
  private timers: NodeJS.Timeout[] = [];
  private scheduling = false;

  constructor(
    private readonly db: Db,
    private readonly audit: AuditService,
    private readonly locks: LockService,
    private readonly runs: RunService,
    private readonly cfg: AppConfig,
    private readonly spawner: Spawner = defaultSpawner(cfg),
  ) {}

  get mode(): 'local' | 'github' {
    return this.cfg.PIPELINE_MODE;
  }

  start(): void {
    const recovered = this.runs.recoverLocalRuns();
    if (recovered > 0) console.warn(`[orchestrator] ${recovered} interrupted local run(s) marked needs_reconciliation`);
    this.timers.push(setInterval(() => this.runs.sweepStale(), 30_000));
    if (this.mode === 'local') this.timers.push(setInterval(() => this.onQueued(), 5_000));
    for (const t of this.timers) t.unref();
    this.onQueued();
  }

  stop(): void {
    for (const t of this.timers) clearInterval(t);
    this.timers = [];
  }

  /** Local worker only: start the oldest queued request when staging is free. In github mode the runner pulls work itself. */
  onQueued(): void {
    if (this.mode !== 'local' || this.scheduling || this.activeLocal > 0) return;
    this.scheduling = true;
    try {
      if (this.locks.get('staging')) return;
      const next = this.db.prepare("SELECT id, revision, commit_sha, git_path, pending_rollback_reason FROM requests WHERE status = 'queued' AND commit_sha IS NOT NULL ORDER BY created_at ASC LIMIT 1").get() as QueuedRow | undefined;
      if (!next) return;
      this.spawnCli(
        next.id,
        ['run-staging', '--commit', next.commit_sha, '--file', next.git_path, '--mode', 'local'],
        (code, tail, token) => {
          const run = this.runs.findByExternalId(token);
          if (run) {
            if (run.status === 'running') this.runs.abandon(run.id, `local pipeline process exited (code ${code}) without reporting completion: ${tail.slice(-500)}`);
            return;
          }
          // A refusal because staging is busy is not a failure: the request simply stays queued.
          if (code === 10 && /environment_locked/.test(tail)) return;
          // The CLI never managed to start a run: no mutation can have happened.
          this.failBeforeRun(next.id, code, tail);
        },
      );
    } finally {
      this.scheduling = false;
    }
  }

  private failBeforeRun(requestId: string, code: number | null, tail: string): void {
    const reason = `local pipeline could not start (exit ${code}): ${tail.slice(-800).trim() || 'no output'}`;
    this.db.transaction(() => {
      const r = this.db.prepare('SELECT status FROM requests WHERE id = ?').get(requestId) as { status: string } | undefined;
      if (r?.status !== 'queued') return;
      this.db.prepare("UPDATE requests SET status = 'rejected', status_reason = ?, updated_at = ? WHERE id = ? AND status = 'queued'").run(sanitizeOutput(reason, 1500), new Date().toISOString(), requestId);
      this.audit.record({ actor: SYSTEM_ACTOR, action: 'run.could_not_start', objectType: 'request', objectId: requestId, correlationId: requestId, metadata: { exit_code: code, tail: sanitizeOutput(tail, 1500), mutation: false } });
    })();
  }

  startRollback(requestId: string): void {
    const r = this.db.prepare('SELECT id, revision, commit_sha, git_path, pending_rollback_reason FROM requests WHERE id = ?').get(requestId) as QueuedRow | undefined;
    if (!r || !r.commit_sha) return;
    // Restores always run through the local executor (recorded as mode "local"), also when PIPELINE_MODE=github.
    this.spawnCli(requestId, ['rollback', '--request-id', r.id, '--revision', String(r.revision), '--commit', r.commit_sha, '--reason', r.pending_rollback_reason ?? 'reconcile', '--mode', 'local'], (code, tail, token) => {
      const run = this.runs.findByExternalId(token);
      if (run?.status === 'running') this.runs.abandon(run.id, `rollback process exited (code ${code}) without reporting completion: ${tail.slice(-500)}`);
      else if (!run) {
        this.db.transaction(() => {
          const row = this.db.prepare('SELECT status FROM requests WHERE id = ?').get(requestId) as { status: string };
          if (row.status !== 'rollback_running') return;
          const lock = this.locks.all().find((l) => l.request_id === requestId);
          this.db.prepare("UPDATE requests SET status = 'rollback_failed', status_reason = ?, updated_at = ? WHERE id = ?").run(sanitizeOutput(`rollback process could not start (exit ${code}): ${tail.slice(-500)}`, 1500), new Date().toISOString(), requestId);
          if (lock) this.locks.freeze(lock.environment, requestId, 'rollback could not start');
          this.audit.record({ actor: SYSTEM_ACTOR, action: 'run.could_not_start', objectType: 'request', objectId: requestId, correlationId: requestId, metadata: { kind: 'rollback', exit_code: code, tail: sanitizeOutput(tail, 1500) } });
        })();
      }
    });
  }

  async startTarget(requestId: string): Promise<void> {
    const r = this.db.prepare('SELECT id, revision, commit_sha, git_path, pending_rollback_reason FROM requests WHERE id = ?').get(requestId) as QueuedRow | undefined;
    if (!r || !r.commit_sha) throw new Error('request has no commit');
    if (this.mode === 'local') {
      this.spawnCli(requestId, ['deploy-target', '--request-id', r.id, '--revision', String(r.revision), '--commit', r.commit_sha, '--mode', 'local'], (code, tail, token) => {
        const run = this.runs.findByExternalId(token);
        if (run?.status === 'running') this.runs.abandon(run.id, `target process exited (code ${code}) without reporting completion: ${tail.slice(-500)}`);
        else if (!run) {
          this.db.transaction(() => {
            const row = this.db.prepare('SELECT status FROM requests WHERE id = ?').get(requestId) as { status: string };
            if (row.status !== 'deploying_target') return;
            this.db.prepare("UPDATE requests SET status = 'approved', status_reason = ?, updated_at = ? WHERE id = ?").run(sanitizeOutput(`target pipeline could not start (exit ${code}): ${tail.slice(-500)}`, 1500), new Date().toISOString(), requestId);
            this.audit.record({ actor: SYSTEM_ACTOR, action: 'run.could_not_start', objectType: 'request', objectId: requestId, correlationId: requestId, metadata: { kind: 'target', exit_code: code, tail: sanitizeOutput(tail, 1500), mutation: false } });
          })();
        }
      });
      return;
    }
    await this.dispatchGithub(r);
  }

  private async dispatchGithub(r: QueuedRow): Promise<void> {
    const { GITHUB_REPOSITORY, GITHUB_DISPATCH_TOKEN, GITHUB_API_URL, GITHUB_TARGET_WORKFLOW, GIT_BRANCH } = this.cfg;
    if (!GITHUB_REPOSITORY || !GITHUB_DISPATCH_TOKEN) throw new Error('GITHUB_REPOSITORY and GITHUB_DISPATCH_TOKEN are required to dispatch the protected target workflow');
    const url = `${GITHUB_API_URL.replace(/\/$/, '')}/repos/${GITHUB_REPOSITORY}/actions/workflows/${GITHUB_TARGET_WORKFLOW}/dispatches`;
    const res = await fetch(url, {
      method: 'POST',
      headers: { Authorization: `Bearer ${GITHUB_DISPATCH_TOKEN}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'Content-Type': 'application/json' },
      body: JSON.stringify({ ref: GIT_BRANCH, inputs: { request_id: r.id, revision: String(r.revision), commit_sha: r.commit_sha } }),
      signal: AbortSignal.timeout(20_000),
    });
    if (res.status !== 204) throw new Error(`GitHub workflow dispatch returned HTTP ${res.status}`);
    this.audit.record({ actor: SYSTEM_ACTOR, action: 'deploy.workflow_dispatched', objectType: 'request', objectId: r.id, correlationId: r.id, metadata: { workflow: GITHUB_TARGET_WORKFLOW, ref: GIT_BRANCH, commit_sha: r.commit_sha } });
  }

  private spawnCli(requestId: string, args: string[], onExit: (code: number | null, tail: string, token: string) => void): void {
    const token = `local-${randomUUID()}`;
    const full = [...args, '--run-id', token, '--repo', this.cfg.gitRepoPath, ...(this.cfg.NETDEVOPS_ENV_FILE ? ['--env-file', this.cfg.NETDEVOPS_ENV_FILE] : [])];
    this.activeLocal++;
    this.audit.record({ actor: SYSTEM_ACTOR, action: 'run.local_process_started', objectType: 'request', objectId: requestId, correlationId: requestId, metadata: { command: args[0], local_run_token: token, note: 'executed by the local worker, not by GitHub Actions' } });
    this.spawner({
      args: full,
      token,
      onExit: (code, tail) => {
        this.activeLocal = Math.max(0, this.activeLocal - 1);
        try {
          onExit(code, tail, token);
        } finally {
          setTimeout(() => this.onQueued(), 250).unref();
        }
      },
    });
  }
}

function defaultSpawner(cfg: AppConfig): Spawner {
  return (req) => {
    if (!fs.existsSync(cfg.pipelineCliPath)) {
      req.onExit(null, `pipeline CLI not found at ${cfg.pipelineCliPath}; run "npm run build" first`);
      return;
    }
    // The child never receives the session secret or the GitHub dispatch token.
    const { SESSION_SECRET: _s, GITHUB_DISPATCH_TOKEN: _g, ...rest } = process.env;
    void _s;
    void _g;
    const child = spawn(process.execPath, [cfg.pipelineCliPath, ...req.args], {
      cwd: cfg.repoRoot,
      env: { ...rest, PIPELINE_CALLBACK_URL: cfg.callbackUrl, RUNNER_CALLBACK_SECRET: cfg.RUNNER_CALLBACK_SECRET },
      shell: false,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let tail = '';
    const keep = (d: Buffer): void => {
      tail = (tail + d.toString('utf8')).slice(-6000);
    };
    child.stdout.on('data', keep);
    child.stderr.on('data', keep);
    child.on('error', (e) => req.onExit(null, `spawn error: ${e.message}`));
    child.on('close', (code) => req.onExit(code, sanitizeOutput(tail, 4000)));
  };
}
