import { Router } from 'express';
import { describeEnvironment, loadEnvironmentConfig } from '@netdevops/pipeline';
import type { AppContext } from '../context.js';
import { requireAuth, requireRole } from '../middleware/http.js';
import { auditRowToJson, auditToCsv } from '../services/audit.js';
import { computeEvaluation } from '../services/evaluation.js';
import { TERMINAL_STATUSES } from '../services/stateMachine.js';
import { badRequest, notFound } from '../util/errors.js';

function stripCredentials(url: string): string {
  return url.replace(/\/\/[^/@\s]+@/, '//***@');
}

export function miscRoutes(ctx: AppContext): Router {
  const r = Router();
  const lastCheck = new Map<string, number>();

  r.get('/health', (_req, res) => {
    res.json({ status: 'ok', time_utc: new Date().toISOString(), pipeline_mode: ctx.cfg.PIPELINE_MODE });
  });

  r.get('/meta', requireAuth, (_req, res) => {
    const staging = loadEnvironmentConfig('staging');
    const health = ctx.db.prepare("SELECT detail_json FROM environment_health WHERE environment = 'staging'").get() as { detail_json: string } | undefined;
    const caps = health ? ((JSON.parse(health.detail_json) as { capabilities?: Record<string, { enabled: boolean; detail: string }> }).capabilities ?? null) : null;
    const create = caps?.createRule;
    res.json({
      staging_configured: staging.ok,
      staging_errors: staging.ok ? [] : staging.errors,
      pipeline_mode: ctx.cfg.PIPELINE_MODE,
      operations: [
        { id: 'enable_rule', label: 'Enable managed rule', available: true },
        { id: 'disable_rule', label: 'Disable managed rule (revocation)', available: true },
        {
          id: 'create_rule',
          label: 'Create new managed rule',
          available: create?.enabled === true,
          reason: create ? (create.enabled ? undefined : create.detail) : 'Capability not yet checked: run "Check now" on the Firewall Environments page. Creation is unverified in the lab and disabled unless opted in.',
        },
      ],
      environments_scope: [
        { id: 'staging', available: true },
        { id: 'target', available: false, reason: 'Promotion happens only through approval + deploy confirmation of a tested staging revision.' },
      ],
      prefill: staging.ok
        ? {
            operation: 'enable_rule',
            managed_rule: { description: process.env.PREFILL_MANAGED_RULE_DESCRIPTION ?? 'NETDEVOPS - REQ-STAG-001 - Allow HTTP', tracker: null },
            rule: {
              interface: staging.config.network.clientInterface,
              ip_version: 'ipv4',
              protocol: 'tcp',
              source: { address: staging.config.network.clientHost, port: null },
              destination: { address: staging.config.network.serverHost, port: String(staging.config.network.httpPort) },
              action: 'pass',
              log: true,
            },
          }
        : null,
      insecure_tls_staging: staging.ok ? staging.config.allowInsecureTls : false,
      target: { ready: describeEnvironment('target').ready === true },
    });
  });

  r.get('/dashboard', requireAuth, (req, res) => {
    const u = req.user!;
    const own = u.role === 'requester';
    const w = own ? 'WHERE actor_id = ?' : '';
    const p = own ? [u.id] : [];
    const count = (cond: string): number => (ctx.db.prepare(`SELECT COUNT(*) AS n FROM requests ${w ? `${w} AND` : 'WHERE'} ${cond}`).get(...p) as { n: number }).n;
    const total = (ctx.db.prepare(`SELECT COUNT(*) AS n FROM requests ${w}`).get(...p) as { n: number }).n;
    const passedRuns = (ctx.db.prepare(`SELECT COUNT(DISTINCT p.request_id) AS n FROM pipeline_runs p JOIN requests r ON r.id = p.request_id WHERE p.kind = 'staging' AND p.outcome = 'staging_passed' ${own ? 'AND r.actor_id = ?' : ''}`).get(...p) as { n: number }).n;
    const approvedEver = (ctx.db.prepare(`SELECT COUNT(DISTINCT a.request_id) AS n FROM approvals a JOIN requests r ON r.id = a.request_id WHERE a.decision = 'approve' ${own ? 'AND r.actor_id = ?' : ''}`).get(...p) as { n: number }).n;
    const activity = own
      ? ctx.db.prepare("SELECT a.* FROM audit_events a JOIN requests r ON r.id = a.object_id WHERE a.object_type = 'request' AND r.actor_id = ? ORDER BY a.id DESC LIMIT 15").all(u.id)
      : ctx.audit.list({ limit: 15 });
    res.json({
      generated_at: new Date().toISOString(),
      counts: {
        total,
        pending_approval: count("status = 'awaiting_approval'"),
        in_progress: count("status IN ('queued','validating','deploying_staging','testing','rollback_running','deploying_target','committing')"),
        passed_staging: passedRuns,
        rejected: count("status = 'rejected'"),
        rolled_back: count("status = 'rolled_back'"),
        approved: approvedEver,
        deployed: count("status = 'deployed'"),
        needs_attention: count("status IN ('rollback_failed','needs_reconciliation')"),
        git_failed: count("status = 'git_failed'"),
      },
      recent_activity: (activity as Array<Parameters<typeof auditRowToJson>[0]>).map(auditRowToJson),
      environments: ctx.envs.overview().map((e) => ({ name: e.name, configured: e.configured, ready: e.ready, lock: e.lock, health: e.health ? { checked_at: (e.health as { checked_at: string }).checked_at, status: (e.health as { status: string }).status } : null })),
    });
  });

  // ---- environments -----------------------------------------------------------------------------
  r.get('/environments', requireAuth, (_req, res) => {
    res.json({ items: ctx.envs.overview() });
  });

  r.post('/environments/:env/check', requireRole('approver', 'administrator'), async (req, res) => {
    const env = String(req.params.env);
    if (env !== 'staging' && env !== 'target') throw notFound('Environment');
    const last = lastCheck.get(env) ?? 0;
    if (Date.now() - last < 5000) throw badRequest('too_frequent', 'Environment checks are limited to one every 5 seconds');
    lastCheck.set(env, Date.now());
    const u = req.user!;
    const detail = await ctx.envs.check(env);
    ctx.audit.record({ actor: { id: u.id, name: u.username, role: u.role }, action: 'environment.checked', objectType: 'environment', objectId: env, correlationId: req.correlationId, metadata: { status: detail.status } });
    res.json(detail);
  });

  // ---- runs ---------------------------------------------------------------------------------------
  r.get('/runs', requireAuth, (req, res) => {
    const u = req.user!;
    const rows = ctx.db
      .prepare(
        `SELECT p.id, p.request_id, p.kind, p.environment, p.mode, p.status, p.stage, p.outcome, p.error, p.run_url, p.external_run_id, p.commit_sha, p.started_at, p.finished_at, p.mutation_started,
                r.status AS request_status, json_extract(r.payload_json, '$.managed_rule.description') AS rule
         FROM pipeline_runs p JOIN requests r ON r.id = p.request_id
         ${u.role === 'requester' ? 'WHERE r.actor_id = ?' : ''} ORDER BY p.started_at DESC LIMIT 100`,
      )
      .all(...(u.role === 'requester' ? [u.id] : []));
    res.json({ items: rows });
  });

  r.get('/runs/:id', requireAuth, (req, res) => {
    const u = req.user!;
    const run = ctx.runs.getRun(String(req.params.id));
    if (!run) throw notFound('Run');
    const owner = ctx.db.prepare('SELECT actor_id FROM requests WHERE id = ?').get(run.request_id) as { actor_id: string };
    if (u.role === 'requester' && owner.actor_id !== u.id) throw notFound('Run');
    const after = Number((req.query as Record<string, string>).after_log_id) || 0;
    res.json({
      run: { ...run, idempotency_key: undefined },
      label: run.mode === 'local' ? 'Local worker run (NOT a GitHub Actions run)' : 'GitHub Actions run',
      stages: ctx.db.prepare('SELECT * FROM pipeline_stages WHERE run_id = ? ORDER BY id').all(run.id),
      tests: (ctx.db.prepare('SELECT * FROM test_results WHERE run_id = ? ORDER BY id').all(run.id) as Array<Record<string, unknown>>).map((t) => ({ ...t, detail: t.detail_json ? JSON.parse(t.detail_json as string) : null, detail_json: undefined })),
      logs: ctx.db.prepare('SELECT id, ts, stream, text FROM run_logs WHERE run_id = ? AND id > ? ORDER BY id LIMIT 1000').all(run.id, after),
    });
  });

  // ---- audit ----------------------------------------------------------------------------------------
  r.get('/audit', requireRole('approver', 'administrator'), (req, res) => {
    const q = req.query as Record<string, string | undefined>;
    const limit = Math.min(Math.max(Number(q.limit) || 100, 1), 5000);
    const rows = ctx.audit.list({ objectType: q.object_type, objectId: q.object_id, action: q.action, correlationId: q.correlation_id, beforeId: Number(q.before_id) || undefined, limit });
    res.json({ items: rows.map(auditRowToJson), next_before_id: rows.length >= limit ? rows[rows.length - 1]!.id : null });
  });

  r.get('/audit/export', requireRole('approver', 'administrator'), (req, res) => {
    const u = req.user!;
    const format = (req.query as Record<string, string | undefined>).format === 'csv' ? 'csv' : 'json';
    const rows = ctx.audit.list({ limit: 5000 }).reverse();
    ctx.audit.record({ actor: { id: u.id, name: u.username, role: u.role }, action: 'audit.exported', objectType: 'audit', correlationId: req.correlationId, metadata: { format, rows: rows.length } });
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    if (format === 'csv') {
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="audit-${stamp}.csv"`);
      res.send(auditToCsv(rows));
      return;
    }
    res.setHeader('Content-Disposition', `attachment; filename="audit-${stamp}.json"`);
    res.json({ exported_at_utc: new Date().toISOString(), redacted: true, chain: ctx.audit.verifyChain(), events: rows.map(auditRowToJson) });
  });

  r.get('/audit/verify', requireRole('approver', 'administrator'), (_req, res) => {
    res.json({ ...ctx.audit.verifyChain(), note: 'The hash chain detects casual modification only. It is not tamper-proof: anyone who can rewrite the database file can rebuild it.' });
  });

  r.get('/evaluation', requireRole('approver', 'administrator'), (_req, res) => {
    res.json(computeEvaluation(ctx.db));
  });

  // ---- settings (non-secret only) ----------------------------------------------------------------------
  r.get('/settings', requireAuth, (_req, res) => {
    const c = ctx.cfg;
    res.json({
      note: 'Non-secret configuration only. Secrets (API keys, session secret, runner secret, tokens, SSH keys) are never exposed and cannot be read through the UI.',
      app: { host: c.APP_HOST, port: c.APP_PORT, origin: c.APP_ORIGIN ?? null, cookie_secure: c.COOKIE_SECURE, session_ttl_hours: c.SESSION_TTL_HOURS, session_idle_minutes: c.SESSION_IDLE_MINUTES, node: process.version },
      git: { repo_path: c.gitRepoPath, remote: c.GIT_REMOTE ? stripCredentials(c.GIT_REMOTE) : '(none: commits stay local)', branch: c.GIT_BRANCH, service_identity: `${c.GIT_USER_NAME} <${c.GIT_USER_EMAIL}>` },
      pipeline: { mode: c.PIPELINE_MODE, callback_url: c.callbackUrl, internal_allow_remote: c.INTERNAL_ALLOW_REMOTE, run_stale_seconds: c.RUN_STALE_SECONDS, github_repository: c.GITHUB_REPOSITORY || null, github_dispatch_token_configured: Boolean(c.GITHUB_DISPATCH_TOKEN), runner_secret_configured: true },
      environments: ctx.envs.overview().map((e) => ({ ...e, lock: undefined, health: undefined })),
      unavailable_features: [
        'Automatic configuration backup/restore via the REST API (full XML restore is a manual procedure)',
        'Request revisions > 1 (each submission is a new request id with revision 1)',
        'Target promotion until a separate target environment is configured',
        'Explicit block/create rules until the installed API schema is reviewed and STAGING_ALLOW_RULE_CREATE=true',
      ],
      terminal_statuses: [...TERMINAL_STATUSES],
    });
  });
  return r;
}
