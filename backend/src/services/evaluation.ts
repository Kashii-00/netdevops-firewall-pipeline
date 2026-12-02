import { redactDeep } from '@netdevops/pipeline';
import type { Db } from '../db/database.js';
import type { AuditService } from './audit.js';
import { auditRowToJson } from './audit.js';
import { REQUEST_STATUSES } from './stateMachine.js';

interface Agg {
  n: number;
  avg_ms: number | null;
  min_ms: number | null;
  max_ms: number | null;
}

const agg = (rows: Array<{ d: number }>): Agg => {
  if (rows.length === 0) return { n: 0, avg_ms: null, min_ms: null, max_ms: null };
  const ds = rows.map((r) => r.d);
  return { n: ds.length, avg_ms: Math.round(ds.reduce((a, b) => a + b, 0) / ds.length), min_ms: Math.min(...ds), max_ms: Math.max(...ds) };
};

type AcceptStatus = 'evidence_present' | 'not_demonstrated' | 'manual_only' | 'pending_target';

interface Acceptance {
  id: string;
  title: string;
  status: AcceptStatus;
  request_ids: string[];
  note: string;
}

/**
 * Everything here is computed from recorded rows. Nothing is estimated: with no data the value is null / n = 0.
 * "evidence_present" means the database holds a matching recorded run, not that the result was independently verified.
 */
export function computeEvaluation(db: Db): Record<string, unknown> {
  const all = <T>(sql: string, ...p: unknown[]): T[] => db.prepare(sql).all(...p) as T[];
  const one = <T>(sql: string, ...p: unknown[]): T => db.prepare(sql).get(...p) as T;

  const byStatus = Object.fromEntries(REQUEST_STATUSES.map((s) => [s, 0]));
  for (const r of all<{ status: string; n: number }>('SELECT status, COUNT(*) AS n FROM requests GROUP BY status')) byStatus[r.status] = r.n;

  const stageRows = all<{ stage: string; mode: string; kind: string; d: number }>(
    "SELECT s.stage, r.mode, r.kind, s.duration_ms AS d FROM pipeline_stages s JOIN pipeline_runs r ON r.id = s.run_id WHERE s.status IN ('passed','failed') AND s.duration_ms IS NOT NULL",
  );
  const groups = new Map<string, Array<{ d: number }>>();
  for (const r of stageRows) {
    const k = `${r.kind}|${r.mode}|${r.stage}`;
    groups.set(k, [...(groups.get(k) ?? []), { d: r.d }]);
  }
  const stageDurations = [...groups.entries()].map(([k, rows]) => {
    const [kind, mode, stage] = k.split('|');
    return { run_kind: kind, run_mode: mode, stage, ...agg(rows) };
  });

  const deployments = all<{ environment: string; action: string; result: string; n: number }>('SELECT environment, action, result, COUNT(*) AS n FROM deployments GROUP BY environment, action, result');
  const applyTotals = deployments.filter((d) => d.action !== 'rollback' && d.result !== 'unknown').reduce((a, d) => a + d.n, 0);
  const applyOk = deployments.filter((d) => d.action !== 'rollback' && d.result === 'success').reduce((a, d) => a + d.n, 0);

  const tests = all<{ phase: string; status: string; n: number }>('SELECT phase, status, COUNT(*) AS n FROM test_results GROUP BY phase, status');
  const testTotal = tests.reduce((a, t) => a + t.n, 0);
  const testPass = tests.filter((t) => t.status === 'pass').reduce((a, t) => a + t.n, 0);

  const rbRows = all<{ d: number }>("SELECT s.duration_ms AS d FROM pipeline_stages s WHERE s.stage = 'rollback_running' AND s.status = 'passed' AND s.duration_ms IS NOT NULL");
  const rbFailed = one<{ n: number }>("SELECT COUNT(*) AS n FROM pipeline_stages WHERE stage = 'rollback_running' AND status = 'failed'").n;

  const trace = one<Record<string, number>>(
    `SELECT COUNT(*) AS total,
            SUM(commit_sha IS NOT NULL) AS with_commit,
            SUM(EXISTS (SELECT 1 FROM pipeline_runs p WHERE p.request_id = r.id)) AS with_run,
            SUM(EXISTS (SELECT 1 FROM pipeline_runs p WHERE p.request_id = r.id AND p.run_url IS NOT NULL)) AS with_ci_link,
            SUM(EXISTS (SELECT 1 FROM test_results t WHERE t.request_id = r.id)) AS with_tests,
            SUM(EXISTS (SELECT 1 FROM audit_events a WHERE a.object_type = 'request' AND a.object_id = r.id)) AS with_audit
     FROM requests r`,
  );

  const ids = (sql: string, ...p: unknown[]): string[] => all<{ id: string }>(sql, ...p).map((r) => r.id);
  const acceptance: Acceptance[] = [];
  const add = (id: string, title: string, found: string[], note: string, manual = false, pending = false): void =>
    void acceptance.push({ id, title, status: manual ? 'manual_only' : found.length ? 'evidence_present' : pending ? 'pending_target' : 'not_demonstrated', request_ids: found, note });

  add(
    'T1',
    'Valid HTTP allow -> staging HTTP 200, SSH denied',
    ids(`SELECT DISTINCT r.id FROM requests r JOIN pipeline_runs p ON p.request_id = r.id AND p.kind = 'staging' AND p.outcome = 'staging_passed'
         WHERE r.operation = 'enable_rule' AND EXISTS (SELECT 1 FROM test_results t WHERE t.run_id = p.id AND t.phase = 'post_change' AND t.test_key = 'client_http' AND t.status = 'pass' AND t.observed LIKE '%200%')
         AND EXISTS (SELECT 1 FROM test_results t WHERE t.run_id = p.id AND t.phase = 'post_change' AND t.test_key = 'client_ssh' AND t.status = 'pass')`),
    'Requires a recorded enable_rule run whose client HTTP test observed 200 and SSH test passed (denied).',
  );
  const blockIds = ids(`SELECT DISTINCT r.id FROM requests r JOIN pipeline_runs p ON p.request_id = r.id AND p.kind = 'staging' AND p.outcome = 'staging_passed' WHERE r.operation = 'create_rule' AND r.payload_json LIKE '%"action": "block"%' AND r.payload_json LIKE '%"port": "22"%'`);
  add('T2', 'SSH block: explicit block rule if supported, else baseline denied', blockIds, blockIds.length ? 'Explicit block rule created, tested and recorded.' : 'No explicit block deployment recorded. If rule creation is unsupported, only the baseline default-deny can be shown and T2 must be labelled "implementation pending" in the report.');
  add('T3', 'Malformed input rejected', ids("SELECT DISTINCT object_id AS id FROM audit_events WHERE action = 'request.validation_rejected' AND object_id IS NOT NULL LIMIT 20").concat(one<{ n: number }>("SELECT COUNT(*) AS n FROM audit_events WHERE action = 'request.validation_rejected' AND object_id IS NULL").n ? ['(schema-level rejections without id)'] : []), 'Counts audited validation rejections (request.validation_rejected).');
  add('T4', 'Duplicate/conflicting rule rejected', ids("SELECT DISTINCT COALESCE(object_id, correlation_id) AS id FROM audit_events WHERE action = 'request.validation_rejected' AND (metadata_json LIKE '%DUPLICATE%' OR metadata_json LIKE '%CONFLICT%') LIMIT 20"), 'Audited rejections whose codes include DUPLICATE_* or CONFLICTING_*.');
  add('T5', 'Controlled failure -> verified automatic rollback', ids(`SELECT DISTINCT r.id FROM requests r WHERE r.status IN ('rolled_back') AND EXISTS (SELECT 1 FROM deployments d WHERE d.request_id = r.id AND d.action = 'rollback' AND d.result = 'success') AND EXISTS (SELECT 1 FROM test_results t WHERE t.request_id = r.id AND t.phase = 'post_change' AND t.status != 'pass')`), 'A request that failed a post-change test and ended rolled_back with a successful, verified rollback deployment.');
  add('T6', 'Success -> awaiting approval; self/unauthorised approval rejected', ids("SELECT DISTINCT object_id AS id FROM audit_events WHERE action = 'approval.denied_self_approval' AND object_id IS NOT NULL"), 'Audited denied self-approval attempts (the request must also have reached awaiting_approval).');
  const failedReqs = one<{ n: number }>("SELECT COUNT(*) AS n FROM requests WHERE status IN ('rejected','rolled_back','git_failed','cancelled')").n;
  const targetMut = one<{ n: number }>("SELECT COUNT(*) AS n FROM deployments d JOIN requests r ON r.id = d.request_id WHERE d.action = 'target_apply' AND r.status IN ('rejected','rolled_back','git_failed','cancelled')").n;
  add('T7', 'Failed request -> zero target mutations', failedReqs > 0 && targetMut === 0 ? ids("SELECT id FROM requests WHERE status IN ('rejected','rolled_back','git_failed','cancelled') LIMIT 20") : [], `${failedReqs} failed/rejected request(s) recorded; ${targetMut} target_apply deployment(s) among them. Target readback is only possible once a target is configured.`);
  add('T8', 'Missing API key -> 401', [], 'Manual lab check (documented in the README); unit tests only prove the client maps 401 to an auth error, not that the lab returns it.', true);
  add('T9', 'Revocation: existing state removed, new HTTP blocked, management preserved', ids("SELECT DISTINCT r.id FROM requests r JOIN pipeline_runs p ON p.request_id = r.id WHERE r.operation = 'disable_rule' AND EXISTS (SELECT 1 FROM test_results t WHERE t.run_id = p.id AND t.test_key = 'revocation_flow_terminated' AND t.status = 'pass') AND EXISTS (SELECT 1 FROM test_results t WHERE t.run_id = p.id AND t.test_key = 'revocation_zero_states' AND t.status = 'pass')"), 'Requires the persistent-connection revocation tests to have passed on a recorded disable_rule run.');
  add('T10', 'Approved exact revision -> real target deploy and test', ids("SELECT DISTINCT d.request_id AS id FROM deployments d WHERE d.action = 'target_apply' AND d.result = 'success'"), 'Pending until a separate target environment is configured and a request is promoted.', false, true);

  return {
    generated_at: new Date().toISOString(),
    note: 'All figures are computed from recorded data; values with n = 0 mean nothing has been measured yet.',
    requests: { total: Object.values(byStatus).reduce((a, b) => a + b, 0), by_status: byStatus },
    stage_durations_ms: stageDurations,
    deployments: { by_outcome: deployments, apply_success: { successes: applyOk, attempts: applyTotals } },
    tests: { total: testTotal, passed: testPass, by_phase_status: tests },
    rollback: { verified_recoveries: agg(rbRows), rollback_failures: rbFailed },
    traceability: { requests: trace.total ?? 0, with_commit_sha: trace.with_commit ?? 0, with_pipeline_run: trace.with_run ?? 0, with_ci_run_link: trace.with_ci_link ?? 0, with_test_results: trace.with_tests ?? 0, with_audit_events: trace.with_audit ?? 0 },
    acceptance,
  };
}

/** Per-request evidence bundle: everything recorded about one change, redacted, with an audit chain verification. */
export function buildEvidenceBundle(db: Db, audit: AuditService, requestId: string, detail: Record<string, unknown>): Record<string, unknown> {
  const runs = db.prepare('SELECT id FROM pipeline_runs WHERE request_id = ?').all(requestId) as Array<{ id: string }>;
  const logs: Record<string, unknown[]> = {};
  for (const r of runs) logs[r.id] = db.prepare('SELECT ts, stream, text FROM run_logs WHERE run_id = ? ORDER BY id LIMIT 3000').all(r.id);
  const chain = audit.verifyChain();
  const correlated = audit.list({ correlationId: requestId, limit: 2000 }).reverse().map(auditRowToJson);
  return redactDeep({
    generated_at: new Date().toISOString(),
    schema: 'netdevops-evidence-bundle/1',
    disclaimer: 'Recorded by the application. Lab results are only as trustworthy as the lab runs that produced them; local-mode runs are NOT GitHub Actions runs.',
    ...detail,
    run_logs: logs,
    audit_correlated: correlated,
    audit_chain: { ...chain, note: 'Hash-chain check detects casual edits only; it is not tamper-proof.' },
  });
}
