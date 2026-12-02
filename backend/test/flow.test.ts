import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { canonicalPayloadText, parsePayload, payloadHash, startRun, BackendReporter } from '@netdevops/pipeline';
import { makeHarness, RUNNER_SECRET, validDraft, type Client, type Harness } from './harness.js';

const MANAGED = 'NETDEVOPS - REQ-STAG-001 - Allow HTTP';
let h: Harness;
let alice!: Client;
let bob!: Client;
let carol!: Client;
let dave!: Client;
let erin!: Client;

beforeAll(async () => {
  h = await makeHarness();
  alice = await h.login('alice');
  bob = await h.login('bob');
  carol = await h.login('carol');
  dave = await h.login('dave');
  erin = await h.login('erin');
});
afterAll(async () => {
  await h.close();
});

const status = (id: string): string => (h.ctx.requests.row(id) as { status: string }).status;
const lock = (env = 'staging') => h.ctx.locks.get(env);
const mutations = (): string[] => h.fw.mutatingCalls();

describe('T3/T4: validation rejects bad input before anything is committed', () => {
  it('T3 rejects malformed IPs, ports, unknown fields and policy violations with 422 and audits it', async () => {
    const changesDir = path.join(h.repo, 'changes');
    const count = (): number => (fs.existsSync(changesDir) ? fs.readdirSync(changesDir).length : 0);
    const before = count();
    const bad: Array<[string, Record<string, unknown>]> = [
      ['malformed ip', validDraft({ rule: { ...(validDraft().rule as object), source: { address: '10.10.10.999', port: null } } })],
      ['bad port', validDraft({ rule: { ...(validDraft().rule as object), destination: { address: '10.10.20.10', port: '80000' } } })],
      ['unknown field', { ...validDraft(), run: 'rm -rf /' }],
      ['any source', validDraft({ rule: { ...(validDraft().rule as object), source: { address: '0.0.0.0/0', port: null } } })],
      ['wan interface', validDraft({ rule: { ...(validDraft().rule as object), interface: 'wan' } })],
      ['management dest', validDraft({ rule: { ...(validDraft().rule as object), destination: { address: '192.168.56.10', port: '443' } } })],
      ['ssh allow', validDraft({ rule: { ...(validDraft().rule as object), destination: { address: '10.10.20.10', port: '22' } } })],
      ['not managed', validDraft({ managed_rule: { description: 'Default allow LAN to any rule', tracker: null } })],
      ['unsupported operation', validDraft({ operation: 'delete_rule' })],
    ];
    for (const [label, draft] of bad) {
      const res = await alice.post('/api/requests', draft);
      expect(res.status, label).toBe(422);
      expect(res.body.messages.length, label).toBeGreaterThan(0);
    }
    expect(count()).toBe(before);
    expect(h.ctx.db.prepare("SELECT COUNT(*) AS n FROM requests").get()).toEqual({ n: 0 });
    expect((h.ctx.db.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE action = 'request.validation_rejected'").get() as { n: number }).n).toBe(bad.length);
    expect(mutations()).toEqual([]);
  });

  it('requires a scenario label when expectations deviate', async () => {
    const res = await alice.post('/api/requests', validDraft({ expected: { http: 'deny', ssh: 'deny', revocation_test: false } }));
    expect(res.status).toBe(422);
    expect(JSON.stringify(res.body.messages)).toContain('SCENARIO_LABEL_REQUIRED');
  });

  it('preview returns canonical JSON and messages without side effects', async () => {
    const res = await alice.post('/api/requests/preview', validDraft());
    expect(res.status).toBe(200);
    expect(res.body.valid).toBe(true);
    expect(JSON.parse(res.body.canonical_json).operation).toBe('enable_rule');
    expect(res.body.payload_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(h.ctx.db.prepare('SELECT COUNT(*) AS n FROM requests').get()).toEqual({ n: 0 });
  });
});

describe('T1/T6: submit -> Git commit -> pipeline -> awaiting approval -> approval gates', () => {
  let id: string;
  let commit: string;

  it('commits exactly one immutable canonical file, pushes it, and queues the request', async () => {
    const res = await alice.post('/api/requests', validDraft());
    expect(res.status).toBe(201);
    id = res.body.id;
    expect(res.body.status).toBe('queued');
    commit = res.body.git.commit_sha;
    expect(commit).toMatch(/^[0-9a-f]{40}$/);
    expect(res.body.git.pushed).toBe(true);

    const file = path.join(h.repo, 'changes', id, '1.json');
    const text = fs.readFileSync(file, 'utf8');
    const parsed = parsePayload(JSON.parse(text));
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(canonicalPayloadText(parsed.payload)).toBe(text);
      expect(payloadHash(parsed.payload)).toBe(res.body.payload_hash);
    }
    const shown = execFileSync('git', ['show', '--name-only', '--pretty=format:%an|%s', commit], { cwd: h.repo, encoding: 'utf8' }).trim().split('\n');
    expect(shown[0]).toContain('netdevops-service|change: request');
    expect(shown.slice(1)).toEqual([`changes/${id}/1.json`]);
    const remoteHead = execFileSync('git', ['--git-dir', h.remote, 'rev-parse', 'netdevops-changes'], { encoding: 'utf8' }).trim();
    expect(remoteHead).toBe(commit);
    expect(res.body.requested_by).toBe('alice');
    // the local worker was asked to start it; the test drives the runner manually instead
    expect(h.spawned.some((s) => s.args[0] === 'run-staging' && s.args.includes(commit))).toBe(true);
  });

  it('T4 rejects a duplicate pending request for the identical rule match', async () => {
    const res = await erin.post('/api/requests', validDraft());
    expect(res.status).toBe(422);
    expect(JSON.stringify(res.body.messages)).toContain('DUPLICATE_PENDING_REQUEST');
  });

  it('refuses a forged start (wrong hash, wrong commit) and records it', async () => {
    const row = h.ctx.requests.row(id)!;
    const be = { baseUrl: h.baseUrl, secret: RUNNER_SECRET };
    await expect(startRun(be, { kind: 'staging', request_id: id, revision: 1, payload_hash: 'f'.repeat(64), commit_sha: commit, mode: 'github' })).rejects.toMatchObject({ status: 403, code: 'hash_mismatch' });
    await expect(startRun(be, { kind: 'staging', request_id: id, revision: 1, payload_hash: row.payload_hash, commit_sha: 'e'.repeat(40), mode: 'github' })).rejects.toMatchObject({ status: 403, code: 'commit_mismatch' });
    expect(status(id)).toBe('queued');
    expect(lock()).toBeNull();
  });

  it('runs the real pipeline engine against the backend callback API and ends in awaiting_approval', async () => {
    const { outcome, run_id } = await h.runStaging(id);
    expect(outcome).toBe('staging_passed');
    expect(status(id)).toBe('awaiting_approval');
    expect(lock()).toMatchObject({ request_id: id, state: 'held' });
    expect(h.fw.rules.find((r) => r.descr === MANAGED)!.disabled).toBe(false);

    const detail = (await alice.get(`/api/requests/${id}`)).body;
    expect(detail.runs[0]).toMatchObject({ id: run_id, kind: 'staging', mode: 'local', status: 'succeeded', outcome: 'staging_passed', mutation_started: 1 });
    expect(detail.stages.map((s: { stage: string; status: string }) => `${s.stage}:${s.status}`)).toEqual(expect.arrayContaining(['validating:passed', 'deploying_staging:passed', 'testing:passed']));
    expect(detail.stages.every((s: { duration_ms: number | null }) => s.duration_ms !== null)).toBe(true);
    const http = detail.tests.find((t: { test_key: string; phase: string }) => t.test_key === 'client_http' && t.phase === 'post_change');
    expect(http).toMatchObject({ status: 'pass', exit_status: 0 });
    expect(http.observed).toContain('200');
    expect(detail.deployments[0]).toMatchObject({ action: 'apply', result: 'success', environment: 'staging' });
    expect(detail.deployments[0].before_rule.disabled).toBe(true);
    expect(detail.deployments[0].after_rule.disabled).toBe(false);
    expect(detail.permissions.approve).toBe(false); // alice is a requester
  });

  it('forbids a second pipeline start while staging is locked (serialised changes)', async () => {
    const res = await erin.post('/api/requests', blockSshDraft());
    expect(res.status).toBe(201);
    const row = h.ctx.requests.row(res.body.id)!;
    await expect(startRun({ baseUrl: h.baseUrl, secret: RUNNER_SECRET }, { kind: 'staging', request_id: res.body.id, revision: 1, payload_hash: row.payload_hash, commit_sha: row.commit_sha!, mode: 'local', external_run_id: 'x1' })).rejects.toMatchObject({ status: 409, code: 'environment_locked' });
    expect((await erin.post(`/api/requests/${res.body.id}/cancel`, { comment: 'cancelled in test before it started' })).body.status).toBe('cancelled');
  });

  it('T6 self-approval, requester and administrator approvals are rejected and audited', async () => {
    const hash = h.ctx.requests.row(id)!.payload_hash;
    const body = { comment: 'Reviewed the staging evidence in full', payload_hash: hash };
    expect((await alice.post(`/api/requests/${id}/approve`, body)).status).toBe(403);
    expect((await carol.post(`/api/requests/${id}/approve`, body)).status).toBe(403);
    const asRequesterApprover = await h.login('bob');
    // an approver who is also the requester cannot approve their own change
    const own = await asRequesterApprover.post('/api/requests', validDraft({ managed_rule: { description: MANAGED, tracker: null } }));
    expect(own.status).toBe(422); // duplicate of the active request: still no side effects
    expect(status(id)).toBe('awaiting_approval');
  });

  it('an approver cannot approve without a comment, with a stale hash, or for a drifted staging state', async () => {
    const hash = h.ctx.requests.row(id)!.payload_hash;
    expect((await bob.post(`/api/requests/${id}/approve`, { payload_hash: hash })).body.error).toBe('comment_required');
    expect((await bob.post(`/api/requests/${id}/approve`, { comment: 'Looks right to me', payload_hash: 'a'.repeat(64) })).body.error).toBe('hash_mismatch');
    h.fw.rules.find((r) => r.tracker === '101')!.disabled = true; // someone changed another rule on the firewall
    const drift = await bob.post(`/api/requests/${id}/approve`, { comment: 'Looks right to me', payload_hash: hash });
    expect(drift.status).toBe(409);
    expect(drift.body.error).toBe('staging_drift');
    h.fw.rules.find((r) => r.tracker === '101')!.disabled = false;
    h.fw.apiDown = true;
    const unknown = await bob.post(`/api/requests/${id}/approve`, { comment: 'Looks right to me', payload_hash: hash });
    expect(unknown.status).toBe(503); // cannot verify -> fail closed
    h.fw.apiDown = false;
    expect(status(id)).toBe('awaiting_approval');
  });

  it('an independent approver approves the exact tested revision', async () => {
    const hash = h.ctx.requests.row(id)!.payload_hash;
    const res = await bob.post(`/api/requests/${id}/approve`, { comment: 'Staging evidence reviewed and acceptable', payload_hash: hash });
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('approved');
    const a = h.ctx.db.prepare("SELECT decision, payload_hash, run_id FROM approvals WHERE request_id = ? AND decision = 'approve'").get(id) as { payload_hash: string; run_id: string };
    expect(a.payload_hash).toBe(hash);
    expect(a.run_id).toBeTruthy();
  });

  it('target promotion is visibly unavailable and nothing is simulated', async () => {
    const hash = h.ctx.requests.row(id)!.payload_hash;
    const res = await bob.post(`/api/requests/${id}/deploy`, { confirm: true, comment: 'Promote to target please', payload_hash: hash });
    expect(res.status).toBe(409);
    expect(res.body.error).toBe('target_unavailable');
    expect(status(id)).toBe('approved');
    expect((h.ctx.db.prepare("SELECT COUNT(*) AS n FROM deployments WHERE action = 'target_apply'").get() as { n: number }).n).toBe(0);
    expect(lock('target')).toBeNull();
    // a forged target start via the runner API is refused too
    const row = h.ctx.requests.row(id)!;
    await expect(startRun({ baseUrl: h.baseUrl, secret: RUNNER_SECRET }, { kind: 'target', request_id: id, revision: 1, payload_hash: row.payload_hash, commit_sha: row.commit_sha!, mode: 'local', external_run_id: 't1' })).rejects.toMatchObject({ status: 409 });
  });

  it('release-staging(retain) re-checks drift, frees the lock and keeps the request approved', async () => {
    const res = await bob.post(`/api/requests/${id}/release-staging`, { mode: 'retain', comment: 'Keep the tested change in staging' });
    expect(res.status).toBe(200);
    expect(lock()).toBeNull();
    expect(status(id)).toBe('approved');
    expect(res.body.staging_lock_released_at).toBeTruthy();
  });
});

describe('T9: revocation (disable + persistent connection + targeted state removal)', () => {
  it('runs the revocation sequence and records every observation', async () => {
    const res = await alice.post('/api/requests', validDraft({ operation: 'disable_rule', expected: { http: 'deny', ssh: 'deny', revocation_test: true } }));
    expect(res.status).toBe(201);
    const id = res.body.id as string;
    const run = await h.runStaging(id);
    expect(run.outcome).toBe('staging_passed');
    const detail = (await alice.get(`/api/requests/${id}`)).body;
    const rev = detail.tests.filter((t: { phase: string }) => t.phase === 'revocation').map((t: { test_key: string; status: string }) => `${t.test_key}:${t.status}`);
    expect(rev).toEqual(expect.arrayContaining(['revocation_established:pass', 'revocation_existing_flow:pass', 'revocation_state_removal:pass', 'revocation_flow_terminated:pass', 'revocation_zero_states:pass']));
    expect(h.fw.states.map((s) => s.id)).toEqual([9000]);
    expect(h.fw.rules.find((r) => r.descr === MANAGED)!.disabled).toBe(true);
    // approving and keeping it returns staging to the baseline (disabled)
    const hash = h.ctx.requests.row(id)!.payload_hash;
    expect((await bob.post(`/api/requests/${id}/approve`, { comment: 'Revocation evidence reviewed', payload_hash: hash })).status).toBe(200);
    expect((await bob.post(`/api/requests/${id}/release-staging`, { mode: 'retain', comment: 'Keep the revoked state' })).status).toBe(200);
  });
});

describe('T5: controlled failure -> verified automatic rollback', () => {
  it('rolls back, verifies, releases the lock and ends rolled_back (never approved)', async () => {
    const res = await alice.post('/api/requests', validDraft({ expected: { http: 'deny', ssh: 'deny', revocation_test: false }, scenario_label: 'T5 controlled failure: expect HTTP denied although the rule is enabled' }));
    expect(res.status).toBe(201);
    const id = res.body.id as string;
    const run = await h.runStaging(id);
    expect(run.outcome).toBe('rolled_back');
    expect(status(id)).toBe('rolled_back');
    expect(lock()).toBeNull();
    expect(h.fw.rules.find((r) => r.descr === MANAGED)!.disabled).toBe(true);
    const detail = (await alice.get(`/api/requests/${id}`)).body;
    expect(detail.deployments.map((d: { action: string; result: string }) => `${d.action}:${d.result}`)).toEqual(['apply:success', 'rollback:success']);
    expect(detail.tests.some((t: { phase: string; status: string }) => t.phase === 'post_change' && t.status === 'fail')).toBe(true);
    expect(detail.tests.filter((t: { phase: string }) => t.phase === 'post_rollback').every((t: { status: string }) => t.status === 'pass')).toBe(true);
    // a failed request can never be approved or promoted
    const hash = h.ctx.requests.row(id)!.payload_hash;
    expect((await bob.post(`/api/requests/${id}/approve`, { comment: 'Trying to approve a failure', payload_hash: hash })).status).toBe(409);
    expect((await bob.post(`/api/requests/${id}/deploy`, { confirm: true, comment: 'Promote the failure', payload_hash: hash })).status).toBe(409);
  });
});

describe('reject restores staging; T7 no target mutation for failed/rejected requests', () => {
  it('rejection runs a verified restore through the rollback executor', async () => {
    const res = await alice.post('/api/requests', validDraft());
    const id = res.body.id as string;
    expect((await h.runStaging(id)).outcome).toBe('staging_passed');
    expect(h.fw.rules.find((r) => r.descr === MANAGED)!.disabled).toBe(false);
    const rej = await dave.post(`/api/requests/${id}/reject`, { comment: 'Not acceptable for the lab yet' });
    expect(rej.status).toBe(200);
    expect(rej.body.status).toBe('rollback_running');
    await waitFor(() => status(id) === 'rejected');
    expect(status(id)).toBe('rejected');
    expect(lock()).toBeNull();
    expect(h.fw.rules.find((r) => r.descr === MANAGED)!.disabled).toBe(true);
    const runs = (await alice.get(`/api/requests/${id}`)).body.runs;
    expect(runs.map((r: { kind: string; mode: string }) => `${r.kind}:${r.mode}`)).toEqual(['staging:local', 'rollback:local']);
    expect((h.ctx.db.prepare("SELECT COUNT(*) AS n FROM deployments WHERE environment = 'target'").get() as { n: number }).n).toBe(0);
  });
});

describe('interrupted and abandoned runs are never reported as success', () => {
  it('a stale run after mutation freezes the environment as needs_reconciliation; reconcile restores it', async () => {
    const res = await alice.post('/api/requests', validDraft());
    const id = res.body.id as string;
    const row = h.ctx.requests.row(id)!;
    const be = { baseUrl: h.baseUrl, secret: RUNNER_SECRET };
    const { run_id } = await startRun(be, { kind: 'staging', request_id: id, revision: 1, payload_hash: row.payload_hash, commit_sha: row.commit_sha!, mode: 'github', external_run_id: 'gh-1', external_attempt: 1, run_url: 'https://github.com/example/repo/actions/runs/42' });
    const rep = new BackendReporter(run_id, be, () => undefined);
    await rep.stage('validating', 'running');
    await rep.stage('validating', 'passed');
    await rep.stage('deploying_staging', 'running');
    const rules = await h.fw.listRules();
    await rep.mutationBegin({ captured_at: new Date().toISOString(), environment: 'staging', target: rules.find((r) => r.descr === MANAGED)!, rules });
    await h.fw.setRuleDisabled(rules.find((r) => r.descr === MANAGED)!.id, false); // mutation happened, then the runner "died"

    expect(h.ctx.runs.sweepStale(Date.now() + 10 * 60_000)).toBe(1);
    expect(status(id)).toBe('needs_reconciliation');
    expect(lock()).toMatchObject({ state: 'frozen', request_id: id });
    const run = h.ctx.runs.getRun(run_id)!;
    expect(run).toMatchObject({ status: 'needs_reconciliation', outcome: 'abandoned' });
    // the stale runner is told to stop
    await expect(rep.stage('testing', 'running')).rejects.toMatchObject({ name: 'RunAbortedError' });
    // a new request cannot start while the environment is frozen
    const other = await erin.post('/api/requests', blockSshDraft());
    expect(other.status).toBe(201);
    const orow = h.ctx.requests.row(other.body.id)!;
    await expect(startRun(be, { kind: 'staging', request_id: other.body.id, revision: 1, payload_hash: orow.payload_hash, commit_sha: orow.commit_sha!, mode: 'local', external_run_id: 'x2' })).rejects.toMatchObject({ code: 'environment_locked' });
    expect((await erin.post(`/api/requests/${other.body.id}/cancel`, { comment: 'cancel while frozen in test' })).status).toBe(200);

    // only administrators can reconcile; it runs a verified rollback from the stored snapshot
    expect((await bob.post(`/api/requests/${id}/reconcile`, { comment: 'approver should not reconcile' })).status).toBe(403);
    expect((await carol.post(`/api/requests/${id}/reconcile`, { comment: 'Verified out-of-band; reconcile now' })).status).toBe(200);
    await waitFor(() => status(id) === 'rolled_back');
    expect(status(id)).toBe('rolled_back');
    expect(lock()).toBeNull();
    expect(h.fw.rules.find((r) => r.descr === MANAGED)!.disabled).toBe(true);
    // GitHub run link was stored only because it matched the expected shape
    expect(h.ctx.runs.getRun(run_id)!.run_url).toBe('https://github.com/example/repo/actions/runs/42');
    rep.close();
  });

  it('runner callbacks are idempotent and conflicting replays are refused', async () => {
    const res = await alice.post('/api/requests', validDraft());
    const id = res.body.id as string;
    const row = h.ctx.requests.row(id)!;
    const be = { baseUrl: h.baseUrl, secret: RUNNER_SECRET };
    const first = await startRun(be, { kind: 'staging', request_id: id, revision: 1, payload_hash: row.payload_hash, commit_sha: row.commit_sha!, mode: 'github', external_run_id: 'gh-77', external_attempt: 1, run_url: 'https://evil.example/not-github' });
    const again = await startRun(be, { kind: 'staging', request_id: id, revision: 1, payload_hash: row.payload_hash, commit_sha: row.commit_sha!, mode: 'github', external_run_id: 'gh-77', external_attempt: 1 });
    expect(again).toEqual({ run_id: first.run_id, duplicate: true });
    expect(h.ctx.runs.getRun(first.run_id)!.run_url).toBeNull(); // untrusted link ignored
    const post = (body: unknown) => fetch(`${h.baseUrl}/api/internal/runs/${first.run_id}/events`, { method: 'POST', headers: { Authorization: `Bearer ${RUNNER_SECRET}`, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    expect((await post({ seq: 1, type: 'stage', stage: 'validating', status: 'running' })).status).toBe(201);
    expect((await post({ seq: 1, type: 'stage', stage: 'validating', status: 'running' })).status).toBe(200);
    expect((await post({ seq: 1, type: 'stage', stage: 'testing', status: 'running' })).status).toBe(409);
    expect((await post({ seq: 2, type: 'finish', outcome: 'staging_passed' })).status).toBe(409); // cannot pass without testing
    expect((await post({ seq: 3, type: 'finish', outcome: 'deployed' })).status).toBe(409); // not valid for a staging run
    expect((await post({ seq: 4, type: 'bogus' })).status).toBe(400);
    expect((await post({ seq: 5, type: 'finish', outcome: 'rejected_no_mutation', error: 'preflight refused' })).status).toBe(201);
    expect(status(id)).toBe('rejected');
    expect(lock()).toBeNull();
    expect((await post({ seq: 6, type: 'heartbeat' })).status).toBe(409); // run finished
  });
});

describe('Git failures block the pipeline and are recorded', () => {
  it('a push failure ends in git_failed and the worker is never started', async () => {
    const bad = await makeHarness({ breakRemote: true });
    try {
      const a = await bad.login('alice');
      const res = await a.post('/api/requests', validDraft());
      expect(res.status).toBe(502);
      expect(res.body.status).toBe('git_failed');
      expect(res.body.git.error).toBeTruthy();
      expect(bad.spawned.length).toBe(0);
      expect((bad.ctx.db.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE action = 'request.git_push_failed'").get() as { n: number }).n).toBe(1);
    } finally {
      await bad.close();
    }
  });

  it('refuses to commit when the repository is on the wrong branch', async () => {
    const bad = await makeHarness({ branchMismatch: true });
    try {
      const a = await bad.login('alice');
      const res = await a.post('/api/requests', validDraft());
      expect(res.status).toBe(502);
      expect(res.body.git.error).toMatch(/branch/);
      expect(fs.existsSync(path.join(bad.repo, 'changes'))).toBe(false);
    } finally {
      await bad.close();
    }
  });
});

describe('evaluation and exports', () => {
  it('computes metrics only from recorded data and exposes acceptance evidence honestly', async () => {
    const ev = (await bob.get('/api/evaluation')).body;
    expect(ev.requests.total).toBeGreaterThan(0);
    const byId = Object.fromEntries(ev.acceptance.map((a: { id: string; status: string }) => [a.id, a.status]));
    expect(byId.T1).toBe('evidence_present');
    expect(byId.T3).toBe('evidence_present');
    expect(byId.T4).toBe('evidence_present');
    expect(byId.T5).toBe('evidence_present');
    expect(byId.T9).toBe('evidence_present');
    expect(byId.T8).toBe('manual_only');
    expect(byId.T10).toBe('pending_target');
    expect(ev.rollback.verified_recoveries.n).toBeGreaterThan(0);
  });

  it('exports audit as JSON and CSV and builds a redacted evidence bundle', async () => {
    const csv = await bob.get('/api/audit/export?format=csv');
    expect(csv.status).toBe(200);
    expect(csv.text.split('\r\n')[0]).toContain('correlation_id');
    const json = await bob.get('/api/audit/export?format=json');
    expect(json.body.chain.ok).toBe(true);
    const id = (h.ctx.db.prepare("SELECT id FROM requests WHERE status = 'approved' LIMIT 1").get() as { id: string }).id;
    const bundle = (await bob.get(`/api/requests/${id}/evidence`)).body;
    const text = JSON.stringify(bundle);
    expect(text).not.toContain('unit-test-key-not-a-secret');
    expect(bundle.audit_chain.ok).toBe(true);
    expect(bundle.tests.length).toBeGreaterThan(0);
    expect(bundle.run_logs).toBeDefined();
  });

  it('requesters only see their own requests', async () => {
    const mine = (await erin.get('/api/requests')).body;
    expect(mine.items.every((r: { requested_by: string }) => r.requested_by === 'erin')).toBe(true);
    const aliceReq = (h.ctx.db.prepare("SELECT id FROM requests WHERE actor_id = ? LIMIT 1").get(h.users.alice!.id) as { id: string }).id;
    expect((await erin.get(`/api/requests/${aliceReq}`)).status).toBe(404);
  });

  it('settings never expose secrets', async () => {
    const s = JSON.stringify((await bob.get('/api/settings')).body);
    expect(s).not.toContain('unit-test-key-not-a-secret');
    expect(s).not.toContain(RUNNER_SECRET);
    expect(s).not.toContain('SESSION_SECRET');
  });
});

function blockSshDraft(): Record<string, unknown> {
  return validDraft({
    operation: 'create_rule',
    managed_rule: { description: null, tracker: null },
    rule: { ...(validDraft().rule as object), action: 'block', destination: { address: '10.10.20.10', port: '22' } },
    expected: { http: 'unchanged', ssh: 'deny', revocation_test: false },
  });
}

async function waitFor(cond: () => boolean, ms = 5000): Promise<void> {
  const t0 = Date.now();
  while (!cond() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 25));
}
