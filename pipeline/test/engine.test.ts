import { describe, expect, it } from 'vitest';
import {
  DEFAULT_ENGINE_OPTIONS,
  MemoryReporter,
  executeRollbackRun,
  executeRun,
  generateManagedDescription,
  runTrafficSuite,
  type EngineDeps,
  type RequestPayload,
  type RuleSnapshot,
} from '../src/index.js';
import { FakeFirewall, FakeLab, MANAGED_TRACKER, makePayload, testConfig } from './fakes.js';

/** Records a marker in the firewall call log so ordering relative to API mutations can be asserted. */
class OrderingReporter extends MemoryReporter {
  constructor(private readonly fw: FakeFirewall) {
    super();
  }
  override async mutationBegin(before: RuleSnapshot): Promise<void> {
    this.fw.calls.push('MUTATION_BEGIN');
    await super.mutationBegin(before);
  }
}

function setup(opts: { managedDisabled?: boolean } = {}) {
  const fw = new FakeFirewall(opts.managedDisabled ?? true);
  const lab = new FakeLab(fw);
  const reporter = new OrderingReporter(fw);
  const deps: EngineDeps = {
    cfg: testConfig(),
    firewall: fw,
    probes: lab,
    reporter,
    sleep: async (ms) => lab.tick(ms),
    options: { ...DEFAULT_ENGINE_OPTIONS, settleMs: 0 },
  };
  return { fw, lab, reporter, deps };
}

const managed = (fw: FakeFirewall) => fw.rules.find((r) => r.tracker === MANAGED_TRACKER)!;

describe('staging run: enable existing rule (T1 logic, simulated network)', () => {
  it('passes, retains the change, persists the before-snapshot BEFORE the first write', async () => {
    const { fw, reporter, deps } = setup();
    const outcome = await executeRun(deps, { kind: 'staging', payload: makePayload() });
    expect(outcome).toBe('staging_passed');
    expect(managed(fw).disabled).toBe(false);
    expect(reporter.finished?.outcome).toBe('staging_passed');

    const begin = fw.calls.indexOf('MUTATION_BEGIN');
    const firstWrite = fw.calls.findIndex((c) => c.startsWith('PATCH'));
    expect(begin).toBeGreaterThanOrEqual(0);
    expect(begin).toBeLessThan(firstWrite);
    expect(reporter.mutationBeginSnapshots[0]?.target?.disabled).toBe(true);

    const post = reporter.tests.filter((t) => t.phase === 'post_change');
    expect(post.every((t) => t.status === 'pass')).toBe(true);
    expect(post.find((t) => t.key === 'client_http')?.observed).toContain('200');
    expect(post.find((t) => t.key === 'client_ssh')?.status).toBe('pass');
    expect(reporter.deployments.map((d) => d.action)).toEqual(['apply']);
    expect(reporter.stages.map((s) => `${s.stage}:${s.status}`)).toEqual(
      expect.arrayContaining(['validating:passed', 'deploying_staging:passed', 'testing:passed']),
    );
  });

  it('touches nothing and reports rejected_no_mutation when the API is unreachable', async () => {
    const { fw, deps, reporter } = setup();
    fw.apiDown = true;
    expect(await executeRun(deps, { kind: 'staging', payload: makePayload() })).toBe('rejected_no_mutation');
    expect(fw.mutatingCalls()).toEqual([]);
    expect(reporter.mutationBeginSnapshots).toEqual([]);
  });

  it('refuses when the destination server is unhealthy (no deny conclusions without a healthy server)', async () => {
    const { fw, lab, deps } = setup();
    lab.serverHealthy = false;
    expect(await executeRun(deps, { kind: 'staging', payload: makePayload() })).toBe('rejected_no_mutation');
    expect(fw.mutatingCalls()).toEqual([]);
  });

  it('refuses when the ssh key is not loaded in the agent', async () => {
    const { fw, lab, deps, reporter } = setup();
    lab.agentLoaded = false;
    expect(await executeRun(deps, { kind: 'staging', payload: makePayload() })).toBe('rejected_no_mutation');
    expect(fw.mutatingCalls()).toEqual([]);
    expect(reporter.finished?.error).toMatch(/ssh-agent/);
  });

  it('refuses a no-op and a drifted rule', async () => {
    const enabled = setup({ managedDisabled: false });
    expect(await executeRun(enabled.deps, { kind: 'staging', payload: makePayload() })).toBe('rejected_no_mutation');
    expect(enabled.reporter.finished?.error).toMatch(/NO_OP|already enabled/);
    const drift = setup({ managedDisabled: true });
    drift.fw.rules.find((r) => r.tracker === MANAGED_TRACKER)!.disabled = false; // rule says enabled...
    drift.fw.rules.find((r) => r.tracker === MANAGED_TRACKER)!.protocol = 'tcp';
    // ...while traffic says denied: make the lab disagree with the rule
    drift.lab.serverHealthy = true;
    const original = drift.fw.allows.bind(drift.fw);
    drift.fw.allows = () => false;
    void original;
    const payload = makePayload({ operation: 'disable_rule', expected: { http: 'deny', ssh: 'deny', revocation_test: false } });
    expect(await executeRun(drift.deps, { kind: 'staging', payload })).toBe('rejected_no_mutation');
    expect(drift.reporter.finished?.error).toMatch(/DRIFT/);
  });

  it('refuses to proceed when the firewall has foreign pending changes', async () => {
    const { fw, deps } = setup();
    fw.pending = true;
    expect(await executeRun(deps, { kind: 'staging', payload: makePayload() })).toBe('rejected_no_mutation');
    expect(fw.mutatingCalls()).toEqual([]);
  });
});

describe('automatic rollback (T5 logic): independent expectations catch a wrong outcome', () => {
  const failing = (): RequestPayload =>
    makePayload({ expected: { http: 'deny', ssh: 'deny', revocation_test: false }, scenario_label: 'T5 controlled failure: expect HTTP denied although the rule is enabled' });

  it('restores the exact captured rule, clears states and verifies baseline traffic', async () => {
    const { fw, deps, reporter } = setup();
    const outcome = await executeRun(deps, { kind: 'staging', payload: failing() });
    expect(outcome).toBe('rolled_back');
    expect(managed(fw).disabled).toBe(true);
    expect(fw.pending).toBe(false);
    expect(reporter.finished?.outcome).toBe('rolled_back');
    const failed = reporter.tests.filter((t) => t.phase === 'post_change' && t.status !== 'pass');
    expect(failed.map((t) => t.key)).toContain('client_http');
    const rb = reporter.tests.filter((t) => t.phase === 'post_rollback');
    expect(rb.length).toBeGreaterThan(0);
    expect(rb.every((t) => t.status === 'pass')).toBe(true);
    expect(rb.map((t) => t.key)).toEqual(expect.arrayContaining(['rollback_config_verified', 'client_http', 'client_ssh', 'server_health']));
    expect(reporter.deployments.map((d) => `${d.action}:${d.result}`)).toEqual(['apply:success', 'rollback:success']);
  });

  it('does not report rolled_back when the rollback itself cannot be verified', async () => {
    const { fw, deps, reporter } = setup();
    const payload = failing();
    // The change applies, the post-change tests fail, then every apply fails during rollback.
    const realApply = fw.applyChanges.bind(fw);
    let applies = 0;
    fw.applyChanges = async () => {
      applies++;
      if (applies > 1) {
        fw.calls.push('APPLY');
        throw new Error('fake: apply broken');
      }
      return realApply();
    };
    const outcome = await executeRun(deps, { kind: 'staging', payload });
    expect(outcome).toBe('rollback_failed');
    expect(reporter.finished?.outcome).toBe('rollback_failed');
    expect(reporter.finished?.error).toMatch(/Manual recovery/i);
    expect(reporter.stages.some((s) => s.stage === 'rollback_running' && s.status === 'failed')).toBe(true);
  });

  it('reconciles a partial failure (PATCH written, apply failed) before rolling back', async () => {
    const { fw, deps, reporter } = setup();
    fw.failNextApply = true;
    const outcome = await executeRun(deps, { kind: 'staging', payload: makePayload() });
    expect(outcome).toBe('rolled_back');
    expect(managed(fw).disabled).toBe(true);
    expect(fw.pending).toBe(false);
    expect(reporter.deployments[0]).toMatchObject({ action: 'apply', result: 'failed' });
  });

  it('detects and reverts an unintended change to another (management) rule', async () => {
    const { fw, deps } = setup();
    fw.collateral = { collateralId: 1 }; // the PATCH also flips "Default allow LAN to any rule"
    const outcome = await executeRun(deps, { kind: 'staging', payload: makePayload() });
    expect(outcome).toBe('rolled_back');
    expect(fw.rules.find((r) => r.tracker === '101')!.disabled).toBe(false);
    expect(managed(fw).disabled).toBe(true);
  });

  it('treats missing firewall-log corroboration as inconclusive and rolls back (never a silent pass)', async () => {
    const { lab, deps, reporter, fw } = setup();
    lab.writeBlockLogs = false;
    const payload = makePayload({ operation: 'create_rule', managed_rule: { description: generateManagedDescription('3f2b8c1e-5d4a-4c6b-9e1f-0a1b2c3d4e5f', 'block', 'tcp', '22'), tracker: null }, rule: { ...makePayload().rule, action: 'block', destination: { address: '10.10.20.10', port: '22' } }, expected: { http: 'unchanged', ssh: 'deny', revocation_test: false } });
    const outcome = await executeRun(deps, { kind: 'staging', payload });
    expect(outcome).toBe('rolled_back');
    expect(reporter.tests.find((t) => t.phase === 'post_change' && t.key === 'client_ssh')?.status).toBe('inconclusive');
    expect(fw.rules.some((r) => r.descr.includes('Block TCP 22'))).toBe(false);
    expect(fw.calls.some((c) => c.startsWith('DELETE_RULE'))).toBe(true);
    // rollback verification records the missing corroboration but is not gated on it
    const rb = reporter.tests.find((t) => t.phase === 'post_rollback' && t.key === 'client_ssh');
    expect(rb?.status).toBe('pass');
    expect(JSON.stringify(rb?.detail)).toContain('not_found');
  });
});

describe('disable + revocation (T9 logic, simulated)', () => {
  const disable = (): RequestPayload =>
    makePayload({ operation: 'disable_rule', expected: { http: 'deny', ssh: 'deny', revocation_test: true } });

  it('observes the surviving flow, removes only matching states and proves the client is cut off', async () => {
    const { fw, deps, reporter } = setup({ managedDisabled: false });
    const outcome = await executeRun(deps, { kind: 'staging', payload: disable() });
    expect(outcome).toBe('staging_passed');
    expect(managed(fw).disabled).toBe(true);
    const keys = reporter.tests.filter((t) => t.phase === 'revocation').map((t) => `${t.key}:${t.status}`);
    expect(keys).toEqual(
      expect.arrayContaining(['revocation_established:pass', 'revocation_existing_flow:pass', 'revocation_state_removal:pass', 'revocation_flow_terminated:pass', 'revocation_zero_states:pass']),
    );
    expect(reporter.tests.find((t) => t.key === 'revocation_existing_flow')?.observed).toMatch(/CONTINUED/);
    expect(fw.states.map((s) => s.id)).toEqual([9000]); // unrelated management SSH state preserved
    expect(fw.calls.filter((c) => c.startsWith('DELETE_STATE'))).toEqual(['DELETE_STATE 1001']);
  });

  it('aborts before any mutation if the persistent flow cannot be established', async () => {
    const { fw, deps } = setup({ managedDisabled: false });
    const original = fw.allows.bind(fw);
    fw.allows = (p) => (p === 80 ? false : original(p)); // preflight drift check will catch this first
    expect(await executeRun(deps, { kind: 'staging', payload: disable() })).toBe('rejected_no_mutation');
    expect(fw.mutatingCalls()).toEqual([]);
  });
});

describe('create_rule (capability gated)', () => {
  const block22 = (): RequestPayload =>
    makePayload({
      operation: 'create_rule',
      managed_rule: { description: generateManagedDescription('3f2b8c1e-5d4a-4c6b-9e1f-0a1b2c3d4e5f', 'block', 'tcp', '22'), tracker: null },
      rule: { ...makePayload().rule, action: 'block', destination: { address: '10.10.20.10', port: '22' } },
      expected: { http: 'unchanged', ssh: 'deny', revocation_test: false },
    });

  it('creates an explicit block rule, verifies and retains it', async () => {
    const { fw, deps } = setup();
    expect(await executeRun(deps, { kind: 'staging', payload: block22() })).toBe('staging_passed');
    expect(fw.rules.some((r) => r.descr.endsWith('Block TCP 22') && r.type === 'block')).toBe(true);
  });

  it('fails closed (no mutation) when creation is not supported', async () => {
    const { fw, deps } = setup();
    fw.createSupported = false;
    expect(await executeRun(deps, { kind: 'staging', payload: block22() })).toBe('rejected_no_mutation');
    expect(fw.mutatingCalls()).toEqual([]);
  });

  it('rolls a created rule back by deleting only that rule', async () => {
    const { fw, deps } = setup();
    const p = block22();
    p.expected.ssh = 'allow';
    p.scenario_label = 'controlled failure: expect SSH allowed although explicitly blocked';
    expect(await executeRun(deps, { kind: 'staging', payload: p })).toBe('rolled_back');
    expect(fw.rules.map((r) => r.tracker)).toEqual(['100', '101', MANAGED_TRACKER]);
  });
});

describe('guards', () => {
  it('mock adapters can never promote to the target', async () => {
    const { deps } = setup();
    await expect(executeRun(deps, { kind: 'target', payload: makePayload() })).rejects.toThrow(/Mock adapters/);
  });

  it('rollback without a stored snapshot reports failure and manual recovery, never success', async () => {
    const { deps, reporter } = setup();
    const outcome = await executeRollbackRun(deps, { payload: makePayload(), snapshot: null, baseline: null, createdTracker: null, reason: 'reconcile' });
    expect(outcome).toBe('rollback_failed');
    expect(reporter.finished?.error).toMatch(/Manual recovery/i);
  });

  it('an explicit rollback run restores a retained change (reject / restore baseline)', async () => {
    const { fw, deps, reporter } = setup();
    expect(await executeRun(deps, { kind: 'staging', payload: makePayload() })).toBe('staging_passed');
    const snapshot = reporter.mutationBeginSnapshots[0]!;
    const rb = setup();
    rb.fw.rules = structuredClone(fw.rules);
    rb.fw.states = [{ id: 7, interface: 'x', protocol: 'tcp:ESTABLISHED', source: '10.10.10.10:5555', destination: '10.10.20.10:80', state: null, raw: {} }];
    const outcome = await executeRollbackRun(rb.deps, { payload: makePayload(), snapshot, baseline: null, createdTracker: null, reason: 'rejected' });
    expect(outcome).toBe('rolled_back');
    expect(rb.fw.rules.find((r) => r.tracker === MANAGED_TRACKER)!.disabled).toBe(true);
    expect(rb.fw.states).toEqual([]);
  });

  it('traffic suite marks results inconclusive on management SSH transport failure', async () => {
    const { lab, deps } = setup();
    lab.clientSshTransportFails = true;
    const results = await runTrafficSuite(deps, { phase: 'post_change', expected: { http: 'allow', ssh: 'deny' }, flow: { srcIp: '10.10.10.10', dstIp: '10.10.20.10', dstPort: 80 } });
    expect(results.find((r) => r.key === 'client_http')?.status).toBe('inconclusive');
    expect(results.find((r) => r.key === 'client_ssh')?.status).toBe('inconclusive');
  });
});
