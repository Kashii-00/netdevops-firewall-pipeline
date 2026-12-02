import { removeMatchingStates } from '../pfsense/states.js';
import { defaultExpectations, evaluatePolicy, hasErrors } from '../policy.js';
import type { Expectation, RequestPayload } from '../schema.js';
import type { FinishOutcome, RuleSnapshot, StageName, TestResult } from '../types.js';
import { performChange, type ChangeState } from './change.js';
import { PreMutationError, RunAbortedError, type EngineDeps } from './deps.js';
import { flowOf, runPreflight, type Baseline } from './preflight.js';
import { rollbackToSnapshot } from './rollback.js';
import { apiResult, record, runTrafficSuite, suitePassed, type Allow } from './suites.js';
import type { PersistentHttpSession } from '../ssh/probes.js';

export interface RunInput {
  kind: 'staging' | 'target';
  payload: RequestPayload;
}

function resolveExpected(expected: Expectation, baseline: 'allow' | 'deny'): Allow {
  return expected === 'unchanged' ? baseline : expected;
}

const describe = (e: unknown): string => (e instanceof Error ? e.message : String(e));

const MANUAL_RECOVERY =
  'Environment frozen. Manual recovery: use the pfSense console/VirtualBox console to inspect Firewall > Rules, restore the encrypted configuration backup (Diagnostics > Backup & Restore; may reboot the firewall), then run "Reconcile" in the portal.';

/**
 * One end-to-end pipeline run for a single environment.
 * staging: validate -> deploy -> test -> awaiting approval (state retained) | automatic rollback.
 * target:  same engine with the target environment config; ends in `deployed`.
 */
export async function executeRun(deps: EngineDeps, input: RunInput): Promise<FinishOutcome> {
  const { cfg, reporter } = deps;
  const { payload, kind } = input;
  if (kind === 'target' && (deps.firewall.isMock || deps.probes.isMock)) {
    throw new Error('Mock adapters can never be used for target promotion');
  }
  const deployStage: StageName = kind === 'staging' ? 'deploying_staging' : 'deploying_target';
  const flow = flowOf(payload);

  // ---- validating: independent policy + read-only preflight --------------------------------------
  await reporter.stage('validating', 'running');
  const policy = evaluatePolicy(payload, cfg);
  if (hasErrors(policy)) {
    const msg = policy.filter((f) => f.severity === 'error').map((f) => `${f.code}: ${f.message}`).join('; ');
    await reporter.stage('validating', 'failed', undefined, msg);
    await reporter.finish('rejected_no_mutation', `Policy validation failed in pipeline: ${msg}`);
    return 'rejected_no_mutation';
  }
  const pre = await runPreflight(deps, payload);
  if (!pre.ok || !pre.baseline) {
    const msg = pre.errors.join('; ') || 'preflight incomplete';
    await reporter.stage('validating', 'failed', undefined, msg);
    await reporter.finish('rejected_no_mutation', `Preflight failed: ${msg}`);
    return 'rejected_no_mutation';
  }
  const baseline: Baseline = pre.baseline;
  await reporter.stage('validating', 'passed');

  const expected = {
    http: resolveExpected(payload.expected.http, baseline.http),
    ssh: resolveExpected(payload.expected.ssh, baseline.ssh),
  };
  const def = defaultExpectations(payload, cfg);
  reporter.log(`expectations (independent of the candidate rule): http=${expected.http}, ssh=${expected.ssh}; policy defaults http=${def.http}, ssh=${def.ssh}`);

  // ---- deploying --------------------------------------------------------------------------------------
  await reporter.stage(deployStage, 'running');
  const st: ChangeState = { before: null, mutated: false, createdTracker: null };
  const allResults: TestResult[] = [];
  let session: PersistentHttpSession | null = null;
  let after: RuleSnapshot | null = null;
  let failure: string | null = null;
  let deployDone = false;
  let testingStarted = false;

  try {
    if (payload.expected.revocation_test) {
      session = await establishPersistentFlow(deps, allResults);
      if (!session) {
        const msg = 'Revocation precondition not met: could not establish a persistent HTTP flow while the rule is enabled';
        await reporter.stage(deployStage, 'failed', undefined, msg);
        await reporter.finish('rejected_no_mutation', msg);
        return 'rejected_no_mutation';
      }
    }

    try {
      after = await performChange(deps, payload, st);
    } catch (e) {
      if (e instanceof RunAbortedError) throw e;
      if (!st.mutated) {
        const msg = e instanceof PreMutationError ? `${e.code}: ${e.message}` : describe(e);
        await reporter.stage(deployStage, 'failed', undefined, msg);
        await reporter.finish('rejected_no_mutation', `No mutation was made: ${msg}`);
        return 'rejected_no_mutation';
      }
      throw e;
    }
    await reporter.deployment({ action: kind === 'staging' ? 'apply' : 'target_apply', environment: cfg.name, before: st.before, after, result: 'success', detail: { created_tracker: st.createdTracker } });
    await reporter.stage(deployStage, 'passed');
    deployDone = true;

    // ---- revocation sequence (disable only) -------------------------------------------------------
    testingStarted = true;
    if (payload.operation === 'disable_rule') {
      await reporter.stage('testing', 'running', 'revocation: removing matching connection states');
      const revocation = await revocationSequence(deps, payload, session, allResults);
      if (!revocation) failure = 'revocation sequence failed';
    } else {
      await reporter.stage('testing', 'running');
    }

    // ---- testing -------------------------------------------------------------------------------------------
    if (failure === null) {
      const suite = await runTrafficSuite(deps, { phase: 'post_change', expected, flow });
      allResults.push(...suite);
      if (!suitePassed(suite)) {
        const bad = suite.filter((r) => r.status !== 'pass').map((r) => `${r.key}: ${r.status} (${r.observed})`);
        failure = `Post-change tests did not pass: ${bad.join('; ')}`;
      }
    }
  } catch (e) {
    if (e instanceof RunAbortedError) throw e;
    failure = describe(e);
    if (st.mutated) {
      if (!deployDone) {
        await reporter.deployment({ action: kind === 'staging' ? 'apply' : 'target_apply', environment: cfg.name, before: st.before, after, result: 'failed', error: failure, detail: { created_tracker: st.createdTracker } });
        await reporter.stage(deployStage, 'failed', undefined, failure);
      }
    } else {
      await reporter.stage(deployStage, 'failed', undefined, failure);
      await reporter.finish('rejected_no_mutation', failure);
      return 'rejected_no_mutation';
    }
  } finally {
    if (session) await session.stop();
  }

  if (failure === null) {
    await reporter.stage('testing', 'passed');
    const outcome: FinishOutcome = kind === 'staging' ? 'staging_passed' : 'deployed';
    await reporter.finish(outcome);
    return outcome;
  }

  // ---- automatic rollback ---------------------------------------------------------------------------------
  if (testingStarted) await reporter.stage('testing', 'failed', undefined, failure);
  reporter.log(`FAILURE: ${failure}`, 'stderr');
  return performRollback(deps, payload, st.before as RuleSnapshot, baseline, st.createdTracker, failure);
}

async function performRollback(
  deps: EngineDeps,
  payload: RequestPayload,
  snapshot: RuleSnapshot,
  baseline: Baseline | null,
  createdTracker: string | null,
  reason: string,
): Promise<FinishOutcome> {
  const { reporter, cfg } = deps;
  await reporter.stage('rollback_running', 'running', reason);
  const rb = await rollbackToSnapshot(deps, { payload, snapshot, baseline, createdTracker });
  await reporter.deployment({
    action: 'rollback',
    environment: cfg.name,
    before: null,
    after: rb.restored,
    result: rb.ok ? 'success' : 'failed',
    ...(rb.ok ? {} : { error: rb.errors.join('; ') }),
    detail: { actions: rb.actions, reason },
  });
  if (rb.ok) {
    await reporter.stage('rollback_running', 'passed');
    await reporter.finish('rolled_back', reason);
    return 'rolled_back';
  }
  await reporter.stage('rollback_running', 'failed', undefined, rb.errors.join('; '));
  await reporter.finish('rollback_failed', `${rb.errors.join('; ')} -- ${MANUAL_RECOVERY}`);
  return 'rollback_failed';
}

/** Used by reject / cancel / restore-baseline / reconcile: roll back to the stored snapshot. */
export async function executeRollbackRun(
  deps: EngineDeps,
  input: { payload: RequestPayload; snapshot: RuleSnapshot | null; baseline: Baseline | null; createdTracker: string | null; reason: string },
): Promise<FinishOutcome> {
  const { reporter } = deps;
  if (!input.snapshot) {
    const msg = 'No before-snapshot exists for this request; automatic restoration is impossible. ' + MANUAL_RECOVERY;
    await reporter.stage('rollback_running', 'failed', undefined, msg);
    await reporter.finish('rollback_failed', msg);
    return 'rollback_failed';
  }
  return performRollback(deps, input.payload, input.snapshot, input.baseline, input.createdTracker, input.reason);
}

async function establishPersistentFlow(deps: EngineDeps, sink: TestResult[]): Promise<PersistentHttpSession | null> {
  const { probes, options, cfg } = deps;
  const t0 = Date.now();
  const session = await probes.startPersistentHttp({ intervalSeconds: options.persistentIntervalSeconds, durationSeconds: options.persistentDurationSeconds });
  let waited = 0;
  while (waited < options.establishTimeoutMs && session.successCount() < 2 && !session.errorLine() && !session.exited()) {
    await deps.sleep(500);
    waited += 500;
  }
  const ok = session.successCount() >= 2;
  await record(
    deps,
    {
      ...apiResult('revocation_established', 'Persistent HTTP flow established while the rule is enabled', cfg.name, 'revocation', '>= 2 HTTP 200 responses on one TCP connection', ok ? `${session.successCount()} responses on one connection` : (session.errorLine()?.text ?? 'no responses'), ok ? 'pass' : 'fail', t0),
      command: 'ssh client python3 - <server> <port> <interval> <duration>   (script: pipeline/src/assets/persistent_http.py)',
      stdout: session.lines.map((l) => `${l.receivedAt} ${l.text}`).join('\n'),
    },
    sink,
  );
  if (!ok) {
    await session.stop();
    return null;
  }
  return session;
}

/**
 * After the disable has been applied: record whether the existing flow survived, remove the matching states
 * (targeted, bounded), prove the persistent client was cut off and that zero states remain.
 */
async function revocationSequence(deps: EngineDeps, payload: RequestPayload, session: PersistentHttpSession | null, sink: TestResult[]): Promise<boolean> {
  const { cfg, firewall, options } = deps;
  const flow = flowOf(payload);
  const env = cfg.name;
  let ok = true;

  if (session && payload.expected.revocation_test) {
    const before = session.successCount();
    await deps.sleep(options.observeAfterDisableMs);
    const continued = session.successCount() - before;
    await record(
      deps,
      {
        ...apiResult('revocation_existing_flow', 'Existing connection after disable+apply (observation)', env, 'revocation', 'observation only: existing flows may survive a rule disable', continued > 0 ? `existing connection CONTINUED: ${continued} further HTTP 200 response(s) after the rule was disabled` : 'existing connection did not continue after the disable', 'pass', Date.now()),
        stdout: session.lines.slice(-12).map((l) => `${l.receivedAt} ${l.text}`).join('\n'),
      },
      sink,
    );
  }

  // Targeted state removal (also performed for disables without the persistent test).
  const t0 = Date.now();
  try {
    const rem = await removeMatchingStates(firewall, flow, { sleep: deps.sleep, settleMs: options.settleMs, log: (l) => deps.reporter.log(l) });
    await record(deps, apiResult('revocation_state_removal', 'Targeted state removal for the revoked flow', env, 'revocation', 'all matching states removed; unrelated states untouched', `removed ${rem.deleted} of ${rem.initialMatching} matching state(s); ${rem.remaining} remaining`, rem.remaining === 0 ? 'pass' : 'fail', t0, { removed: rem.deletedIdentities, rounds: rem.rounds }), sink);
    if (rem.remaining !== 0) ok = false;
  } catch (e) {
    ok = false;
    await record(deps, apiResult('revocation_state_removal', 'Targeted state removal for the revoked flow', env, 'revocation', 'all matching states removed', describe(e), 'fail', t0), sink);
  }

  if (session && payload.expected.revocation_test) {
    const t1 = Date.now();
    let waited = 0;
    while (waited < options.resetWaitMs && !session.errorLine() && !session.exited()) {
      await deps.sleep(500);
      waited += 500;
    }
    const err = session.errorLine();
    const cutOff = err !== null;
    await record(
      deps,
      {
        ...apiResult('revocation_flow_terminated', 'Persistent client connection is cut off after state removal', env, 'revocation', 'persistent client reports timeout/reset and receives no further 200 responses', cutOff ? `client reported: ${err?.text}` : session.exited() ? 'script ended without an error (flow was not cut off)' : 'persistent client still receiving responses after state removal', cutOff ? 'pass' : 'fail', t1),
        stdout: session.lines.slice(-12).map((l) => `${l.receivedAt} ${l.text}`).join('\n'),
      },
      sink,
    );
    if (!cutOff) ok = false;
  }

  const t2 = Date.now();
  try {
    const n = (await firewall.listStates()).filter((s) => s.protocol.startsWith('tcp') && s.source.startsWith(`${flow.srcIp}:`) && s.destination.startsWith(`${flow.dstIp}:${flow.dstPort}`)).length;
    await record(deps, apiResult('revocation_zero_states', 'Zero remaining states for the revoked flow', env, 'revocation', '0 matching states', `${n} matching state(s)`, n === 0 ? 'pass' : 'fail', t2), sink);
    if (n !== 0) ok = false;
  } catch (e) {
    ok = false;
    await record(deps, apiResult('revocation_zero_states', 'Zero remaining states for the revoked flow', env, 'revocation', '0 matching states', describe(e), 'fail', t2), sink);
  }
  return ok;
}
