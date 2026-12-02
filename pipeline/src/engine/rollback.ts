import { diffRuleSets, matchingStates, ruleMatchesSpec } from '../pfsense/rules.js';
import { removeMatchingStates } from '../pfsense/states.js';
import type { NormalizedRule } from '../pfsense/types.js';
import type { RequestPayload } from '../schema.js';
import type { RuleSnapshot, TestResult } from '../types.js';
import type { EngineDeps } from './deps.js';
import { flowOf, matchSpecOf, type Baseline } from './preflight.js';
import { snapshotOf } from './change.js';
import { apiResult, record, runTrafficSuite, suitePassed } from './suites.js';

export interface RollbackInput {
  payload: RequestPayload;
  /** Exact state captured before the first mutation. */
  snapshot: RuleSnapshot;
  /** Baseline traffic observed in preflight, when known. Otherwise derived from the snapshot. */
  baseline: Baseline | null;
  createdTracker: string | null;
}

export interface RollbackResult {
  ok: boolean;
  errors: string[];
  results: TestResult[];
  restored: RuleSnapshot | null;
  actions: string[];
}

/** HTTP/SSH traffic implied by a rule snapshot alone (used when no baseline observation is available). */
export function expectedFromSnapshot(snapshot: RuleSnapshot, payload: RequestPayload, httpPort: number, sshPort: number): Baseline {
  const flow = flowOf(payload);
  const open = (port: number): boolean =>
    snapshot.rules.some(
      (r) =>
        !r.disabled &&
        r.type === 'pass' &&
        r.protocol === 'tcp' &&
        r.destinationPort === String(port) &&
        r.source === `${flow.srcIp}/32` &&
        r.destination === `${flow.dstIp}/32`,
    );
  return { http: open(httpPort) ? 'allow' : 'deny', ssh: open(sshPort) ? 'allow' : 'deny' };
}

/**
 * Idempotent, reconcile-first rollback. It reads the ACTUAL configuration before deciding anything,
 * restores exactly what differs from the captured snapshot, clears flow states when restoring a deny,
 * verifies read-back and traffic, and only reports success when everything verified.
 */
export async function rollbackToSnapshot(deps: EngineDeps, input: RollbackInput): Promise<RollbackResult> {
  const { firewall, cfg, reporter } = deps;
  const { payload, snapshot } = input;
  const env = cfg.name;
  const results: TestResult[] = [];
  const errors: string[] = [];
  const actions: string[] = [];
  const t0 = Date.now();
  const flow = flowOf(payload);

  const attempt = async (what: string, fn: () => Promise<void>): Promise<boolean> => {
    try {
      await fn();
      actions.push(what);
      reporter.log(`rollback: ${what}`);
      return true;
    } catch (e) {
      const msg = `${what} failed: ${e instanceof Error ? e.message : String(e)}`;
      errors.push(msg);
      reporter.log(`rollback: ${msg}`, 'stderr');
      return false;
    }
  };

  let changed = false;
  let pending = false;

  // 1. Reconcile: read actual configuration and apply status first.
  let current: NormalizedRule[] = [];
  try {
    const st = await firewall.getApplyStatus();
    pending = !st.applied || st.pendingSubsystems.length > 0;
    current = await firewall.listRules();
  } catch (e) {
    errors.push(`cannot read the firewall to reconcile: ${e instanceof Error ? e.message : String(e)}`);
    await record(deps, apiResult('rollback_reconcile', 'Read actual configuration before rollback', env, 'post_rollback', 'configuration readable', errors[errors.length - 1] as string, 'fail', t0), results);
    return { ok: false, errors, results, restored: null, actions };
  }

  // 2. Restore differences (disabled flags first, then removal of a rule we created).
  const diffs = diffRuleSets(snapshot.rules, current);
  reporter.log(`rollback: reconcile found ${diffs.length} difference(s) from the captured snapshot`);
  for (const d of diffs.filter((x) => x.kind === 'disabled_changed')) {
    const cur = current.find((r) => r.tracker === d.tracker && r.descr === d.descr);
    if (!cur) continue;
    const ok = await attempt(`set rule "${d.descr}" (tracker ${d.tracker}) disabled=${d.before}`, async () => {
      await firewall.setRuleDisabled(cur.id, d.before as boolean);
    });
    changed = changed || ok;
  }
  for (const d of diffs.filter((x) => x.kind === 'added')) {
    const created = current.find((r) => r.tracker === d.tracker && r.descr === d.descr);
    const safe =
      payload.operation === 'create_rule' &&
      created !== undefined &&
      created.descr === payload.managed_rule.description &&
      ruleMatchesSpec(created, matchSpecOf(payload)) &&
      (input.createdTracker === null || created.tracker === input.createdTracker);
    if (!safe) {
      errors.push(`unexpected rule appeared ("${d.descr}", tracker ${d.tracker}); it is not the rule created by this request and will NOT be deleted automatically`);
      continue;
    }
    // ids shift after deletions: re-read right before deleting
    const fresh = (await firewall.listRules()).find((r) => r.tracker === created.tracker && r.descr === created.descr);
    if (!fresh) continue;
    const ok = await attempt(`delete created rule "${fresh.descr}" (tracker ${fresh.tracker})`, async () => {
      await firewall.deleteRule(fresh.id);
    });
    changed = changed || ok;
  }
  for (const d of diffs.filter((x) => x.kind === 'removed' || x.kind === 'fields_changed')) {
    errors.push(`rule "${d.descr}" (tracker ${d.tracker}) was ${d.kind === 'removed' ? 'removed' : 'modified'} outside the intended delta; automatic restoration of this is not supported - manual recovery required`);
  }

  // 3. Apply (also flushes anything left pending by a partially failed apply).
  if (changed || pending) {
    await attempt('apply configuration', () => firewall.applyChanges());
  }

  // 4. Verify configuration read-back equals the snapshot.
  let restored: RuleSnapshot | null = null;
  {
    const tv = Date.now();
    try {
      const st = await firewall.getApplyStatus();
      const after = await firewall.listRules();
      const left = diffRuleSets(snapshot.rules, after);
      const clean = left.length === 0 && st.applied && st.pendingSubsystems.length === 0;
      if (!clean) errors.push(`configuration does not match the captured snapshot after rollback (${left.length} difference(s); applied=${st.applied}; pending=[${st.pendingSubsystems.join(',')}])`);
      restored = snapshotOf(env, after, snapshot.target ? (after.find((r) => r.tracker === snapshot.target?.tracker) ?? null) : null);
      await record(deps, apiResult('rollback_config_verified', 'Configuration read-back equals the pre-change snapshot', env, 'post_rollback', 'no differences; applied=true; no pending subsystems', clean ? `identical to snapshot taken ${snapshot.captured_at}` : errors[errors.length - 1] as string, clean ? 'pass' : 'fail', tv, { differences: left }), results);
    } catch (e) {
      errors.push(`read-back after rollback failed: ${e instanceof Error ? e.message : String(e)}`);
      await record(deps, apiResult('rollback_config_verified', 'Configuration read-back equals the pre-change snapshot', env, 'post_rollback', 'readable and identical', e instanceof Error ? e.message : String(e), 'fail', tv), results);
    }
  }

  // 5. Restoring a deny: remove existing connection states for exactly this flow.
  const baseline = input.baseline ?? expectedFromSnapshot(snapshot, payload, cfg.network.httpPort, cfg.network.sshPort);
  const flowIsOpenAfter = payload.rule.action === 'pass' && (Number(payload.rule.destination.port) === cfg.network.httpPort ? baseline.http === 'allow' : baseline.ssh === 'allow');
  if (payload.rule.action === 'pass' && !flowIsOpenAfter) {
    const ts = Date.now();
    try {
      const rem = await removeMatchingStates(firewall, flow, { sleep: deps.sleep, settleMs: deps.options.settleMs, log: (l) => reporter.log(`rollback: ${l}`) });
      await record(deps, apiResult('rollback_states_cleared', 'Matching connection states removed', env, 'post_rollback', 'zero matching states for the managed flow', `removed ${rem.deleted} of ${rem.initialMatching}; ${rem.remaining} remaining`, rem.remaining === 0 ? 'pass' : 'fail', ts, { removed: rem.deletedIdentities }), results);
    } catch (e) {
      errors.push(`state removal failed: ${e instanceof Error ? e.message : String(e)}`);
      await record(deps, apiResult('rollback_states_cleared', 'Matching connection states removed', env, 'post_rollback', 'zero matching states', e instanceof Error ? e.message : String(e), 'fail', ts), results);
    }
    try {
      const n = matchingStates(await firewall.listStates(), flow).length;
      if (n !== 0) errors.push(`${n} matching state(s) remain after rollback`);
    } catch (e) {
      errors.push(`final state verification failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  // 6. Baseline traffic and management health.
  const traffic = await runTrafficSuite(deps, { phase: 'post_rollback', expected: baseline, flow, requireCorroboration: false });
  results.push(...traffic);
  if (!suitePassed(traffic)) errors.push('post-rollback traffic/health verification did not fully pass');

  return { ok: errors.length === 0, errors, results, restored, actions };
}
