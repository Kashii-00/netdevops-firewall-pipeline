import { analyzeConflicts } from '../policy.js';
import {
  diffRuleSets,
  matchingStates,
  resolveManagedRule,
  RuleResolutionError,
  type RuleSetDifference,
} from '../pfsense/rules.js';
import { AdapterError, type NormalizedRule } from '../pfsense/types.js';
import type { RequestPayload } from '../schema.js';
import type { RuleSnapshot } from '../types.js';
import { PreMutationError, type EngineDeps } from './deps.js';
import { flowOf, matchSpecOf } from './preflight.js';

export function snapshotOf(env: RuleSnapshot['environment'], rules: NormalizedRule[], target: NormalizedRule | null): RuleSnapshot {
  return { captured_at: new Date().toISOString(), environment: env, target, rules };
}

export interface ChangeState {
  before: RuleSnapshot | null;
  /** Set immediately before the first mutating API call. */
  mutated: boolean;
  createdTracker: string | null;
}

/**
 * Applies exactly the intended delta, then proves from a full re-read that nothing else changed.
 * Throws PreMutationError for anything detected before the first write.
 */
export async function performChange(deps: EngineDeps, payload: RequestPayload, st: ChangeState): Promise<RuleSnapshot> {
  const { firewall, reporter, cfg } = deps;
  const spec = matchSpecOf(payload);

  // Refresh immediately before mutating: rule ids are dynamic.
  const fresh = await firewall.listRules();
  let target: NormalizedRule | null = null;
  const desiredDisabled = payload.operation === 'disable_rule';
  if (payload.operation === 'create_rule') {
    const bad = analyzeConflicts(payload, fresh, []).filter((f) => f.severity === 'error');
    if (bad.length) throw new PreMutationError(`Conflict detected before mutation: ${bad.map((b) => b.message).join('; ')}`, 'CONFLICT');
  } else {
    try {
      target = resolveManagedRule(fresh, payload.managed_rule, spec);
    } catch (e) {
      if (e instanceof RuleResolutionError) throw new PreMutationError(e.message, e.code.toUpperCase());
      throw e;
    }
    if (target.disabled === desiredDisabled) throw new PreMutationError('Rule is already in the requested state (no-op)', 'NO_OP');
  }

  const before = snapshotOf(cfg.name, fresh, target);
  st.before = before;
  await reporter.mutationBegin(before); // persisted by the backend BEFORE any write; failure aborts here
  reporter.log(`before-snapshot recorded (${fresh.length} rules); beginning mutation on ${cfg.name}`);

  st.mutated = true;
  if (payload.operation === 'create_rule') {
    const created = await firewall.createRule({
      description: payload.managed_rule.description,
      interface: payload.rule.interface,
      protocol: payload.rule.protocol,
      type: payload.rule.action,
      source: payload.rule.source.address.replace(/\/32$/, ''),
      destination: payload.rule.destination.address.replace(/\/32$/, ''),
      destinationPort: String(payload.rule.destination.port),
      log: payload.rule.log,
    });
    st.createdTracker = created.tracker;
    reporter.log(`rule created (tracker ${created.tracker ?? 'unknown'})`);
  } else {
    const t = target as NormalizedRule;
    const echo = await firewall.setRuleDisabled(t.id, desiredDisabled);
    if ((echo.echoedTracker !== null && t.tracker !== null && echo.echoedTracker !== t.tracker) || (echo.echoedDescr !== null && echo.echoedDescr !== t.descr)) {
      throw new AdapterError('identity', `PATCH echoed a different rule (tracker ${echo.echoedTracker}, "${echo.echoedDescr}") than intended (tracker ${t.tracker}, "${t.descr}")`);
    }
    reporter.log(`rule ${t.descr} set disabled=${desiredDisabled}`);
  }

  await firewall.applyChanges();
  reporter.log('apply confirmed: applied=true, pending_subsystems=[]');

  // Verify via a full read-back: only the intended difference may exist.
  const afterRules = await firewall.listRules();
  const diffs = diffRuleSets(fresh, afterRules);
  verifyExpectedDiff(diffs, payload, target, st.createdTracker);
  const afterTarget =
    payload.operation === 'create_rule'
      ? (afterRules.find((r) => r.descr === payload.managed_rule.description) ?? null)
      : (afterRules.find((r) => r.tracker !== null && r.tracker === target?.tracker) ?? null);
  return snapshotOf(cfg.name, afterRules, afterTarget);
}

function verifyExpectedDiff(diffs: RuleSetDifference[], payload: RequestPayload, target: NormalizedRule | null, createdTracker: string | null): void {
  const fail = (msg: string): never => {
    throw new AdapterError('verification', `Read-back verification failed: ${msg}. Differences: ${JSON.stringify(diffs)}`);
  };
  if (payload.operation === 'create_rule') {
    const added = diffs.filter((d) => d.kind === 'added');
    if (diffs.length !== 1 || added.length !== 1) fail('expected exactly one added rule and nothing else');
    const a = added[0] as RuleSetDifference;
    if (a.descr !== payload.managed_rule.description) fail('the added rule has an unexpected description');
    if (createdTracker !== null && a.tracker !== createdTracker) fail('the added rule has an unexpected tracker');
    return;
  }
  const want = payload.operation === 'disable_rule';
  if (diffs.length !== 1) fail(`expected exactly one change, found ${diffs.length}`);
  const d = diffs[0] as RuleSetDifference;
  if (d.kind !== 'disabled_changed' || d.tracker !== (target?.tracker ?? null) || d.after !== want) fail('the change is not the intended disabled-flag toggle on the target rule');
}

/** True when the flow currently has live states (used by disable to decide on state purging evidence). */
export async function countFlowStates(deps: EngineDeps, payload: RequestPayload): Promise<number> {
  return matchingStates(await deps.firewall.listStates(), flowOf(payload)).length;
}
