import { analyzeConflicts } from '../policy.js';
import { matchingStates, resolveManagedRule, RuleResolutionError, type FlowSpec, type RuleMatchSpec } from '../pfsense/rules.js';
import { AdapterError, type NormalizedRule } from '../pfsense/types.js';
import type { RequestPayload } from '../schema.js';
import type { TestResult, TestStatus } from '../types.js';
import type { EngineDeps } from './deps.js';
import { interpretHttp, interpretTcp } from './interpret.js';
import { apiResult, checkServerHealth, probeResult, record } from './suites.js';

export interface Baseline {
  http: 'allow' | 'deny';
  ssh: 'allow' | 'deny';
}

export interface PreflightReport {
  ok: boolean;
  errors: string[];
  results: TestResult[];
  rules: NormalizedRule[];
  target: NormalizedRule | null;
  baseline: Baseline | null;
  capabilities: unknown;
}

export function matchSpecOf(p: RequestPayload): RuleMatchSpec {
  return {
    interface: p.rule.interface,
    protocol: p.rule.protocol,
    type: p.rule.action,
    source: p.rule.source.address,
    sourcePort: p.rule.source.port,
    destination: p.rule.destination.address,
    destinationPort: p.rule.destination.port,
  };
}

export function flowOf(p: RequestPayload): FlowSpec {
  return {
    srcIp: p.rule.source.address.replace(/\/32$/, ''),
    dstIp: p.rule.destination.address.replace(/\/32$/, ''),
    dstPort: Number(p.rule.destination.port),
  };
}

const INFRA_CODES = new Set(['unreachable', 'timeout', 'tls']);

/**
 * Read-only preflight. Nothing here mutates the firewall or the VMs.
 * `payload` may be null for the standalone `preflight` command (environment-only checks).
 */
export async function runPreflight(deps: EngineDeps, payload: RequestPayload | null): Promise<PreflightReport> {
  const { cfg, firewall, probes } = deps;
  const env = cfg.name;
  const results: TestResult[] = [];
  const errors: string[] = [];
  const phase = 'preflight' as const;
  let rules: NormalizedRule[] = [];
  let target: NormalizedRule | null = null;
  let capabilities: unknown = null;
  let apiOk = false;

  // --- API connectivity, identity, and no foreign pending changes ---------------------------
  {
    const t0 = Date.now();
    try {
      const s = await firewall.getApplyStatus();
      const clean = s.applied && s.pendingSubsystems.length === 0;
      apiOk = true;
      if (!clean) errors.push('The firewall has pending unapplied changes; refusing to proceed so they are not applied accidentally');
      await record(deps, apiResult('api_connectivity', 'pfSense API reachable with a valid key', env, phase, 'authenticated response; applied=true and no pending subsystems', `applied=${s.applied}, pending=[${s.pendingSubsystems.join(',')}]`, clean ? 'pass' : 'fail', t0), results);
    } catch (e) {
      const status: TestStatus = e instanceof AdapterError && INFRA_CODES.has(e.code) ? 'inconclusive' : 'fail';
      errors.push(`API check failed: ${e instanceof Error ? e.message : String(e)}`);
      await record(deps, apiResult('api_connectivity', 'pfSense API reachable with a valid key', env, phase, 'authenticated response', e instanceof Error ? e.message : String(e), status, t0), results);
    }
  }

  // --- Capabilities ---------------------------------------------------------------------------
  if (apiOk && payload) {
    const t0 = Date.now();
    try {
      const caps = await firewall.getCapabilities();
      capabilities = caps;
      const need: Array<[string, boolean]> =
        payload.operation === 'create_rule'
          ? [
              ['createRule', caps.createRule.enabled],
              ['deleteRule', caps.deleteRule.enabled],
              ['applyChanges', caps.applyChanges.enabled],
              ['listStates', caps.listStates.enabled],
              ['deleteState', caps.deleteState.enabled],
            ]
          : [
              ['toggleRule', caps.toggleRule.enabled],
              ['applyChanges', caps.applyChanges.enabled],
              ['listStates', caps.listStates.enabled],
              ['deleteState', caps.deleteState.enabled],
            ];
      const missing = need.filter(([, ok]) => !ok).map(([n]) => n);
      if (missing.length) {
        const why = missing.map((m) => `${m}: ${(caps as unknown as Record<string, { detail: string }>)[m]?.detail}`).join(' | ');
        errors.push(`Required adapter capability unavailable (fail closed): ${why}`);
      }
      await record(deps, apiResult('adapter_capabilities', `Adapter supports ${payload.operation}`, env, phase, 'all required operations supported and enabled', missing.length ? `unavailable: ${missing.join(', ')}` : 'all required operations available', missing.length ? 'fail' : 'pass', t0, { openapiSource: caps.openapiSource }), results);
    } catch (e) {
      errors.push(`Capability discovery failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  // --- Live rules: drift, duplicates/conflicts, managed rule identity --------------------------
  if (apiOk && payload) {
    const t0 = Date.now();
    try {
      rules = await firewall.listRules();
      const errorsBefore = errors.length;
      const findings = analyzeConflicts(payload, rules, []);
      for (const f of findings.filter((x) => x.severity === 'error')) errors.push(`${f.code}: ${f.message}`);
      let resolution = '';
      if (payload.operation !== 'create_rule') {
        try {
          target = resolveManagedRule(rules, payload.managed_rule, matchSpecOf(payload));
          const desiredDisabled = payload.operation === 'disable_rule';
          resolution = `matched rule id ${target.id} tracker ${target.tracker ?? 'n/a'} (currently ${target.disabled ? 'disabled' : 'enabled'})`;
          if (target.disabled === desiredDisabled) {
            errors.push(`NO_OP: the rule is already ${desiredDisabled ? 'disabled' : 'enabled'}; nothing to change`);
          }
          if (!target.descr.startsWith(cfg.policy.descriptionPrefix)) errors.push('Resolved rule is not a managed rule');
        } catch (e) {
          if (e instanceof RuleResolutionError) errors.push(`${e.code.toUpperCase()}: ${e.message}`);
          else throw e;
        }
      }
      const fail = errors.length > errorsBefore;
      await record(
        deps,
        apiResult('rule_analysis', 'Live rule drift/conflict analysis and managed rule identity', env, phase, 'exactly one managed rule matches (or none exists for create); no duplicate or conflicting rules', fail ? errors.slice(errorsBefore).join(' | ') : `${rules.length} rules read; ${resolution || 'no conflicting rule found'}`, fail ? 'fail' : 'pass', t0, { findings }),
        results,
      );
    } catch (e) {
      errors.push(`Reading firewall rules failed: ${e instanceof Error ? e.message : String(e)}`);
      await record(deps, apiResult('rule_analysis', 'Live rule drift/conflict analysis', env, phase, 'rules readable', e instanceof Error ? e.message : String(e), 'fail', t0), results);
    }
  }

  // --- SSH identity + management connectivity -------------------------------------------------
  const agent = await probes.checkSshAgent();
  {
    const ok = agent.transport === 'ok';
    if (!ok) errors.push(agent.transportDetail ?? 'SSH identity unavailable');
    await record(deps, probeResult(agent, env, phase, 'configured key is loaded in the ssh-agent of this account', ok ? 'key fingerprint found in ssh-add -l' : (agent.transportDetail ?? 'not loaded'), ok ? 'pass' : 'fail'), results);
  }
  let clientOk = false;
  for (const where of ['client', 'server'] as const) {
    const o = await probes.ping(where);
    const ok = o.transport === 'ok' && o.exitCode === 0 && o.stdout.includes('netdevops-ok');
    if (where === 'client') clientOk = ok;
    if (!ok) errors.push(`Management SSH to ${where} failed: ${o.transportDetail ?? `exit ${o.exitCode}`}`);
    await record(deps, probeResult(o, env, phase, 'fresh management SSH connection succeeds (exit 0)', ok ? 'connected and ran command' : (o.transportDetail ?? `exit ${o.exitCode}`), ok ? 'pass' : o.transport === 'failure' ? 'inconclusive' : 'fail'), results);
  }

  // --- Server health and baseline traffic -------------------------------------------------------
  const health = await checkServerHealth(deps, phase, results);
  if (!health.healthy) errors.push(`Server health check failed: ${health.detail}`);

  let baseline: Baseline | null = null;
  if (clientOk && health.healthy) {
    const http = await probes.clientHttp();
    const hObs = interpretHttp(http);
    const sshOut = await probes.clientSsh();
    const sObs = interpretTcp(sshOut);

    const httpState: Baseline['http'] | null = hObs.kind === 'response' ? (hObs.code === 200 ? 'allow' : null) : hObs.kind === 'no_response' ? 'deny' : null;
    await record(
      deps,
      probeResult(http, env, 'baseline', 'baseline observation recorded', hObs.kind === 'response' ? hObs.line : hObs.kind === 'no_response' ? hObs.detail : hObs.detail, httpState ? 'pass' : 'inconclusive', { baseline_http: httpState }),
      results,
    );
    const sshState: Baseline['ssh'] | null = sObs.kind === 'open' ? 'allow' : sObs.kind === 'closed' ? 'deny' : null;
    const sshInvariantOk = sshState === 'deny';
    if (!sshInvariantOk) errors.push(sshState === 'allow' ? 'Baseline invariant violated: client SSH to the server is already allowed' : 'Baseline SSH observation inconclusive');
    await record(
      deps,
      probeResult(sshOut, env, 'baseline', 'client SSH to server denied at baseline', sObs.kind === 'open' ? sObs.line : sObs.detail, sshInvariantOk ? 'pass' : sshState === null ? 'inconclusive' : 'fail', { baseline_ssh: sshState }),
      results,
    );
    if (httpState && sshState) baseline = { http: httpState, ssh: sshState };
    else errors.push('Baseline traffic could not be established');

    // Rule state and observed traffic must agree before we touch anything (drift detection).
    if (baseline && payload && target && payload.rule.action === 'pass' && Number(payload.rule.destination.port) === cfg.network.httpPort) {
      const expectOpen = !target.disabled;
      if ((baseline.http === 'allow') !== expectOpen) {
        errors.push(`DRIFT: rule is ${target.disabled ? 'disabled' : 'enabled'} but baseline HTTP is ${baseline.http === 'allow' ? 'allowed' : 'denied'}`);
      }
    }
  }

  // --- Existing states for the managed flow (informational) -------------------------------------
  if (apiOk && payload) {
    const t0 = Date.now();
    try {
      const n = matchingStates(await firewall.listStates(), flowOf(payload)).length;
      await record(deps, apiResult('baseline_states', 'Active states for the managed flow', env, 'baseline', 'recorded', `${n} matching state(s)`, 'pass', t0, { matching_states: n }), results);
    } catch (e) {
      errors.push(`State listing failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  return { ok: errors.length === 0, errors, results, rules, target, baseline, capabilities };
}
