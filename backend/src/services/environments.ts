import {
  PfSenseRestAdapter,
  SshTrafficProbes,
  describeEnvironment,
  diffRuleSets,
  errorMessage,
  loadEnvironmentConfig,
  matchingStates,
  validateTargetSeparation,
  type EnvName,
  type EnvironmentConfig,
  type FirewallAdapter,
  type NormalizedRule,
  type AdapterCapabilities,
  type RuleSnapshot,
  type TrafficProbes,
} from '@netdevops/pipeline';
import type { Db } from '../db/database.js';
import { nowIso } from '../db/database.js';
import type { LockService } from './locks.js';

export interface EnvironmentRuntime {
  config: EnvironmentConfig;
  firewall: FirewallAdapter;
  probes: TrafficProbes;
}

export type RuntimeFactory = (env: EnvName) => { ok: true; runtime: EnvironmentRuntime } | { ok: false; errors: string[] };

/** Builds real adapters from environment configuration. Tests inject their own factory. */
export const defaultRuntimeFactory: RuntimeFactory = (env) => {
  const r = loadEnvironmentConfig(env);
  if (!r.ok) return { ok: false, errors: r.errors };
  if (env === 'target') {
    const sep = validateTargetSeparation();
    if (sep.length) return { ok: false, errors: sep };
  }
  return { ok: true, runtime: { config: r.config, firewall: new PfSenseRestAdapter(r.config), probes: new SshTrafficProbes(r.config) } };
};

export interface DriftResult {
  ok: boolean;
  /** 'unknown' means the firewall could not be read: callers must fail closed. */
  state: 'in_sync' | 'drifted' | 'unknown';
  detail: string;
  differences?: unknown[];
}

export class EnvironmentService {
  constructor(
    private readonly db: Db,
    private readonly locks: LockService,
    private readonly factory: RuntimeFactory = defaultRuntimeFactory,
  ) {}

  runtime(env: EnvName): ReturnType<RuntimeFactory> {
    return this.factory(env);
  }

  overview(): Array<Record<string, unknown>> {
    return (['staging', 'target'] as const).map((name) => {
      const health = this.db.prepare('SELECT * FROM environment_health WHERE environment = ?').get(name) as { checked_at: string; status: string; detail_json: string } | undefined;
      const desc = describeEnvironment(name);
      return {
        ...desc,
        role: name === 'staging' ? 'Staging pfSense (automated change + test target)' : 'Target pfSense (promotion after approval)',
        promotion: name === 'target' ? (desc.ready === true ? 'available' : 'unavailable: not configured (no simulation is performed)') : undefined,
        lock: this.locks.get(name),
        health: health ? { checked_at: health.checked_at, status: health.status, detail: JSON.parse(health.detail_json) as unknown } : null,
      };
    });
  }

  async tryListRules(env: EnvName): Promise<NormalizedRule[] | null> {
    const rt = this.factory(env);
    if (!rt.ok) return null;
    try {
      return await rt.runtime.firewall.listRules();
    } catch {
      return null;
    }
  }

  /** Live capability discovery; `ok:false` means unknown (callers must fail closed). */
  async capabilities(env: EnvName): Promise<{ ok: true; caps: AdapterCapabilities } | { ok: false; error: string }> {
    const rt = this.factory(env);
    if (!rt.ok) return { ok: false, error: rt.errors.join('; ') };
    try {
      return { ok: true, caps: await rt.runtime.firewall.getCapabilities() };
    } catch (e) {
      return { ok: false, error: errorMessage(e) };
    }
  }

  /** Live, read-only check: API, apply status, managed rules (config state) and active connection state, SSH reachability. */
  async check(env: EnvName): Promise<Record<string, unknown>> {
    const checkedAt = nowIso();
    const rt = this.factory(env);
    if (!rt.ok) {
      const detail = { checked_at: checkedAt, status: 'unconfigured', errors: rt.errors };
      this.store(env, 'unconfigured', detail);
      return detail;
    }
    const { firewall, probes, config } = rt.runtime;
    const detail: Record<string, unknown> = { checked_at: checkedAt };
    let status: 'healthy' | 'degraded' | 'unavailable' = 'healthy';

    try {
      const s = await firewall.getApplyStatus();
      detail.api = { status: 'ok', applied: s.applied, pending_subsystems: s.pendingSubsystems };
      if (!s.applied || s.pendingSubsystems.length) status = 'degraded';
    } catch (e) {
      detail.api = { status: 'unavailable', error: errorMessage(e) };
      status = 'unavailable';
    }

    if (status !== 'unavailable') {
      try {
        const rules = await firewall.listRules();
        const prefix = config.policy.descriptionPrefix;
        let states: Awaited<ReturnType<typeof firewall.listStates>> | null = null;
        let statesError: string | null = null;
        try {
          states = await firewall.listStates();
        } catch (e) {
          statesError = errorMessage(e);
        }
        detail.managed_rules = rules
          .filter((r) => r.descr.startsWith(prefix))
          .map((r) => {
            const dst = r.destination.replace(/\/32$/, '');
            const src = r.source.replace(/\/32$/, '');
            const port = Number(r.destinationPort);
            return {
              description: r.descr,
              tracker: r.tracker,
              interface: r.interfaces.join(','),
              action: r.type,
              protocol: r.protocol,
              source: r.source,
              destination: `${r.destination}:${r.destinationPort}`,
              config_state: r.disabled ? 'disabled' : 'enabled',
              active_connections: states && Number.isInteger(port) ? matchingStates(states, { srcIp: src, dstIp: dst, dstPort: port }).length : null,
              connection_state_error: statesError,
            };
          });
        detail.rule_count = rules.length;
      } catch (e) {
        detail.managed_rules = null;
        detail.rules_error = errorMessage(e);
        status = status === 'healthy' ? 'degraded' : status;
      }
      try {
        const caps = await firewall.getCapabilities();
        detail.capabilities = caps;
      } catch (e) {
        detail.capabilities_error = errorMessage(e);
      }
    }

    const ssh: Record<string, unknown> = {};
    for (const [key, fn] of [
      ['agent', () => probes.checkSshAgent()],
      ['client', () => probes.ping('client')],
      ['server', () => probes.ping('server')],
    ] as const) {
      try {
        const o = await fn();
        const ok = o.transport === 'ok' && (key === 'agent' || o.exitCode === 0);
        ssh[key] = { status: ok ? 'ok' : 'failed', detail: ok ? 'ok' : (o.transportDetail ?? `exit ${o.exitCode}`) };
        if (!ok && status === 'healthy') status = 'degraded';
      } catch (e) {
        ssh[key] = { status: 'failed', detail: errorMessage(e) };
        if (status === 'healthy') status = 'degraded';
      }
    }
    detail.ssh = ssh;
    detail.status = status;
    this.store(env, status, detail);
    return detail;
  }

  private store(env: EnvName, status: string, detail: unknown): void {
    this.db
      .prepare('INSERT INTO environment_health (environment, checked_at, status, detail_json) VALUES (?, ?, ?, ?) ON CONFLICT(environment) DO UPDATE SET checked_at = excluded.checked_at, status = excluded.status, detail_json = excluded.detail_json')
      .run(env, nowIso(), status, JSON.stringify(detail));
  }

  /** Compares the live firewall with the post-change snapshot recorded by the pipeline. Fails closed when unreadable. */
  async driftCheck(env: EnvName, expected: RuleSnapshot | null): Promise<DriftResult> {
    if (!expected) return { ok: false, state: 'unknown', detail: 'No post-change snapshot recorded for this request' };
    const rt = this.factory(env);
    if (!rt.ok) return { ok: false, state: 'unknown', detail: `${env} environment is not configured: ${rt.errors.join('; ')}` };
    try {
      const live = await rt.runtime.firewall.listRules();
      const diffs = diffRuleSets(expected.rules, live);
      return diffs.length === 0
        ? { ok: true, state: 'in_sync', detail: 'Live rule set equals the snapshot taken after the tested change' }
        : { ok: false, state: 'drifted', detail: `${diffs.length} rule(s) differ from the tested state`, differences: diffs };
    } catch (e) {
      return { ok: false, state: 'unknown', detail: `Firewall could not be read: ${errorMessage(e)}` };
    }
  }
}
