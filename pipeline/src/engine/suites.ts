import type { EnvName } from '../config.js';
import type { FlowSpec } from '../pfsense/rules.js';
import type { ProbeOutcome } from '../ssh/probes.js';
import type { TestPhase, TestResult, TestStatus } from '../types.js';
import { AdapterError } from '../pfsense/types.js';
import type { EngineDeps } from './deps.js';
import { interpretHttp, interpretServerHealth, interpretTcp, type ServerHealth } from './interpret.js';

export type Allow = 'allow' | 'deny';

export function probeResult(
  o: ProbeOutcome,
  env: EnvName,
  phase: TestPhase,
  expected: string,
  observed: string,
  status: TestStatus,
  detail?: Record<string, unknown>,
): TestResult {
  return {
    key: o.key,
    phase,
    environment: env,
    title: o.title,
    command: o.command,
    expected,
    observed,
    status,
    exit_status: o.exitCode,
    stdout: o.stdout,
    stderr: o.stderr,
    duration_ms: o.durationMs,
    started_at: o.startedAt,
    ...(detail ? { detail } : {}),
  };
}

export function apiResult(
  key: string,
  title: string,
  env: EnvName,
  phase: TestPhase,
  expected: string,
  observed: string,
  status: TestStatus,
  startedMs: number,
  detail?: Record<string, unknown>,
): TestResult {
  return {
    key,
    phase,
    environment: env,
    title,
    command: '',
    expected,
    observed,
    status,
    exit_status: null,
    stdout: '',
    stderr: '',
    duration_ms: Date.now() - startedMs,
    started_at: new Date(startedMs).toISOString(),
    ...(detail ? { detail } : {}),
  };
}

export async function record(deps: EngineDeps, r: TestResult, sink?: TestResult[]): Promise<TestResult> {
  sink?.push(r);
  await deps.reporter.test(r);
  return r;
}

/** Server health gate: a "deny" conclusion is only meaningful when the destination service is demonstrably healthy. */
export async function checkServerHealth(deps: EngineDeps, phase: TestPhase, sink?: TestResult[]): Promise<ServerHealth> {
  const services = await deps.probes.serverServices();
  const http = await deps.probes.serverLocalHttp();
  const health = interpretServerHealth(services, http);
  const status: TestStatus = health.healthy ? 'pass' : health.transportFailure ? 'inconclusive' : 'fail';
  await record(
    deps,
    {
      ...probeResult(services, deps.cfg.name, phase, 'ssh and nginx active; local HTTP 200', health.detail, status),
      key: 'server_health',
      title: 'Server health (systemctl is-active ssh nginx; curl -I http://localhost)',
      command: `${services.command}; ${http.command}`,
      stdout: `${services.stdout}\n--- ${http.command}\n${http.stdout}`,
      stderr: `${services.stderr}\n${http.stderr}`.trim(),
      duration_ms: services.durationMs + http.durationMs,
    },
    sink,
  );
  return health;
}

export interface LogCorroboration {
  status: 'found' | 'not_found' | 'unavailable' | 'disabled' | 'error';
  detail: string;
}

async function blockLineCount(deps: EngineDeps, flow: FlowSpec): Promise<number | 'unavailable' | 'disabled' | { error: string }> {
  if (deps.options.logCorroboration === 'off') return 'disabled';
  try {
    const lines = await deps.firewall.getFirewallLogLines();
    if (lines === null) return 'unavailable';
    return lines.filter((l) => l.includes(flow.srcIp) && l.includes(flow.dstIp) && l.includes(String(flow.dstPort)) && /block|reject/i.test(l)).length;
  } catch (e) {
    return { error: e instanceof AdapterError ? e.message : String(e) };
  }
}

/** Wraps a deny probe: counts matching firewall block log lines before and after to prove the firewall dropped it. */
export async function withLogCorroboration<T>(
  deps: EngineDeps,
  flow: FlowSpec,
  run: () => Promise<T>,
): Promise<{ value: T; corroboration: LogCorroboration }> {
  const before = await blockLineCount(deps, flow);
  const value = await run();
  if (typeof before !== 'number') {
    if (before === 'disabled') return { value, corroboration: { status: 'disabled', detail: 'log corroboration disabled by configuration (LOG_CORROBORATION=off)' } };
    if (before === 'unavailable') return { value, corroboration: { status: 'unavailable', detail: 'installed API offers no firewall log endpoint' } };
    return { value, corroboration: { status: 'error', detail: before.error } };
  }
  await deps.sleep(2500); // allow syslog to flush
  const after = await blockLineCount(deps, flow);
  if (typeof after !== 'number') return { value, corroboration: { status: 'error', detail: 'log read failed after the probe' } };
  return after > before
    ? { value, corroboration: { status: 'found', detail: `${after - before} new matching block log line(s)` } }
    : { value, corroboration: { status: 'not_found', detail: 'no new matching block log line appeared' } };
}

export interface SuiteOptions {
  phase: TestPhase;
  expected: { http: Allow; ssh: Allow };
  flow: FlowSpec;
  /**
   * When true (default) a deny conclusion needs a corroborating firewall log entry whenever logs are available.
   * Rollback verification sets false: missing log evidence is recorded but must not leave the lab unverifiable.
   */
  requireCorroboration?: boolean;
}

/**
 * Fixed traffic suite. Success criteria come from `expected` (request/policy/baseline) and the fixed invariants -
 * never from the candidate rule's own behaviour.
 */
export async function runTrafficSuite(deps: EngineDeps, opts: SuiteOptions): Promise<TestResult[]> {
  const { cfg, probes } = deps;
  const out: TestResult[] = [];
  const env = cfg.name;
  const needLogs = opts.requireCorroboration !== false;

  // 1. Management SSH: fresh connections to both VMs must keep working.
  for (const where of ['client', 'server'] as const) {
    const o = await probes.ping(where);
    const ok = o.transport === 'ok' && o.exitCode === 0 && o.stdout.includes('netdevops-ok');
    await record(
      deps,
      probeResult(o, env, opts.phase, 'fresh management SSH connection succeeds (exit 0)', ok ? 'connected and ran command' : (o.transportDetail ?? `exit ${o.exitCode}`), ok ? 'pass' : 'fail'),
      out,
    );
  }

  // 2. Destination health gate.
  const health = await checkServerHealth(deps, opts.phase, out);

  // 3. Client -> server HTTP.
  const httpRun = await withLogCorroboration(deps, { ...opts.flow, dstPort: cfg.network.httpPort }, () => probes.clientHttp());
  const httpObs = interpretHttp(httpRun.value);
  {
    let status: TestStatus;
    let observed: string;
    const expectText = opts.expected.http === 'allow' ? 'HTTP 200 from the server' : 'no HTTP response (denied)';
    if (httpObs.kind === 'transport_failure') {
      status = 'inconclusive';
      observed = `management SSH to the client failed: ${httpObs.detail}`;
    } else if (opts.expected.http === 'allow') {
      if (httpObs.kind === 'response') {
        status = httpObs.code === 200 ? 'pass' : 'fail';
        observed = httpObs.line;
      } else {
        status = health.healthy ? 'fail' : 'inconclusive';
        observed = `${httpObs.detail}${health.healthy ? '' : ' (server unhealthy: cannot attribute to firewall)'}`;
      }
    } else if (httpObs.kind === 'response') {
      status = 'fail';
      observed = `${httpObs.line} (traffic was NOT denied)`;
    } else if (!health.healthy) {
      status = 'inconclusive';
      observed = `${httpObs.detail}; server is not healthy so the failure cannot be attributed to the firewall`;
    } else if (needLogs && (httpRun.corroboration.status === 'not_found' || httpRun.corroboration.status === 'error')) {
      status = 'inconclusive';
      observed = `${httpObs.detail}; server healthy but firewall log corroboration missing (${httpRun.corroboration.detail})`;
    } else {
      status = 'pass';
      observed = `${httpObs.detail}; server healthy; log corroboration: ${httpRun.corroboration.status}`;
    }
    await record(
      deps,
      probeResult(httpRun.value, env, opts.phase, expectText, observed, status, {
        expectation: opts.expected.http,
        server_healthy: health.healthy,
        corroboration: httpRun.corroboration,
      }),
      out,
    );
  }

  // 4. Client -> server SSH (TCP connect only).
  const sshRun = await withLogCorroboration(deps, { ...opts.flow, dstPort: cfg.network.sshPort }, () => probes.clientSsh());
  const sshObs = interpretTcp(sshRun.value);
  {
    let status: TestStatus;
    let observed: string;
    const expectText = opts.expected.ssh === 'allow' ? 'TCP port reachable' : 'TCP port not reachable (denied)';
    if (sshObs.kind === 'transport_failure') {
      status = 'inconclusive';
      observed = `management SSH to the client failed: ${sshObs.detail}`;
    } else if (opts.expected.ssh === 'allow') {
      status = sshObs.kind === 'open' ? 'pass' : health.healthy ? 'fail' : 'inconclusive';
      observed = sshObs.kind === 'open' ? sshObs.line : sshObs.detail;
    } else if (sshObs.kind === 'open') {
      status = 'fail';
      observed = `${sshObs.line} (traffic was NOT denied)`;
    } else if (!health.healthy) {
      status = 'inconclusive';
      observed = `${sshObs.detail}; server unhealthy so the failure cannot be attributed to the firewall`;
    } else if (needLogs && (sshRun.corroboration.status === 'not_found' || sshRun.corroboration.status === 'error')) {
      status = 'inconclusive';
      observed = `${sshObs.detail}; server healthy but firewall log corroboration missing (${sshRun.corroboration.detail})`;
    } else {
      status = 'pass';
      observed = `${sshObs.detail}; server healthy; log corroboration: ${sshRun.corroboration.status}`;
    }
    await record(
      deps,
      probeResult(sshRun.value, env, opts.phase, expectText, observed, status, {
        expectation: opts.expected.ssh,
        server_healthy: health.healthy,
        corroboration: sshRun.corroboration,
      }),
      out,
    );
  }

  // 5. pfSense HTTPS management plane still answering.
  const t0 = Date.now();
  try {
    const s = await deps.firewall.getApplyStatus();
    await record(deps, apiResult('pfsense_https', 'pfSense HTTPS/API operational', env, opts.phase, 'API answers; applied=true, no pending subsystems', `applied=${s.applied}, pending=[${s.pendingSubsystems.join(',')}]`, s.applied && s.pendingSubsystems.length === 0 ? 'pass' : 'fail', t0), out);
  } catch (e) {
    await record(deps, apiResult('pfsense_https', 'pfSense HTTPS/API operational', env, opts.phase, 'API answers', e instanceof Error ? e.message : String(e), 'fail', t0), out);
  }
  return out;
}

export function suitePassed(results: TestResult[]): boolean {
  return results.length > 0 && results.every((r) => r.status === 'pass');
}
