/**
 * TEST FIXTURES ONLY. These fakes simulate a firewall and a lab network in memory so the pipeline's
 * decision logic (validation, rollback, state removal, fail-closed behaviour) can be unit-tested without the lab.
 * Results produced with them prove nothing about the real pfSense - they are never importable from src/.
 */
import {
  AdapterError,
  PAYLOAD_SCHEMA_VERSION,
  type AdapterCapabilities,
  type CapabilityEntry,
  type CreateRuleSpec,
  type EnvironmentConfig,
  type FirewallAdapter,
  type FirewallState,
  type NormalizedRule,
  type PersistentHttpSession,
  type ProbeOutcome,
  type RequestPayload,
  type TrafficProbes,
} from '../src/index.js';

export const MANAGED_DESCR = 'NETDEVOPS - REQ-STAG-001 - Allow HTTP';
export const MANAGED_TRACKER = '1796029892';

export function testConfig(over: Partial<EnvironmentConfig> = {}): EnvironmentConfig {
  return {
    name: 'staging',
    apiBase: 'https://192.168.56.10/api/v2',
    apiHost: '192.168.56.10',
    apiKey: 'test-key-not-real',
    caPath: null,
    allowInsecureTls: false,
    tlsServername: null,
    apiTimeoutMs: 5000,
    openapiPath: '/schema/openapi',
    openapiFile: null,
    allowRuleCreate: true,
    network: {
      managementNets: ['192.168.56.0/24'],
      clientInterface: 'opt1',
      clientNet: '10.10.10.0/24',
      serverNet: '10.10.20.0/24',
      clientHost: '10.10.10.10',
      serverHost: '10.10.20.10',
      httpPort: 80,
      sshPort: 22,
    },
    ssh: {
      bin: 'ssh',
      keygenBin: 'ssh-keygen',
      addBin: 'ssh-add',
      keyPath: '/nonexistent/key',
      knownHostsPath: '/nonexistent/known_hosts',
      connectTimeoutS: 8,
      client: { host: '10.10.10.10', user: 'kashika', port: 22 },
      server: { host: '10.10.20.10', user: 'server', port: 22 },
    },
    policy: {
      descriptionPrefix: 'NETDEVOPS - ',
      allowPorts: [80],
      blockPorts: [22, 80],
      allowedSources: ['10.10.10.10'],
      allowedDestinations: ['10.10.20.10'],
      protectedPatterns: ['anti-lockout', 'management', 'default allow'],
    },
    ...over,
  };
}

export function makePayload(over: Partial<RequestPayload> = {}): RequestPayload {
  return {
    schema_version: PAYLOAD_SCHEMA_VERSION,
    request_id: '3f2b8c1e-5d4a-4c6b-9e1f-0a1b2c3d4e5f',
    revision: 1,
    environment: 'staging',
    operation: 'enable_rule',
    managed_rule: { description: MANAGED_DESCR, tracker: null },
    rule: {
      interface: 'opt1',
      ip_version: 'ipv4',
      protocol: 'tcp',
      source: { address: '10.10.10.10', port: null },
      destination: { address: '10.10.20.10', port: '80' },
      action: 'pass',
      log: true,
    },
    reason: 'Allow client HTTP to the web server',
    justification: 'Required for the application test of the NetDevOps pipeline',
    expected: { http: 'allow', ssh: 'deny', revocation_test: false },
    scenario_label: null,
    requested_by: { user_id: 'u-1', username: 'alice' },
    created_at: '2026-12-01T10:00:00.000Z',
    ...over,
  };
}

function rule(r: Partial<NormalizedRule> & { id: number; descr: string }): NormalizedRule {
  const base: NormalizedRule = {
    id: r.id,
    tracker: null,
    descr: r.descr,
    interfaces: ['lan'],
    ipprotocol: 'inet',
    protocol: 'any',
    type: 'pass',
    disabled: false,
    log: false,
    source: 'any',
    sourcePort: 'any',
    destination: 'any',
    destinationPort: 'any',
    statetype: 'keep state',
    index: r.id,
    raw: {},
  };
  const merged = { ...base, ...r };
  merged.raw = { ...merged, raw: undefined };
  return merged;
}

export function baselineRules(managedDisabled = true): NormalizedRule[] {
  return [
    rule({ id: 0, tracker: '100', descr: 'Anti-Lockout Rule', interfaces: ['lan'], destination: '(self)', protocol: 'tcp', destinationPort: '443' }),
    rule({ id: 1, tracker: '101', descr: 'Default allow LAN to any rule', interfaces: ['lan'] }),
    rule({
      id: 2,
      tracker: MANAGED_TRACKER,
      descr: MANAGED_DESCR,
      interfaces: ['opt1'],
      protocol: 'tcp',
      type: 'pass',
      source: '10.10.10.10/32',
      destination: '10.10.20.10/32',
      destinationPort: '80',
      log: true,
      disabled: managedDisabled,
    }),
  ];
}

const cap = (supported = true, enabled = true): CapabilityEntry => ({ supported, enabled, verifiedInLab: false, detail: 'fake' });

export class FakeFirewall implements FirewallAdapter {
  readonly name = 'fake-mock';
  readonly isMock = true;
  readonly environment = 'staging' as const;
  rules: NormalizedRule[];
  states: FirewallState[] = [];
  pending = false;
  calls: string[] = [];
  logLines: string[] = [];
  logsSupported = true;
  apiDown = false;
  failNextApply = false;
  failAllApply = false;
  /** When set, a PATCH on this id ALSO flips the disabled flag of the rule at `collateralId` (simulates a mutation gone wrong). */
  collateral: { collateralId: number } | null = null;
  createSupported = true;
  private nextTracker = 5000;
  private nextRuleId = 100;

  constructor(managedDisabled = true) {
    this.rules = baselineRules(managedDisabled);
  }

  private reindex(): void {
    this.rules.forEach((r, i) => {
      r.id = i;
      r.index = i;
    });
  }
  private guard(): void {
    if (this.apiDown) throw new AdapterError('unreachable', 'fake: API unreachable');
  }

  async getApplyStatus() {
    this.guard();
    return { applied: !this.pending, pendingSubsystems: this.pending ? ['filter'] : [] };
  }
  async applyChanges(): Promise<void> {
    this.guard();
    this.calls.push('APPLY');
    if (this.failAllApply || this.failNextApply) {
      this.failNextApply = false;
      throw new AdapterError('apply', 'fake: apply not confirmed');
    }
    this.pending = false;
  }
  async listRules(): Promise<NormalizedRule[]> {
    this.guard();
    this.reindex();
    return structuredClone(this.rules);
  }
  async setRuleDisabled(id: number, disabled: boolean) {
    this.guard();
    this.calls.push(`PATCH ${id} disabled=${disabled}`);
    const r = this.rules.find((x) => x.id === id);
    if (!r) throw new AdapterError('http', 'fake: no such rule', 404);
    r.disabled = disabled;
    if (this.collateral) {
      const c = this.rules.find((x) => x.id === this.collateral?.collateralId);
      if (c) c.disabled = !c.disabled;
    }
    this.pending = true;
    return { echoedTracker: r.tracker, echoedDescr: r.descr };
  }
  async listStates(): Promise<FirewallState[]> {
    this.guard();
    return structuredClone(this.states);
  }
  async deleteState(id: number) {
    this.guard();
    this.calls.push(`DELETE_STATE ${id}`);
    const s = this.states.find((x) => x.id === id);
    this.states = this.states.filter((x) => x.id !== id);
    return { echoedSource: s?.source ?? null, echoedDestination: s?.destination ?? null };
  }
  async createRule(spec: CreateRuleSpec) {
    this.guard();
    if (!this.createSupported) throw new AdapterError('unsupported', 'fake: create unsupported');
    this.calls.push(`CREATE ${spec.description}`);
    const tracker = String(this.nextTracker++);
    this.rules.push(
      rule({
        id: this.nextRuleId++,
        tracker,
        descr: spec.description,
        interfaces: [spec.interface],
        protocol: spec.protocol,
        type: spec.type,
        source: `${spec.source}/32`,
        destination: `${spec.destination}/32`,
        destinationPort: spec.destinationPort,
        log: spec.log,
      }),
    );
    this.pending = true;
    return { id: this.rules.length - 1, tracker };
  }
  async deleteRule(id: number) {
    this.guard();
    this.calls.push(`DELETE_RULE ${id}`);
    this.rules = this.rules.filter((r) => r.id !== id);
    this.pending = true;
  }
  async getCapabilities(): Promise<AdapterCapabilities> {
    this.guard();
    return {
      checkedAt: new Date().toISOString(),
      openapiSource: 'fake',
      listRules: cap(),
      toggleRule: cap(),
      applyChanges: cap(),
      listStates: cap(),
      deleteState: cap(),
      createRule: cap(this.createSupported, this.createSupported),
      deleteRule: cap(this.createSupported, this.createSupported),
      firewallLogs: cap(this.logsSupported, this.logsSupported),
      configBackup: cap(false, false),
    };
  }
  async getFirewallLogLines(): Promise<string[] | null> {
    return this.logsSupported ? [...this.logLines] : null;
  }

  /** Does the rule set allow client -> server on `port`? */
  allows(port: number): boolean {
    return this.rules.some(
      (r) => !r.disabled && r.type === 'pass' && r.protocol === 'tcp' && r.interfaces.includes('opt1') && r.source === '10.10.10.10/32' && r.destination === '10.10.20.10/32' && r.destinationPort === String(port),
    );
  }
  mutatingCalls(): string[] {
    return this.calls.filter((c) => /^(PATCH|CREATE|DELETE_RULE|APPLY)/.test(c));
  }
}

export class FakeLab implements TrafficProbes {
  readonly isMock = true;
  serverHealthy = true;
  clientSshTransportFails = false;
  agentLoaded = true;
  writeBlockLogs = true;
  /** Simulated elapsed ms for the persistent session. */
  private session: { stateId: number; successes: number; error: string | null; acc: number; lines: { receivedAt: string; text: string }[] } | null = null;
  private nextStateId = 1;
  constructor(readonly fw: FakeFirewall) {}

  tick(ms: number): void {
    const s = this.session;
    if (!s || s.error) return;
    s.acc += ms;
    while (s.acc >= 2000) {
      s.acc -= 2000;
      if (this.fw.states.some((x) => x.id === s.stateId)) {
        s.successes++;
        s.lines.push({ receivedAt: new Date().toISOString(), text: `seq=${s.successes} status=200` });
      } else {
        s.error = 'ERROR timeout: timed out';
        s.lines.push({ receivedAt: new Date().toISOString(), text: s.error });
        break;
      }
    }
  }

  private outcome(key: string, where: ProbeOutcome['where'], command: string, exit: number, stdout: string, stderr = ''): ProbeOutcome {
    return { key, title: key, command, where, transport: 'ok', exitCode: exit, stdout, stderr, durationMs: 5, startedAt: new Date().toISOString() };
  }
  private transportFail(key: string, where: ProbeOutcome['where']): ProbeOutcome {
    return { ...this.outcome(key, where, 'ssh ...', 255, '', 'Permission denied (publickey).'), transport: 'failure', transportDetail: 'ssh transport/authentication failure (exit 255)' };
  }

  async checkSshAgent(): Promise<ProbeOutcome> {
    const o = this.outcome('ssh_agent', 'local', 'ssh-add -l', this.agentLoaded ? 0 : 1, 'SHA256:abc');
    return this.agentLoaded ? o : { ...o, transport: 'failure', transportDetail: 'identity is not loaded in the ssh-agent' };
  }
  async ping(where: 'client' | 'server'): Promise<ProbeOutcome> {
    if (where === 'client' && this.clientSshTransportFails) return this.transportFail('ssh_client', 'client');
    return this.outcome(`ssh_${where}`, where, 'echo netdevops-ok', 0, 'netdevops-ok\n');
  }
  async serverServices(): Promise<ProbeOutcome> {
    return this.serverHealthy ? this.outcome('server_services', 'server', 'systemctl is-active ssh nginx', 0, 'active\nactive\n') : this.outcome('server_services', 'server', 'systemctl is-active ssh nginx', 3, 'active\ninactive\n');
  }
  async serverLocalHttp(): Promise<ProbeOutcome> {
    return this.serverHealthy ? this.outcome('server_local_http', 'server', 'curl -I http://localhost', 0, 'HTTP/1.1 200 OK\nServer: nginx\n') : this.outcome('server_local_http', 'server', 'curl -I http://localhost', 7, '', 'curl: (7) Failed to connect');
  }
  async clientHttp(): Promise<ProbeOutcome> {
    if (this.clientSshTransportFails) return this.transportFail('client_http', 'client');
    if (this.fw.allows(80) && this.serverHealthy) return this.outcome('client_http', 'client', 'curl -I http://10.10.20.10', 0, 'HTTP/1.1 200 OK\nServer: nginx\n');
    if (this.writeBlockLogs) this.fw.logLines.push('block in on em2: 10.10.10.10.40000 > 10.10.20.10.80: tcp S');
    return this.outcome('client_http', 'client', 'curl -I http://10.10.20.10', 28, '', 'curl: (28) Connection timed out after 5001 milliseconds');
  }
  async clientSsh(): Promise<ProbeOutcome> {
    if (this.clientSshTransportFails) return this.transportFail('client_ssh', 'client');
    if (this.fw.allows(22)) return this.outcome('client_ssh', 'client', 'nc -zv -w 5 10.10.20.10 22', 0, '', 'Connection to 10.10.20.10 22 port [tcp/ssh] succeeded!');
    if (this.writeBlockLogs) this.fw.logLines.push('block in on em2: 10.10.10.10.40001 > 10.10.20.10.22: tcp S');
    return this.outcome('client_ssh', 'client', 'nc -zv -w 5 10.10.20.10 22', 1, '', 'nc: connect to 10.10.20.10 port 22 (tcp) timed out: Operation now in progress');
  }
  async startPersistentHttp(): Promise<PersistentHttpSession> {
    const stateId = this.nextStateId++ + 1000;
    const lines: { receivedAt: string; text: string }[] = [];
    const s = { stateId, successes: 0, error: null as string | null, acc: 0, lines };
    this.session = s;
    if (this.fw.allows(80)) {
      this.fw.states.push({ id: stateId, interface: 'CLIENT_NET', protocol: 'tcp:ESTABLISHED', source: '10.10.10.10:50444', destination: '10.10.20.10:80', state: 'ESTABLISHED:ESTABLISHED', raw: {} });
      // an unrelated management SSH state that must survive
      this.fw.states.push({ id: 9000, interface: 'LAN', protocol: 'tcp:ESTABLISHED', source: '192.168.56.1:60000', destination: '10.10.10.10:22', state: 'ESTABLISHED:ESTABLISHED', raw: {} });
    } else {
      s.error = 'ERROR ConnectionRefused';
      lines.push({ receivedAt: new Date().toISOString(), text: s.error });
    }
    return {
      lines,
      successCount: () => s.successes,
      errorLine: () => (s.error ? { receivedAt: new Date().toISOString(), text: s.error } : null),
      exited: () => s.error !== null,
      stop: async () => ({ exitCode: 0 }),
    };
  }
}
