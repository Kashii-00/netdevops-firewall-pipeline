import { describe, expect, it } from 'vitest';
import {
  AdapterError,
  buildSshArgs,
  diffRuleSets,
  discoverCapabilities,
  buildCreateBody,
  interpretHttp,
  interpretServerHealth,
  interpretTcp,
  mapPayloadToTarget,
  matchingStates,
  normalizeRule,
  normalizeRules,
  removeMatchingStates,
  resolveManagedRule,
  RuleResolutionError,
  loadEnvironmentConfig,
  validateTargetSeparation,
  assertAllowedRemoteCommand,
  type FirewallAdapter,
  type FirewallState,
  type ProbeOutcome,
} from '../src/index.js';
import { FakeFirewall, MANAGED_DESCR, MANAGED_TRACKER, baselineRules, makePayload, testConfig } from './fakes.js';
import { matchSpecOf } from '../src/engine/preflight.js';

const flow = { srcIp: '10.10.10.10', dstIp: '10.10.20.10', dstPort: 80 };
const st = (id: number, src: string, dst: string, proto = 'tcp:ESTABLISHED'): FirewallState => ({ id, interface: 'x', protocol: proto, source: src, destination: dst, state: null, raw: {} });

describe('rule normalisation and resolution', () => {
  it('fails closed on unrecognised shapes', () => {
    expect(() => normalizeRules({ not: 'array' })).toThrow(AdapterError);
    expect(() => normalizeRule({ id: 'x' }, 0)).toThrow(AdapterError);
    expect(() => normalizeRule({ id: 1, interface: 'opt1', type: 'pass', source: 5, destination: {} }, 0)).toThrow(AdapterError);
  });
  it('normalises pfSense-style records', () => {
    const r = normalizeRule(
      { id: 5, tracker: 1796029892, type: 'pass', interface: ['opt1'], ipprotocol: 'inet', protocol: 'tcp', source: '10.10.10.10', source_port: null, destination: '10.10.20.10', destination_port: '80', descr: MANAGED_DESCR, disabled: true, log: true, statetype: 'keep state' },
      0,
    );
    expect(r).toMatchObject({ id: 5, tracker: '1796029892', source: '10.10.10.10/32', destinationPort: '80', disabled: true, sourcePort: 'any' });
  });
  it('resolves exactly one managed rule and rejects ambiguity, mismatches and wrong trackers', () => {
    const rules = baselineRules();
    const spec = matchSpecOf(makePayload());
    expect(resolveManagedRule(rules, { description: MANAGED_DESCR, tracker: null }, spec).tracker).toBe(MANAGED_TRACKER);
    expect(resolveManagedRule(rules, { description: MANAGED_DESCR, tracker: MANAGED_TRACKER }, spec).id).toBe(2);
    expect(() => resolveManagedRule(rules, { description: MANAGED_DESCR, tracker: '1' }, spec)).toThrow(RuleResolutionError);
    expect(() => resolveManagedRule(rules, { description: 'NETDEVOPS - nope', tracker: null }, spec)).toThrow(/No rule/);
    const dup = [...rules, { ...rules[2]!, id: 9, tracker: '999' }];
    expect(() => resolveManagedRule(dup, { description: MANAGED_DESCR, tracker: null }, spec)).toThrow(/refusing to guess/);
    const wrongPort = makePayload();
    wrongPort.rule.destination.port = '8080';
    expect(() => resolveManagedRule(rules, { description: MANAGED_DESCR, tracker: null }, matchSpecOf(wrongPort))).toThrow(/do not match/);
  });
  it('diffs rule sets by tracker even when ids shift', () => {
    const before = baselineRules();
    const after = baselineRules(false);
    after.unshift({ ...after[0]!, id: 77, tracker: '55', descr: 'Inserted rule' });
    after.forEach((r, i) => (r.id = i));
    const d = diffRuleSets(before, after);
    expect(d.map((x) => x.kind).sort()).toEqual(['added', 'disabled_changed']);
  });
});

describe('state selection and targeted removal', () => {
  it('matches only the exact IPv4 pair + TCP destination port', () => {
    const states = [
      st(1, '10.10.10.10:50000', '10.10.20.10:80'),
      st(2, '10.10.10.10:50001', '10.10.20.10:22'),
      st(3, '10.10.10.11:50002', '10.10.20.10:80'),
      st(4, '192.168.56.1:60000', '10.10.10.10:22'),
      st(5, '10.10.10.10:5353', '10.10.20.10:80', 'udp:MULTIPLE'),
    ];
    expect(matchingStates(states, flow).map((s) => s.id)).toEqual([1]);
  });
  it('removes matching states one by one and preserves unrelated SSH states', async () => {
    const fw = new FakeFirewall();
    fw.states = [st(1, '10.10.10.10:50000', '10.10.20.10:80'), st(2, '10.10.10.10:50001', '10.10.20.10:22'), st(3, '10.10.10.10:50002', '10.10.20.10:80')];
    const r = await removeMatchingStates(fw, flow, { sleep: async () => undefined });
    expect(r).toMatchObject({ initialMatching: 2, deleted: 2, remaining: 0 });
    expect(fw.states.map((s) => s.id)).toEqual([2]);
  });
  it('stops on an unexpected echoed identity', async () => {
    const fw = new FakeFirewall();
    fw.states = [st(1, '10.10.10.10:50000', '10.10.20.10:80')];
    const bad: FirewallAdapter = Object.create(fw, { deleteState: { value: async () => ({ echoedSource: '10.10.10.99:1', echoedDestination: '10.10.20.10:80' }) } });
    await expect(removeMatchingStates(bad, flow, { sleep: async () => undefined })).rejects.toMatchObject({ code: 'identity' });
  });
  it('stops when a delete has no effect instead of looping forever', async () => {
    const fw = new FakeFirewall();
    fw.states = [st(1, '10.10.10.10:50000', '10.10.20.10:80')];
    const noop: FirewallAdapter = Object.create(fw, { deleteState: { value: async () => ({ echoedSource: null, echoedDestination: null }) } });
    await expect(removeMatchingStates(noop, flow, { sleep: async () => undefined, maxRounds: 5 })).rejects.toBeInstanceOf(AdapterError);
  });
});

describe('probe interpretation', () => {
  const o = (over: Partial<ProbeOutcome>): ProbeOutcome => ({ key: 'k', title: 't', command: 'c', where: 'client', transport: 'ok', exitCode: 0, stdout: '', stderr: '', durationMs: 1, startedAt: '', ...over });
  it('separates ssh transport failure from remote command failure', () => {
    expect(interpretHttp(o({ transport: 'failure', exitCode: 255 })).kind).toBe('transport_failure');
    expect(interpretHttp(o({ exitCode: 0, stdout: 'HTTP/1.1 200 OK\n' }))).toMatchObject({ kind: 'response', code: 200 });
    expect(interpretHttp(o({ exitCode: 28, stderr: 'curl: (28) timed out' })).kind).toBe('no_response');
    expect(interpretHttp(o({ exitCode: 0, stdout: 'HTTP/2 403\n' }))).toMatchObject({ code: 403 });
    expect(interpretTcp(o({ exitCode: 0 })).kind).toBe('open');
    expect(interpretTcp(o({ exitCode: 1, stderr: 'timed out' })).kind).toBe('closed');
    expect(interpretTcp(o({ transport: 'failure' })).kind).toBe('transport_failure');
  });
  it('server health requires both services active and local HTTP 200', () => {
    const svc = o({ stdout: 'active\nactive\n' });
    const http = o({ stdout: 'HTTP/1.1 200 OK\n' });
    expect(interpretServerHealth(svc, http).healthy).toBe(true);
    expect(interpretServerHealth(o({ exitCode: 3, stdout: 'active\ninactive\n' }), http).healthy).toBe(false);
    expect(interpretServerHealth(svc, o({ exitCode: 7 })).healthy).toBe(false);
    expect(interpretServerHealth(o({ transport: 'failure' }), http).transportFailure).toBe(true);
  });
});

describe('ssh command construction', () => {
  const cfg = testConfig();
  it('only allows fixed command shapes', () => {
    expect(() => assertAllowedRemoteCommand('echo netdevops-ok')).not.toThrow();
    expect(() => assertAllowedRemoteCommand('curl -I --connect-timeout 5 --max-time 8 http://10.10.20.10')).not.toThrow();
    expect(() => assertAllowedRemoteCommand('nc -zv -w 5 10.10.20.10 22')).not.toThrow();
    for (const bad of ['rm -rf /', 'echo netdevops-ok; id', 'nc -zv -w 5 10.10.20.10 22 && id', 'curl -I http://evil.example', 'curl -I --connect-timeout 5 --max-time 8 http://10.10.20.10$(id)']) {
      expect(() => assertAllowedRemoteCommand(bad), bad).toThrow();
    }
  });
  it('builds a non-interactive, strictly host-key-checked invocation', () => {
    const args = buildSshArgs(cfg, cfg.ssh.client, 'echo netdevops-ok');
    expect(args).toEqual(expect.arrayContaining(['BatchMode=yes', 'StrictHostKeyChecking=yes', 'IdentitiesOnly=yes', 'PasswordAuthentication=no']));
    expect(args.at(-2)).toBe('kashika@10.10.10.10');
    expect(args.at(-1)).toBe('echo netdevops-ok');
  });
});

describe('OpenAPI capability discovery fails closed', () => {
  it('reports create/delete unsupported when the document is unavailable', () => {
    const caps = discoverCapabilities(null, 'none', true);
    expect(caps.createRule.enabled).toBe(false);
    expect(caps.deleteRule.enabled).toBe(false);
    expect(caps.firewallLogs.supported).toBe(false);
    expect(() => buildCreateBody(null, { description: 'x', interface: 'opt1', protocol: 'tcp', type: 'pass', source: '1.1.1.1', destination: '2.2.2.2', destinationPort: '80', log: true })).toThrow(/unavailable/);
  });
  it('requires explicit opt-in and every field to exist in the installed schema', () => {
    const doc = {
      paths: {
        '/api/v2/firewall/rule': {
          post: { requestBody: { content: { 'application/json': { schema: { $ref: '#/components/schemas/FirewallRule' } } } } },
          delete: {},
        },
        '/api/v2/status/logs/firewall': { get: {} },
      },
      components: { schemas: { FirewallRule: { properties: { type: {}, interface: { type: 'array' }, ipprotocol: {}, protocol: {}, source: {}, destination: {}, destination_port: {}, descr: {}, log: {} } } } },
    };
    expect(discoverCapabilities(doc, 'test', false).createRule).toMatchObject({ supported: true, enabled: false, verifiedInLab: false });
    const on = discoverCapabilities(doc, 'test', true);
    expect(on.createRule.enabled).toBe(true);
    expect(on.createRule.verifiedInLab).toBe(false);
    expect(on.firewallLogs.supported).toBe(true);
    const body = buildCreateBody(doc, { description: 'd', interface: 'opt1', protocol: 'tcp', type: 'block', source: '10.10.10.10', destination: '10.10.20.10', destinationPort: '22', log: true });
    expect(body.interface).toEqual(['opt1']);
    const missing = { ...doc, components: { schemas: { FirewallRule: { properties: { type: {} } } } } };
    expect(discoverCapabilities(missing, 'test', true).createRule.enabled).toBe(false);
  });
});

describe('environment configuration', () => {
  const base: NodeJS.ProcessEnv = {
    TARGET_ENABLED: 'true',
    TARGET_PFSENSE_URL: 'https://192.168.56.10',
    TARGET_PFSENSE_API_KEY: 'target-key-placeholder-1',
    TARGET_CA_PATH: import.meta.filename,
  };
  it('reports target as not configured unless explicitly enabled', () => {
    const r = loadEnvironmentConfig('target', {});
    expect(r.ok).toBe(false);
  });
  it('never allows insecure TLS for the target and requires a CA', () => {
    const r = loadEnvironmentConfig('target', { ...base, TARGET_ALLOW_INSECURE_TLS: 'true', TARGET_CA_PATH: '' });
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.errors.join('\n')).toMatch(/insecure TLS is never allowed/);
      expect(r.errors.join('\n')).toMatch(/TARGET_CA_PATH is required/);
    }
  });
  it('rejects non-https URLs, public hosts and embedded credentials', () => {
    for (const url of ['http://192.168.56.10', 'https://8.8.8.8', 'https://user:pw@192.168.56.10', 'https://192.168.56.10/some/path', 'https://example.com']) {
      const r = loadEnvironmentConfig('staging', { STAGING_PFSENSE_URL: url, PFSENSE_API_KEY: 'abcdefgh12345' });
      expect(r.ok, url).toBe(false);
    }
  });
  it('detects a target that reuses staging identity or topology', () => {
    const errs = validateTargetSeparation({
      STAGING_PFSENSE_URL: 'https://192.168.56.10',
      TARGET_PFSENSE_URL: 'https://192.168.56.10',
      PFSENSE_API_KEY: 'same-key-value',
      TARGET_PFSENSE_API_KEY: 'same-key-value',
      STAGING_CLIENT_SSH_HOST: '10.10.10.10',
      TARGET_CLIENT_SSH_HOST: '10.10.10.10',
    });
    expect(errs.length).toBeGreaterThanOrEqual(3);
  });
  it('maps staging roles to the explicit target topology and refuses unmapped endpoints', () => {
    const staging = testConfig();
    const target = testConfig({ name: 'target', network: { ...staging.network, clientHost: '10.20.10.10', serverHost: '10.20.20.10', clientInterface: 'opt3' } });
    const ok = mapPayloadToTarget(makePayload(), staging, target);
    expect(ok.ok).toBe(true);
    if (ok.ok) expect(ok.payload.rule.source.address).toBe('10.20.10.10/32');
    const bad = makePayload();
    bad.rule.source.address = '10.10.10.77';
    expect(mapPayloadToTarget(bad, staging, target).ok).toBe(false);
  });
});
