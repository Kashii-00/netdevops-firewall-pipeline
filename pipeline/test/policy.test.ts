import { describe, expect, it } from 'vitest';
import {
  analyzeConflicts,
  canonicalPayloadText,
  defaultExpectations,
  evaluatePolicy,
  generateManagedDescription,
  hasErrors,
  parseCommittedChange,
  parsePayload,
  payloadHash,
  parseCidr,
  parsePortSpec,
  changeFilePath,
  redact,
  registerSecret,
  sanitizeOutput,
  type RequestPayload,
} from '../src/index.js';
import { baselineRules, makePayload, testConfig } from './fakes.js';

const clone = (p: RequestPayload): RequestPayload => structuredClone(p);

describe('network helpers', () => {
  it('parses hosts and CIDRs and rejects malformed input', () => {
    expect(parseCidr('10.10.10.10')?.prefix).toBe(32);
    expect(parseCidr('10.10.10.0/24')?.broadcast).toBe(parseCidr('10.10.10.255')?.network);
    expect(parseCidr('10.10.10.10/24')?.hostBitsSet).toBe(true);
    for (const bad of ['10.10.10', '10.10.10.256', '010.1.1.1', '10.10.10.10/33', 'abc', '10.10.10.10/', '1.2.3.4/-1']) {
      expect(parseCidr(bad), bad).toBeNull();
    }
  });
  it('parses port specs', () => {
    expect(parsePortSpec('80')).toEqual({ from: 80, to: 80 });
    expect(parsePortSpec('80-90')).toEqual({ from: 80, to: 90 });
    expect(parsePortSpec(null)).toBe('any');
    for (const bad of ['0', '70000', '90-80', 'http', '80,81']) expect(parsePortSpec(bad), bad).toBeNull();
  });
});

describe('schema (T3: malformed input rejected)', () => {
  it('accepts the canonical sample', () => {
    expect(parsePayload(makePayload()).ok).toBe(true);
  });
  it('rejects unknown fields at any level', () => {
    const p = { ...makePayload(), extra: 1 };
    const r = parsePayload(p);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.messages.some((m) => m.code === 'UNKNOWN_FIELD')).toBe(true);
    const q = clone(makePayload()) as unknown as { rule: Record<string, unknown> };
    q.rule.shell = 'rm -rf /';
    expect(parsePayload(q).ok).toBe(false);
  });
  it('rejects malformed IPs, ports, operations and protocols', () => {
    const cases: Array<(p: RequestPayload) => void> = [
      (p) => (p.rule.source.address = '10.10.10.999'),
      (p) => (p.rule.destination.address = '10.10.20.0/24x'),
      (p) => (p.rule.destination.port = '99999'),
      (p) => (p.rule.destination.port = '80; id'),
      (p) => ((p as unknown as { operation: string }).operation = 'delete_everything'),
      (p) => ((p.rule as unknown as { protocol: string }).protocol = 'gre'),
      (p) => ((p.rule as unknown as { ip_version: string }).ip_version = 'ipv6'),
      (p) => (p.request_id = 'not-a-uuid'),
      (p) => (p.managed_rule.description = 'bad\nnewline description'),
      (p) => (p.reason = 'x'),
    ];
    for (const mutate of cases) {
      const p = clone(makePayload());
      mutate(p);
      expect(parsePayload(p).ok).toBe(false);
    }
  });
  it('requires the committed file to be canonical and its path to match', () => {
    const p = makePayload();
    const text = canonicalPayloadText(p);
    const path = changeFilePath(p.request_id, p.revision);
    const ok = parseCommittedChange(path, text);
    expect(ok.ok).toBe(true);
    if (ok.ok) expect(ok.hash).toBe(payloadHash(p));
    expect(parseCommittedChange(path, JSON.stringify(p)).ok).toBe(false); // not canonical
    expect(parseCommittedChange('changes/../../etc/passwd', text).ok).toBe(false);
    expect(parseCommittedChange(changeFilePath('11111111-1111-4111-8111-111111111111', 1), text).ok).toBe(false); // path/id mismatch
  });
});

describe('policy', () => {
  const cfg = testConfig();
  const codes = (p: RequestPayload): string[] => evaluatePolicy(p, cfg).filter((f) => f.severity === 'error').map((f) => f.code);

  it('accepts the managed HTTP flow', () => {
    expect(codes(makePayload())).toEqual([]);
  });
  it('rejects any-any, broad, public and management addressing', () => {
    const p1 = clone(makePayload());
    p1.rule.source.address = '0.0.0.0/0';
    expect(codes(p1)).toContain('ANY_ADDRESS');
    const p2 = clone(makePayload());
    p2.rule.source.address = '10.10.10.0/24';
    expect(codes(p2)).toContain('BROAD_ADDRESS');
    const p3 = clone(makePayload());
    p3.rule.destination.address = '8.8.8.8';
    expect(codes(p3)).toContain('PUBLIC_ADDRESS');
    const p4 = clone(makePayload());
    p4.rule.destination.address = '192.168.56.10';
    expect(codes(p4)).toContain('MANAGEMENT_SUBNET');
    const p5 = clone(makePayload());
    p5.rule.source.address = '10.10.10.99';
    expect(codes(p5)).toContain('ENDPOINT_NOT_ALLOWLISTED');
  });
  it('rejects WAN/LAN interfaces, udp, unauthorised services and port ranges', () => {
    const wan = clone(makePayload());
    wan.rule.interface = 'wan';
    expect(codes(wan)).toContain('INTERFACE_NOT_ALLOWED');
    const udp = clone(makePayload());
    udp.rule.protocol = 'udp';
    expect(codes(udp)).toContain('PROTOCOL_NOT_ALLOWED');
    const ssh = clone(makePayload());
    ssh.rule.destination.port = '22';
    expect(codes(ssh)).toContain('SERVICE_NOT_AUTHORIZED');
    const https = clone(makePayload());
    https.rule.destination.port = '443';
    expect(codes(https)).toEqual(expect.arrayContaining(['SERVICE_NOT_AUTHORIZED', 'NO_PROBE_FOR_SERVICE']));
    const range = clone(makePayload());
    range.rule.destination.port = '80-90';
    expect(codes(range)).toContain('PORT_RANGE_NOT_ALLOWED');
    const anyPort = clone(makePayload());
    anyPort.rule.destination.port = null;
    expect(codes(anyPort)).toContain('DESTINATION_PORT_REQUIRED');
  });
  it('rejects non-managed and protected rule descriptions', () => {
    const p = clone(makePayload());
    p.managed_rule.description = 'Default allow LAN to any rule';
    expect(codes(p)).toContain('NOT_MANAGED_RULE');
    const q = clone(makePayload());
    q.managed_rule.description = 'NETDEVOPS - management SSH';
    expect(codes(q)).toContain('PROTECTED_RULE');
  });
  it('derives expectations from the operation, not from the candidate rule', () => {
    expect(defaultExpectations(makePayload(), cfg)).toMatchObject({ http: 'allow', ssh: 'deny', revocation_test: false });
    expect(defaultExpectations(makePayload({ operation: 'disable_rule' }), cfg)).toMatchObject({ http: 'deny', ssh: 'deny', revocation_test: true });
  });
  it('requires a scenario label when expectations deviate (controlled failure test)', () => {
    const p = clone(makePayload());
    p.expected.http = 'deny';
    expect(codes(p)).toContain('SCENARIO_LABEL_REQUIRED');
    p.scenario_label = 'T5 controlled failure: expect deny although rule enabled';
    const findings = evaluatePolicy(p, cfg);
    expect(hasErrors(findings)).toBe(false);
    expect(findings.some((f) => f.code === 'EXPECTATION_DEVIATES')).toBe(true);
  });
  it('limits enable/disable to pass rules and the revocation test to HTTP disables', () => {
    const p = clone(makePayload());
    p.rule.action = 'block';
    expect(codes(p)).toContain('OPERATION_NOT_SUPPORTED');
    const q = clone(makePayload());
    q.expected.revocation_test = true;
    expect(codes(q)).toContain('REVOCATION_NOT_APPLICABLE');
  });
  it('requires the generated description and no tracker for create_rule', () => {
    const p = clone(makePayload({ operation: 'create_rule' }));
    p.rule.action = 'block';
    p.rule.destination.port = '22';
    expect(codes(p)).toContain('DESCRIPTION_NOT_GENERATED');
    p.managed_rule.description = generateManagedDescription(p.request_id, 'block', 'tcp', '22');
    p.expected = { http: 'unchanged', ssh: 'deny', revocation_test: false };
    expect(codes(p)).toEqual([]);
  });
});

describe('duplicate and conflict analysis (T4)', () => {
  const live = baselineRules(true);

  it('rejects a duplicate pending request with an identical match', () => {
    const other = makePayload({ request_id: '11111111-1111-4111-8111-111111111111' });
    const f = analyzeConflicts(makePayload(), live, [{ requestId: other.request_id, status: 'queued', payload: other }]);
    expect(f.some((x) => x.code === 'DUPLICATE_PENDING_REQUEST')).toBe(true);
  });
  it('rejects creating a rule that duplicates, is shadowed by, or conflicts with an existing rule', () => {
    const create = clone(makePayload({ operation: 'create_rule' }));
    create.managed_rule.description = generateManagedDescription(create.request_id, 'pass', 'tcp', '80');
    expect(analyzeConflicts(create, live, []).some((x) => x.code === 'DUPLICATE_RULE')).toBe(true);

    const enabled = baselineRules(false);
    const shadow = clone(create);
    expect(analyzeConflicts(shadow, enabled, []).some((x) => x.code === 'DUPLICATE_RULE' || x.code === 'SHADOWED_BY_EXISTING')).toBe(true);

    const block = clone(create);
    block.rule.action = 'block';
    block.managed_rule.description = generateManagedDescription(block.request_id, 'block', 'tcp', '80');
    expect(analyzeConflicts(block, enabled, []).some((x) => x.code === 'CONFLICTING_RULE')).toBe(true);
  });
  it('flags an enabled earlier block rule that would shadow an enable request', () => {
    const rules = baselineRules(true);
    rules.unshift({ ...rules[2]!, id: 50, index: -1, tracker: '777', descr: 'NETDEVOPS - REQ-X - Block HTTP', type: 'block', disabled: false });
    rules.forEach((r, i) => (r.index = i));
    const f = analyzeConflicts(makePayload(), rules, []);
    expect(f.some((x) => x.code === 'CONFLICTING_RULE' && x.severity === 'error')).toBe(true);
  });
  it('reports unavailable live rules as info, never as success', () => {
    const f = analyzeConflicts(makePayload(), null, []);
    expect(f.some((x) => x.code === 'LIVE_RULES_UNAVAILABLE')).toBe(true);
  });
});

describe('redaction', () => {
  it('masks registered secrets and common credential patterns', () => {
    registerSecret('super-secret-api-key-123');
    expect(redact('Authorization failed for super-secret-api-key-123')).not.toContain('super-secret');
    expect(redact('X-API-Key: abcdef123456')).toContain('[REDACTED]');
    expect(redact('password=hunter2hunter2')).toContain('[REDACTED]');
    expect(redact('-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----')).toContain('REDACTED PRIVATE KEY');
    expect(sanitizeOutput('\u001b[31mred\u001b[0m\u0000ok')).toBe('redok');
    expect(sanitizeOutput('x'.repeat(100), 10)).toContain('[truncated');
  });
});
