import type { EnvironmentConfig } from './config.js';
import type { NormalizedRule } from './pfsense/types.js';
import type { Expectation, RequestPayload, ValidationMessage } from './schema.js';
import {
  cidrContains,
  formatIPv4,
  cidrOverlaps,
  isPrivateIPv4,
  normalizeAddressToken,
  parseCidr,
  parsePortSpec,
  portsOverlap,
  type Cidr,
  type PortRange,
} from './util/net.js';

export type Finding = ValidationMessage;

const mk = (severity: Finding['severity'], code: string, message: string, path?: string): Finding => ({ severity, code, message, ...(path ? { path } : {}) });

export function generateManagedDescription(requestId: string, action: 'pass' | 'block', protocol: string, port: string): string {
  return `NETDEVOPS - REQ-${requestId.slice(0, 8)} - ${action === 'pass' ? 'Allow' : 'Block'} ${protocol.toUpperCase()} ${port}`;
}

export interface DefaultExpectation {
  http: Expectation;
  ssh: Expectation;
  revocation_test: boolean;
}

/**
 * Success criteria derived from the operation and policy only - never from what the candidate rule does.
 * A request that states different expectations is a labelled scenario (e.g. a controlled failure test).
 */
export function defaultExpectations(p: RequestPayload, cfg: EnvironmentConfig): DefaultExpectation {
  const port = Number(p.rule.destination.port);
  const enabledAfter = p.operation !== 'disable_rule';
  const effect: Expectation = p.rule.action === 'pass' ? (enabledAfter ? 'allow' : 'deny') : 'deny';
  return {
    http: port === cfg.network.httpPort ? effect : 'unchanged',
    // The first slice never opens SSH between the lab networks; baseline requires it denied.
    ssh: port === cfg.network.sshPort && p.rule.action === 'pass' ? effect : 'deny',
    revocation_test: p.operation === 'disable_rule' && p.rule.action === 'pass' && port === cfg.network.httpPort,
  };
}

function endpointFindings(side: 'source' | 'destination', address: string, cfg: EnvironmentConfig, f: Finding[]): Cidr | null {
  const path = `rule.${side}.address`;
  const label = side === 'source' ? 'Source' : 'Destination';
  const lowered = address.trim().toLowerCase();
  if (lowered === 'any' || lowered === '0.0.0.0/0') {
    f.push(mk('error', 'ANY_ADDRESS', `${label} "any" is not permitted`, path));
    return null;
  }
  const c = parseCidr(address);
  if (!c) return null; // schema already reported malformed values
  if (c.prefix !== 32) f.push(mk('error', 'BROAD_ADDRESS', `${label} ${address} is a network; only single hosts (/32) are permitted in this prototype`, path));
  if (!isPrivateIPv4(c.network) || !isPrivateIPv4(c.broadcast)) {
    f.push(mk('error', 'PUBLIC_ADDRESS', `${label} ${address} is not an RFC1918 lab address (WAN exposure is not permitted)`, path));
  }
  for (const m of cfg.network.managementNets) {
    const mc = parseCidr(m);
    if (mc && cidrOverlaps(mc, c)) f.push(mk('error', 'MANAGEMENT_SUBNET', `${label} ${address} overlaps the management network ${m}`, path));
  }
  const list = side === 'source' ? cfg.policy.allowedSources : cfg.policy.allowedDestinations;
  if (c.prefix === 32 && !list.includes(formatIPv4(c.address))) {
    f.push(mk('error', 'ENDPOINT_NOT_ALLOWLISTED', `${label} ${address} is not an allowlisted ${side === 'source' ? 'client' : 'server'} endpoint (${list.join(', ') || 'none configured'})`, path));
  }
  const net = parseCidr(side === 'source' ? cfg.network.clientNet : cfg.network.serverNet);
  if (net && !cidrContains(net, c)) {
    f.push(mk('error', 'OUTSIDE_LAB_NETWORK', `${label} ${address} is outside ${side === 'source' ? 'CLIENT_NET' : 'SERVER_NET'} (${side === 'source' ? cfg.network.clientNet : cfg.network.serverNet})`, path));
  }
  return c;
}

/** Static, deterministic policy. Same code runs in the portal and, independently, on the committed file in the pipeline. */
export function evaluatePolicy(p: RequestPayload, cfg: EnvironmentConfig): Finding[] {
  const f: Finding[] = [];
  const err = (code: string, message: string, path?: string): void => void f.push(mk('error', code, message, path));
  const rule = p.rule;

  // Managed rule identity
  const d = p.managed_rule.description;
  if (!d.startsWith(cfg.policy.descriptionPrefix)) {
    err('NOT_MANAGED_RULE', `Only rules whose description starts with "${cfg.policy.descriptionPrefix}" may be changed`, 'managed_rule.description');
  }
  const lowerDescr = d.toLowerCase();
  for (const pat of cfg.policy.protectedPatterns) {
    if (lowerDescr.includes(pat)) err('PROTECTED_RULE', `Description matches the protected-rule pattern "${pat}"`, 'managed_rule.description');
  }
  if (p.operation === 'create_rule') {
    const expected = generateManagedDescription(p.request_id, rule.action, rule.protocol, String(rule.destination.port));
    if (d !== expected) err('DESCRIPTION_NOT_GENERATED', `For create_rule the description must be the generated "${expected}"`, 'managed_rule.description');
    if (p.managed_rule.tracker !== null) err('TRACKER_NOT_ALLOWED', 'A new rule cannot reference an existing tracker', 'managed_rule.tracker');
  }

  // Scope
  if (rule.interface.toLowerCase() !== cfg.network.clientInterface.toLowerCase()) {
    err('INTERFACE_NOT_ALLOWED', `Interface "${rule.interface}" is not the managed client interface "${cfg.network.clientInterface}" (WAN/LAN/management interfaces are never allowed)`, 'rule.interface');
  }
  if (rule.protocol !== 'tcp') err('PROTOCOL_NOT_ALLOWED', `Protocol "${rule.protocol}" is not supported; only tcp is allowed in this prototype`, 'rule.protocol');
  endpointFindings('source', rule.source.address, cfg, f);
  endpointFindings('destination', rule.destination.address, cfg, f);

  // Ports
  const sp = parsePortSpec(rule.source.port);
  if (sp !== 'any' && sp !== null) err('SOURCE_PORT_NOT_ALLOWED', 'A source port restriction is not permitted; leave it empty (any)', 'rule.source.port');
  const dp = parsePortSpec(rule.destination.port);
  if (dp === 'any') err('DESTINATION_PORT_REQUIRED', 'A single destination port is required', 'rule.destination.port');
  else if (dp !== null) {
    if (dp.from !== dp.to) err('PORT_RANGE_NOT_ALLOWED', 'Port ranges are not permitted', 'rule.destination.port');
    else {
      const allowed = rule.action === 'pass' ? cfg.policy.allowPorts : cfg.policy.blockPorts;
      if (!allowed.includes(dp.from)) {
        err('SERVICE_NOT_AUTHORIZED', `Port ${dp.from} is not authorised for action "${rule.action}" (allowed: ${allowed.join(', ') || 'none'})`, 'rule.destination.port');
      }
      if (dp.from !== cfg.network.httpPort && dp.from !== cfg.network.sshPort) {
        err('NO_PROBE_FOR_SERVICE', `Port ${dp.from} has no traffic test (supported: ${cfg.network.httpPort}, ${cfg.network.sshPort}); an untestable change cannot be deployed`, 'rule.destination.port');
      }
    }
  }
  if (!rule.log) err('LOGGING_REQUIRED', 'Rule logging must be enabled so denials can be corroborated', 'rule.log');

  // Operation constraints
  if (p.operation !== 'create_rule' && rule.action !== 'pass') {
    err('OPERATION_NOT_SUPPORTED', 'enable_rule/disable_rule is only supported for pass rules (a disabled block rule has no deterministic expected outcome)', 'operation');
  }

  // Expectations are independent of the candidate rule
  const def = defaultExpectations(p, cfg);
  const deviates = p.expected.http !== def.http || p.expected.ssh !== def.ssh;
  if (deviates) {
    f.push(
      mk(
        'warning',
        'EXPECTATION_DEVIATES',
        `Expected results (http=${p.expected.http}, ssh=${p.expected.ssh}) differ from the policy-derived defaults (http=${def.http}, ssh=${def.ssh}). The pipeline will test against YOUR stated expectation and a mismatch will trigger automatic rollback.`,
        'expected',
      ),
    );
    if (!p.scenario_label || p.scenario_label.trim().length < 5) {
      err('SCENARIO_LABEL_REQUIRED', 'A scenario label (>= 5 characters) is required when expectations deviate from the policy defaults, e.g. "T5 controlled failure: expect HTTP allowed although rule is disabled"', 'scenario_label');
    }
  }
  if (p.expected.revocation_test && !def.revocation_test) {
    err('REVOCATION_NOT_APPLICABLE', 'The revocation test only applies to disabling a pass rule for the HTTP service', 'expected.revocation_test');
  }
  return f;
}

// ---------------------------------------------------------------------------
// Duplicate / conflict analysis (static; see docs/security.md for limitations)
// ---------------------------------------------------------------------------

export interface ActiveRequestView {
  requestId: string;
  status: string;
  payload: RequestPayload;
}

interface Footprint {
  iface: string[];
  protocol: string;
  src: Cidr | 'any' | 'unknown';
  dst: Cidr | 'any' | 'unknown';
  sport: PortRange | 'any' | 'unknown';
  dport: PortRange | 'any' | 'unknown';
  action: 'pass' | 'block';
  enabled: boolean;
}

function toCidr(token: string): Cidr | 'any' | 'unknown' {
  const n = normalizeAddressToken(token);
  if (n === 'any') return 'any';
  return parseCidr(n) ?? 'unknown';
}

function toPorts(token: string): PortRange | 'any' | 'unknown' {
  const p = parsePortSpec(token);
  return p === null ? 'unknown' : p;
}

function ruleFootprint(r: NormalizedRule): Footprint {
  return {
    iface: r.interfaces.map((i) => i.toLowerCase()),
    protocol: r.protocol,
    src: toCidr(r.source),
    dst: toCidr(r.destination),
    sport: toPorts(r.sourcePort),
    dport: toPorts(r.destinationPort),
    action: r.type === 'pass' ? 'pass' : 'block',
    enabled: !r.disabled,
  };
}

function payloadFootprint(p: RequestPayload): Footprint {
  return {
    iface: [p.rule.interface.toLowerCase()],
    protocol: p.rule.protocol,
    src: toCidr(p.rule.source.address),
    dst: toCidr(p.rule.destination.address),
    sport: toPorts(p.rule.source.port ?? 'any'),
    dport: toPorts(p.rule.destination.port ?? 'any'),
    action: p.rule.action,
    enabled: p.operation !== 'disable_rule',
  };
}

const addrOverlap = (a: Cidr | 'any' | 'unknown', b: Cidr | 'any' | 'unknown'): boolean =>
  a === 'any' || b === 'any' || a === 'unknown' || b === 'unknown' ? true : cidrOverlaps(a, b);
const addrCovers = (outer: Cidr | 'any' | 'unknown', inner: Cidr | 'any' | 'unknown'): boolean =>
  outer === 'any' ? true : outer === 'unknown' || inner === 'any' || inner === 'unknown' ? false : cidrContains(outer, inner);
const portOverlap = (a: PortRange | 'any' | 'unknown', b: PortRange | 'any' | 'unknown'): boolean =>
  a === 'unknown' || b === 'unknown' ? true : portsOverlap(a, b);
const portCovers = (outer: PortRange | 'any' | 'unknown', inner: PortRange | 'any' | 'unknown'): boolean => {
  if (outer === 'any') return true;
  if (outer === 'unknown' || inner === 'any' || inner === 'unknown') return false;
  return outer.from <= inner.from && outer.to >= inner.to;
};

const overlaps = (a: Footprint, b: Footprint): boolean =>
  a.iface.some((i) => b.iface.includes(i)) &&
  (a.protocol === 'any' || b.protocol === 'any' || a.protocol === b.protocol) &&
  addrOverlap(a.src, b.src) &&
  addrOverlap(a.dst, b.dst) &&
  portOverlap(a.sport, b.sport) &&
  portOverlap(a.dport, b.dport);

const covers = (outer: Footprint, inner: Footprint): boolean =>
  inner.iface.every((i) => outer.iface.includes(i)) &&
  (outer.protocol === 'any' || outer.protocol === inner.protocol) &&
  addrCovers(outer.src, inner.src) &&
  addrCovers(outer.dst, inner.dst) &&
  portCovers(outer.sport, inner.sport) &&
  portCovers(outer.dport, inner.dport);

const sameMatch = (a: Footprint, b: Footprint): boolean => covers(a, b) && covers(b, a);

export function analyzeConflicts(p: RequestPayload, live: NormalizedRule[] | null, active: ActiveRequestView[]): Finding[] {
  const f: Finding[] = [];
  const mine = payloadFootprint(p);

  for (const other of active) {
    if (other.requestId === p.request_id) continue;
    const o = payloadFootprint(other.payload);
    const sameRuleName = other.payload.managed_rule.description === p.managed_rule.description;
    if (other.payload.operation === p.operation && sameMatch(mine, o) && mine.action === o.action) {
      f.push(mk('error', 'DUPLICATE_PENDING_REQUEST', `Request ${other.requestId} (${other.status}) already requests the same operation on an identical rule match`));
    } else if (sameRuleName && other.payload.operation !== p.operation && p.operation !== 'create_rule' && other.payload.operation !== 'create_rule') {
      f.push(mk('error', 'CONFLICTING_PENDING_REQUEST', `Request ${other.requestId} (${other.status}) is a pending ${other.payload.operation} of the same managed rule`));
    } else if (overlaps(mine, o) && mine.action !== o.action && o.enabled && mine.enabled) {
      f.push(mk('error', 'CONFLICTING_PENDING_REQUEST', `Request ${other.requestId} (${other.status}) overlaps this rule with the opposite action`));
    }
  }

  if (live === null) {
    f.push(mk('info', 'LIVE_RULES_UNAVAILABLE', 'Live firewall rules were not consulted (preview) or could not be read; duplicate/conflict analysis against the firewall is repeated at submission and by the pipeline, which fails closed'));
    return f;
  }

  const sameIface = live.filter((r) => r.interfaces.some((i) => i.toLowerCase() === p.rule.interface.toLowerCase()));
  const unparsed = sameIface.filter((r) => {
    const fp = ruleFootprint(r);
    return fp.src === 'unknown' || fp.dst === 'unknown';
  });
  if (unparsed.length) {
    f.push(mk('warning', 'ALIAS_OR_UNPARSED_RULES', `${unparsed.length} rule(s) on ${p.rule.interface} use aliases or non-literal addresses; static analysis treats them as potentially overlapping`));
  }

  if (p.operation === 'create_rule') {
    for (const r of live) {
      const fp = ruleFootprint(r);
      if (r.descr === p.managed_rule.description) {
        f.push(mk('error', 'DUPLICATE_DESCRIPTION', `A rule with description "${r.descr}" already exists (id ${r.id})`));
      }
      if (!fp.iface.includes(p.rule.interface.toLowerCase())) continue;
      if (sameMatch(mine, fp) && fp.action === mine.action) {
        f.push(mk('error', 'DUPLICATE_RULE', `Rule "${r.descr}" (id ${r.id}, ${r.disabled ? 'disabled' : 'enabled'}) already has an identical match and action`));
      } else if (fp.enabled && fp.action !== mine.action && overlaps(mine, fp)) {
        f.push(mk('error', 'CONFLICTING_RULE', `Enabled ${fp.action} rule "${r.descr}" (id ${r.id}) overlaps this rule with the opposite action`));
      } else if (fp.enabled && fp.action === mine.action && covers(fp, mine)) {
        f.push(mk('error', 'SHADOWED_BY_EXISTING', `Enabled rule "${r.descr}" (id ${r.id}) already covers this traffic; the new rule would be redundant`));
      }
    }
  } else if (p.operation === 'enable_rule') {
    const target = live.find((r) => r.descr === p.managed_rule.description);
    for (const r of live) {
      if (target && r.id === target.id) continue;
      const fp = ruleFootprint(r);
      if (!fp.iface.includes(p.rule.interface.toLowerCase()) || !fp.enabled || fp.action === mine.action || !overlaps(mine, fp)) continue;
      const earlier = !target || r.index < target.index;
      f.push(
        mk(
          earlier ? 'error' : 'warning',
          'CONFLICTING_RULE',
          `Enabled ${fp.action} rule "${r.descr}" (id ${r.id}) overlaps and is evaluated ${earlier ? 'before' : 'after'} this rule`,
        ),
      );
    }
  }
  f.push(mk('info', 'STATIC_ANALYSIS_LIMITS', 'Static analysis ignores aliases, NAT, floating rules and schedules; the pipeline verifies actual behaviour with real traffic tests'));
  return f;
}

export function hasErrors(findings: Finding[]): boolean {
  return findings.some((x) => x.severity === 'error');
}
