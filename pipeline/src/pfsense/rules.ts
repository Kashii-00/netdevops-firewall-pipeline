import { normalizeAddressToken, parsePortSpec, portSpecToString } from '../util/net.js';
import { AdapterError, type FirewallState, type NormalizedRule } from './types.js';

function textOf(value: unknown): string | null {
  if (typeof value === 'string') return value;
  if (typeof value === 'number') return String(value);
  if (value && typeof value === 'object' && typeof (value as { address?: unknown }).address === 'string') {
    return (value as { address: string }).address;
  }
  return null;
}

function normPort(value: unknown): string {
  const t = textOf(value);
  const parsed = parsePortSpec(t);
  return parsed === null ? (t ?? '').toLowerCase() : portSpecToString(parsed);
}

/** Fail-closed normalisation: throws AdapterError('shape') for records we cannot interpret. */
export function normalizeRule(raw: unknown, index: number): NormalizedRule {
  if (!raw || typeof raw !== 'object') throw new AdapterError('shape', `rule #${index} is not an object`);
  const r = raw as Record<string, unknown>;
  if (typeof r.id !== 'number' || !Number.isInteger(r.id) || r.id < 0) {
    throw new AdapterError('shape', `rule #${index} has no integer id`);
  }
  const iface = r.interface;
  const interfaces = Array.isArray(iface) ? iface.filter((x): x is string => typeof x === 'string') : typeof iface === 'string' ? [iface] : null;
  if (!interfaces) throw new AdapterError('shape', `rule id ${r.id} has no interface`);
  if (typeof r.type !== 'string') throw new AdapterError('shape', `rule id ${r.id} has no type`);
  const source = textOf(r.source);
  const destination = textOf(r.destination);
  if (source === null || destination === null) throw new AdapterError('shape', `rule id ${r.id} has unreadable source/destination`);
  const tracker = r.tracker === undefined || r.tracker === null ? null : String(r.tracker);
  return {
    id: r.id,
    tracker,
    descr: typeof r.descr === 'string' ? r.descr : '',
    interfaces,
    ipprotocol: typeof r.ipprotocol === 'string' ? r.ipprotocol.toLowerCase() : 'inet',
    protocol: typeof r.protocol === 'string' && r.protocol !== '' ? r.protocol.toLowerCase() : 'any',
    type: r.type.toLowerCase(),
    disabled: r.disabled === true,
    log: r.log === true,
    source: normalizeAddressToken(source),
    sourcePort: normPort(r.source_port),
    destination: normalizeAddressToken(destination),
    destinationPort: normPort(r.destination_port),
    statetype: typeof r.statetype === 'string' ? r.statetype : null,
    index,
    raw: r,
  };
}

export function normalizeRules(data: unknown): NormalizedRule[] {
  if (!Array.isArray(data)) throw new AdapterError('shape', 'firewall rules response data is not an array');
  return data.map((r, i) => normalizeRule(r, i));
}

export interface RuleMatchSpec {
  interface: string;
  protocol: string;
  type: string;
  source: string; // CIDR or host
  sourcePort: string | null;
  destination: string;
  destinationPort: string | null;
}

export function ruleMatchesSpec(rule: NormalizedRule, spec: RuleMatchSpec): boolean {
  return (
    rule.interfaces.length === 1 &&
    rule.interfaces[0]!.toLowerCase() === spec.interface.toLowerCase() &&
    rule.ipprotocol === 'inet' &&
    rule.protocol === spec.protocol.toLowerCase() &&
    rule.type === spec.type.toLowerCase() &&
    rule.source === normalizeAddressToken(spec.source) &&
    rule.sourcePort === normPort(spec.sourcePort) &&
    rule.destination === normalizeAddressToken(spec.destination) &&
    rule.destinationPort === normPort(spec.destinationPort)
  );
}

export class RuleResolutionError extends Error {
  constructor(
    public readonly code: 'not_found' | 'ambiguous' | 'mismatch' | 'tracker_mismatch',
    message: string,
  ) {
    super(message);
    this.name = 'RuleResolutionError';
  }
}

/**
 * Identify exactly one managed rule: by managed description AND the full match tuple (and tracker when given).
 * Rejects ambiguity; ids are never trusted from earlier listings.
 */
export function resolveManagedRule(
  rules: NormalizedRule[],
  managed: { description: string; tracker: string | null },
  spec: RuleMatchSpec,
): NormalizedRule {
  const sameDescr = rules.filter((r) => r.descr === managed.description);
  if (sameDescr.length === 0) throw new RuleResolutionError('not_found', `No rule with description "${managed.description}" exists on the firewall`);
  const matching = sameDescr.filter((r) => ruleMatchesSpec(r, spec));
  if (matching.length === 0) {
    throw new RuleResolutionError('mismatch', `Rule "${managed.description}" exists but its interface/protocol/addresses/ports do not match the request`);
  }
  const byTracker = managed.tracker === null ? matching : matching.filter((r) => r.tracker === managed.tracker);
  if (managed.tracker !== null && byTracker.length === 0) {
    throw new RuleResolutionError('tracker_mismatch', `Rule "${managed.description}" exists but tracker ${managed.tracker} does not match`);
  }
  if (byTracker.length > 1) throw new RuleResolutionError('ambiguous', `${byTracker.length} rules match "${managed.description}"; refusing to guess`);
  return byTracker[0] as NormalizedRule;
}

/** Fields that must be identical before and after a change (excluding the intended `disabled` toggle). */
export function stableRuleFields(rule: NormalizedRule): Record<string, unknown> {
  return {
    tracker: rule.tracker,
    descr: rule.descr,
    interfaces: [...rule.interfaces].sort(),
    ipprotocol: rule.ipprotocol,
    protocol: rule.protocol,
    type: rule.type,
    log: rule.log,
    source: rule.source,
    sourcePort: rule.sourcePort,
    destination: rule.destination,
    destinationPort: rule.destinationPort,
    statetype: rule.statetype,
  };
}

export interface RuleSetDifference {
  tracker: string | null;
  id: number;
  descr: string;
  kind: 'added' | 'removed' | 'disabled_changed' | 'fields_changed';
  before?: boolean;
  after?: boolean;
}

/**
 * Compares two full rule listings keyed by tracker (ids shift). Used to prove that a mutation changed
 * only what was intended and touched no management or unrelated rule.
 */
export function diffRuleSets(before: NormalizedRule[], after: NormalizedRule[]): RuleSetDifference[] {
  const diffs: RuleSetDifference[] = [];
  const key = (r: NormalizedRule): string => r.tracker ?? `id:${r.id}:${r.descr}`;
  const b = new Map(before.map((r) => [key(r), r]));
  const a = new Map(after.map((r) => [key(r), r]));
  for (const [k, rb] of b) {
    const ra = a.get(k);
    if (!ra) {
      diffs.push({ tracker: rb.tracker, id: rb.id, descr: rb.descr, kind: 'removed' });
      continue;
    }
    if (JSON.stringify(stableRuleFields(rb)) !== JSON.stringify(stableRuleFields(ra))) {
      diffs.push({ tracker: rb.tracker, id: ra.id, descr: ra.descr, kind: 'fields_changed' });
    } else if (rb.disabled !== ra.disabled) {
      diffs.push({ tracker: rb.tracker, id: ra.id, descr: ra.descr, kind: 'disabled_changed', before: rb.disabled, after: ra.disabled });
    }
  }
  for (const [k, ra] of a) if (!b.has(k)) diffs.push({ tracker: ra.tracker, id: ra.id, descr: ra.descr, kind: 'added' });
  return diffs;
}

// --- States ------------------------------------------------------------------

export function normalizeState(raw: unknown, index: number): FirewallState {
  if (!raw || typeof raw !== 'object') throw new AdapterError('shape', `state #${index} is not an object`);
  const r = raw as Record<string, unknown>;
  if (typeof r.id !== 'number' || !Number.isInteger(r.id)) throw new AdapterError('shape', `state #${index} has no integer id`);
  if (typeof r.source !== 'string' || typeof r.destination !== 'string') {
    throw new AdapterError('shape', `state id ${r.id} has unreadable source/destination`);
  }
  return {
    id: r.id,
    interface: typeof r.interface === 'string' ? r.interface : null,
    protocol: typeof r.protocol === 'string' ? r.protocol.toLowerCase() : '',
    source: r.source,
    destination: r.destination,
    state: typeof r.state === 'string' ? r.state : null,
    raw: r,
  };
}

export function normalizeStates(data: unknown): FirewallState[] {
  if (!Array.isArray(data)) throw new AdapterError('shape', 'firewall states response data is not an array');
  return data.map((s, i) => normalizeState(s, i));
}

export function parseEndpoint(text: string): { ip: string; port: number } | null {
  const m = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})(?:\s|\(|$)/.exec(text.trim());
  if (!m) return null;
  return { ip: m[1] as string, port: Number(m[2]) };
}

export interface FlowSpec {
  srcIp: string;
  dstIp: string;
  dstPort: number;
}

/** Exact IPv4 endpoint pair + TCP destination port. Unrelated states (e.g. SSH) never match. */
export function stateMatchesFlow(state: FirewallState, flow: FlowSpec): boolean {
  if (!state.protocol.startsWith('tcp')) return false;
  const s = parseEndpoint(state.source);
  const d = parseEndpoint(state.destination);
  return !!s && !!d && s.ip === flow.srcIp && d.ip === flow.dstIp && d.port === flow.dstPort;
}

export function matchingStates(states: FirewallState[], flow: FlowSpec): FirewallState[] {
  return states.filter((s) => stateMatchesFlow(s, flow));
}
