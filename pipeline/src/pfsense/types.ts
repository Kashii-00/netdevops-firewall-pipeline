import type { EnvName } from '../config.js';

export interface NormalizedRule {
  id: number;
  tracker: string | null;
  descr: string;
  interfaces: string[];
  ipprotocol: string;
  protocol: string;
  type: string;
  disabled: boolean;
  log: boolean;
  source: string;
  sourcePort: string;
  destination: string;
  destinationPort: string;
  statetype: string | null;
  /** Index in the list returned by the API (evaluation order assumption, see docs/security.md). */
  index: number;
  raw: Record<string, unknown>;
}

export interface FirewallState {
  id: number;
  interface: string | null;
  protocol: string;
  source: string;
  destination: string;
  state: string | null;
  raw: Record<string, unknown>;
}

export interface ApplyStatus {
  applied: boolean;
  pendingSubsystems: string[];
}

export interface CapabilityEntry {
  supported: boolean;
  /** True when the operation may actually be used by the pipeline. */
  enabled: boolean;
  /** True only for operations observed working in the lab (see brief section 3). */
  verifiedInLab: boolean;
  detail: string;
}

export interface AdapterCapabilities {
  checkedAt: string;
  openapiSource: string;
  listRules: CapabilityEntry;
  toggleRule: CapabilityEntry;
  applyChanges: CapabilityEntry;
  listStates: CapabilityEntry;
  deleteState: CapabilityEntry;
  createRule: CapabilityEntry;
  deleteRule: CapabilityEntry;
  firewallLogs: CapabilityEntry;
  configBackup: CapabilityEntry;
}

export interface CreateRuleSpec {
  description: string;
  interface: string;
  protocol: string;
  type: 'pass' | 'block';
  source: string;
  destination: string;
  destinationPort: string;
  log: boolean;
}

export type AdapterErrorCode =
  | 'unreachable'
  | 'timeout'
  | 'tls'
  | 'auth'
  | 'http'
  | 'envelope'
  | 'shape'
  | 'unsupported'
  | 'apply'
  | 'identity'
  | 'verification';

export class AdapterError extends Error {
  constructor(
    public readonly code: AdapterErrorCode,
    message: string,
    public readonly httpStatus?: number,
  ) {
    super(message);
    this.name = 'AdapterError';
  }
}

export interface FirewallAdapter {
  readonly name: string;
  /** True only for unit-test fakes. A mock adapter must never be accepted for promotion. */
  readonly isMock: boolean;
  readonly environment: EnvName;
  getApplyStatus(): Promise<ApplyStatus>;
  /** POST apply and poll until applied:true and pending_subsystems is empty. */
  applyChanges(): Promise<void>;
  listRules(): Promise<NormalizedRule[]>;
  /** Sets the disabled flag of the rule currently at `id`. Returns identity echoed by the API when present. */
  setRuleDisabled(id: number, disabled: boolean): Promise<{ echoedTracker: string | null; echoedDescr: string | null }>;
  listStates(): Promise<FirewallState[]>;
  deleteState(id: number): Promise<{ echoedSource: string | null; echoedDestination: string | null }>;
  createRule(spec: CreateRuleSpec): Promise<{ id: number | null; tracker: string | null }>;
  deleteRule(id: number): Promise<void>;
  getCapabilities(): Promise<AdapterCapabilities>;
  /** Raw firewall log lines for corroboration; resolves null when the installed API does not offer logs. */
  getFirewallLogLines(): Promise<string[] | null>;
}
