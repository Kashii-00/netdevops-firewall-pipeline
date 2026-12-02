// DTO shapes mirror docs/api.md and the backend sources (routes/*.ts, services/*.ts). Nothing here is mocked.

export type Role = 'requester' | 'approver' | 'administrator';
export const ROLES: readonly Role[] = ['requester', 'approver', 'administrator'];

export interface SessionUser {
  id: string;
  username: string;
  role: Role;
}
export interface MeResponse {
  authenticated: boolean;
  needs_setup?: boolean;
  user?: SessionUser;
  csrf_token?: string;
}
export interface LoginResponse {
  user: SessionUser;
  csrf_token: string;
  expires_at: string;
}
export interface ManagedUser {
  id: string;
  username: string;
  role: Role;
  disabled: boolean;
  created_at: string;
  last_login_at: string | null;
}

export const REQUEST_STATUSES = [
  'committing',
  'git_failed',
  'queued',
  'validating',
  'deploying_staging',
  'testing',
  'awaiting_approval',
  'approved',
  'deploying_target',
  'deployed',
  'rejected',
  'rollback_running',
  'rolled_back',
  'rollback_failed',
  'needs_reconciliation',
  'cancelled',
] as const;
export type RequestStatus = (typeof REQUEST_STATUSES)[number];
export const TERMINAL_STATUSES: ReadonlySet<string> = new Set(['git_failed', 'deployed', 'rejected', 'rolled_back', 'cancelled']);
// Statuses where the server is working and the detail page should refresh itself.
export const LIVE_STATUSES: ReadonlySet<string> = new Set(['queued', 'validating', 'deploying_staging', 'testing', 'rollback_running', 'deploying_target']);

export type Operation = 'enable_rule' | 'disable_rule' | 'create_rule';
export type Expectation = 'allow' | 'deny' | 'unchanged';
export type Severity = 'error' | 'warning' | 'info';

export interface ValidationMessage {
  severity: Severity;
  code: string;
  message: string;
  path?: string;
}

export interface RequestDto {
  id: string;
  revision: number;
  requested_by: string;
  environment: string;
  operation: Operation;
  status: RequestStatus;
  status_reason: string | null;
  summary: { rule: string; action: 'pass' | 'block'; flow: string; interface: string; reason: string; scenario_label: string | null };
  payload_hash: string;
  git: { path: string; commit_sha: string | null; pushed: boolean; error: string | null; commit_url: string | null };
  pipeline: { run_id: string; mode: 'local' | 'github'; run_url: string | null; status: string; outcome: string | null } | null;
  staging_lock_released_at: string | null;
  created_at: string;
  updated_at: string;
}
export interface RequestList {
  items: RequestDto[];
  total: number;
}

export interface Endpoint {
  address: string;
  port: string | null;
}
export interface RulePayload {
  interface: string;
  ip_version: 'ipv4';
  protocol: 'tcp' | 'udp' | 'icmp';
  source: Endpoint;
  destination: Endpoint;
  action: 'pass' | 'block';
  log: boolean;
}
export interface ExpectedPayload {
  http: Expectation;
  ssh: Expectation;
  revocation_test: boolean;
}
export interface Draft {
  operation: Operation;
  managed_rule: { description: string | null; tracker: string | null };
  rule: RulePayload;
  reason: string;
  justification: string;
  expected: ExpectedPayload;
  scenario_label: string | null;
}
export interface RequestPayload extends Draft {
  schema_version: number;
  request_id: string;
  revision: number;
  environment: string;
  managed_rule: { description: string; tracker: string | null };
  requested_by: { user_id: string; username: string };
  created_at: string;
}

export interface PreviewResponse {
  valid: boolean;
  messages: ValidationMessage[];
  canonical_json: string | null;
  payload_hash: string | null;
  policy_defaults?: ExpectedPayload | null;
  note?: string;
}

export interface RunRow {
  id: string;
  kind: 'staging' | 'rollback' | 'target';
  environment: 'staging' | 'target';
  mode: 'local' | 'github';
  status: 'running' | 'succeeded' | 'failed' | 'needs_reconciliation';
  stage: string;
  outcome: string | null;
  error: string | null;
  reason: string | null;
  mutation_started: number;
  external_run_id: string | null;
  external_attempt: number | null;
  run_url: string | null;
  runner_name: string | null;
  started_at: string;
  finished_at: string | null;
  commit_sha: string;
}
export interface RunListItem {
  id: string;
  request_id: string;
  kind: RunRow['kind'];
  environment: string;
  mode: 'local' | 'github';
  status: RunRow['status'];
  stage: string;
  outcome: string | null;
  error: string | null;
  run_url: string | null;
  external_run_id: string | null;
  commit_sha: string;
  started_at: string;
  finished_at: string | null;
  mutation_started: number;
  request_status: string;
  rule: string | null;
}
export interface StageRow {
  id: number;
  run_id: string;
  stage: string;
  status: 'running' | 'passed' | 'failed' | 'skipped';
  detail: string | null;
  error: string | null;
  started_at: string;
  finished_at: string | null;
  duration_ms: number | null;
}
export interface TestResult {
  id: number;
  run_id: string;
  request_id: string;
  environment: string;
  phase: string;
  test_key: string;
  title: string;
  command: string;
  expected: string;
  observed: string;
  status: 'pass' | 'fail' | 'inconclusive';
  exit_status: number | null;
  stdout: string;
  stderr: string;
  duration_ms: number;
  started_at: string;
  recorded_at: string;
  detail: unknown;
}
export interface Approval {
  id: number;
  decision: string;
  comment: string;
  payload_hash: string;
  run_id: string | null;
  created_at: string;
  actor: string;
}
export interface RuleView {
  present: boolean;
  captured_at: string;
  rule_count: number;
  descr?: unknown;
  tracker?: unknown;
  type?: unknown;
  interfaces?: unknown;
  protocol?: unknown;
  source?: unknown;
  sourcePort?: unknown;
  destination?: unknown;
  destinationPort?: unknown;
  log?: unknown;
  disabled?: unknown;
}
export interface Deployment {
  id: number;
  run_id: string;
  environment: string;
  action: 'apply' | 'rollback' | 'target_apply';
  result: 'success' | 'failed' | 'unknown';
  error: string | null;
  created_at: string;
  updated_at: string;
  before_rule: RuleView | null;
  after_rule: RuleView | null;
}
export interface RequestAuditEntry {
  id: number;
  timestamp_utc: string;
  actor: string;
  action: string;
  metadata: unknown;
}
export interface LockRow {
  environment: string;
  request_id: string;
  run_id: string | null;
  state: 'held' | 'frozen';
  reason: string | null;
  acquired_at: string;
}
export interface Permissions {
  approve: boolean;
  reject: boolean;
  cancel: boolean;
  deploy: boolean;
  release_staging: boolean;
  reconcile: boolean;
  reasons: Record<string, string>;
}
export interface RequestDetail {
  request: RequestDto;
  payload: RequestPayload;
  canonical_json: string;
  runs: RunRow[];
  stages: StageRow[];
  tests: TestResult[];
  approvals: Approval[];
  deployments: Deployment[];
  audit: RequestAuditEntry[];
  locks: LockRow[];
  permissions: Permissions;
}
export interface RunDetail {
  run: RunRow & { request_id: string; payload_hash: string; last_seq: number; last_event_at: string };
  label: string;
  stages: StageRow[];
  tests: TestResult[];
  logs: LogLine[];
}
export interface LogLine {
  id: number;
  ts: string;
  stream: string;
  text: string;
}

export interface AuditEvent {
  id: number;
  timestamp_utc: string;
  actor: string;
  actor_role: string | null;
  action: string;
  object_type: string;
  object_id: string | null;
  correlation_id: string;
  metadata: unknown;
  hash: string;
}
export interface AuditPage {
  items: AuditEvent[];
  next_before_id: number | null;
}
export interface AuditVerify {
  ok: boolean;
  checked: number;
  brokenAtId: number | null;
  note: string;
}

export interface MetaResponse {
  staging_configured: boolean;
  staging_errors: string[];
  pipeline_mode: string;
  operations: Array<{ id: Operation; label: string; available: boolean; reason?: string }>;
  environments_scope: Array<{ id: string; available: boolean; reason?: string }>;
  prefill: { operation: Operation; managed_rule: { description: string; tracker: string | null }; rule: RulePayload } | null;
  insecure_tls_staging: boolean;
  target: { ready: boolean };
}

export interface DashboardResponse {
  generated_at: string;
  counts: {
    total: number;
    pending_approval: number;
    in_progress: number;
    passed_staging: number;
    rejected: number;
    rolled_back: number;
    approved: number;
    deployed: number;
    needs_attention: number;
    git_failed: number;
  };
  recent_activity: AuditEvent[];
  environments: Array<{ name: string; configured: boolean; ready: boolean; lock: LockRow | null; health: { checked_at: string; status: string } | null }>;
}

export interface CapabilityEntry {
  supported: boolean;
  enabled: boolean;
  verifiedInLab: boolean;
  detail: string;
}
export interface Capabilities {
  checkedAt: string;
  openapiSource: string;
  [key: string]: CapabilityEntry | string;
}
export interface ManagedRuleCheck {
  description: string;
  tracker: string | null;
  interface: string;
  action: string;
  protocol: string;
  source: string;
  destination: string;
  config_state: 'enabled' | 'disabled';
  active_connections: number | null;
  connection_state_error: string | null;
}
export interface CheckDetail {
  checked_at: string;
  status: 'healthy' | 'degraded' | 'unavailable' | 'unconfigured' | string;
  errors?: string[];
  api?: { status: 'ok' | 'unavailable'; applied?: boolean; pending_subsystems?: string[]; error?: string };
  managed_rules?: ManagedRuleCheck[] | null;
  rules_error?: string;
  rule_count?: number;
  capabilities?: Capabilities;
  capabilities_error?: string;
  ssh?: Record<string, { status: 'ok' | 'failed'; detail: string }>;
}
export interface EnvPolicy {
  descriptionPrefix: string;
  allowPorts: number[];
  blockPorts: number[];
  allowedSources: string[];
  allowedDestinations: string[];
  protectedPatterns: string[];
}
export interface EnvironmentInfo {
  name: string;
  role?: string;
  configured: boolean;
  ready: boolean;
  errors?: string[];
  apiBase?: string;
  apiKeyConfigured?: boolean;
  tls?: { verification: string; caPath: string | null; servername: string | null; insecureOverride: boolean };
  network?: {
    managementNets: string[];
    clientInterface: string;
    clientNet: string;
    serverNet: string;
    clientHost: string;
    serverHost: string;
    httpPort: number;
    sshPort: number;
  };
  ssh?: { bin: string; keyPath: string; knownHostsPath: string; client: string; server: string };
  policy?: EnvPolicy;
  ruleCreate?: { optedIn: boolean };
  promotion?: string;
  lock?: LockRow | null;
  health?: { checked_at: string; status: string; detail: CheckDetail } | null;
}

export interface SettingsResponse {
  note: string;
  app: Record<string, unknown>;
  git: Record<string, unknown>;
  pipeline: Record<string, unknown>;
  environments: EnvironmentInfo[];
  unavailable_features: string[];
  terminal_statuses: string[];
}

export interface Agg {
  n: number;
  avg_ms: number | null;
  min_ms: number | null;
  max_ms: number | null;
}
export type AcceptStatus = 'evidence_present' | 'not_demonstrated' | 'manual_only' | 'pending_target';
export interface Evaluation {
  generated_at: string;
  note: string;
  requests: { total: number; by_status: Record<string, number> };
  stage_durations_ms: Array<Agg & { run_kind: string; run_mode: string; stage: string }>;
  deployments: { by_outcome: Array<{ environment: string; action: string; result: string; n: number }>; apply_success: { successes: number; attempts: number } };
  tests: { total: number; passed: number; by_phase_status: Array<{ phase: string; status: string; n: number }> };
  rollback: { verified_recoveries: Agg; rollback_failures: number };
  traceability: {
    requests: number;
    with_commit_sha: number;
    with_pipeline_run: number;
    with_ci_run_link: number;
    with_test_results: number;
    with_audit_events: number;
  };
  acceptance: Array<{ id: string; title: string; status: AcceptStatus; request_ids: string[]; note: string }>;
}
