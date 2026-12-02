import type { EnvName } from './config.js';
import type { NormalizedRule } from './pfsense/types.js';

export type StageName = 'validating' | 'deploying_staging' | 'testing' | 'deploying_target' | 'rollback_running';
export type StageStatus = 'running' | 'passed' | 'failed' | 'skipped';
export type RunKind = 'staging' | 'rollback' | 'target';
export type TestStatus = 'pass' | 'fail' | 'inconclusive';
export type TestPhase = 'preflight' | 'baseline' | 'post_change' | 'revocation' | 'post_rollback';

export type FinishOutcome =
  | 'staging_passed'
  | 'rejected_no_mutation'
  | 'rolled_back'
  | 'rollback_failed'
  | 'deployed'
  | 'needs_reconciliation';

export interface TestResult {
  key: string;
  phase: TestPhase;
  environment: EnvName;
  title: string;
  /** The exact fixed command (no secrets). Empty for API-based checks. */
  command: string;
  expected: string;
  observed: string;
  status: TestStatus;
  exit_status: number | null;
  stdout: string;
  stderr: string;
  duration_ms: number;
  started_at: string; // UTC ISO
  detail?: Record<string, unknown>;
}

/** Complete picture of the rule set at a moment in time. Stored in the database, never in Git. */
export interface RuleSnapshot {
  captured_at: string;
  environment: EnvName;
  /** Managed rule this change targets: null when it did not exist (create_rule). */
  target: NormalizedRule | null;
  /** Every rule on the firewall (normalised, with raw record) so unintended changes can be detected and reverted. */
  rules: NormalizedRule[];
}

export interface DeploymentRecord {
  action: 'apply' | 'rollback' | 'target_apply';
  environment: EnvName;
  before: RuleSnapshot | null;
  after: RuleSnapshot | null;
  result: 'success' | 'failed' | 'unknown';
  error?: string;
  detail?: Record<string, unknown>;
}

export interface LogLine {
  ts: string;
  stream: 'stdout' | 'stderr';
  text: string;
}
