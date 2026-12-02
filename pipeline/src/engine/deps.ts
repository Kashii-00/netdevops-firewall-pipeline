import type { EnvironmentConfig } from '../config.js';
import type { FirewallAdapter } from '../pfsense/types.js';
import type { TrafficProbes } from '../ssh/probes.js';
import type { DeploymentRecord, FinishOutcome, LogLine, RuleSnapshot, StageName, StageStatus, TestResult } from '../types.js';

export class RunAbortedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RunAbortedError';
  }
}

/** Raised for failures that happen before any firewall mutation. */
export class PreMutationError extends Error {
  constructor(
    message: string,
    public readonly code: string = 'PRE_MUTATION',
  ) {
    super(message);
    this.name = 'PreMutationError';
  }
}

export interface Reporter {
  readonly runId: string | null;
  stage(stage: StageName, status: StageStatus, detail?: string, error?: string): Promise<void>;
  /** Must succeed before the first mutating API call: it persists the before-snapshot used for rollback. */
  mutationBegin(before: RuleSnapshot): Promise<void>;
  test(result: TestResult): Promise<void>;
  deployment(d: DeploymentRecord): Promise<void>;
  log(line: string, stream?: 'stdout' | 'stderr'): void;
  finish(outcome: FinishOutcome, error?: string): Promise<void>;
}

export interface EngineOptions {
  logCorroboration: 'auto' | 'off';
  persistentIntervalSeconds: number;
  persistentDurationSeconds: number;
  establishTimeoutMs: number;
  observeAfterDisableMs: number;
  resetWaitMs: number;
  settleMs: number;
}

export const DEFAULT_ENGINE_OPTIONS: EngineOptions = {
  logCorroboration: 'auto',
  persistentIntervalSeconds: 2,
  persistentDurationSeconds: 120,
  establishTimeoutMs: 20000,
  observeAfterDisableMs: 8000,
  resetWaitMs: 25000,
  settleMs: 400,
};

export interface EngineDeps {
  cfg: EnvironmentConfig;
  firewall: FirewallAdapter;
  probes: TrafficProbes;
  reporter: Reporter;
  sleep: (ms: number) => Promise<void>;
  options: EngineOptions;
}

/** In-memory reporter used by offline commands (preflight, validate) and by unit tests. */
export class MemoryReporter implements Reporter {
  readonly runId: string | null = null;
  readonly stages: Array<{ stage: StageName; status: StageStatus; detail?: string; error?: string }> = [];
  readonly tests: TestResult[] = [];
  readonly deployments: DeploymentRecord[] = [];
  readonly logs: LogLine[] = [];
  mutationBeginSnapshots: RuleSnapshot[] = [];
  finished: { outcome: FinishOutcome; error?: string } | null = null;
  constructor(private readonly echo: ((line: string) => void) | null = null) {}

  async stage(stage: StageName, status: StageStatus, detail?: string, error?: string): Promise<void> {
    this.stages.push({ stage, status, ...(detail ? { detail } : {}), ...(error ? { error } : {}) });
    this.log(`stage ${stage}: ${status}${error ? ` (${error})` : ''}`);
  }
  async mutationBegin(before: RuleSnapshot): Promise<void> {
    this.mutationBeginSnapshots.push(before);
    this.log('mutation_begin recorded');
  }
  async test(result: TestResult): Promise<void> {
    this.tests.push(result);
    this.log(`test ${result.key} [${result.phase}] ${result.status.toUpperCase()}: ${result.observed}`);
  }
  async deployment(d: DeploymentRecord): Promise<void> {
    this.deployments.push(d);
    this.log(`deployment ${d.action} on ${d.environment}: ${d.result}${d.error ? ` (${d.error})` : ''}`);
  }
  log(line: string, stream: 'stdout' | 'stderr' = 'stdout'): void {
    this.logs.push({ ts: new Date().toISOString(), stream, text: line });
    this.echo?.(`${new Date().toISOString()} ${line}`);
  }
  async finish(outcome: FinishOutcome, error?: string): Promise<void> {
    this.finished = { outcome, ...(error ? { error } : {}) };
    this.log(`finish: ${outcome}${error ? ` (${error})` : ''}`);
  }
}
