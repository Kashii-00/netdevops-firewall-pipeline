import type { DeploymentRecord, FinishOutcome, LogLine, RuleSnapshot, StageName, StageStatus, TestResult } from '../types.js';
import { redact, sanitizeOutput } from '../util/redact.js';
import { RunAbortedError, type Reporter } from './deps.js';

export interface BackendClientOptions {
  baseUrl: string;
  secret: string;
  fetchImpl?: typeof fetch;
}

export function assertSafeCallbackUrl(url: string, allowRemote = false): URL {
  const u = new URL(url);
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('callback URL must be http(s)');
  const loopback = ['127.0.0.1', 'localhost', '[::1]', '::1'].includes(u.hostname);
  if (!loopback && !allowRemote) {
    throw new Error('callback URL must be loopback (set PIPELINE_ALLOW_REMOTE_CALLBACK=true to permit a remote backend, use HTTPS)');
  }
  if (!loopback && u.protocol !== 'https:') throw new Error('a remote callback URL must use https');
  return u;
}

async function call(opts: BackendClientOptions, method: 'GET' | 'POST', path: string, body?: unknown): Promise<{ status: number; json: Record<string, unknown> }> {
  const f = opts.fetchImpl ?? fetch;
  const res = await f(new URL(path, opts.baseUrl), {
    method,
    headers: { Authorization: `Bearer ${opts.secret}`, 'Content-Type': 'application/json', Accept: 'application/json' },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    signal: AbortSignal.timeout(20000),
  });
  let json: Record<string, unknown> = {};
  try {
    json = (await res.json()) as Record<string, unknown>;
  } catch {
    /* non-JSON body */
  }
  return { status: res.status, json };
}

export interface StartRunBody {
  kind: 'staging' | 'rollback' | 'target';
  request_id: string;
  revision: number;
  payload_hash: string;
  commit_sha: string;
  mode: 'local' | 'github';
  external_run_id?: string;
  external_attempt?: number;
  run_url?: string;
  runner_name?: string;
  reason?: string;
}

export interface StartRunResponse {
  run_id: string;
  duplicate: boolean;
}

export class StartRunRefused extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'StartRunRefused';
  }
}

export async function startRun(opts: BackendClientOptions, body: StartRunBody): Promise<StartRunResponse> {
  const r = await call(opts, 'POST', '/api/internal/runs/start', body);
  if (r.status === 200 || r.status === 201) return { run_id: String(r.json.run_id), duplicate: r.json.duplicate === true };
  throw new StartRunRefused(r.status, String(r.json.error ?? 'refused'), String(r.json.message ?? `backend refused to start the run (HTTP ${r.status})`));
}

export interface RollbackContext {
  environment: 'staging' | 'target';
  payload_hash: string;
  commit_sha: string;
  snapshot_before: RuleSnapshot | null;
  baseline: { http: 'allow' | 'deny'; ssh: 'allow' | 'deny' } | null;
  created_tracker: string | null;
  reason: string;
}

export async function fetchRollbackContext(opts: BackendClientOptions, runId: string): Promise<RollbackContext> {
  const r = await call(opts, 'GET', `/api/internal/runs/${runId}/rollback-context`);
  if (r.status !== 200) throw new Error(`rollback context unavailable (HTTP ${r.status}): ${String(r.json.message ?? '')}`);
  return r.json as unknown as RollbackContext;
}

/**
 * Sends ordered, idempotent (seq-numbered) events to the backend. The backend is the system of record;
 * it rejects events for runs that are no longer active (RunAbortedError) so a stale pipeline cannot keep mutating.
 */
export class BackendReporter implements Reporter {
  private seq = 0;
  private chain: Promise<unknown> = Promise.resolve();
  private logBuffer: LogLine[] = [];
  private flushTimer: NodeJS.Timeout | null = null;
  private heartbeat: NodeJS.Timeout | null = null;
  private aborted: RunAbortedError | null = null;

  constructor(
    readonly runId: string,
    private readonly opts: BackendClientOptions,
    private readonly echo: (line: string) => void = (l) => console.log(l),
  ) {
    this.heartbeat = setInterval(() => void this.send({ type: 'heartbeat' }).catch(() => undefined), 20000);
    this.heartbeat.unref();
  }

  private send(event: Record<string, unknown>): Promise<void> {
    const run = async (): Promise<void> => {
      if (this.aborted) throw this.aborted;
      const seq = ++this.seq;
      let lastErr: unknown;
      for (let attempt = 0; attempt < 5; attempt++) {
        try {
          const r = await call(this.opts, 'POST', `/api/internal/runs/${this.runId}/events`, { seq, ...event });
          if (r.status === 200 || r.status === 201) return;
          if (r.status === 409 && r.json.error === 'run_not_active') {
            this.aborted = new RunAbortedError(String(r.json.message ?? 'the backend no longer considers this run active'));
            throw this.aborted;
          }
          if (r.status < 500) throw new Error(`backend rejected event ${String(event.type)} (HTTP ${r.status}): ${String(r.json.message ?? r.json.error ?? '')}`);
          lastErr = new Error(`backend HTTP ${r.status}`);
        } catch (e) {
          if (e instanceof RunAbortedError) throw e;
          if (e instanceof Error && e.message.startsWith('backend rejected')) throw e;
          lastErr = e;
        }
        await new Promise((res) => setTimeout(res, 500 * 2 ** attempt));
      }
      throw new Error(`could not deliver event ${String(event.type)} to the backend: ${lastErr instanceof Error ? lastErr.message : String(lastErr)}`);
    };
    const p = this.chain.then(run, run);
    this.chain = p.catch(() => undefined);
    return p;
  }

  private async flushLogs(): Promise<void> {
    if (this.flushTimer) {
      clearTimeout(this.flushTimer);
      this.flushTimer = null;
    }
    if (this.logBuffer.length === 0) return;
    const lines = this.logBuffer.splice(0, this.logBuffer.length);
    await this.send({ type: 'log', lines }).catch(() => undefined);
  }

  log(line: string, stream: 'stdout' | 'stderr' = 'stdout'): void {
    const text = sanitizeOutput(line, 2000);
    this.echo(`${new Date().toISOString()} ${text}`);
    this.logBuffer.push({ ts: new Date().toISOString(), stream, text });
    if (!this.flushTimer) this.flushTimer = setTimeout(() => void this.flushLogs(), 2000);
  }

  async stage(stage: StageName, status: StageStatus, detail?: string, error?: string): Promise<void> {
    await this.flushLogs();
    this.echo(`${new Date().toISOString()} [stage] ${stage}: ${status}${error ? ` - ${redact(error)}` : ''}`);
    await this.send({ type: 'stage', stage, status, ...(detail ? { detail } : {}), ...(error ? { error: redact(error).slice(0, 2000) } : {}) });
  }

  async mutationBegin(before: RuleSnapshot): Promise<void> {
    await this.send({ type: 'mutation_begin', before });
  }

  async test(result: TestResult): Promise<void> {
    this.echo(`${new Date().toISOString()} [test] ${result.key} (${result.phase}) ${result.status.toUpperCase()}: ${result.observed}`);
    await this.send({ type: 'test_result', result });
  }

  async deployment(d: DeploymentRecord): Promise<void> {
    await this.send({ type: 'deployment', deployment: d });
  }

  async finish(outcome: FinishOutcome, error?: string): Promise<void> {
    await this.flushLogs();
    try {
      await this.send({ type: 'finish', outcome, ...(error ? { error: redact(error).slice(0, 4000) } : {}) });
    } finally {
      if (this.heartbeat) clearInterval(this.heartbeat);
    }
  }

  close(): void {
    if (this.heartbeat) clearInterval(this.heartbeat);
    if (this.flushTimer) clearTimeout(this.flushTimer);
  }
}
