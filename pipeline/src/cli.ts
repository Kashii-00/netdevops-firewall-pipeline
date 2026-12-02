#!/usr/bin/env node
import fs from 'node:fs';
import { parseArgs } from 'node:util';
import { loadEnvironmentConfig, validateTargetSeparation, type EnvName, type EnvironmentConfig } from './config.js';
import {
  BackendReporter,
  assertSafeCallbackUrl,
  fetchRollbackContext,
  startRun,
  StartRunRefused,
  type BackendClientOptions,
} from './engine/backendReporter.js';
import { DEFAULT_ENGINE_OPTIONS, MemoryReporter, RunAbortedError, type EngineDeps } from './engine/deps.js';
import { runPreflight } from './engine/preflight.js';
import { executeRollbackRun, executeRun } from './engine/run.js';
import { detectAddedChangeFile, readCommittedFile } from './gitRead.js';
import { PfSenseRestAdapter } from './pfsense/client.js';
import { evaluatePolicy, hasErrors } from './policy.js';
import { parseCommittedChange, type RequestPayload } from './schema.js';
import { SshTrafficProbes } from './ssh/probes.js';
import { mapPayloadToTarget } from './targetMapping.js';
import { errorMessage } from './util/redact.js';

const EXIT = { OK: 0, FAILED: 1, CONFIG: 2, ABORTED: 3, UNRECOVERED: 4, REFUSED: 10, BAD_INPUT: 11 } as const;

const USAGE = `netdevops-pipeline <command> [options]

Read-only / offline:
  validate     --file changes/<uuid>/<n>.json [--commit <sha>] [--repo <path>]
  preflight    --env staging|target [--file <change file> --commit <sha>]
  capabilities --env staging|target

Pipeline (require the backend callback; they refuse to mutate without it):
  run-staging   --commit <sha> (--file <path> | --before <sha>) --mode local|github [--repo <path>]
  rollback      --request-id <uuid> --revision <n> --commit <sha> --reason <text> --mode local|github
  deploy-target --request-id <uuid> --revision <n> --commit <sha> --mode local|github

Common: --env-file <path>  (KEY=value file; real environment variables win)
        --repo <path>      (git checkout containing changes/, default: cwd)
GitHub run context (optional): --run-id --run-attempt --run-url --runner-name
`;

function out(line: string): void {
  console.log(`${new Date().toISOString()} ${line}`);
}

function engineOptions(): EngineDeps['options'] {
  const num = (name: string, d: number): number => {
    const n = Number(process.env[name]);
    return Number.isFinite(n) && n > 0 ? n : d;
  };
  return {
    ...DEFAULT_ENGINE_OPTIONS,
    logCorroboration: process.env.LOG_CORROBORATION === 'off' ? 'off' : 'auto',
    persistentDurationSeconds: num('PERSISTENT_HTTP_DURATION_S', DEFAULT_ENGINE_OPTIONS.persistentDurationSeconds),
  };
}

function loadConfig(name: EnvName): EnvironmentConfig {
  const r = loadEnvironmentConfig(name);
  if (!r.ok) {
    console.error(`Environment "${name}" is not usable:\n - ${r.errors.join('\n - ')}`);
    process.exit(EXIT.CONFIG);
  }
  if (name === 'target') {
    const sep = validateTargetSeparation();
    if (sep.length) {
      console.error(`Target configuration is not separate from staging:\n - ${sep.join('\n - ')}`);
      process.exit(EXIT.CONFIG);
    }
  }
  return r.config;
}

function backendOptions(): BackendClientOptions {
  const secret = process.env.RUNNER_CALLBACK_SECRET ?? '';
  const url = process.env.PIPELINE_CALLBACK_URL ?? '';
  if (secret.length < 32 || !url) {
    console.error('PIPELINE_CALLBACK_URL and RUNNER_CALLBACK_SECRET (>= 32 chars) are required: mutating commands never run without the backend.');
    process.exit(EXIT.CONFIG);
  }
  try {
    assertSafeCallbackUrl(url, process.env.PIPELINE_ALLOW_REMOTE_CALLBACK === 'true');
  } catch (e) {
    console.error(errorMessage(e));
    process.exit(EXIT.CONFIG);
  }
  return { baseUrl: url, secret };
}

function makeDeps(cfg: EnvironmentConfig, reporter: EngineDeps['reporter']): EngineDeps {
  return {
    cfg,
    firewall: new PfSenseRestAdapter(cfg),
    probes: new SshTrafficProbes(cfg),
    reporter,
    sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
    options: engineOptions(),
  };
}

async function loadPayload(repo: string, commit: string, file: string): Promise<{ payload: RequestPayload; hash: string }> {
  const text = await readCommittedFile(repo, commit, file);
  const parsed = parseCommittedChange(file, text);
  if (!parsed.ok) {
    console.error(`Committed change file is invalid:\n - ${parsed.messages.map((m) => `${m.code}: ${m.message}${m.path ? ` (${m.path})` : ''}`).join('\n - ')}`);
    process.exit(EXIT.BAD_INPUT);
  }
  return { payload: parsed.payload, hash: parsed.hash };
}

function exitFor(outcome: string): number {
  switch (outcome) {
    case 'staging_passed':
    case 'deployed':
      return EXIT.OK;
    case 'rollback_failed':
    case 'needs_reconciliation':
      return EXIT.UNRECOVERED;
    default:
      return EXIT.FAILED; // rejected_no_mutation, rolled_back: the change did NOT pass
  }
}

const COMMON = {
  'env-file': { type: 'string' as const },
  repo: { type: 'string' as const },
  file: { type: 'string' as const },
  commit: { type: 'string' as const },
  before: { type: 'string' as const },
  env: { type: 'string' as const },
  mode: { type: 'string' as const },
  'request-id': { type: 'string' as const },
  revision: { type: 'string' as const },
  reason: { type: 'string' as const },
  'run-id': { type: 'string' as const },
  'run-attempt': { type: 'string' as const },
  'run-url': { type: 'string' as const },
  'runner-name': { type: 'string' as const },
  help: { type: 'boolean' as const },
};

function runContext(v: Record<string, string | boolean | undefined>): { mode: 'local' | 'github'; external_run_id?: string; external_attempt?: number; run_url?: string; runner_name?: string } {
  const mode = v.mode === 'github' ? 'github' : 'local';
  return {
    mode,
    ...(typeof v['run-id'] === 'string' ? { external_run_id: v['run-id'] } : {}),
    ...(mode === 'github' && typeof v['run-attempt'] === 'string' ? { external_attempt: Number(v['run-attempt']) } : {}),
    ...(mode === 'github' && typeof v['run-url'] === 'string' ? { run_url: v['run-url'] } : {}),
    ...(typeof v['runner-name'] === 'string' ? { runner_name: v['runner-name'] } : {}),
  };
}

async function main(): Promise<void> {
  const command = process.argv[2];
  if (!command || command === '--help' || command === 'help') {
    console.log(USAGE);
    return;
  }
  const { values: v } = parseArgs({ args: process.argv.slice(3), options: COMMON, allowPositionals: false });
  const envFile = (v['env-file'] as string | undefined) ?? process.env.NETDEVOPS_ENV_FILE;
  if (envFile) {
    if (!fs.existsSync(envFile)) {
      console.error(`env file not found: ${envFile}`);
      process.exit(EXIT.CONFIG);
    }
    process.loadEnvFile(envFile); // never overrides variables already set in the real environment
  }
  const repo = (v.repo as string | undefined) ?? process.cwd();

  switch (command) {
    case 'validate': {
      const file = v.file as string | undefined;
      if (!file) throw new Error('--file is required');
      const text = v.commit ? await readCommittedFile(repo, v.commit as string, file) : fs.readFileSync(file, 'utf8');
      const rel = file.replace(/\\/g, '/').replace(/^.*?(changes\/)/, '$1');
      const parsed = parseCommittedChange(rel, text);
      if (!parsed.ok) {
        for (const m of parsed.messages) console.error(`ERROR ${m.code}: ${m.message}${m.path ? ` (${m.path})` : ''}`);
        process.exit(EXIT.FAILED);
      }
      const cfgResult = loadEnvironmentConfig('staging');
      if (!cfgResult.ok) {
        console.error(`Schema valid, but policy cannot be evaluated: staging config incomplete:\n - ${cfgResult.errors.join('\n - ')}`);
        process.exit(EXIT.CONFIG);
      }
      const findings = evaluatePolicy(parsed.payload, cfgResult.config);
      for (const f of findings) console.log(`${f.severity.toUpperCase()} ${f.code}: ${f.message}`);
      console.log(`hash ${parsed.hash}`);
      process.exit(hasErrors(findings) ? EXIT.FAILED : EXIT.OK);
      break;
    }
    case 'capabilities': {
      const cfg = loadConfig((v.env as EnvName | undefined) ?? 'staging');
      const caps = await new PfSenseRestAdapter(cfg).getCapabilities();
      console.log(JSON.stringify(caps, null, 2));
      return;
    }
    case 'preflight': {
      const cfg = loadConfig((v.env as EnvName | undefined) ?? 'staging');
      let payload: RequestPayload | null = null;
      if (v.file && v.commit) payload = (await loadPayload(repo, v.commit as string, v.file as string)).payload;
      const reporter = new MemoryReporter(out);
      const report = await runPreflight(makeDeps(cfg, reporter), payload);
      console.log(JSON.stringify({ ok: report.ok, errors: report.errors, baseline: report.baseline, checks: report.results.map((r) => ({ key: r.key, status: r.status, expected: r.expected, observed: r.observed })) }, null, 2));
      process.exit(report.ok ? EXIT.OK : EXIT.FAILED);
      break;
    }
    case 'run-staging': {
      const commit = v.commit as string | undefined;
      if (!commit) throw new Error('--commit is required');
      const file = (v.file as string | undefined) ?? (await detectAddedChangeFile(repo, (v.before as string | undefined) ?? null, commit));
      const cfg = loadConfig('staging');
      const { payload, hash } = await loadPayload(repo, commit, file);
      const backend = backendOptions();
      let runId: string;
      try {
        runId = (await startRun(backend, { kind: 'staging', request_id: payload.request_id, revision: payload.revision, payload_hash: hash, commit_sha: commit, ...runContext(v) })).run_id;
      } catch (e) {
        if (e instanceof StartRunRefused) {
          console.error(`Backend refused to start the run (${e.status} ${e.code}): ${e.message}`);
          process.exit(EXIT.REFUSED);
        }
        throw e;
      }
      out(`run ${runId} started for request ${payload.request_id} at commit ${commit}`);
      await finishRun(runId, backend, cfg, (deps) => executeRun(deps, { kind: 'staging', payload }));
      break;
    }
    case 'rollback': {
      const commit = requireArg(v, 'commit');
      const requestId = requireArg(v, 'request-id');
      const revision = Number(requireArg(v, 'revision'));
      const file = `changes/${requestId}/${revision}.json`;
      const { payload, hash } = await loadPayload(repo, commit, file);
      const backend = backendOptions();
      let runId: string;
      try {
        runId = (await startRun(backend, { kind: 'rollback', request_id: requestId, revision, payload_hash: hash, commit_sha: commit, reason: (v.reason as string | undefined) ?? 'rollback', ...runContext(v) })).run_id;
      } catch (e) {
        if (e instanceof StartRunRefused) {
          console.error(`Backend refused to start the rollback (${e.status} ${e.code}): ${e.message}`);
          process.exit(EXIT.REFUSED);
        }
        throw e;
      }
      const ctx = await fetchRollbackContext(backend, runId);
      const cfg = loadConfig(ctx.environment);
      await finishRun(runId, backend, cfg, (deps) =>
        executeRollbackRun(deps, {
          payload: ctx.environment === 'target' ? mustMapTarget(payload) : payload,
          snapshot: ctx.snapshot_before,
          baseline: ctx.baseline,
          createdTracker: ctx.created_tracker,
          reason: ctx.reason,
        }),
      );
      break;
    }
    case 'deploy-target': {
      const commit = requireArg(v, 'commit');
      const requestId = requireArg(v, 'request-id');
      const revision = Number(requireArg(v, 'revision'));
      const { payload, hash } = await loadPayload(repo, commit, `changes/${requestId}/${revision}.json`);
      const targetCfg = loadConfig('target');
      const mapped = mustMapTarget(payload);
      const backend = backendOptions();
      let runId: string;
      try {
        runId = (await startRun(backend, { kind: 'target', request_id: requestId, revision, payload_hash: hash, commit_sha: commit, ...runContext(v) })).run_id;
      } catch (e) {
        if (e instanceof StartRunRefused) {
          console.error(`Backend refused the target deployment (${e.status} ${e.code}): ${e.message}`);
          process.exit(EXIT.REFUSED);
        }
        throw e;
      }
      await finishRun(runId, backend, targetCfg, (deps) => executeRun(deps, { kind: 'target', payload: mapped }));
      break;
    }
    default:
      console.error(`Unknown command "${command}"\n\n${USAGE}`);
      process.exit(EXIT.BAD_INPUT);
  }
}

function requireArg(v: Record<string, string | boolean | undefined>, name: string): string {
  const x = v[name];
  if (typeof x !== 'string' || !x) {
    console.error(`--${name} is required`);
    process.exit(EXIT.BAD_INPUT);
  }
  return x as string;
}

function mustMapTarget(payload: RequestPayload): RequestPayload {
  const staging = loadConfig('staging');
  const target = loadConfig('target');
  const mapped = mapPayloadToTarget(payload, staging, target);
  if (!mapped.ok) {
    console.error(`Target mapping failed: ${mapped.error}`);
    process.exit(EXIT.CONFIG);
  }
  return mapped.payload;
}

async function finishRun(
  runId: string,
  backend: BackendClientOptions,
  cfg: EnvironmentConfig,
  body: (deps: EngineDeps) => Promise<string>,
): Promise<void> {
  const reporter = new BackendReporter(runId, backend, out);
  try {
    const outcome = await body(makeDeps(cfg, reporter));
    out(`run ${runId} finished: ${outcome}`);
    reporter.close();
    process.exit(exitFor(outcome));
  } catch (e) {
    reporter.close();
    if (e instanceof RunAbortedError) {
      console.error(`ABORTED: ${e.message}. The firewall may be in an intermediate state; use Reconcile in the portal.`);
      process.exit(EXIT.ABORTED);
    }
    console.error(`UNEXPECTED ERROR: ${errorMessage(e)}`);
    try {
      await new BackendReporter(runId, backend, out).finish('needs_reconciliation', `Unexpected pipeline error: ${errorMessage(e)}`);
    } catch {
      /* backend watchdog will mark the run stale */
    }
    process.exit(EXIT.UNRECOVERED);
  }
}

main().catch((e) => {
  console.error(`ERROR: ${errorMessage(e)}`);
  process.exit(EXIT.BAD_INPUT);
});
