import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { randomBytes, randomUUID } from 'node:crypto';
import request from 'supertest';
import {
  BackendReporter,
  DEFAULT_ENGINE_OPTIONS,
  executeRollbackRun,
  executeRun,
  fetchRollbackContext,
  parsePayload,
  startRun,
  type EngineDeps,
  type RequestPayload,
} from '@netdevops/pipeline';
import { FakeFirewall, FakeLab, testConfig } from '../../pipeline/test/fakes.js';
import { createApp } from '../src/app.js';
import { loadAppConfig } from '../src/config.js';
import { createContext, type AppContext } from '../src/context.js';
import { openDatabase } from '../src/db/database.js';
import type { SpawnRequest } from '../src/services/orchestrator.js';
import type { Role } from '../src/services/auth.js';

export const RUNNER_SECRET = randomBytes(24).toString('hex');
export const PASSWORD = 'Correct-Horse-9-Battery';

const STAGING_ENV: Record<string, string> = {
  STAGING_PFSENSE_URL: 'https://192.168.56.10',
  PFSENSE_API_KEY: 'unit-test-key-not-a-secret',
  STAGING_CLIENT_INTERFACE: 'opt1',
  STAGING_CLIENT_NET: '10.10.10.0/24',
  STAGING_SERVER_NET: '10.10.20.0/24',
  STAGING_MANAGEMENT_NETS: '192.168.56.0/24',
  STAGING_CLIENT_HOST: '10.10.10.10',
  STAGING_SERVER_HOST: '10.10.20.10',
  STAGING_CLIENT_SSH_HOST: '10.10.10.10',
  STAGING_CLIENT_SSH_USER: 'kashika',
  STAGING_SERVER_SSH_HOST: '10.10.20.10',
  STAGING_SERVER_SSH_USER: 'server',
};

export interface Harness {
  ctx: AppContext;
  fw: FakeFirewall;
  lab: FakeLab;
  repo: string;
  remote: string;
  baseUrl: string;
  spawned: SpawnRequest[];
  server: import('node:http').Server;
  users: Record<string, { id: string; username: string; role: Role }>;
  login(user: string): Promise<Client>;
  runStaging(requestId: string): Promise<{ run_id: string; outcome: string }>;
  runRollbackFromSpawn(req: SpawnRequest): Promise<void>;
  close(): Promise<void>;
}

export interface Client {
  get(path: string): request.Test;
  post(path: string, body?: unknown): request.Test;
  patch(path: string, body?: unknown): request.Test;
  csrf: string;
  agent: ReturnType<typeof request.agent>;
}

const git = (cwd: string, ...args: string[]): string => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();

export async function makeHarness(opts: { managedDisabled?: boolean; branchMismatch?: boolean; withRemote?: boolean; breakRemote?: boolean } = {}): Promise<Harness> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nd-backend-'));
  const repo = path.join(dir, 'repo');
  const remote = path.join(dir, 'remote.git');
  fs.mkdirSync(repo);
  git(repo, 'init', '-q', '-b', 'netdevops-changes');
  git(repo, 'config', 'user.email', 'test@example.invalid');
  git(repo, 'config', 'user.name', 'test');
  fs.writeFileSync(path.join(repo, 'README.md'), 'seed\n');
  git(repo, 'add', '.');
  git(repo, 'commit', '-q', '-m', 'seed');
  const withRemote = opts.withRemote !== false;
  if (withRemote) {
    git(dir, 'init', '-q', '--bare', remote);
    git(repo, 'remote', 'add', 'origin', opts.breakRemote ? path.join(dir, 'missing-remote.git') : remote);
  }
  if (opts.branchMismatch) git(repo, 'checkout', '-q', '-b', 'some-other-branch');

  const keyFile = path.join(dir, 'key');
  const khFile = path.join(dir, 'known_hosts');
  fs.writeFileSync(keyFile, 'not-a-real-key');
  fs.writeFileSync(khFile, '');
  Object.assign(process.env, STAGING_ENV, { STAGING_SSH_KEY_PATH: keyFile, STAGING_SSH_KNOWN_HOSTS: khFile });
  delete process.env.TARGET_ENABLED;

  const cfg = loadAppConfig({
    SESSION_SECRET: randomBytes(24).toString('hex'),
    RUNNER_CALLBACK_SECRET: RUNNER_SECRET,
    GIT_REPO_PATH: repo,
    GIT_REMOTE: withRemote ? 'origin' : '',
    GIT_BRANCH: 'netdevops-changes',
    PIPELINE_MODE: 'local',
    FRONTEND_DIST: path.join(dir, 'no-frontend'),
    RUN_STALE_SECONDS: '60',
  } as unknown as NodeJS.ProcessEnv);

  const fw = new FakeFirewall(opts.managedDisabled ?? true);
  const lab = new FakeLab(fw);
  const spawned: SpawnRequest[] = [];
  const db = openDatabase(':memory:');
  let harness!: Harness;
  const ctx = createContext(cfg, {
    db,
    runtimeFactory: () => ({ ok: true, runtime: { config: testConfig(), firewall: fw, probes: lab } }),
    spawner: (req) => {
      spawned.push(req);
      if (req.args[0] === 'rollback') void harness.runRollbackFromSpawn(req);
    },
  });
  const app = createApp(ctx);
  const server = await new Promise<import('node:http').Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const backend = { baseUrl, secret: RUNNER_SECRET };

  const users: Harness['users'] = {};
  for (const [name, role] of [['alice', 'requester'], ['bob', 'approver'], ['carol', 'administrator'], ['dave', 'approver'], ['erin', 'requester']] as const) {
    const u = await ctx.auth.createUser({ username: name, password: PASSWORD, role }, { id: null, name: 'test', role: null }, 'test');
    users[name] = { id: u.id, username: u.username, role: u.role };
  }

  const engineDeps = (reporter: BackendReporter): EngineDeps => ({
    cfg: testConfig(),
    firewall: fw,
    probes: lab,
    reporter,
    sleep: async (ms) => lab.tick(ms),
    options: { ...DEFAULT_ENGINE_OPTIONS, settleMs: 0 },
  });

  harness = {
    ctx,
    fw,
    lab,
    repo,
    remote,
    baseUrl,
    spawned,
    server,
    users,
    async login(user) {
      const agent = request.agent(server);
      const res = await agent.post('/api/auth/login').send({ username: user, password: PASSWORD });
      if (res.status !== 200) throw new Error(`login failed for ${user}: ${res.status} ${JSON.stringify(res.body)}`);
      const csrf = res.body.csrf_token as string;
      return {
        csrf,
        agent,
        get: (p) => agent.get(p),
        post: (p, body) => agent.post(p).set('X-CSRF-Token', csrf).send(body ?? {}),
        patch: (p, body) => agent.patch(p).set('X-CSRF-Token', csrf).send(body ?? {}),
      };
    },
    async runStaging(requestId) {
      const row = ctx.requests.row(requestId)!;
      const parsed = parsePayload(JSON.parse(row.payload_json));
      if (!parsed.ok) throw new Error('stored payload invalid');
      const { run_id } = await startRun(backend, { kind: 'staging', request_id: requestId, revision: 1, payload_hash: row.payload_hash, commit_sha: row.commit_sha!, mode: 'local', external_run_id: `test-${randomUUID()}` });
      const reporter = new BackendReporter(run_id, backend, () => undefined);
      try {
        const outcome = await executeRun(engineDeps(reporter), { kind: 'staging', payload: parsed.payload as RequestPayload });
        return { run_id, outcome };
      } finally {
        reporter.close();
      }
    },
    async runRollbackFromSpawn(req) {
      const get = (flag: string): string => req.args[req.args.indexOf(flag) + 1]!;
      try {
        const requestId = get('--request-id');
        const row = ctx.requests.row(requestId)!;
        const parsed = parsePayload(JSON.parse(row.payload_json));
        if (!parsed.ok) throw new Error('payload invalid');
        const { run_id } = await startRun(backend, { kind: 'rollback', request_id: requestId, revision: 1, payload_hash: row.payload_hash, commit_sha: row.commit_sha!, mode: 'local', external_run_id: get('--run-id'), reason: get('--reason') });
        const rc = await fetchRollbackContext(backend, run_id);
        const reporter = new BackendReporter(run_id, backend, () => undefined);
        try {
          await executeRollbackRun(engineDeps(reporter), { payload: parsed.payload, snapshot: rc.snapshot_before, baseline: rc.baseline, createdTracker: rc.created_tracker, reason: rc.reason });
        } finally {
          reporter.close();
        }
        req.onExit(0, '');
      } catch (e) {
        req.onExit(1, String(e));
      }
    },
    async close() {
      ctx.orchestrator.stop();
      await new Promise((r) => server.close(r));
      db.close();
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
  return harness;
}

export const validDraft = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  operation: 'enable_rule',
  managed_rule: { description: 'NETDEVOPS - REQ-STAG-001 - Allow HTTP', tracker: null },
  rule: {
    interface: 'opt1',
    ip_version: 'ipv4',
    protocol: 'tcp',
    source: { address: '10.10.10.10', port: null },
    destination: { address: '10.10.20.10', port: '80' },
    action: 'pass',
    log: true,
  },
  reason: 'Allow client HTTP to the web server',
  justification: 'Needed to demonstrate the NetDevOps pipeline end to end',
  expected: { http: 'allow', ssh: 'deny', revocation_test: false },
  scenario_label: null,
  ...over,
});
