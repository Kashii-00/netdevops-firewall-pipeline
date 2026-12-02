import type { AppConfig } from './config.js';
import { openDatabase, runMigrations, type Db } from './db/database.js';
import { AuditService } from './services/audit.js';
import { AuthService, LoginLimiter } from './services/auth.js';
import { EnvironmentService, defaultRuntimeFactory, type RuntimeFactory } from './services/environments.js';
import { GitService } from './services/git.js';
import { LockService } from './services/locks.js';
import { Orchestrator, type Spawner } from './services/orchestrator.js';
import { RequestService } from './services/requests.js';
import { RunService } from './services/runs.js';

export interface AppContext {
  cfg: AppConfig;
  db: Db;
  audit: AuditService;
  auth: AuthService;
  limiter: LoginLimiter;
  git: GitService;
  locks: LockService;
  envs: EnvironmentService;
  runs: RunService;
  orchestrator: Orchestrator;
  requests: RequestService;
}

export interface ContextOptions {
  db?: Db;
  runtimeFactory?: RuntimeFactory;
  spawner?: Spawner;
}

export function createContext(cfg: AppConfig, opts: ContextOptions = {}): AppContext {
  const db = opts.db ?? openDatabase(cfg.databasePath);
  runMigrations(db);
  const audit = new AuditService(db);
  const auth = new AuthService(db, audit, cfg);
  const locks = new LockService(db);
  const git = new GitService({ repoPath: cfg.gitRepoPath, remote: cfg.GIT_REMOTE, branch: cfg.GIT_BRANCH, userName: cfg.GIT_USER_NAME, userEmail: cfg.GIT_USER_EMAIL });
  const envs = new EnvironmentService(db, locks, opts.runtimeFactory ?? defaultRuntimeFactory);
  const runs = new RunService(db, audit, locks, cfg);
  const orchestrator = new Orchestrator(db, audit, locks, runs, cfg, opts.spawner);
  const requests = new RequestService(db, audit, locks, git, envs, orchestrator, cfg);
  return { cfg, db, audit, auth, limiter: new LoginLimiter(), git, locks, envs, runs, orchestrator, requests };
}
