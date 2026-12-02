import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';

export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

const bool = z.enum(['true', 'false']).default('false').transform((v) => v === 'true');

const schema = z.object({
  APP_HOST: z.string().default('127.0.0.1'),
  APP_PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  APP_ORIGIN: z.string().url().optional(),
  SESSION_SECRET: z.string().min(32, 'SESSION_SECRET must be at least 32 characters'),
  COOKIE_SECURE: bool,
  TRUST_PROXY: z.coerce.number().int().min(0).max(5).default(0),
  SESSION_TTL_HOURS: z.coerce.number().min(0.25).max(72).default(8),
  SESSION_IDLE_MINUTES: z.coerce.number().min(1).max(1440).default(30),
  DATABASE_PATH: z.string().default('data/netdevops.sqlite'),
  FRONTEND_DIST: z.string().default('frontend/dist'),

  GIT_REPO_PATH: z.string().default('.'),
  GIT_REMOTE: z.string().default(''),
  GIT_BRANCH: z.string().regex(/^[A-Za-z0-9._\/-]{1,100}$/, 'GIT_BRANCH has unsafe characters').default('netdevops-changes'),
  GIT_USER_NAME: z.string().default('netdevops-service'),
  GIT_USER_EMAIL: z.string().default('netdevops-service@localhost.invalid'),
  GITHUB_REPOSITORY: z.string().regex(/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/).optional().or(z.literal('')),
  GITHUB_DISPATCH_TOKEN: z.string().optional(),
  GITHUB_API_URL: z.string().url().default('https://api.github.com'),
  GITHUB_SERVER_URL: z.string().url().default('https://github.com'),
  GITHUB_TARGET_WORKFLOW: z.string().regex(/^[A-Za-z0-9_.-]+\.ya?ml$/).default('deploy-target.yml'),

  PIPELINE_MODE: z.enum(['local', 'github']).default('local'),
  PIPELINE_CALLBACK_URL: z.string().url().optional(),
  RUNNER_CALLBACK_SECRET: z.string().min(32, 'RUNNER_CALLBACK_SECRET must be at least 32 characters'),
  INTERNAL_ALLOW_REMOTE: bool,
  RUN_STALE_SECONDS: z.coerce.number().int().min(30).max(86400).default(180),
  PIPELINE_CLI_PATH: z.string().default('pipeline/dist/cli.js'),
  NETDEVOPS_ENV_FILE: z.string().optional(),
});

export type AppConfig = z.infer<typeof schema> & {
  repoRoot: string;
  databasePath: string;
  frontendDist: string;
  gitRepoPath: string;
  pipelineCliPath: string;
  callbackUrl: string;
};

export function loadAppConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    const lines = parsed.error.issues.map((i) => ` - ${i.path.join('.')}: ${i.message}`);
    throw new Error(`Invalid application configuration:\n${lines.join('\n')}\nSee .env.example.`);
  }
  const c = parsed.data;
  const resolve = (p: string): string => (path.isAbsolute(p) ? p : path.resolve(REPO_ROOT, p));
  if (c.PIPELINE_MODE === 'github' && !c.GIT_REMOTE) {
    throw new Error('PIPELINE_MODE=github requires GIT_REMOTE (the private repository the runner watches).');
  }
  return {
    ...c,
    repoRoot: REPO_ROOT,
    databasePath: resolve(c.DATABASE_PATH),
    frontendDist: resolve(c.FRONTEND_DIST),
    gitRepoPath: resolve(c.GIT_REPO_PATH),
    pipelineCliPath: resolve(c.PIPELINE_CLI_PATH),
    callbackUrl: c.PIPELINE_CALLBACK_URL ?? `http://127.0.0.1:${c.APP_PORT}`,
  };
}
