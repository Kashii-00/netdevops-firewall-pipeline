import { describeEnvironment } from '@netdevops/pipeline';
import { loadAppConfig } from './config.js';
import { createContext } from './context.js';
import { createApp } from './app.js';
import { loadDotEnv } from './env.js';

const envFile = loadDotEnv();
let cfg;
try {
  cfg = loadAppConfig();
} catch (e) {
  console.error((e as Error).message);
  process.exit(2);
}

const ctx = createContext(cfg);
const app = createApp(ctx);

const server = app.listen(cfg.APP_PORT, cfg.APP_HOST, () => {
  console.log(`NetDevOps portal listening on http://${cfg.APP_HOST}:${cfg.APP_PORT}  (pipeline mode: ${cfg.PIPELINE_MODE})`);
  console.log(`config: ${envFile ?? 'process environment only (no .env found)'}  database: ${cfg.databasePath}`);
  if (ctx.auth.userCount() === 0) console.warn('No users exist yet. Create one with:  npm run user:create');
  if (cfg.APP_HOST !== '127.0.0.1' && cfg.APP_HOST !== 'localhost' && cfg.APP_HOST !== '::1') {
    console.warn('WARNING: bound to a non-loopback address. Terminate TLS in front of this service and set COOKIE_SECURE=true (see README).');
  }
  const staging = describeEnvironment('staging');
  if (staging.configured !== true) console.warn(`staging environment not ready: ${(staging.errors as string[] | undefined)?.join('; ') ?? 'not configured'}`);
  if ((staging.tls as { insecureOverride?: boolean } | undefined)?.insecureOverride) {
    console.warn('WARNING: STAGING_ALLOW_INSECURE_TLS=true - TLS certificate verification for STAGING is DISABLED (lab-only override).');
  }
  const target = describeEnvironment('target');
  console.log(`target promotion: ${target.ready === true ? 'configured' : 'UNAVAILABLE (not configured; nothing is simulated)'}`);
  void ctx.git.check().then((g) => {
    if (!g.ok) console.warn(`git repository check failed: ${g.errors.join('; ')}`);
    else console.log(`git: ${cfg.gitRepoPath} on branch ${g.branch}, remote ${g.remote ?? '(none, commits stay local)'}`);
  });
  ctx.orchestrator.start();
  setInterval(() => ctx.auth.purgeExpiredSessions(), 3_600_000).unref();
});

const shutdown = (): void => {
  ctx.orchestrator.stop();
  server.close(() => {
    ctx.db.close();
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 5000).unref();
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
