import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  PfSenseRestAdapter,
  SshTrafficProbes,
  interpretHttp,
  interpretServerHealth,
  interpretTcp,
  loadEnvironmentConfig,
  type EnvironmentConfig,
} from '@netdevops/pipeline';

/**
 * READ-ONLY lab integration tests. They never change the firewall.
 * They run only when LAB_TESTS=1 on the Windows management host; otherwise every test is reported as SKIPPED
 * (a skip is not a pass and produces no lab evidence).
 */
const enabled = process.env.LAB_TESTS === '1';
if (!enabled) {
  console.warn('[lab tests] LAB_TESTS is not "1": lab integration tests are SKIPPED. No lab evidence was produced by this run.');
}

const envFile = process.env.NETDEVOPS_ENV_FILE ?? path.resolve(import.meta.dirname, '..', '.env');
if (enabled && fs.existsSync(envFile)) process.loadEnvFile(envFile);

describe.skipIf(!enabled)('staging lab (read-only)', () => {
  let cfg: EnvironmentConfig;
  let api: PfSenseRestAdapter;
  let probes: SshTrafficProbes;

  beforeAll(() => {
    const r = loadEnvironmentConfig('staging');
    if (!r.ok) throw new Error(`staging configuration invalid:\n${r.errors.join('\n')}`);
    cfg = r.config;
    api = new PfSenseRestAdapter(cfg);
    probes = new SshTrafficProbes(cfg);
  });

  it('T8: the API refuses a request without a key (401)', async () => {
    const status = await new Promise<number>((resolve, reject) => {
      const u = new URL(`${cfg.apiBase}/firewall/rules`);
      const req = https.request(
        { hostname: u.hostname, port: u.port || 443, path: u.pathname, method: 'GET', agent: false, ca: cfg.caPath ? fs.readFileSync(cfg.caPath) : undefined, rejectUnauthorized: !cfg.allowInsecureTls, servername: cfg.tlsServername ?? undefined, timeout: cfg.apiTimeoutMs },
        (res) => {
          res.resume();
          res.on('end', () => resolve(res.statusCode ?? 0));
        },
      );
      req.on('error', reject);
      req.on('timeout', () => req.destroy(new Error('timeout')));
      req.end();
    });
    expect(status).toBe(401);
  });

  it('authenticated API call returns the observed envelope and shape', async () => {
    const s = await api.getApplyStatus();
    expect(typeof s.applied).toBe('boolean');
    expect(Array.isArray(s.pendingSubsystems)).toBe(true);
    const rules = await api.listRules();
    expect(rules.length).toBeGreaterThan(0);
    const states = await api.listStates();
    expect(Array.isArray(states)).toBe(true);
  });

  it('the managed baseline rule exists exactly once', async () => {
    const description = process.env.PREFILL_MANAGED_RULE_DESCRIPTION ?? 'NETDEVOPS - REQ-STAG-001 - Allow HTTP';
    const matches = (await api.listRules()).filter((r) => r.descr === description);
    expect(matches).toHaveLength(1);
  });

  it('capability discovery runs (prints what the INSTALLED package documents)', async () => {
    const caps = await api.getCapabilities();
    console.log(JSON.stringify(caps, null, 2));
    expect(caps.openapiSource).toBeTruthy();
  });

  it('the ssh identity is loaded in this account\'s ssh-agent', async () => {
    const o = await probes.checkSshAgent();
    expect(o.transportDetail ?? '').toBe('');
  });

  it('management SSH reaches both VMs and the server is healthy', async () => {
    for (const where of ['client', 'server'] as const) {
      const o = await probes.ping(where);
      expect(o.transport, o.transportDetail).toBe('ok');
      expect(o.stdout).toContain('netdevops-ok');
    }
    const health = interpretServerHealth(await probes.serverServices(), await probes.serverLocalHttp());
    expect(health.healthy, health.detail).toBe(true);
  });

  it('baseline invariant: client SSH to the server is denied', async () => {
    const obs = interpretTcp(await probes.clientSsh());
    expect(obs.kind).toBe('closed');
    const http = interpretHttp(await probes.clientHttp());
    console.log(`client -> server HTTP observation at this moment: ${http.kind}`);
  });
});
