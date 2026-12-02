import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AdapterError, PfSenseRestAdapter } from '../src/index.js';
import { testConfig } from './fakes.js';

/**
 * Exercises the real HTTPS client (TLS verification, headers, envelope validation, timeouts) against a LOCAL stub server.
 * This tests our client code only - it says nothing about a real pfSense.
 */
function haveOpenssl(): boolean {
  try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

const KEY = 'unit-test-api-key-0001';

describe.skipIf(!haveOpenssl())('PfSenseRestAdapter against a local stub HTTPS server', () => {
  let dir: string;
  let server: https.Server;
  let port: number;
  let certPath: string;
  const seen: Array<{ method: string; url: string; key: string | undefined; body: string }> = [];
  let applyCalls = 0;
  let mode: 'normal' | 'badenvelope' | 'html' | 'hang' | 'http500' = 'normal';

  beforeAll(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nd-tls-'));
    certPath = path.join(dir, 'cert.pem');
    const keyPath = path.join(dir, 'key.pem');
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', keyPath, '-out', certPath, '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost'], { stdio: 'ignore' });
    server = https.createServer({ key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath) }, (req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const key = req.headers['x-api-key'] as string | undefined;
        seen.push({ method: req.method ?? '', url: req.url ?? '', key, body: Buffer.concat(chunks).toString() });
        const send = (status: number, body: unknown, raw = false): void => {
          res.writeHead(status, { 'Content-Type': raw ? 'text/html' : 'application/json' });
          res.end(raw ? String(body) : JSON.stringify(body));
        };
        if (mode === 'hang') return;
        if (mode === 'http500') return send(500, { code: 500, status: 'server error', response_id: 'X', message: `internal ${KEY}` });
        if (mode === 'html') return send(200, '<html>login</html>', true);
        if (key !== KEY) return send(401, { code: 401, status: 'unauthorized', response_id: 'AUTHENTICATION_FAILED', message: 'bad key' });
        const ok = (data: unknown): void => send(200, mode === 'badenvelope' ? { code: 200, status: 'error', data } : { code: 200, status: 'ok', response_id: 'SUCCESS', data });
        if (req.url?.startsWith('/api/v2/firewall/apply')) {
          if (req.method === 'POST') {
            applyCalls++;
            return ok({});
          }
          return ok({ applied: applyCalls > 0, pending_subsystems: applyCalls > 0 ? [] : ['filter'] });
        }
        if (req.url === '/api/v2/firewall/rules') return ok([{ id: 0, tracker: 11, type: 'pass', interface: ['opt1'], ipprotocol: 'inet', protocol: 'tcp', source: '10.10.10.10', destination: '10.10.20.10', destination_port: '80', descr: 'NETDEVOPS - x', disabled: true, log: true }]);
        if (req.url === '/api/v2/firewall/rule' && req.method === 'PATCH') return ok({ id: 0, tracker: 11, descr: 'NETDEVOPS - x', disabled: false });
        if (req.url === '/api/v2/firewall/states') return ok([{ id: 3, interface: 'em2', protocol: 'tcp', source: '10.10.10.10:5555', destination: '10.10.20.10:80', state: 'ESTABLISHED:ESTABLISHED' }]);
        if (req.url?.startsWith('/api/v2/firewall/state?') && req.method === 'DELETE') return ok({ id: 3, source: '10.10.10.10:5555', destination: '10.10.20.10:80' });
        if (req.url === '/api/v2/schema/openapi') return send(200, { paths: { '/api/v2/firewall/rule': { patch: {} } } });
        return send(404, { code: 404, status: 'not found', response_id: 'NOT_FOUND', message: 'no route' });
      });
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    port = (server.address() as AddressInfo).port;
  });

  afterAll(async () => {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const adapter = (over: Parameters<typeof testConfig>[0] = {}, key = KEY): PfSenseRestAdapter =>
    new PfSenseRestAdapter(testConfig({ apiBase: `https://127.0.0.1:${port}/api/v2`, apiHost: '127.0.0.1', apiKey: key, caPath: certPath, apiTimeoutMs: 600, ...over }), { sleep: async () => undefined });

  it('talks to the API over verified TLS, sends the key header and validates envelope + data shape', async () => {
    mode = 'normal';
    seen.length = 0;
    const a = adapter();
    expect(await a.getApplyStatus()).toEqual({ applied: false, pendingSubsystems: ['filter'] });
    const rules = await a.listRules();
    expect(rules[0]).toMatchObject({ tracker: '11', disabled: true, source: '10.10.10.10/32', destinationPort: '80' });
    const echo = await a.setRuleDisabled(0, false);
    expect(echo).toEqual({ echoedTracker: '11', echoedDescr: 'NETDEVOPS - x' });
    expect(JSON.parse(seen.find((s) => s.method === 'PATCH')!.body)).toEqual({ id: 0, disabled: false });
    await a.applyChanges();
    expect(await a.getApplyStatus()).toEqual({ applied: true, pendingSubsystems: [] });
    expect((await a.listStates())[0]).toMatchObject({ id: 3, source: '10.10.10.10:5555' });
    expect(await a.deleteState(3)).toEqual({ echoedSource: '10.10.10.10:5555', echoedDestination: '10.10.20.10:80' });
    expect(seen.some((s) => s.method === 'DELETE' && s.url === '/api/v2/firewall/state?id=3')).toBe(true);
    expect(seen.every((s) => s.key === KEY)).toBe(true);
  });

  it('maps a missing/invalid key to an auth error (T8: 401)', async () => {
    mode = 'normal';
    await expect(adapter({}, 'wrong-key-value-000').listRules()).rejects.toMatchObject({ code: 'auth', httpStatus: 401 });
  });

  it('rejects an HTTP 200 whose envelope is not {code:200,status:"ok"} and non-JSON bodies', async () => {
    mode = 'badenvelope';
    await expect(adapter().listRules()).rejects.toMatchObject({ code: 'envelope' });
    mode = 'html';
    await expect(adapter().listRules()).rejects.toMatchObject({ code: 'envelope' });
  });

  it('redacts secrets from error messages and surfaces server errors', async () => {
    mode = 'http500';
    const e = await adapter().listRules().catch((x: AdapterError) => x);
    expect(e).toBeInstanceOf(AdapterError);
    expect((e as AdapterError).code).toBe('http');
    expect((e as AdapterError).message).not.toContain(KEY);
    expect((e as AdapterError).message).toContain('[REDACTED]');
  });

  it('times out instead of hanging', async () => {
    mode = 'hang';
    await expect(adapter({ apiTimeoutMs: 300 }).getApplyStatus()).rejects.toMatchObject({ code: 'timeout' });
  });

  it('fails TLS verification for an untrusted certificate unless the staging override is set explicitly', async () => {
    mode = 'normal';
    await expect(adapter({ caPath: null }).listRules()).rejects.toMatchObject({ code: 'tls' });
    expect(await adapter({ caPath: null, allowInsecureTls: true }).listRules()).toHaveLength(1);
  });

  it('discovers capabilities from the installed OpenAPI document and fails closed for unlisted operations', async () => {
    mode = 'normal';
    const caps = await adapter().getCapabilities();
    expect(caps.openapiSource).toBe('api:/schema/openapi');
    expect(caps.createRule.enabled).toBe(false);
    expect(caps.deleteRule.enabled).toBe(false);
    await expect(adapter().createRule({ description: 'd', interface: 'opt1', protocol: 'tcp', type: 'block', source: '10.10.10.10', destination: '10.10.20.10', destinationPort: '22', log: true })).rejects.toMatchObject({ code: 'unsupported' });
  });
});
