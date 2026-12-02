import fs from 'node:fs';
import https from 'node:https';
import { z } from 'zod';
import type { EnvironmentConfig } from '../config.js';
import { redact, registerSecret } from '../util/redact.js';
import { discoverCapabilities, buildCreateBody, type OpenApiDoc } from './openapi.js';
import { normalizeRules, normalizeStates } from './rules.js';
import {
  AdapterError,
  type AdapterCapabilities,
  type ApplyStatus,
  type CreateRuleSpec,
  type FirewallAdapter,
  type FirewallState,
  type NormalizedRule,
} from './types.js';

type Method = 'GET' | 'POST' | 'PATCH' | 'DELETE';

const applyStatusSchema = z.object({ applied: z.boolean(), pending_subsystems: z.array(z.string()) }).passthrough();

const TLS_CODES = new Set([
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'CERT_HAS_EXPIRED',
  'ERR_TLS_CERT_ALTNAME_INVALID',
  'CERT_NOT_YET_VALID',
]);

export interface RestClientOptions {
  sleep?: (ms: number) => Promise<void>;
  applyPollAttempts?: number;
  applyPollIntervalMs?: number;
}

/**
 * pfSense REST API v2 adapter (pfSense-pkg-RESTAPI). Server-side only.
 * Every response is checked for HTTP status AND the JSON envelope AND the data shape.
 * Mutations are never retried automatically.
 */
export class PfSenseRestAdapter implements FirewallAdapter {
  readonly name = 'pfsense-rest-v2';
  readonly isMock = false;
  readonly environment;
  private readonly ca: Buffer | undefined;
  private readonly url: URL;
  private readonly sleep: (ms: number) => Promise<void>;
  private capabilityCache: { doc: OpenApiDoc | null; caps: AdapterCapabilities } | null = null;

  constructor(
    private readonly cfg: EnvironmentConfig,
    private readonly opts: RestClientOptions = {},
  ) {
    this.environment = cfg.name;
    registerSecret(cfg.apiKey);
    this.url = new URL(cfg.apiBase);
    this.ca = cfg.caPath ? fs.readFileSync(cfg.caPath) : undefined;
    this.sleep = opts.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  }

  private request(method: Method, path: string, o: { query?: Record<string, string | number>; body?: unknown } = {}): Promise<unknown> {
    const u = new URL(this.cfg.apiBase + path);
    for (const [k, v] of Object.entries(o.query ?? {})) u.searchParams.set(k, String(v));
    const payload = o.body === undefined ? undefined : JSON.stringify(o.body);
    const label = `${method} ${path}`;

    return new Promise((resolve, reject) => {
      const req = https.request(
        {
          method,
          hostname: this.url.hostname,
          port: this.url.port || 443,
          path: u.pathname + u.search,
          agent: false,
          ca: this.ca,
          rejectUnauthorized: !this.cfg.allowInsecureTls,
          servername: this.cfg.tlsServername ?? undefined,
          timeout: this.cfg.apiTimeoutMs,
          headers: {
            'X-API-Key': this.cfg.apiKey,
            Accept: 'application/json',
            ...(payload !== undefined ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}),
          },
        },
        (res) => {
          const chunks: Buffer[] = [];
          let size = 0;
          res.on('data', (c: Buffer) => {
            size += c.length;
            if (size > 20 * 1024 * 1024) {
              req.destroy(new Error('response too large'));
              return;
            }
            chunks.push(c);
          });
          res.on('end', () => {
            try {
              resolve(this.unwrap(label, res.statusCode ?? 0, Buffer.concat(chunks).toString('utf8')));
            } catch (e) {
              reject(e);
            }
          });
          res.on('error', (e) => reject(this.mapNetworkError(label, e)));
        },
      );
      req.on('timeout', () => req.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT_APP' })));
      req.on('error', (e) => reject(this.mapNetworkError(label, e)));
      if (payload !== undefined) req.write(payload);
      req.end();
    });
  }

  private mapNetworkError(label: string, e: Error): AdapterError {
    const code = (e as NodeJS.ErrnoException).code ?? '';
    if (code === 'ETIMEDOUT_APP' || code === 'ETIMEDOUT') return new AdapterError('timeout', `${label}: no response within ${this.cfg.apiTimeoutMs} ms`);
    if (TLS_CODES.has(code)) {
      return new AdapterError(
        'tls',
        `${label}: TLS verification failed (${code}). Provide the trusted lab CA via CA path, set the TLS servername to a name in the certificate, or (staging only) explicitly enable the insecure override.`,
      );
    }
    return new AdapterError('unreachable', redact(`${label}: ${code || 'network error'} ${e.message}`).slice(0, 300));
  }

  private unwrap(label: string, status: number, text: string): unknown {
    let json: unknown;
    try {
      json = JSON.parse(text);
    } catch {
      throw new AdapterError('envelope', `${label}: HTTP ${status} with a non-JSON body`, status);
    }
    const env = json as { code?: unknown; status?: unknown; message?: unknown; response_id?: unknown; data?: unknown };
    if (status === 401 || status === 403) throw new AdapterError('auth', `${label}: HTTP ${status} - API key missing, invalid or not authorised`, status);
    if (status < 200 || status >= 300) {
      const msg = typeof env?.message === 'string' ? redact(env.message).slice(0, 200) : 'no message';
      throw new AdapterError('http', `${label}: HTTP ${status} (${typeof env?.response_id === 'string' ? env.response_id : 'unknown'}): ${msg}`, status);
    }
    if (!env || typeof env !== 'object' || env.code !== status || env.status !== 'ok') {
      throw new AdapterError('envelope', `${label}: HTTP ${status} but the JSON envelope is not {code:${status}, status:"ok"}`, status);
    }
    return env.data ?? null;
  }

  async getApplyStatus(): Promise<ApplyStatus> {
    const data = await this.request('GET', '/firewall/apply');
    const parsed = applyStatusSchema.safeParse(data);
    if (!parsed.success) throw new AdapterError('shape', 'GET /firewall/apply: data is not {applied:boolean, pending_subsystems:string[]}');
    return { applied: parsed.data.applied, pendingSubsystems: parsed.data.pending_subsystems };
  }

  async applyChanges(): Promise<void> {
    await this.request('POST', '/firewall/apply');
    const attempts = this.opts.applyPollAttempts ?? 15;
    const interval = this.opts.applyPollIntervalMs ?? 1000;
    let last: ApplyStatus | null = null;
    for (let i = 0; i < attempts; i++) {
      last = await this.getApplyStatus();
      if (last.applied && last.pendingSubsystems.length === 0) return;
      await this.sleep(interval);
    }
    throw new AdapterError('apply', `Apply not confirmed after ${attempts} checks (applied=${last?.applied}, pending=${last?.pendingSubsystems.join(',') || 'none'})`);
  }

  async listRules(): Promise<NormalizedRule[]> {
    return normalizeRules(await this.request('GET', '/firewall/rules'));
  }

  async setRuleDisabled(id: number, disabled: boolean): Promise<{ echoedTracker: string | null; echoedDescr: string | null }> {
    const data = await this.request('PATCH', '/firewall/rule', { body: { id, disabled } });
    const d = (data && typeof data === 'object' ? data : {}) as Record<string, unknown>;
    return {
      echoedTracker: d.tracker === undefined || d.tracker === null ? null : String(d.tracker),
      echoedDescr: typeof d.descr === 'string' ? d.descr : null,
    };
  }

  async listStates(): Promise<FirewallState[]> {
    return normalizeStates(await this.request('GET', '/firewall/states'));
  }

  async deleteState(id: number): Promise<{ echoedSource: string | null; echoedDestination: string | null }> {
    const data = await this.request('DELETE', '/firewall/state', { query: { id } });
    const d = (data && typeof data === 'object' ? data : {}) as Record<string, unknown>;
    return {
      echoedSource: typeof d.source === 'string' ? d.source : null,
      echoedDestination: typeof d.destination === 'string' ? d.destination : null,
    };
  }

  async getCapabilities(): Promise<AdapterCapabilities> {
    if (this.capabilityCache) return this.capabilityCache.caps;
    const doc = await this.loadOpenApi();
    const caps = discoverCapabilities(doc.doc, doc.source, this.cfg.allowRuleCreate);
    this.capabilityCache = { doc: doc.doc, caps };
    return caps;
  }

  private async loadOpenApi(): Promise<{ doc: OpenApiDoc | null; source: string }> {
    if (this.cfg.openapiFile) {
      try {
        return { doc: JSON.parse(fs.readFileSync(this.cfg.openapiFile, 'utf8')) as OpenApiDoc, source: `file:${this.cfg.openapiFile}` };
      } catch (e) {
        return { doc: null, source: `file:${this.cfg.openapiFile} (unreadable: ${(e as Error).message})` };
      }
    }
    try {
      const data = (await this.requestRawJson('GET', this.cfg.openapiPath)) as OpenApiDoc;
      return { doc: data, source: `api:${this.cfg.openapiPath}` };
    } catch (e) {
      return { doc: null, source: `api:${this.cfg.openapiPath} (unavailable: ${e instanceof Error ? e.message : String(e)})` };
    }
  }

  /** The OpenAPI document is not wrapped in the {code,status,data} envelope; fetch and parse it directly. */
  private requestRawJson(method: Method, path: string): Promise<unknown> {
    const label = `${method} ${path}`;
    return new Promise((resolve, reject) => {
      const req = https.request(
        {
          method,
          hostname: this.url.hostname,
          port: this.url.port || 443,
          path: this.cfg.apiBase.replace(/^https:\/\/[^/]+/, '') + path,
          agent: false,
          ca: this.ca,
          rejectUnauthorized: !this.cfg.allowInsecureTls,
          servername: this.cfg.tlsServername ?? undefined,
          timeout: this.cfg.apiTimeoutMs,
          headers: { 'X-API-Key': this.cfg.apiKey, Accept: 'application/json' },
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('end', () => {
            if ((res.statusCode ?? 0) < 200 || (res.statusCode ?? 0) >= 300) {
              reject(new AdapterError('http', `${label}: HTTP ${res.statusCode}`, res.statusCode));
              return;
            }
            try {
              resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
            } catch {
              reject(new AdapterError('envelope', `${label}: body is not JSON`));
            }
          });
        },
      );
      req.on('timeout', () => req.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT_APP' })));
      req.on('error', (e) => reject(this.mapNetworkError(label, e)));
      req.end();
    });
  }

  async createRule(spec: CreateRuleSpec): Promise<{ id: number | null; tracker: string | null }> {
    const caps = await this.getCapabilities();
    if (!caps.createRule.enabled) throw new AdapterError('unsupported', `Rule creation is not available: ${caps.createRule.detail}`);
    const doc = this.capabilityCache?.doc;
    const body = buildCreateBody(doc ?? null, spec); // throws AdapterError('unsupported') on any unknown field
    const data = await this.request('POST', '/firewall/rule', { body });
    const d = (data && typeof data === 'object' ? data : {}) as Record<string, unknown>;
    return {
      id: typeof d.id === 'number' ? d.id : null,
      tracker: d.tracker === undefined || d.tracker === null ? null : String(d.tracker),
    };
  }

  async deleteRule(id: number): Promise<void> {
    const caps = await this.getCapabilities();
    if (!caps.deleteRule.enabled) throw new AdapterError('unsupported', `Rule deletion is not available: ${caps.deleteRule.detail}`);
    await this.request('DELETE', '/firewall/rule', { query: { id } });
  }

  async getFirewallLogLines(): Promise<string[] | null> {
    const caps = await this.getCapabilities();
    if (!caps.firewallLogs.supported) return null;
    const data = await this.request('GET', '/status/logs/firewall');
    if (!Array.isArray(data)) throw new AdapterError('shape', 'firewall log response data is not an array');
    return data.map((e) => (typeof e === 'string' ? e : JSON.stringify(e)));
  }
}
