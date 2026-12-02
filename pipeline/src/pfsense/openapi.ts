import { AdapterError, type AdapterCapabilities, type CapabilityEntry, type CreateRuleSpec } from './types.js';

/** Minimal structural view of an OpenAPI 3 document. */
export interface OpenApiDoc {
  paths?: Record<string, Record<string, unknown>>;
  components?: { schemas?: Record<string, unknown> };
}

function stripBase(p: string): string {
  return p.replace(/^\/api\/v2/, '');
}

function hasOperation(doc: OpenApiDoc | null, path: string, method: string): boolean {
  if (!doc?.paths) return false;
  for (const [p, ops] of Object.entries(doc.paths)) {
    if (stripBase(p) === path && ops && typeof ops === 'object' && method.toLowerCase() in ops) return true;
  }
  return false;
}

function findPaths(doc: OpenApiDoc | null, pattern: RegExp): string[] {
  if (!doc?.paths) return [];
  return Object.keys(doc.paths).map(stripBase).filter((p) => pattern.test(p));
}

const unsupported = (detail: string): CapabilityEntry => ({ supported: false, enabled: false, verifiedInLab: false, detail });

/**
 * Capability discovery from the *installed package's* OpenAPI document. Nothing is assumed:
 * if the document cannot be obtained, every unverified operation fails closed.
 */
export function discoverCapabilities(doc: OpenApiDoc | null, source: string, allowRuleCreate: boolean): AdapterCapabilities {
  const noDoc = 'OpenAPI document unavailable - capability cannot be established (fail closed)';
  const observed = (supported: boolean, detail: string): CapabilityEntry => ({
    supported,
    enabled: true,
    verifiedInLab: true,
    detail,
  });

  const createSupported = hasOperation(doc, '/firewall/rule', 'post');
  const deleteSupported = hasOperation(doc, '/firewall/rule', 'delete');
  const logPaths = findPaths(doc, /^\/status\/logs\/firewall$/);
  const backupPaths = findPaths(doc, /backup|config_history/i);

  const createCheck = (): CapabilityEntry => {
    if (!doc) return unsupported(noDoc);
    if (!createSupported) return unsupported('POST /firewall/rule is not present in the installed OpenAPI document');
    if (!allowRuleCreate) {
      return {
        supported: true,
        enabled: false,
        verifiedInLab: false,
        detail: 'Present in the OpenAPI document but not yet verified in the lab; set <ENV>_ALLOW_RULE_CREATE=true after reviewing the schema',
      };
    }
    try {
      buildCreateBody(doc, {
        description: 'capability-probe',
        interface: 'opt1',
        protocol: 'tcp',
        type: 'pass',
        source: '10.0.0.1',
        destination: '10.0.0.2',
        destinationPort: '80',
        log: true,
      });
    } catch (e) {
      return { supported: true, enabled: false, verifiedInLab: false, detail: (e as Error).message };
    }
    return { supported: true, enabled: true, verifiedInLab: false, detail: 'Schema accepts all fields the pipeline sends; behaviour NOT yet verified in the lab' };
  };

  const deleteCheck = (): CapabilityEntry => {
    if (!doc) return unsupported(noDoc);
    if (!deleteSupported) return unsupported('DELETE /firewall/rule is not present in the installed OpenAPI document');
    return {
      supported: true,
      enabled: allowRuleCreate,
      verifiedInLab: false,
      detail: allowRuleCreate ? 'Present in the OpenAPI document; behaviour NOT yet verified in the lab' : 'Present but disabled until rule creation is opted in',
    };
  };

  return {
    checkedAt: new Date().toISOString(),
    openapiSource: source,
    listRules: observed(true, 'GET /firewall/rules observed working (brief section 3)'),
    toggleRule: observed(true, 'PATCH /firewall/rule {id,disabled} observed working (brief section 3)'),
    applyChanges: observed(true, 'POST/GET /firewall/apply observed working (brief section 3)'),
    listStates: observed(true, 'GET /firewall/states observed working (brief section 3)'),
    deleteState: observed(true, 'DELETE /firewall/state?id= observed working (brief section 3)'),
    createRule: createCheck(),
    deleteRule: deleteCheck(),
    firewallLogs: doc
      ? logPaths.length
        ? { supported: true, enabled: true, verifiedInLab: false, detail: `Log endpoint present (${logPaths.join(', ')}); response format not verified` }
        : unsupported('No firewall log endpoint in the installed OpenAPI document')
      : unsupported(noDoc),
    configBackup: {
      supported: backupPaths.length > 0,
      enabled: false,
      verifiedInLab: false,
      detail: backupPaths.length
        ? `Possible endpoints present (${backupPaths.slice(0, 5).join(', ')}) but NOT used: the pipeline relies on rule snapshots; full XML backup/restore is a manual procedure`
        : 'No backup endpoint found in the installed OpenAPI document; full XML backup/restore is a manual procedure',
    },
  };
}

function resolveRef(doc: OpenApiDoc, node: unknown, depth = 0): Record<string, unknown> | null {
  if (!node || typeof node !== 'object' || depth > 6) return null;
  const n = node as Record<string, unknown>;
  if (typeof n.$ref === 'string') {
    const name = n.$ref.replace('#/components/schemas/', '');
    return resolveRef(doc, doc.components?.schemas?.[name], depth + 1);
  }
  if (Array.isArray(n.allOf)) {
    const merged: Record<string, unknown> = { properties: {} };
    for (const part of n.allOf) {
      const r = resolveRef(doc, part, depth + 1);
      if (r?.properties) Object.assign(merged.properties as object, r.properties as object);
    }
    return merged;
  }
  return n;
}

/**
 * Builds the POST /firewall/rule body, verifying against the installed schema that every field we send exists.
 * Interface is sent as an array when (and only when) the schema declares it as one.
 */
export function buildCreateBody(doc: OpenApiDoc | null, spec: CreateRuleSpec): Record<string, unknown> {
  if (!doc) throw new AdapterError('unsupported', 'OpenAPI document unavailable; cannot verify rule schema');
  let bodySchema: Record<string, unknown> | null = null;
  for (const [p, ops] of Object.entries(doc.paths ?? {})) {
    if (stripBase(p) !== '/firewall/rule') continue;
    const post = (ops as Record<string, unknown>).post as { requestBody?: { content?: Record<string, { schema?: unknown }> } } | undefined;
    const schema = post?.requestBody?.content?.['application/json']?.schema;
    bodySchema = resolveRef(doc, schema);
  }
  const props = (bodySchema?.properties ?? null) as Record<string, { type?: string }> | null;
  if (!props) throw new AdapterError('unsupported', 'Cannot read the request schema of POST /firewall/rule from the installed OpenAPI document');

  const body: Record<string, unknown> = {
    type: spec.type,
    interface: props.interface?.type === 'array' ? [spec.interface] : spec.interface,
    ipprotocol: 'inet',
    protocol: spec.protocol,
    source: spec.source,
    destination: spec.destination,
    destination_port: spec.destinationPort,
    descr: spec.description,
    log: spec.log,
  };
  const missing = Object.keys(body).filter((k) => !(k in props));
  if (missing.length) {
    throw new AdapterError('unsupported', `Installed POST /firewall/rule schema lacks field(s): ${missing.join(', ')}`);
  }
  return body;
}
