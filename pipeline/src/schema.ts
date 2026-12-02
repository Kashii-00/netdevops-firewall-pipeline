import { z } from 'zod';
import { canonicalize, sha256Hex } from './util/canonical.js';
import { parseCidr, parsePortSpec } from './util/net.js';

export const PAYLOAD_SCHEMA_VERSION = 1;
export const OPERATIONS = ['enable_rule', 'disable_rule', 'create_rule'] as const;
export type Operation = (typeof OPERATIONS)[number];
export const EXPECTATIONS = ['allow', 'deny', 'unchanged'] as const;
export type Expectation = (typeof EXPECTATIONS)[number];

// eslint-disable-next-line no-control-regex
const NO_CONTROL = /^[^\u0000-\u0008\u000b-\u001f\u007f]*$/;
const printable = (max: number, min = 1) =>
  z.string().min(min).max(max).regex(NO_CONTROL, 'must not contain control characters');

const endpointSchema = z
  .object({
    address: z.string().min(1).max(64),
    port: z.string().max(11).nullable(),
  })
  .strict();

const ruleSchema = z
  .object({
    interface: z.string().regex(/^[a-z][a-z0-9_]{0,19}$/i, 'must be a pfSense interface id such as opt1'),
    ip_version: z.literal('ipv4'),
    protocol: z.enum(['tcp', 'udp', 'icmp']),
    source: endpointSchema,
    destination: endpointSchema,
    action: z.enum(['pass', 'block']),
    log: z.boolean(),
  })
  .strict();

const managedRuleSchema = z
  .object({
    description: printable(120, 8).regex(/^[^\r\n\t]+$/, 'must be a single line'),
    tracker: z.string().regex(/^\d{1,12}$/, 'tracker must be numeric').nullable(),
  })
  .strict();

const expectedSchema = z
  .object({
    http: z.enum(EXPECTATIONS),
    ssh: z.enum(EXPECTATIONS),
    revocation_test: z.boolean(),
  })
  .strict();

const baseShape = {
  operation: z.enum(OPERATIONS),
  managed_rule: managedRuleSchema,
  rule: ruleSchema,
  reason: z.string().trim().min(5).max(500).regex(NO_CONTROL, 'must not contain control characters'),
  justification: z.string().trim().min(10).max(2000).regex(/^[^\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]*$/, 'must not contain control characters'),
  expected: expectedSchema,
  scenario_label: z.string().trim().max(200).regex(NO_CONTROL, 'must not contain control characters').nullable(),
};

function refineAddressesAndPorts(
  p: { rule: z.infer<typeof ruleSchema> },
  ctx: z.RefinementCtx,
): void {
  for (const side of ['source', 'destination'] as const) {
    const ep = p.rule[side];
    const c = parseCidr(ep.address);
    if (!c) {
      ctx.addIssue({ code: 'custom', path: ['rule', side, 'address'], message: `"${ep.address}" is not a valid IPv4 address or CIDR` });
    } else if (c.hostBitsSet) {
      ctx.addIssue({ code: 'custom', path: ['rule', side, 'address'], message: `"${ep.address}" has host bits set for its prefix length` });
    }
    const port = parsePortSpec(ep.port);
    if (port === null) {
      ctx.addIssue({ code: 'custom', path: ['rule', side, 'port'], message: `"${ep.port}" is not a valid port or range (1-65535)` });
    }
  }
}

/** Canonical request payload, schema version 1. Unknown fields are rejected. */
export const requestPayloadSchema = z
  .object({
    schema_version: z.literal(PAYLOAD_SCHEMA_VERSION),
    request_id: z.string().uuid(),
    revision: z.number().int().min(1).max(999),
    environment: z.literal('staging'),
    ...baseShape,
    requested_by: z.object({ user_id: z.string().min(1).max(64), username: z.string().min(1).max(64) }).strict(),
    created_at: z.string().datetime(),
  })
  .strict()
  .superRefine(refineAddressesAndPorts);

export type RequestPayload = z.infer<typeof requestPayloadSchema>;

/** What the portal form submits; the server adds identity, id, revision, timestamps. */
export const requestDraftSchema = z
  .object({
    ...baseShape,
    managed_rule: z
      .object({
        description: printable(120).nullable(),
        tracker: z.string().regex(/^\d{1,12}$/, 'tracker must be numeric').nullable(),
      })
      .strict(),
  })
  .strict()
  .superRefine(refineAddressesAndPorts);

export type RequestDraft = z.infer<typeof requestDraftSchema>;

export interface ValidationMessage {
  severity: 'error' | 'warning' | 'info';
  code: string;
  message: string;
  path?: string;
}

export function zodIssuesToMessages(error: z.ZodError): ValidationMessage[] {
  return error.issues.map((i) => ({
    severity: 'error' as const,
    code: i.code === 'unrecognized_keys' ? 'UNKNOWN_FIELD' : 'SCHEMA',
    message: i.code === 'unrecognized_keys' ? `Unknown field(s): ${((i as { keys?: string[] }).keys ?? []).join(', ')}` : i.message,
    path: i.path.map(String).join('.'),
  }));
}

export function parsePayload(input: unknown): { ok: true; payload: RequestPayload } | { ok: false; messages: ValidationMessage[] } {
  const r = requestPayloadSchema.safeParse(input);
  return r.success ? { ok: true, payload: r.data } : { ok: false, messages: zodIssuesToMessages(r.error) };
}

export function canonicalPayloadText(payload: RequestPayload): string {
  return canonicalize(payload);
}

export function payloadHash(payload: RequestPayload): string {
  return sha256Hex(canonicalPayloadText(payload));
}

export function changeFilePath(requestId: string, revision: number): string {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(requestId)) throw new Error('invalid request id');
  if (!Number.isInteger(revision) || revision < 1 || revision > 999) throw new Error('invalid revision');
  return `changes/${requestId.toLowerCase()}/${revision}.json`;
}

export const CHANGE_FILE_RE = /^changes\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\/([1-9][0-9]{0,2})\.json$/;

/**
 * Parses the exact bytes of a committed change file and proves it is canonical.
 * Used by the pipeline to revalidate independently of whatever the web tier did.
 */
export function parseCommittedChange(path: string, text: string): { ok: true; payload: RequestPayload; hash: string } | { ok: false; messages: ValidationMessage[] } {
  const m = CHANGE_FILE_RE.exec(path);
  if (!m) return { ok: false, messages: [{ severity: 'error', code: 'BAD_PATH', message: `Path "${path}" is not changes/<uuid>/<revision>.json` }] };
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    return { ok: false, messages: [{ severity: 'error', code: 'BAD_JSON', message: 'Committed change file is not valid JSON' }] };
  }
  const parsed = parsePayload(json);
  if (!parsed.ok) return parsed;
  const p = parsed.payload;
  const messages: ValidationMessage[] = [];
  if (p.request_id !== m[1] || String(p.revision) !== m[2]) {
    messages.push({ severity: 'error', code: 'PATH_MISMATCH', message: 'request_id/revision inside the file do not match its path' });
  }
  if (canonicalPayloadText(p) !== text) {
    messages.push({ severity: 'error', code: 'NOT_CANONICAL', message: 'File content is not the canonical serialisation of its payload' });
  }
  if (messages.length) return { ok: false, messages };
  return { ok: true, payload: p, hash: sha256Hex(text) };
}
