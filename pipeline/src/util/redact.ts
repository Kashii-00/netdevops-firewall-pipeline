/**
 * Secret redaction. Registered secret values are masked wherever they appear;
 * common credential patterns are masked even when the value was never registered.
 */
const registered = new Set<string>();

export function registerSecret(value: string | undefined | null): void {
  if (value && value.length >= 6) registered.add(value);
}

export function clearRegisteredSecrets(): void {
  registered.clear();
}

const PATTERNS: Array<[RegExp, string]> = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[REDACTED PRIVATE KEY]'],
  [/(x-api-key\s*[:=]\s*)[^\s,;"']+/gi, '$1[REDACTED]'],
  [/(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s,;"']+/gi, '$1[REDACTED]'],
  [/("?(?:api[_-]?key|token|secret|password|passphrase)"?\s*[:=]\s*"?)[^\s",;}]{4,}/gi, '$1[REDACTED]'],
  [/\b(gh[pousr]_[A-Za-z0-9]{20,})\b/g, '[REDACTED GITHUB TOKEN]'],
  [/\b(github_pat_[A-Za-z0-9_]{20,})\b/g, '[REDACTED GITHUB TOKEN]'],
];

export function redact(text: string): string {
  let out = text;
  for (const secret of registered) {
    if (out.includes(secret)) out = out.split(secret).join('[REDACTED]');
  }
  for (const [re, replacement] of PATTERNS) out = out.replace(re, replacement);
  return out;
}

// eslint-disable-next-line no-control-regex
const ANSI = /\u001b\[[0-9;?]*[ -/]*[@-~]/g;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g;

/** Strip control sequences, redact secrets and bound the size of captured output. */
export function sanitizeOutput(text: string, maxLen = 8192): string {
  let out = redact(text.replace(ANSI, '').replace(/\r\n/g, '\n').replace(CONTROL, ''));
  if (out.length > maxLen) out = out.slice(0, maxLen) + `\n[truncated ${out.length - maxLen} chars]`;
  return out;
}

/** Deep-redact all strings inside a JSON-compatible value. */
export function redactDeep<T>(value: T): T {
  if (typeof value === 'string') return redact(value) as unknown as T;
  if (Array.isArray(value)) return value.map((v) => redactDeep(v)) as unknown as T;
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = /^(api[_-]?key|token|secret|password|passphrase|private[_-]?key)$/i.test(k) ? '[REDACTED]' : redactDeep(v);
    }
    return out as T;
  }
  return value;
}

export function errorMessage(err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err);
  return redact(msg).slice(0, 1000);
}
