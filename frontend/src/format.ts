export const shortId = (id: string): string => id.slice(0, 8);
export const shortSha = (sha: string | null | undefined): string => (sha ? sha.slice(0, 7) : '—');
export const shortHash = (h: string | null | undefined): string => (h ? h.slice(0, 12) : '—');
export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** All times are shown in UTC, e.g. 2026-12-01 19:57:52Z. Unparseable input is shown unchanged. */
export function formatUtc(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : `${d.toISOString().slice(0, 19).replace('T', ' ')}Z`;
}

export function formatMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return '—';
  if (ms < 1000) return `${ms} ms`;
  const s = ms / 1000;
  return s < 60 ? `${s.toFixed(1)} s` : `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`;
}

export function durationBetween(start: string, end: string | null): string {
  if (!end) return '—';
  const ms = new Date(end).getTime() - new Date(start).getTime();
  return Number.isFinite(ms) && ms >= 0 ? formatMs(ms) : '—';
}

/** Only http(s) URLs coming from the server are ever rendered as links. */
export function safeHttpUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.href : null;
  } catch {
    return null;
  }
}

export const humanize = (s: string): string => {
  const t = s.replace(/[_-]+/g, ' ').trim();
  return t.charAt(0).toUpperCase() + t.slice(1);
};

export const OPERATION_LABELS: Record<string, string> = {
  enable_rule: 'Enable managed rule',
  disable_rule: 'Disable managed rule',
  create_rule: 'Create managed rule',
};
export const operationLabel = (op: string): string => OPERATION_LABELS[op] ?? op;

export const modeLabel = (mode: string): string => (mode === 'local' ? 'Local worker run (not GitHub Actions)' : mode === 'github' ? 'GitHub Actions run' : mode);

export function fmtValue(v: unknown): string {
  if (v === null || v === undefined || v === '') return '—';
  if (Array.isArray(v)) return v.length ? v.map(fmtValue).join(', ') : '—';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

export const plural = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;
