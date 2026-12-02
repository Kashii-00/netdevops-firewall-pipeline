import type { ValidationMessage } from './types';

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly details?: unknown,
    readonly messages?: ValidationMessage[],
    readonly correlationId?: string,
    readonly retryAfter?: number,
    // Parsed JSON body; the 502 git_failed response is a RequestDto rather than the error shape.
    readonly body?: unknown,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

export const toApiError = (e: unknown): ApiError => (e instanceof ApiError ? e : new ApiError(0, 'client_error', e instanceof Error ? e.message : String(e)));

// The CSRF token lives in memory only; it is re-fetched from /auth/me on reload.
let csrfToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;
export const setCsrfToken = (t: string | null): void => {
  csrfToken = t;
};
export const setUnauthorizedHandler = (fn: (() => void) | null): void => {
  unauthorizedHandler = fn;
};

type Method = 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Same-origin JSON call to /api. `path` is relative to /api (for example "/requests?limit=25"). */
export async function api<T>(method: Method, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (method !== 'GET' && csrfToken) headers['X-CSRF-Token'] = csrfToken;
  let res: Response;
  try {
    res = await fetch(`/api${path}`, { method, headers, credentials: 'same-origin', cache: 'no-store', body: body === undefined ? undefined : JSON.stringify(body) });
  } catch {
    throw new ApiError(0, 'network_error', 'Cannot reach the server. Check that the backend is running and try again.');
  }
  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (res.ok) return data as T;

  if (res.status === 401 && path !== '/auth/login' && path !== '/auth/me') unauthorizedHandler?.();
  const retry = Number(res.headers.get('Retry-After'));
  const e = isObj(data) ? data : {};
  throw new ApiError(
    res.status,
    typeof e.error === 'string' ? e.error : `http_${res.status}`,
    typeof e.message === 'string' ? e.message : `Request failed with HTTP ${res.status}`,
    e.details,
    Array.isArray(e.messages) ? (e.messages as ValidationMessage[]) : undefined,
    typeof e.correlation_id === 'string' ? e.correlation_id : undefined,
    Number.isFinite(retry) && retry > 0 ? retry : undefined,
    data,
  );
}
