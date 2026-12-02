import { useCallback, useEffect, useRef, useState } from 'react';
import { api, toApiError, type ApiError } from './api';

export interface ApiState<T> {
  data: T | null;
  error: ApiError | null;
  loading: boolean;
  reload: (silent?: boolean) => Promise<void>;
}

interface Options<T> {
  /** Poll interval in ms. Polling pauses while the tab is hidden and resumes (with an immediate refresh) when it is shown. */
  pollMs?: number;
  /** Polling continues only while this returns true for the latest data. */
  pollWhile?: (data: T) => boolean;
  /** Keep the previous data visible while a new path is loading (filters, pagination). */
  keepPrevious?: boolean;
}

export function useApi<T>(path: string | null, opts: Options<T> = {}): ApiState<T> {
  const { pollMs, pollWhile, keepPrevious } = opts;
  const [state, setState] = useState<{ data: T | null; error: ApiError | null; loading: boolean }>({ data: null, error: null, loading: path !== null });
  const seq = useRef(0);

  const load = useCallback(
    async (silent: boolean) => {
      if (path === null) return;
      const id = ++seq.current;
      if (!silent) setState((s) => ({ data: keepPrevious ? s.data : null, error: null, loading: true }));
      try {
        const data = await api<T>('GET', path);
        if (id === seq.current) setState({ data, error: null, loading: false });
      } catch (e) {
        if (id === seq.current) setState((s) => ({ data: s.data, error: toApiError(e), loading: false }));
      }
    },
    [path, keepPrevious],
  );

  useEffect(() => {
    void load(false);
    return () => {
      seq.current++;
    };
  }, [load]);

  const polling = pollMs !== undefined && state.data !== null && (pollWhile ? pollWhile(state.data) : true);
  useEffect(() => {
    if (!polling || pollMs === undefined) return;
    const refresh = () => {
      if (!document.hidden) void load(true);
    };
    const timer = setInterval(refresh, pollMs);
    document.addEventListener('visibilitychange', refresh);
    return () => {
      clearInterval(timer);
      document.removeEventListener('visibilitychange', refresh);
    };
  }, [polling, pollMs, load]);

  const reload = useCallback((silent = true) => load(silent), [load]);
  return { ...state, reload };
}

export function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

export function usePageTitle(title: string): void {
  useEffect(() => {
    document.title = `${title} · NetDevOps Firewall Change Pipeline`;
  }, [title]);
}
