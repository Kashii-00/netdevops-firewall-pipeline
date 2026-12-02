import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { api, setCsrfToken, setUnauthorizedHandler, toApiError, type ApiError } from './api';
import type { LoginResponse, MeResponse, SessionUser } from './types';

interface AuthValue {
  user: SessionUser | null;
  loading: boolean;
  needsSetup: boolean;
  error: ApiError | null;
  /** True after an explicit log-out, so the next sign-in does not return to the previous user's page. */
  loggedOut: boolean;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<SessionUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [needsSetup, setNeedsSetup] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [loggedOut, setLoggedOut] = useState(false);

  const clear = useCallback(() => {
    setCsrfToken(null);
    setUser(null);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(clear);
    let cancelled = false;
    api<MeResponse>('GET', '/auth/me')
      .then((me) => {
        if (cancelled) return;
        if (me.authenticated && me.user) {
          setCsrfToken(me.csrf_token ?? null);
          setUser(me.user);
        } else {
          setNeedsSetup(me.needs_setup === true);
        }
      })
      .catch((e: unknown) => !cancelled && setError(toApiError(e)))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
      setUnauthorizedHandler(null);
    };
  }, [clear]);

  const login = useCallback(async (username: string, password: string) => {
    const r = await api<LoginResponse>('POST', '/auth/login', { username, password });
    setCsrfToken(r.csrf_token);
    setError(null);
    setNeedsSetup(false);
    setLoggedOut(false);
    setUser(r.user);
  }, []);

  const logout = useCallback(async () => {
    setLoggedOut(true);
    try {
      await api<{ ok: boolean }>('POST', '/auth/logout');
    } finally {
      clear();
    }
  }, [clear]);

  const value = useMemo(() => ({ user, loading, needsSetup, error, loggedOut, login, logout }), [user, loading, needsSetup, error, loggedOut, login, logout]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthValue {
  const v = useContext(AuthContext);
  if (!v) throw new Error('useAuth must be used inside AuthProvider');
  return v;
}
