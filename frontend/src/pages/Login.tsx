import { useState, type FormEvent } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { toApiError, type ApiError } from '../api';
import { useAuth } from '../auth';
import { ErrorBox, Notice, Spinner } from '../components/ui';
import { usePageTitle } from '../hooks';

export default function Login() {
  usePageTitle('Sign in');
  const { user, loading, needsSetup, error: authError, login } = useAuth();
  const nav = useNavigate();
  const loc = useLocation();
  const from = (loc.state as { from?: string } | null)?.from ?? '/';
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  if (!loading && user) return <Navigate to={from} replace />;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await login(username, password);
      nav(from, { replace: true });
    } catch (err) {
      setError(toApiError(err));
      setPassword('');
      setBusy(false);
    }
  };

  return (
    <div className="login">
      <a className="skip-link" href="#login-form">
        Skip to sign-in form
      </a>
      <main className="login__card">
        <h1 className="login__title">NetDevOps Firewall Change Pipeline</h1>
        <p className="muted">Sign in to request, test and approve firewall changes.</p>
        {loading ? (
          <Spinner label="Checking your session…" />
        ) : (
          <>
            {needsSetup && (
              <Notice tone="warn" title="Setup required" live>
                <p>
                  No users exist yet. On the management host run: <code>npm run user:create</code>
                </p>
              </Notice>
            )}
            {authError && <ErrorBox error={authError} title="Could not check your session" />}
            <form id="login-form" onSubmit={(e) => void submit(e)} className="form">
              <div className="field">
                <label htmlFor="username">Username</label>
                <input id="username" name="username" type="text" autoComplete="username" autoCapitalize="none" spellCheck={false} required maxLength={64} value={username} onChange={(e) => setUsername(e.target.value)} />
              </div>
              <div className="field">
                <label htmlFor="password">Password</label>
                <input id="password" name="password" type="password" autoComplete="current-password" required maxLength={200} value={password} onChange={(e) => setPassword(e.target.value)} />
              </div>
              <div aria-live="assertive">
                {error &&
                  (error.status === 429 ? (
                    <Notice tone="warn" title="Too many failed attempts" live>
                      <p>{error.message}</p>
                      {error.retryAfter !== undefined && !error.message.includes(String(error.retryAfter)) && <p>Retry in {error.retryAfter} seconds.</p>}
                    </Notice>
                  ) : (
                    <ErrorBox error={error} title="Sign-in failed" />
                  ))}
              </div>
              <button type="submit" className="btn btn--primary btn--block" disabled={busy || username === '' || password === ''}>
                {busy ? 'Signing in…' : 'Sign in'}
              </button>
            </form>
          </>
        )}
      </main>
    </div>
  );
}
