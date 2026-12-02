import { useState } from 'react';
import { api, toApiError, type ApiError } from '../api';
import { useAuth } from '../auth';
import { CheckResult, EnvConfigView, LockInfo } from '../components/EnvParts';
import { StatusBadge } from '../components/StatusBadge';
import { Async, Card, ErrorBox, Notice, PageHeader, Spinner } from '../components/ui';
import { useApi, usePageTitle } from '../hooks';
import type { CheckDetail, EnvironmentInfo } from '../types';

function EnvCard({ env, canCheck, onChecked }: { env: EnvironmentInfo; canCheck: boolean; onChecked: () => void }) {
  const [fresh, setFresh] = useState<CheckDetail | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const isTarget = env.name === 'target';
  const title = isTarget ? 'Target firewall' : 'Staging firewall';

  const check = async () => {
    setBusy(true);
    setError(null);
    try {
      setFresh(await api<CheckDetail>('POST', `/environments/${env.name}/check`));
      onChecked();
    } catch (e) {
      setError(toApiError(e));
    } finally {
      setBusy(false);
    }
  };

  const shown = fresh ?? env.health?.detail ?? null;
  return (
    <Card
      title={title}
      headingId={`env-${env.name}`}
      actions={
        env.ready && canCheck ? (
          <button type="button" className="btn btn--primary" onClick={() => void check()} disabled={busy}>
            {busy ? 'Checking…' : 'Check now'}
          </button>
        ) : undefined
      }
    >
      {env.role && <p className="muted">{env.role}</p>}
      {!env.ready ? (
        <>
          <Notice tone="warn" title={isTarget ? 'Promotion unavailable - not configured' : 'Not configured'}>
            {isTarget ? 'No target firewall is set up, so nothing can be promoted and nothing is simulated.' : 'The staging firewall is not configured, so changes cannot be validated or tested.'}
          </Notice>
          {env.errors && env.errors.length > 0 && (
            <>
              <h3 className="h3">Configuration errors</h3>
              <ul>
                {env.errors.map((e) => (
                  <li key={e}>{e}</li>
                ))}
              </ul>
            </>
          )}
        </>
      ) : (
        <>
          {isTarget && env.promotion && <p>Promotion: {env.promotion}</p>}
          <EnvConfigView env={env} />
        </>
      )}
      <LockInfo lock={env.lock} />
      <h3 className="h3">Last health check</h3>
      <div aria-live="polite">
        {busy && <Spinner label="Running a live read-only check…" />}
        {error && <ErrorBox error={error} title="The check could not be completed" />}
        {!env.ready && !shown && <p className="muted">No check is possible until the environment is configured.</p>}
        {env.ready && !shown && !busy && (
          <p>
            <StatusBadge status="unknown" /> API status is unknown: this environment has never been checked.{canCheck ? ' Press “Check now”.' : ' An approver or administrator can run a check.'}
          </p>
        )}
      </div>
      {shown && <CheckResult detail={shown} />}
      {!canCheck && env.ready && <p className="muted small">Only approvers and administrators can run live checks.</p>}
    </Card>
  );
}

export default function Environments() {
  usePageTitle('Firewall Environments');
  const { user } = useAuth();
  const state = useApi<{ items: EnvironmentInfo[] }>('/environments');
  const canCheck = user?.role === 'approver' || user?.role === 'administrator';
  return (
    <>
      <PageHeader title="Firewall Environments" sub="Configuration is shown without secrets. Checks are live, read-only calls made by the backend; the browser never contacts a firewall." />
      <Async state={state} what="environments">
        {(d) => (
          <div className="stack">
            {d.items.map((e) => (
              <EnvCard key={e.name} env={e} canCheck={canCheck} onChecked={() => void state.reload(true)} />
            ))}
          </div>
        )}
      </Async>
    </>
  );
}
