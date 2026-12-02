import { EnvConfigView } from '../components/EnvParts';
import { StatusBadge } from '../components/StatusBadge';
import { Async, Card, KeyValue, Notice, PageHeader } from '../components/ui';
import { useApi, usePageTitle } from '../hooks';
import type { SettingsResponse } from '../types';

export default function Settings() {
  usePageTitle('Settings');
  const state = useApi<SettingsResponse>('/settings');
  return (
    <>
      <PageHeader title="Settings" sub="Read-only, non-secret configuration of the running system." />
      <Async state={state} what="settings">
        {(s) => (
          <>
            <Notice tone="warn" title="Unavailable / not implemented">
              <ul>
                {s.unavailable_features.map((f) => (
                  <li key={f}>{f}</li>
                ))}
              </ul>
            </Notice>
            <Notice tone="info" title="Secrets are not shown">
              {s.note} Secrets cannot be read through the UI; change them in the server environment and restart the backend.
            </Notice>
            <div className="grid grid--2">
              <Card title="Application">
                <KeyValue data={s.app} />
              </Card>
              <Card title="Git">
                <KeyValue data={s.git} />
              </Card>
              <Card title="Pipeline">
                <KeyValue data={s.pipeline} />
              </Card>
              <Card title="Terminal request statuses">
                <p className="muted small">Requests in these statuses are final and no further automatic action happens.</p>
                <ul className="badge-list">
                  {s.terminal_statuses.map((t) => (
                    <li key={t}>
                      <StatusBadge status={t} />
                    </li>
                  ))}
                </ul>
              </Card>
            </div>
            {s.environments.map((env) => (
              <Card key={env.name} title={`Environment: ${env.name}`} headingId={`settings-env-${env.name}`}>
                {env.ready ? (
                  <EnvConfigView env={env} />
                ) : (
                  <>
                    <Notice tone="warn" title={env.name === 'target' ? 'Unavailable (not configured)' : 'Not configured'} />
                    <ul>
                      {(env.errors ?? []).map((e) => (
                        <li key={e}>{e}</li>
                      ))}
                    </ul>
                  </>
                )}
              </Card>
            ))}
          </>
        )}
      </Async>
    </>
  );
}
