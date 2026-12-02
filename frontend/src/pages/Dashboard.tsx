import { Link } from 'react-router-dom';
import { StatusBadge } from '../components/StatusBadge';
import { Timestamp } from '../components/Timestamp';
import { Async, Card, EmptyState, PageHeader, TableWrap } from '../components/ui';
import { shortId } from '../format';
import { useApi, usePageTitle } from '../hooks';
import type { DashboardResponse } from '../types';

type Counts = DashboardResponse['counts'];

const IN_PROGRESS = 'committing,queued,validating,deploying_staging,testing,rollback_running,deploying_target';
const TILES: Array<{ key: keyof Counts; label: string; hint?: string; to?: string }> = [
  { key: 'total', label: 'All requests', to: '/requests' },
  { key: 'pending_approval', label: 'Pending approval', to: '/requests?status=awaiting_approval' },
  { key: 'in_progress', label: 'In progress', to: `/requests?status=${IN_PROGRESS}` },
  { key: 'passed_staging', label: 'Passed staging', hint: 'Requests with a passing staging run (cumulative)' },
  { key: 'approved', label: 'Approved', hint: 'Requests that were ever approved (cumulative)' },
  { key: 'deployed', label: 'Deployed', to: '/requests?status=deployed' },
  { key: 'rejected', label: 'Rejected', to: '/requests?status=rejected' },
  { key: 'rolled_back', label: 'Rolled back', to: '/requests?status=rolled_back' },
  { key: 'needs_attention', label: 'Needs attention', hint: 'Rollback failed or needs reconciliation', to: '/requests?status=rollback_failed,needs_reconciliation' },
  { key: 'git_failed', label: 'Git failed', to: '/requests?status=git_failed' },
];

function EnvHealth({ env }: { env: DashboardResponse['environments'][number] }) {
  const unavailableTarget = env.name === 'target' && !env.ready;
  return (
    <li className="envhealth">
      <div className="envhealth__head">
        <h3 className="envhealth__name">{env.name === 'staging' ? 'Staging' : 'Target'}</h3>
        {unavailableTarget ? (
          <span className="badge badge--neutral">Unavailable (not configured)</span>
        ) : !env.ready ? (
          <span className="badge badge--neutral">Not configured</span>
        ) : env.health ? (
          <StatusBadge status={env.health.status} />
        ) : (
          <span className="badge badge--warn">Unknown</span>
        )}
      </div>
      <p className="envhealth__line">
        {unavailableTarget ? (
          'Promotion is unavailable. Nothing is simulated.'
        ) : !env.ready ? (
          'Configuration is missing or invalid.'
        ) : env.health ? (
          <>
            Last checked <Timestamp value={env.health.checked_at} /> UTC
          </>
        ) : (
          'Never checked — health status is unknown.'
        )}
      </p>
      {env.lock && (
        <p className="envhealth__line">
          Lock: {env.lock.state} by{' '}
          <Link to={`/requests/${env.lock.request_id}`}>
            <span className="mono">{shortId(env.lock.request_id)}</span>
          </Link>
          {env.lock.reason ? ` — ${env.lock.reason}` : ''}
        </p>
      )}
    </li>
  );
}

export default function Dashboard() {
  usePageTitle('Dashboard');
  const state = useApi<DashboardResponse>('/dashboard');
  return (
    <>
      <PageHeader title="Dashboard" sub="Counts and events come straight from the database. Nothing is estimated or simulated." />
      <Async state={state} what="dashboard">
        {(d) => (
          <>
            <ul className="tiles" aria-label="Request counts">
              {TILES.map((t) => (
                <li key={t.key} className={`tile${t.key === 'needs_attention' && d.counts.needs_attention > 0 ? ' tile--alert' : ''}`}>
                  {t.to ? (
                    <Link to={t.to} className="tile__link">
                      <span className="tile__n">{d.counts[t.key]}</span>
                      <span className="tile__label">{t.label}</span>
                    </Link>
                  ) : (
                    <div className="tile__link">
                      <span className="tile__n">{d.counts[t.key]}</span>
                      <span className="tile__label">{t.label}</span>
                    </div>
                  )}
                  {t.hint && <span className="tile__hint">{t.hint}</span>}
                </li>
              ))}
            </ul>
            <p className="muted small">
              Generated <Timestamp value={d.generated_at} label />
            </p>
            <div className="grid grid--2">
              <Card title="Recent activity">
                {d.recent_activity.length === 0 ? (
                  <EmptyState title="No audit events recorded yet." />
                ) : (
                  <TableWrap label="Recent audit events">
                    <thead>
                      <tr>
                        <th scope="col">Time (UTC)</th>
                        <th scope="col">Actor</th>
                        <th scope="col">Action</th>
                        <th scope="col">Object</th>
                      </tr>
                    </thead>
                    <tbody>
                      {d.recent_activity.map((a) => (
                        <tr key={a.id}>
                          <td>
                            <Timestamp value={a.timestamp_utc} />
                          </td>
                          <td>{a.actor}</td>
                          <td className="mono">{a.action}</td>
                          <td>
                            {a.object_type === 'request' && a.object_id ? (
                              <Link to={`/requests/${a.object_id}`}>
                                request <span className="mono">{shortId(a.object_id)}</span>
                              </Link>
                            ) : (
                              <span>
                                {a.object_type}
                                {a.object_id ? <span className="mono"> {shortId(a.object_id)}</span> : null}
                              </span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </TableWrap>
                )}
              </Card>
              <Card title="Environment health" actions={<Link to="/environments">Firewall Environments</Link>}>
                {d.environments.length === 0 ? (
                  <EmptyState title="No environments reported." />
                ) : (
                  <ul className="envhealth-list">
                    {d.environments.map((e) => (
                      <EnvHealth key={e.name} env={e} />
                    ))}
                  </ul>
                )}
              </Card>
            </div>
          </>
        )}
      </Async>
    </>
  );
}
