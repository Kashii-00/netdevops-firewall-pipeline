import { Link } from 'react-router-dom';
import { RunLink } from '../components/RequestParts';
import { StatusBadge } from '../components/StatusBadge';
import { Timestamp } from '../components/Timestamp';
import { Async, EmptyState, PageHeader, TableWrap } from '../components/ui';
import { modeLabel, shortId, shortSha } from '../format';
import { useApi, usePageTitle } from '../hooks';
import type { RunListItem } from '../types';

export default function Pipelines() {
  usePageTitle('Pipelines');
  const state = useApi<{ items: RunListItem[] }>('/runs', { pollMs: 5000, pollWhile: (d) => d.items.some((r) => r.status === 'running') });
  return (
    <>
      <PageHeader title="Pipelines" sub="Pipeline runs recorded by the backend (most recent 100). Local worker runs are labelled as such: they are not GitHub Actions runs." />
      <Async state={state} what="pipeline runs">
        {(d) =>
          d.items.length === 0 ? (
            <EmptyState title="No pipeline runs have been recorded yet.">Runs appear here after a change request has been submitted.</EmptyState>
          ) : (
            <TableWrap label="Pipeline runs">
              <thead>
                <tr>
                  <th scope="col">Run</th>
                  <th scope="col">Request</th>
                  <th scope="col">Kind</th>
                  <th scope="col">Environment</th>
                  <th scope="col">Mode</th>
                  <th scope="col">Status</th>
                  <th scope="col">Stage</th>
                  <th scope="col">Outcome</th>
                  <th scope="col">Commit</th>
                  <th scope="col">Started (UTC)</th>
                  <th scope="col">Finished (UTC)</th>
                  <th scope="col">External run</th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((r) => (
                  <tr key={r.id}>
                    <td>
                      <Link to={`/pipelines/${r.id}`} className="mono" aria-label={`Open run ${r.id}`}>
                        {shortId(r.id)}
                      </Link>
                    </td>
                    <td>
                      <Link to={`/requests/${r.request_id}`} className="mono">
                        {shortId(r.request_id)}
                      </Link>
                      {r.rule && <div className="muted small">{r.rule}</div>}
                    </td>
                    <td>{r.kind}</td>
                    <td>{r.environment}</td>
                    <td>{modeLabel(r.mode)}</td>
                    <td>
                      <StatusBadge status={r.status} />
                    </td>
                    <td>{r.stage}</td>
                    <td>{r.outcome ?? '—'}</td>
                    <td className="mono">{shortSha(r.commit_sha)}</td>
                    <td>
                      <Timestamp value={r.started_at} />
                    </td>
                    <td>
                      <Timestamp value={r.finished_at} />
                    </td>
                    <td>
                      <RunLink run={r} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </TableWrap>
          )
        }
      </Async>
    </>
  );
}
