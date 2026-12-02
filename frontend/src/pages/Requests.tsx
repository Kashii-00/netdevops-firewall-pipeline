import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { StatusBadge, statusLabel } from '../components/StatusBadge';
import { Timestamp } from '../components/Timestamp';
import { Async, EmptyState, PageHeader, Pager, TableWrap } from '../components/ui';
import { operationLabel, shortId, shortSha } from '../format';
import { useApi, useDebounced, usePageTitle } from '../hooks';
import { REQUEST_STATUSES, type RequestList } from '../types';
import { useAuth } from '../auth';

const LIMIT = 25;

export default function Requests() {
  usePageTitle('Requests');
  const { user } = useAuth();
  const [params, setParams] = useSearchParams();
  const statuses = (params.get('status') ?? '').split(',').filter((s) => (REQUEST_STATUSES as readonly string[]).includes(s));
  const mine = params.get('mine') === 'true';
  const offset = Math.max(0, Number(params.get('offset')) || 0);
  const urlQ = params.get('q') ?? '';
  const [q, setQ] = useState(urlQ);
  const debouncedQ = useDebounced(q, 400);

  const update = (changes: Record<string, string | null>, resetOffset = true) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(changes)) {
      if (v === null || v === '') next.delete(k);
      else next.set(k, v);
    }
    if (resetOffset && !('offset' in changes)) next.delete('offset');
    setParams(next, { replace: true });
  };

  useEffect(() => {
    if (debouncedQ.trim() !== urlQ) update({ q: debouncedQ.trim() });
  }, [debouncedQ]);

  // Follow external URL changes (dashboard links, nav click) without disturbing text being typed.
  useEffect(() => {
    setQ((prev) => (prev.trim() === urlQ ? prev : urlQ));
  }, [urlQ]);

  const qs = new URLSearchParams({ limit: String(LIMIT), offset: String(offset) });
  if (statuses.length) qs.set('status', statuses.join(','));
  if (urlQ) qs.set('q', urlQ);
  if (mine) qs.set('mine', 'true');
  const state = useApi<RequestList>(`/requests?${qs.toString()}`, { keepPrevious: true });

  const toggle = (s: string) => update({ status: (statuses.includes(s) ? statuses.filter((x) => x !== s) : [...statuses, s]).join(',') });
  const filtered = statuses.length > 0 || urlQ !== '' || mine;

  return (
    <>
      <PageHeader title="Requests" sub="Every firewall change request, newest first." />
      <form className="filters" role="search" aria-label="Filter requests" onSubmit={(e) => e.preventDefault()}>
        <div className="field filters__q">
          <label htmlFor="req-q">Search (id, rule description, flow, reason)</label>
          <input id="req-q" type="search" value={q} onChange={(e) => setQ(e.target.value)} maxLength={80} autoComplete="off" />
        </div>
        {user?.role !== 'requester' && (
          <label className="check">
            <input type="checkbox" checked={mine} onChange={(e) => update({ mine: e.target.checked ? 'true' : null })} /> Only my requests
          </label>
        )}
        <fieldset className="chips">
          <legend>Status (select any number; none selected shows all)</legend>
          {REQUEST_STATUSES.map((s) => (
            <label key={s} className={`chip${statuses.includes(s) ? ' chip--on' : ''}`}>
              <input type="checkbox" checked={statuses.includes(s)} onChange={() => toggle(s)} />
              <span>{statusLabel(s)}</span>
            </label>
          ))}
        </fieldset>
        {filtered && (
          <button
            type="button"
            className="btn btn--secondary"
            onClick={() => {
              setQ('');
              setParams({}, { replace: true });
            }}
          >
            Clear filters
          </button>
        )}
      </form>
      {user?.role === 'requester' && <p className="muted small">As a requester you only see your own requests.</p>}
      <Async state={state} what="requests">
        {(d) =>
          d.items.length === 0 ? (
            <EmptyState title={filtered ? 'No requests match these filters.' : 'No requests have been submitted yet.'}>
              {!filtered && user?.role !== 'administrator' && <Link to="/new">Create the first change request</Link>}
            </EmptyState>
          ) : (
            <>
              <TableWrap label="Firewall change requests">
                <thead>
                  <tr>
                    <th scope="col">Request</th>
                    <th scope="col">Rule</th>
                    <th scope="col">Operation</th>
                    <th scope="col">Flow</th>
                    <th scope="col">Requested by</th>
                    <th scope="col">Status</th>
                    <th scope="col">Created (UTC)</th>
                    <th scope="col">Commit</th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((r) => (
                    <tr key={r.id}>
                      <td>
                        <Link to={`/requests/${r.id}`} aria-label={`Open request ${r.id}`} className="mono">
                          {shortId(r.id)}
                        </Link>
                      </td>
                      <td>{r.summary.rule}</td>
                      <td>{operationLabel(r.operation)}</td>
                      <td className="mono">
                        {r.summary.action} · {r.summary.flow}
                      </td>
                      <td>{r.requested_by}</td>
                      <td>
                        <StatusBadge status={r.status} />
                      </td>
                      <td>
                        <Timestamp value={r.created_at} />
                      </td>
                      <td className="mono">{shortSha(r.git.commit_sha)}</td>
                    </tr>
                  ))}
                </tbody>
              </TableWrap>
              <Pager offset={offset} limit={LIMIT} total={d.total} onChange={(o) => update({ offset: String(o) }, false)} />
            </>
          )
        }
      </Async>
    </>
  );
}
