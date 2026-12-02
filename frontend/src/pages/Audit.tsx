import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, toApiError, type ApiError } from '../api';
import { JsonView } from '../components/JsonView';
import { Timestamp } from '../components/Timestamp';
import { Card, EmptyState, ErrorBox, Field, Notice, PageHeader, Spinner, TableWrap } from '../components/ui';
import { shortHash, shortId } from '../format';
import { usePageTitle } from '../hooks';
import type { AuditEvent, AuditPage, AuditVerify } from '../types';

const LIMIT = 100;
interface Filters {
  object_type: string;
  object_id: string;
  action: string;
  correlation_id: string;
}
const EMPTY: Filters = { object_type: '', object_id: '', action: '', correlation_id: '' };

function query(f: Filters, before?: number): string {
  const q = new URLSearchParams({ limit: String(LIMIT) });
  for (const [k, v] of Object.entries(f)) if (v.trim()) q.set(k, v.trim());
  if (before !== undefined) q.set('before_id', String(before));
  return `/audit?${q.toString()}`;
}

export default function Audit() {
  usePageTitle('Audit Log');
  const [params] = useSearchParams();
  const initial: Filters = { object_type: params.get('object_type') ?? '', object_id: params.get('object_id') ?? '', action: params.get('action') ?? '', correlation_id: params.get('correlation_id') ?? '' };
  const [draft, setDraft] = useState<Filters>(initial);
  const [applied, setApplied] = useState<Filters>(initial);
  const [items, setItems] = useState<AuditEvent[]>([]);
  const [nextBefore, setNextBefore] = useState<number | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError | null>(null);
  const [verify, setVerify] = useState<AuditVerify | null>(null);
  const [verifyError, setVerifyError] = useState<ApiError | null>(null);
  const [verifying, setVerifying] = useState(false);
  const generation = useRef(0);

  const load = useCallback(
    async (before?: number) => {
      const gen = ++generation.current;
      setLoading(true);
      setError(null);
      try {
        const r = await api<AuditPage>('GET', query(applied, before));
        if (gen !== generation.current) return;
        setItems((prev) => (before === undefined ? r.items : [...prev, ...r.items]));
        // The server returns next_before_id whenever the page is non-empty, so a short page is the real end marker.
        setHasMore(r.items.length >= LIMIT && r.next_before_id !== null);
        setNextBefore(r.next_before_id);
      } catch (e) {
        if (gen === generation.current) setError(toApiError(e));
      } finally {
        if (gen === generation.current) setLoading(false);
      }
    },
    [applied],
  );

  useEffect(() => {
    setItems([]);
    void load();
  }, [load]);

  const apply = (e: FormEvent) => {
    e.preventDefault();
    setApplied({ ...draft });
  };

  const runVerify = async () => {
    setVerifying(true);
    setVerifyError(null);
    try {
      setVerify(await api<AuditVerify>('GET', '/audit/verify'));
    } catch (e) {
      setVerify(null);
      setVerifyError(toApiError(e));
    } finally {
      setVerifying(false);
    }
  };

  const field = (key: keyof Filters, label: string, hint?: string) => (
    <Field label={label} hint={hint}>
      {(p) => <input {...p} type="text" spellCheck={false} autoComplete="off" value={draft[key]} onChange={(e) => setDraft({ ...draft, [key]: e.target.value })} />}
    </Field>
  );

  return (
    <>
      <PageHeader title="Audit Log" sub="Append-only record of security-relevant events, newest first." />
      <Card title="Integrity and export">
        <Notice tone="warn" title="Tamper-evident for casual edits only — not tamper-proof">
          Each event is chained to the previous one by a hash, so accidental or casual modification is detectable. Anyone who can rewrite the database file can rebuild the chain, so this is not a guarantee against a determined attacker.
        </Notice>
        <div className="btn-row">
          <button type="button" className="btn btn--primary" onClick={() => void runVerify()} disabled={verifying}>
            {verifying ? 'Verifying…' : 'Verify hash chain'}
          </button>
          <a className="btn btn--secondary" href="/api/audit/export?format=json" download>
            Download JSON
          </a>
          <a className="btn btn--secondary" href="/api/audit/export?format=csv" download>
            Download CSV
          </a>
        </div>
        <p className="muted small">Exports contain the most recent 5,000 events (redacted, CSV is formula-safe) regardless of the filters below. Each export is itself recorded in the audit log.</p>
        <div aria-live="polite">
          {verify && (
            <Notice tone={verify.ok ? 'success' : 'danger'} title={verify.ok ? `Hash chain consistent: ${verify.checked} events checked.` : `Hash chain BROKEN at event #${verify.brokenAtId} (${verify.checked} events verified before it).`}>
              <p>{verify.note}</p>
            </Notice>
          )}
          {verifyError && <ErrorBox error={verifyError} title="Verification failed" />}
        </div>
      </Card>

      <form className="filters" role="search" aria-label="Filter audit events" onSubmit={apply}>
        <div className="field-row">
          {field('object_type', 'Object type', 'for example request, user, environment')}
          {field('object_id', 'Object id')}
          {field('action', 'Action starts with', 'for example approval.')}
          {field('correlation_id', 'Correlation id', 'a request id groups its events')}
        </div>
        <div className="btn-row">
          <button type="submit" className="btn btn--primary">
            Apply filters
          </button>
          <button
            type="button"
            className="btn btn--secondary"
            onClick={() => {
              setDraft(EMPTY);
              setApplied(EMPTY);
            }}
          >
            Clear
          </button>
        </div>
      </form>

      {error && <ErrorBox error={error} title="Could not load audit events" onRetry={() => void load()} />}
      {loading && items.length === 0 && <Spinner label="Loading audit events…" />}
      {!loading && !error && items.length === 0 && <EmptyState title="No audit events match these filters." />}
      {items.length > 0 && (
        <>
          <TableWrap label="Audit events">
            <thead>
              <tr>
                <th scope="col">Id</th>
                <th scope="col">Time (UTC)</th>
                <th scope="col">Actor</th>
                <th scope="col">Action</th>
                <th scope="col">Object</th>
                <th scope="col">Correlation</th>
                <th scope="col">Hash</th>
                <th scope="col">Metadata</th>
              </tr>
            </thead>
            <tbody>
              {items.map((a) => (
                <tr key={a.id}>
                  <td className="mono">{a.id}</td>
                  <td>
                    <Timestamp value={a.timestamp_utc} />
                  </td>
                  <td>
                    {a.actor}
                    {a.actor_role && <span className="muted small"> ({a.actor_role})</span>}
                  </td>
                  <td className="mono">{a.action}</td>
                  <td>
                    {a.object_type}
                    {a.object_id &&
                      (a.object_type === 'request' ? (
                        <>
                          {' '}
                          <Link to={`/requests/${a.object_id}`} className="mono">
                            {shortId(a.object_id)}
                          </Link>
                        </>
                      ) : (
                        <span className="mono" title={a.object_id}>
                          {' '}
                          {shortId(a.object_id)}
                        </span>
                      ))}
                  </td>
                  <td className="mono" title={a.correlation_id}>
                    {shortId(a.correlation_id)}
                  </td>
                  <td className="mono" title={a.hash}>
                    {shortHash(a.hash)}
                  </td>
                  <td>
                    <details className="disclosure">
                      <summary>
                        JSON<span className="sr-only"> metadata of event {a.id}</span>
                      </summary>
                      <JsonView value={a.metadata} label={`Metadata of audit event ${a.id}`} />
                    </details>
                  </td>
                </tr>
              ))}
            </tbody>
          </TableWrap>
          <div className="pager">
            <span aria-live="polite">{items.length} events loaded{hasMore ? '' : ' — end of the log for this filter'}</span>
            {hasMore && nextBefore !== null && (
              <button type="button" className="btn btn--secondary" onClick={() => void load(nextBefore)} disabled={loading}>
                {loading ? 'Loading…' : 'Load more'}
              </button>
            )}
          </div>
        </>
      )}
    </>
  );
}
