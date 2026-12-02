import { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { api, toApiError, type ApiError } from '../api';
import { RunLink, StagesTable, TestsTable } from '../components/RequestParts';
import { StatusBadge } from '../components/StatusBadge';
import { Timestamp } from '../components/Timestamp';
import { Card, EmptyState, ErrorBox, PageHeader, Spinner } from '../components/ui';
import { formatUtc, shortId } from '../format';
import { usePageTitle } from '../hooks';
import type { LogLine, RunDetail } from '../types';

type RunMeta = Omit<RunDetail, 'logs'>;
const LOG_PAGE = 1000; // server page size for run_logs
const POLL_MS = 2000;

export default function RunDetailPage() {
  const { id = '' } = useParams();
  usePageTitle(`Run ${shortId(id)}`);
  const [meta, setMeta] = useState<RunMeta | null>(null);
  const [logs, setLogs] = useState<LogLine[]>([]);
  const [error, setError] = useState<ApiError | null>(null);
  const [follow, setFollow] = useState(true);
  const lastLog = useRef(0);
  const inflight = useRef(false);
  const generation = useRef(0);
  const logBox = useRef<HTMLDivElement>(null);

  const fetchRun = useCallback(async () => {
    if (inflight.current) return;
    inflight.current = true;
    const gen = generation.current;
    try {
      for (let page = 0; page < 50; page++) {
        const r = await api<RunDetail>('GET', `/runs/${encodeURIComponent(id)}?after_log_id=${lastLog.current}`);
        if (gen !== generation.current) return;
        setMeta({ run: r.run, label: r.label, stages: r.stages, tests: r.tests });
        const fresh = r.logs.filter((l) => l.id > lastLog.current);
        const last = fresh[fresh.length - 1];
        if (last) {
          lastLog.current = last.id;
          setLogs((prev) => [...prev, ...fresh]);
        }
        setError(null);
        if (r.logs.length < LOG_PAGE) break;
      }
    } catch (e) {
      if (gen === generation.current) setError(toApiError(e));
    } finally {
      inflight.current = false;
    }
  }, [id]);

  useEffect(() => {
    generation.current++;
    lastLog.current = 0;
    inflight.current = false;
    setMeta(null);
    setLogs([]);
    setError(null);
    void fetchRun();
    return () => {
      generation.current++;
    };
  }, [fetchRun]);

  // Poll with after_log_id only while the run is still running; pause when the tab is hidden.
  const running = meta?.run.status === 'running';
  useEffect(() => {
    if (!running) return;
    const tick = () => {
      if (!document.hidden) void fetchRun();
    };
    const t = setInterval(tick, POLL_MS);
    document.addEventListener('visibilitychange', tick);
    return () => {
      clearInterval(t);
      document.removeEventListener('visibilitychange', tick);
    };
  }, [running, fetchRun]);

  useEffect(() => {
    if (follow && logBox.current) logBox.current.scrollTop = logBox.current.scrollHeight;
  }, [logs, follow]);

  return (
    <>
      <p className="crumbs">
        <Link to="/pipelines">← All pipeline runs</Link>
      </p>
      <PageHeader title={<>Run <span className="mono">{shortId(id)}</span></>} />
      {meta === null ? (
        error ? (
          <ErrorBox error={error} title="Could not load this run" onRetry={() => void fetchRun()} />
        ) : (
          <Spinner label="Loading run…" />
        )
      ) : (
        <>
          {error && <ErrorBox error={error} title="Could not refresh the run; showing the last data received" />}
          <Card title="Run">
            <p>
              <strong>{meta.label}</strong>
            </p>
            <dl className="kv">
              <div className="kv__row">
                <dt>Run id</dt>
                <dd className="mono">{meta.run.id}</dd>
              </div>
              <div className="kv__row">
                <dt>Request</dt>
                <dd>
                  <Link to={`/requests/${meta.run.request_id}`} className="mono">
                    {meta.run.request_id}
                  </Link>
                </dd>
              </div>
              <div className="kv__row">
                <dt>Kind / environment</dt>
                <dd>
                  {meta.run.kind} on {meta.run.environment}
                </dd>
              </div>
              <div className="kv__row">
                <dt>Status</dt>
                <dd>
                  <StatusBadge status={meta.run.status} /> stage <span className="mono">{meta.run.stage}</span>
                  {meta.run.outcome ? <> · outcome {meta.run.outcome}</> : null}
                </dd>
              </div>
              <div className="kv__row">
                <dt>Firewall mutation started</dt>
                <dd>{meta.run.mutation_started ? 'Yes — the firewall was modified' : 'No'}</dd>
              </div>
              <div className="kv__row">
                <dt>Started / finished (UTC)</dt>
                <dd>
                  <Timestamp value={meta.run.started_at} /> → <Timestamp value={meta.run.finished_at} />
                </dd>
              </div>
              <div className="kv__row">
                <dt>External run</dt>
                <dd>
                  <RunLink run={meta.run} />
                </dd>
              </div>
              {meta.run.error && (
                <div className="kv__row">
                  <dt>Error</dt>
                  <dd className="prewrap">{meta.run.error}</dd>
                </div>
              )}
            </dl>
          </Card>
          <Card title="Stages">
            <StagesTable stages={meta.stages} />
          </Card>
          <Card title="Test results">
            <TestsTable tests={meta.tests} />
          </Card>
          <Card
            title="Logs"
            actions={
              <label className="check">
                <input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} /> Follow new output
              </label>
            }
          >
            {running && <p className="muted small">Run in progress: new log lines are fetched every {POLL_MS / 1000} seconds.</p>}
            {logs.length === 0 ? (
              <EmptyState title={running ? 'No log output yet.' : 'This run recorded no log output.'} />
            ) : (
              <div className="log" ref={logBox} tabIndex={0} role="log" aria-live="off" aria-label="Run log output">
                {logs.map((l) => (
                  <div key={l.id} className={`log__line${l.stream === 'stderr' ? ' log__line--err' : ''}`}>
                    <span className="log__ts">{formatUtc(l.ts)}</span> <span className="log__stream">[{l.stream}]</span> {l.text}
                  </div>
                ))}
              </div>
            )}
          </Card>
        </>
      )}
    </>
  );
}
