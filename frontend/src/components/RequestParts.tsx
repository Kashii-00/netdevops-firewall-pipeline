import { Link } from 'react-router-dom';
import { durationBetween, formatMs, modeLabel, safeHttpUrl, shortId } from '../format';
import type { Approval, Deployment, RequestAuditEntry, RequestPayload, RunRow, StageRow, TestResult } from '../types';
import { DiffTable } from './DiffTable';
import { JsonDetails } from './JsonView';
import { StatusBadge, statusLabel } from './StatusBadge';
import { Timestamp } from './Timestamp';
import { EmptyState, TableWrap } from './ui';

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function auditSummary(metadata: unknown): string | null {
  if (!isObj(metadata)) return null;
  if (typeof metadata.from === 'string' && typeof metadata.to === 'string') return `${statusLabel(metadata.from)} → ${statusLabel(metadata.to)}`;
  if (typeof metadata.comment === 'string') return `“${metadata.comment}”`;
  return null;
}

type Entry = { ts: string; at: number; kind: 'audit'; a: RequestAuditEntry } | { ts: string; at: number; kind: 'stage'; s: StageRow };

/** Chronological merge of the request's audit events and pipeline stages. */
export function Timeline({ audit, stages }: { audit: RequestAuditEntry[]; stages: StageRow[] }) {
  const entries: Entry[] = [
    ...audit.map((a): Entry => ({ ts: a.timestamp_utc, at: new Date(a.timestamp_utc).getTime(), kind: 'audit', a })),
    ...stages.map((s): Entry => ({ ts: s.started_at, at: new Date(s.started_at).getTime(), kind: 'stage', s })),
  ].sort((x, y) => x.at - y.at);
  if (entries.length === 0) return <EmptyState title="No events recorded for this request yet." />;
  return (
    <ol className="timeline" aria-label="Request timeline (UTC)">
      {entries.map((e) =>
        e.kind === 'audit' ? (
          <li key={`a${e.a.id}`} className="timeline__item">
            <div className="timeline__time">
              <Timestamp value={e.ts} />
            </div>
            <div>
              <span className="timeline__kind">Event</span> <span className="mono">{e.a.action}</span> by {e.a.actor}
              {auditSummary(e.a.metadata) && <div className="timeline__sum">{auditSummary(e.a.metadata)}</div>}
              {isObj(e.a.metadata) && Object.keys(e.a.metadata).length > 0 && <JsonDetails summary="Event metadata" value={e.a.metadata} />}
            </div>
          </li>
        ) : (
          <li key={`s${e.s.id}`} className="timeline__item timeline__item--stage">
            <div className="timeline__time">
              <Timestamp value={e.ts} />
            </div>
            <div>
              <span className="timeline__kind">Stage</span> <strong>{statusLabel(e.s.stage)}</strong> <StatusBadge status={e.s.status} /> <span className="muted">took {e.s.status === 'running' ? 'still running' : formatMs(e.s.duration_ms)}</span>
              {e.s.error && <div className="timeline__sum">Error: {e.s.error}</div>}
              {e.s.detail && <div className="timeline__sum">{e.s.detail}</div>}
            </div>
          </li>
        ),
      )}
    </ol>
  );
}

export function RunLink({ run }: { run: Pick<RunRow, 'mode' | 'run_url'> }) {
  const url = run.mode === 'github' ? safeHttpUrl(run.run_url) : null;
  return url ? (
    <a href={url} target="_blank" rel="noopener noreferrer">
      Open GitHub Actions run
    </a>
  ) : (
    <span className="muted">no external run link</span>
  );
}

export function RunsTable({ runs }: { runs: RunRow[] }) {
  if (runs.length === 0) return <EmptyState title="No pipeline run has started for this request." />;
  return (
    <TableWrap label="Pipeline runs for this request">
      <thead>
        <tr>
          <th scope="col">Run</th>
          <th scope="col">Kind</th>
          <th scope="col">Environment</th>
          <th scope="col">Mode</th>
          <th scope="col">Status</th>
          <th scope="col">Outcome</th>
          <th scope="col">Firewall changed?</th>
          <th scope="col">Started (UTC)</th>
          <th scope="col">Finished (UTC)</th>
          <th scope="col">Link</th>
        </tr>
      </thead>
      <tbody>
        {runs.map((r) => (
          <tr key={r.id}>
            <td>
              <Link to={`/pipelines/${r.id}`} className="mono">
                {shortId(r.id)}
              </Link>
            </td>
            <td>{r.kind}</td>
            <td>{r.environment}</td>
            <td>{modeLabel(r.mode)}</td>
            <td>
              <StatusBadge status={r.status} />
            </td>
            <td>{r.outcome ?? '—'}</td>
            <td>{r.mutation_started ? 'Yes (mutation started)' : 'No'}</td>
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
  );
}

export function StagesTable({ stages }: { stages: StageRow[] }) {
  if (stages.length === 0) return <EmptyState title="No stages recorded yet." />;
  return (
    <TableWrap label="Pipeline stages with durations">
      <thead>
        <tr>
          <th scope="col">Run</th>
          <th scope="col">Stage</th>
          <th scope="col">Status</th>
          <th scope="col">Started (UTC)</th>
          <th scope="col">Duration</th>
          <th scope="col">Error / detail</th>
        </tr>
      </thead>
      <tbody>
        {stages.map((s) => (
          <tr key={s.id}>
            <td className="mono">{shortId(s.run_id)}</td>
            <td>{statusLabel(s.stage)}</td>
            <td>
              <StatusBadge status={s.status} />
            </td>
            <td>
              <Timestamp value={s.started_at} />
            </td>
            <td>{s.duration_ms !== null ? formatMs(s.duration_ms) : durationBetween(s.started_at, s.finished_at)}</td>
            <td>{s.error ?? s.detail ?? '—'}</td>
          </tr>
        ))}
      </tbody>
    </TableWrap>
  );
}

export function TestsTable({ tests }: { tests: TestResult[] }) {
  if (tests.length === 0) return <EmptyState title="No test results recorded yet." />;
  return (
    <TableWrap label="Test results">
      <thead>
        <tr>
          <th scope="col">Test</th>
          <th scope="col">Phase</th>
          <th scope="col">Expected</th>
          <th scope="col">Observed</th>
          <th scope="col">Status</th>
          <th scope="col">Exit</th>
          <th scope="col">Duration</th>
          <th scope="col">Started (UTC)</th>
          <th scope="col">Output</th>
        </tr>
      </thead>
      <tbody>
        {tests.map((t) => (
          <tr key={t.id}>
            <td>
              <span className="mono">{t.test_key}</span>
              <div className="muted small">{t.title}</div>
            </td>
            <td>{t.phase}</td>
            <td>{t.expected}</td>
            <td>{t.observed}</td>
            <td>
              <StatusBadge status={t.status} />
            </td>
            <td className="mono">{t.exit_status ?? '—'}</td>
            <td>{formatMs(t.duration_ms)}</td>
            <td>
              <Timestamp value={t.started_at} />
            </td>
            <td>
              <details className="disclosure">
                <summary>
                  stdout / stderr<span className="sr-only"> for {t.test_key}</span>
                </summary>
                <p className="small">Command</p>
                <pre className="json" tabIndex={0} aria-label={`Command for ${t.test_key}`}>
                  {t.command}
                </pre>
                <p className="small">stdout</p>
                <pre className="json" tabIndex={0} aria-label={`stdout of ${t.test_key}`}>
                  {t.stdout || '(empty)'}
                </pre>
                <p className="small">stderr</p>
                <pre className="json" tabIndex={0} aria-label={`stderr of ${t.test_key}`}>
                  {t.stderr || '(empty)'}
                </pre>
              </details>
            </td>
          </tr>
        ))}
      </tbody>
    </TableWrap>
  );
}

export function DeploymentsTable({ deployments }: { deployments: Deployment[] }) {
  if (deployments.length === 0) return <EmptyState title="No deployments recorded yet." />;
  return (
    <TableWrap label="Deployments">
      <thead>
        <tr>
          <th scope="col">Action</th>
          <th scope="col">Environment</th>
          <th scope="col">Result</th>
          <th scope="col">Error</th>
          <th scope="col">Recorded (UTC)</th>
        </tr>
      </thead>
      <tbody>
        {deployments.map((d) => (
          <tr key={d.id}>
            <td className="mono">{d.action}</td>
            <td>{d.environment}</td>
            <td>
              <StatusBadge status={d.result} />
            </td>
            <td>{d.error ?? '—'}</td>
            <td>
              <Timestamp value={d.updated_at} />
            </td>
          </tr>
        ))}
      </tbody>
    </TableWrap>
  );
}

export function RuleDiffs({ deployments }: { deployments: Deployment[] }) {
  const withRules = deployments.filter((d) => d.before_rule || d.after_rule);
  if (withRules.length === 0) return <EmptyState title="No before/after rule snapshots have been recorded yet." />;
  return (
    <div className="stack">
      {withRules.map((d) => (
        <div key={d.id}>
          <h3 className="h3">
            {d.action} on {d.environment} — <StatusBadge status={d.result} />
          </h3>
          <DiffTable before={d.before_rule} after={d.after_rule} label={`Managed rule before and after: ${d.action} on ${d.environment}`} />
        </div>
      ))}
    </div>
  );
}

export function ApprovalsTable({ approvals }: { approvals: Approval[] }) {
  if (approvals.length === 0) return <EmptyState title="No approval decisions recorded." />;
  return (
    <TableWrap label="Approval decisions">
      <thead>
        <tr>
          <th scope="col">Decision</th>
          <th scope="col">Actor</th>
          <th scope="col">Comment</th>
          <th scope="col">Revision hash</th>
          <th scope="col">Time (UTC)</th>
        </tr>
      </thead>
      <tbody>
        {approvals.map((a) => (
          <tr key={a.id}>
            <td>
              <strong>{a.decision}</strong>
            </td>
            <td>{a.actor}</td>
            <td className="prewrap">{a.comment}</td>
            <td className="mono">{a.payload_hash.slice(0, 12)}</td>
            <td>
              <Timestamp value={a.created_at} />
            </td>
          </tr>
        ))}
      </tbody>
    </TableWrap>
  );
}

export function PayloadSummary({ p }: { p: RequestPayload }) {
  const exp = p.expected;
  return (
    <dl className="kv">
      <div className="kv__row">
        <dt>Managed rule</dt>
        <dd>
          <span className="mono">{p.managed_rule.description}</span>
          {p.managed_rule.tracker && <> (tracker {p.managed_rule.tracker})</>}
        </dd>
      </div>
      <div className="kv__row">
        <dt>Rule</dt>
        <dd className="mono">
          {p.rule.action} {p.rule.protocol} {p.rule.source.address}:{p.rule.source.port ?? 'any'} → {p.rule.destination.address}:{p.rule.destination.port ?? 'any'} on {p.rule.interface}, {p.rule.ip_version}, log {p.rule.log ? 'on' : 'off'}
        </dd>
      </div>
      <div className="kv__row">
        <dt>Reason</dt>
        <dd className="prewrap">{p.reason}</dd>
      </div>
      <div className="kv__row">
        <dt>Justification</dt>
        <dd className="prewrap">{p.justification}</dd>
      </div>
      <div className="kv__row">
        <dt>Expected results</dt>
        <dd>
          HTTP {exp.http}, SSH {exp.ssh}, revocation test {exp.revocation_test ? 'on' : 'off'}
        </dd>
      </div>
      <div className="kv__row">
        <dt>Scenario label</dt>
        <dd>{p.scenario_label ?? 'none (policy-default expectations)'}</dd>
      </div>
    </dl>
  );
}
