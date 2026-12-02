import { Link } from 'react-router-dom';
import { StatusBadge } from '../components/StatusBadge';
import { Timestamp } from '../components/Timestamp';
import { Async, Card, EmptyState, Notice, PageHeader, TableWrap } from '../components/ui';
import { shortId, UUID_RE } from '../format';
import { useApi, usePageTitle } from '../hooks';
import { REQUEST_STATUSES, type AcceptStatus, type Agg, type Evaluation } from '../types';

const ACCEPT_LABEL: Record<AcceptStatus, string> = {
  evidence_present: 'Evidence recorded',
  not_demonstrated: 'Not demonstrated',
  manual_only: 'Manual evidence required',
  pending_target: 'Pending (target not configured)',
};
const ACCEPT_CLASS: Record<AcceptStatus, string> = {
  evidence_present: 'badge--info',
  not_demonstrated: 'badge--warn',
  manual_only: 'badge--neutral',
  pending_target: 'badge--neutral',
};
// T3/T4 reference rejected submissions (request_attempt audit objects), which never became requests.
const AUDIT_LINKED = new Set(['T3', 'T4']);

const ms = (v: number | null): string => (v === null ? '—' : `${v.toLocaleString('en-GB')} ms`);

function AggCells({ a }: { a: Agg }) {
  if (a.n === 0)
    return (
      <td colSpan={4}>
        <em>n = 0 - not measured</em>
      </td>
    );
  return (
    <>
      <td>{a.n}</td>
      <td>{ms(a.avg_ms)}</td>
      <td>{ms(a.min_ms)}</td>
      <td>{ms(a.max_ms)}</td>
    </>
  );
}

function Ratio({ label, x, y }: { label: string; x: number; y: number }) {
  return (
    <tr>
      <th scope="row">{label}</th>
      <td>{y === 0 ? <em>0 of 0 - not measured</em> : `${x} of ${y}`}</td>
      <td>{y === 0 ? '—' : <progress value={x} max={y} aria-label={`${label}: ${x} of ${y}`} />}</td>
    </tr>
  );
}

export default function EvaluationPage() {
  usePageTitle('Evaluation');
  const state = useApi<Evaluation>('/evaluation');
  return (
    <>
      <PageHeader title="Evaluation" sub="Real figures computed from recorded data only. Nothing is estimated, extrapolated or simulated." />
      <Notice tone="warn" title="“Evidence recorded” is not independent verification.">
        It means the database holds a matching recorded run or audit event. It does not prove the result was independently checked, and local-mode runs are not GitHub Actions runs.
      </Notice>
      <Async state={state} what="evaluation">
        {(e) => (
          <>
            <p className="muted small">
              {e.note} Generated <Timestamp value={e.generated_at} label />.
            </p>

            <div className="grid grid--2">
              <Card title={`Requests by status (total ${e.requests.total})`}>
                <TableWrap label="Request counts by status">
                  <thead>
                    <tr>
                      <th scope="col">Status</th>
                      <th scope="col">Requests</th>
                    </tr>
                  </thead>
                  <tbody>
                    {[...REQUEST_STATUSES, ...Object.keys(e.requests.by_status).filter((k) => !(REQUEST_STATUSES as readonly string[]).includes(k))].map((s) => (
                      <tr key={s}>
                        <th scope="row">
                          <StatusBadge status={s} />
                        </th>
                        <td>{e.requests.by_status[s] ?? 0}</td>
                      </tr>
                    ))}
                  </tbody>
                </TableWrap>
              </Card>
              <div className="stack">
                <Card title="Deployment success">
                  <p className="big">
                    {e.deployments.apply_success.attempts === 0 ? (
                      <em>0 attempts - not measured</em>
                    ) : (
                      <>
                        {e.deployments.apply_success.successes} of {e.deployments.apply_success.attempts} apply deployments succeeded
                      </>
                    )}
                  </p>
                  <p className="muted small">Rollbacks and deployments with an unknown result are excluded from this ratio.</p>
                  {e.deployments.by_outcome.length === 0 ? (
                    <EmptyState title="No deployments recorded." />
                  ) : (
                    <TableWrap label="Deployments by environment, action and result">
                      <thead>
                        <tr>
                          <th scope="col">Environment</th>
                          <th scope="col">Action</th>
                          <th scope="col">Result</th>
                          <th scope="col">n</th>
                        </tr>
                      </thead>
                      <tbody>
                        {e.deployments.by_outcome.map((d) => (
                          <tr key={`${d.environment}-${d.action}-${d.result}`}>
                            <td>{d.environment}</td>
                            <td className="mono">{d.action}</td>
                            <td>
                              <StatusBadge status={d.result} />
                            </td>
                            <td>{d.n}</td>
                          </tr>
                        ))}
                      </tbody>
                    </TableWrap>
                  )}
                </Card>
                <Card title="Tests">
                  <p className="big">
                    {e.tests.total === 0 ? (
                      <em>0 tests - not measured</em>
                    ) : (
                      <>
                        {e.tests.passed} of {e.tests.total} test results passed
                      </>
                    )}
                  </p>
                  {e.tests.by_phase_status.length > 0 && (
                    <TableWrap label="Test results by phase and status">
                      <thead>
                        <tr>
                          <th scope="col">Phase</th>
                          <th scope="col">Status</th>
                          <th scope="col">n</th>
                        </tr>
                      </thead>
                      <tbody>
                        {e.tests.by_phase_status.map((t) => (
                          <tr key={`${t.phase}-${t.status}`}>
                            <td>{t.phase}</td>
                            <td>
                              <StatusBadge status={t.status} />
                            </td>
                            <td>{t.n}</td>
                          </tr>
                        ))}
                      </tbody>
                    </TableWrap>
                  )}
                </Card>
              </div>
            </div>

            <Card title="Stage durations">
              {e.stage_durations_ms.length === 0 ? (
                <p>
                  <em>n = 0 - not measured.</em> No finished pipeline stage with a duration has been recorded.
                </p>
              ) : (
                <TableWrap label="Stage durations in milliseconds">
                  <thead>
                    <tr>
                      <th scope="col">Run kind</th>
                      <th scope="col">Mode</th>
                      <th scope="col">Stage</th>
                      <th scope="col">n</th>
                      <th scope="col">Average</th>
                      <th scope="col">Minimum</th>
                      <th scope="col">Maximum</th>
                    </tr>
                  </thead>
                  <tbody>
                    {e.stage_durations_ms.map((s) => (
                      <tr key={`${s.run_kind}-${s.run_mode}-${s.stage}`}>
                        <td>{s.run_kind}</td>
                        <td>{s.run_mode}</td>
                        <td className="mono">{s.stage}</td>
                        <AggCells a={s} />
                      </tr>
                    ))}
                  </tbody>
                </TableWrap>
              )}
            </Card>

            <div className="grid grid--2">
              <Card title="Rollback">
                <TableWrap label="Verified rollback recoveries">
                  <thead>
                    <tr>
                      <th scope="col">Measure</th>
                      <th scope="col">n</th>
                      <th scope="col">Average</th>
                      <th scope="col">Minimum</th>
                      <th scope="col">Maximum</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <th scope="row">Verified recovery time</th>
                      <AggCells a={e.rollback.verified_recoveries} />
                    </tr>
                  </tbody>
                </TableWrap>
                <p>
                  Rollback failures recorded: <strong>{e.rollback.rollback_failures}</strong>
                </p>
              </Card>
              <Card title="Traceability">
                <TableWrap label="Traceability coverage">
                  <thead>
                    <tr>
                      <th scope="col">Requests with…</th>
                      <th scope="col">Count</th>
                      <th scope="col">Coverage</th>
                    </tr>
                  </thead>
                  <tbody>
                    <Ratio label="a Git commit SHA" x={e.traceability.with_commit_sha} y={e.traceability.requests} />
                    <Ratio label="a pipeline run" x={e.traceability.with_pipeline_run} y={e.traceability.requests} />
                    <Ratio label="an external CI run link" x={e.traceability.with_ci_run_link} y={e.traceability.requests} />
                    <Ratio label="test results" x={e.traceability.with_test_results} y={e.traceability.requests} />
                    <Ratio label="audit events" x={e.traceability.with_audit_events} y={e.traceability.requests} />
                  </tbody>
                </TableWrap>
              </Card>
            </div>

            <Card title="Acceptance evidence T1–T10">
              <TableWrap label="Acceptance evidence">
                <thead>
                  <tr>
                    <th scope="col">Id</th>
                    <th scope="col">Acceptance test</th>
                    <th scope="col">Status</th>
                    <th scope="col">Note</th>
                    <th scope="col">Linked records</th>
                  </tr>
                </thead>
                <tbody>
                  {e.acceptance.map((a) => (
                    <tr key={a.id}>
                      <th scope="row">{a.id}</th>
                      <td>{a.title}</td>
                      <td>
                        <span className={`badge ${ACCEPT_CLASS[a.status]}`}>{ACCEPT_LABEL[a.status]}</span>
                      </td>
                      <td>{a.note}</td>
                      <td>
                        {a.request_ids.length === 0 ? (
                          <span className="muted">none</span>
                        ) : (
                          <ul className="plainlist">
                            {a.request_ids.map((id) => (
                              <li key={id}>
                                {!UUID_RE.test(id) ? (
                                  <span>{id}</span>
                                ) : AUDIT_LINKED.has(a.id) ? (
                                  <Link to={`/audit?object_id=${encodeURIComponent(id)}`} className="mono">
                                    audit {shortId(id)}
                                  </Link>
                                ) : (
                                  <Link to={`/requests/${id}`} className="mono">
                                    {shortId(id)}
                                  </Link>
                                )}
                              </li>
                            ))}
                          </ul>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </TableWrap>
              <p className="muted small">“Evidence recorded” is recorded data, not independent verification. “Manual evidence required” items cannot be demonstrated by the application.</p>
            </Card>
          </>
        )}
      </Async>
    </>
  );
}
