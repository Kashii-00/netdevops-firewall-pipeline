import { useState } from 'react';
import { Link, useLocation, useParams } from 'react-router-dom';
import { api, toApiError, type ApiError } from '../api';
import { useAuth } from '../auth';
import { ConfirmPanel } from '../components/ConfirmPanel';
import { JsonView } from '../components/JsonView';
import { ApprovalsTable, DeploymentsTable, PayloadSummary, RuleDiffs, RunLink, RunsTable, StagesTable, TestsTable, Timeline } from '../components/RequestParts';
import { StatusBadge } from '../components/StatusBadge';
import { Timestamp } from '../components/Timestamp';
import { Async, Card, ErrorBox, Field, Notice, PageHeader } from '../components/ui';
import { modeLabel, operationLabel, safeHttpUrl, shortHash, shortId, shortSha } from '../format';
import { useApi, usePageTitle } from '../hooks';
import { LIVE_STATUSES, TERMINAL_STATUSES, type Permissions, type RequestDetail, type Role } from '../types';

type ActionKey = 'approve' | 'reject' | 'cancel' | 'release' | 'reconcile';

const ACTIONS: Array<{ key: ActionKey; perm: Exclude<keyof Permissions, 'reasons'>; label: string; roles: Role[]; danger: boolean }> = [
  { key: 'approve', perm: 'approve', label: 'Approve', roles: ['approver'], danger: false },
  { key: 'reject', perm: 'reject', label: 'Reject', roles: ['approver'], danger: true },
  { key: 'cancel', perm: 'cancel', label: 'Cancel request', roles: ['requester', 'approver', 'administrator'], danger: true },
  { key: 'release', perm: 'release_staging', label: 'Release staging', roles: ['approver', 'administrator'], danger: false },
  { key: 'reconcile', perm: 'reconcile', label: 'Reconcile', roles: ['administrator'], danger: false },
];

const MIN_COMMENT = 10;
const commentOk = (c: string): boolean => c.trim().length >= MIN_COMMENT && c.trim().length <= 1000;

function CommentField({ value, onChange, hint }: { value: string; onChange: (v: string) => void; hint?: string }) {
  return (
    <Field label="Comment" required hint={`${hint ?? ''} At least ${MIN_COMMENT} characters (${value.trim().length} entered). Recorded in the audit log.`.trim()}>
      {(p) => <textarea {...p} rows={3} maxLength={1000} value={value} onChange={(e) => onChange(e.target.value)} />}
    </Field>
  );
}

function ActionDialog({ kind, d, onClose, onDone }: { kind: ActionKey; d: RequestDetail; onClose: () => void; onDone: (msg: string) => void }) {
  const r = d.request;
  const [comment, setComment] = useState('');
  const [mode, setMode] = useState<'retain' | 'restore'>('retain');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  const spec = {
    approve: { path: 'approve', title: `Approve exact tested revision ${shortHash(r.payload_hash)} @ commit ${shortSha(r.git.commit_sha)}`, confirm: 'Approve exact tested revision', danger: false, done: 'Approval recorded.' },
    reject: { path: 'reject', title: 'Reject this request', confirm: 'Reject request', danger: true, done: 'Rejection recorded. Staging is being restored to the captured baseline.' },
    cancel: { path: 'cancel', title: 'Cancel this request', confirm: 'Cancel request', danger: true, done: 'Cancellation recorded.' },
    release: { path: 'release-staging', title: 'Release the staging lock', confirm: mode === 'retain' ? 'Release and retain change' : 'Release and restore staging', danger: mode === 'restore', done: 'Staging release recorded.' },
    reconcile: { path: 'reconcile', title: 'Reconcile this frozen environment', confirm: 'Start reconciliation', danger: false, done: 'Reconciliation (verified rollback) started.' },
  }[kind];

  const body = (): Record<string, unknown> => {
    const c = comment.trim();
    if (kind === 'approve') return { comment: c, payload_hash: r.payload_hash };
    if (kind === 'release') return { mode, comment: c };
    return { comment: c };
  };

  const confirm = async () => {
    setBusy(true);
    setError(null);
    try {
      await api('POST', `/requests/${r.id}/${spec.path}`, body());
      onDone(spec.done);
    } catch (e) {
      setError(toApiError(e));
      setBusy(false);
    }
  };

  return (
    <ConfirmPanel
      title={spec.title}
      confirmLabel={spec.confirm}
      danger={spec.danger}
      busy={busy}
      disabled={!commentOk(comment)}
      error={error}
      onConfirm={() => void confirm()}
      onCancel={onClose}
      description={
        <>
          {kind === 'approve' && (
            <p>
              Your approval is bound to payload hash <code className="break">{r.payload_hash}</code> and commit <code>{r.git.commit_sha ?? 'unknown'}</code>. The server refuses it if the hash differs, any test did not pass, the staging lock is lost, or staging has drifted.
            </p>
          )}
          {kind === 'reject' && <p>Rejecting starts a verified restore of staging to the state captured before the change. The request ends as “rejected”.</p>}
          {kind === 'cancel' && <p>A queued request is cancelled immediately (nothing was changed). An awaiting or approved request first runs a verified staging restore.</p>}
          {kind === 'release' && (
            <fieldset className="plain">
              <legend>How should staging be released?</legend>
              <label className="check">
                <input type="radio" name="release-mode" checked={mode === 'retain'} onChange={() => setMode('retain')} /> Retain — free the lock and keep the tested change on staging (drift is re-checked)
              </label>
              <label className="check">
                <input type="radio" name="release-mode" checked={mode === 'restore'} onChange={() => setMode('restore')} /> Restore — run a verified restore of staging to its previous state
              </label>
            </fieldset>
          )}
          {kind === 'reconcile' && <p>Re-runs the verified rollback from the stored snapshot for a request in rollback_failed or needs_reconciliation.</p>}
        </>
      }
    >
      <CommentField value={comment} onChange={setComment} />
    </ConfirmPanel>
  );
}

function ActionsCard({ d, onDone }: { d: RequestDetail; onDone: (msg: string) => void }) {
  const { user } = useAuth();
  const [open, setOpen] = useState<ActionKey | null>(null);
  const status = d.request.status;
  const visible = ACTIONS.filter((a) => d.permissions[a.perm] || (user && a.roles.includes(user.role)));
  return (
    <Card title="Actions">
      {TERMINAL_STATUSES.has(status) ? (
        <p className="muted">No actions are available: the request is in a final state.</p>
      ) : visible.length === 0 ? (
        <p className="muted">No actions are available to your role.</p>
      ) : (
        <ul className="actions">
          {visible.map((a) => {
            const allowed = d.permissions[a.perm];
            const reason = d.permissions.reasons[a.perm];
            return (
              <li key={a.key} className="actions__item">
                <button type="button" className={`btn ${a.danger ? 'btn--danger-outline' : 'btn--primary'}`} disabled={!allowed} title={!allowed ? reason : undefined} aria-describedby={!allowed ? `why-${a.key}` : undefined} onClick={() => setOpen(a.key)}>
                  {a.key === 'approve' ? `Approve exact tested revision ${shortHash(d.request.payload_hash)} @ commit ${shortSha(d.request.git.commit_sha)}` : a.label}
                </button>
                {!allowed && (
                  <span id={`why-${a.key}`} className="actions__why">
                    {reason ?? 'Not permitted'}
                  </span>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {open && (
        <ActionDialog
          kind={open}
          d={d}
          onClose={() => setOpen(null)}
          onDone={(m) => {
            setOpen(null);
            onDone(m);
          }}
        />
      )}
    </Card>
  );
}

function DeployCard({ d, onDone }: { d: RequestDetail; onDone: (msg: string) => void }) {
  const [confirm, setConfirm] = useState(false);
  const [comment, setComment] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const r = d.request;
  const allowed = d.permissions.deploy;
  const unavailable = error?.code === 'target_unavailable';
  const targetErrors = Array.isArray(error?.details) ? (error?.details as unknown[]).filter((x): x is string => typeof x === 'string') : [];

  const deploy = async () => {
    setBusy(true);
    setError(null);
    try {
      await api('POST', `/requests/${r.id}/deploy`, { confirm: true, comment: comment.trim(), payload_hash: r.payload_hash });
      setConfirm(false);
      setComment('');
      onDone('Target deployment confirmed and started.');
    } catch (e) {
      setError(toApiError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Deploy to target (separate confirmation)">
      <p>
        Promotes the exact approved revision <code>{shortHash(r.payload_hash)}</code> @ commit <code>{shortSha(r.git.commit_sha)}</code> to the target firewall. This is independent of approval and cannot be done by the requester.
      </p>
      {!allowed && <p className="actions__why">{d.permissions.reasons.deploy ?? 'Not permitted'}</p>}
      <div aria-live="assertive">
        {unavailable ? (
          <Notice tone="danger" title="Target promotion is unavailable: the target environment is not configured. Nothing was simulated." live>
            {error?.message && error.message !== 'Target promotion is unavailable: the target environment is not configured. Nothing was simulated.' && <p>{error.message}</p>}
            {targetErrors.length > 0 && (
              <ul>
                {targetErrors.map((t) => (
                  <li key={t}>{t}</li>
                ))}
              </ul>
            )}
          </Notice>
        ) : (
          error && <ErrorBox error={error} title="Deployment was not started" />
        )}
      </div>
      <fieldset className="plain" disabled={!allowed || busy}>
        <label className="check">
          <input type="checkbox" checked={confirm} onChange={(e) => setConfirm(e.target.checked)} /> I confirm that this exact tested and approved revision should be deployed to the target environment.
        </label>
        <CommentField value={comment} onChange={setComment} />
        <button type="button" className="btn btn--danger" disabled={!allowed || busy || !confirm || !commentOk(comment)} onClick={() => void deploy()}>
          {busy ? 'Deploying…' : 'Deploy to target'}
        </button>
      </fieldset>
    </Card>
  );
}

function Detail({ d, reload }: { d: RequestDetail; reload: () => Promise<void> }) {
  const loc = useLocation();
  const gitFailedNote = (loc.state as { gitFailed?: string } | null)?.gitFailed;
  const [notice, setNotice] = useState<string | null>(null);
  const r = d.request;
  const live = LIVE_STATUSES.has(r.status);
  const commitUrl = safeHttpUrl(r.git.commit_url);
  const showConnExplain = r.operation === 'disable_rule' || d.tests.some((t) => t.phase === 'revocation');
  const latestRun = d.runs.find((x) => x.id === r.pipeline?.run_id);
  const done = (msg: string) => {
    setNotice(msg);
    void reload();
  };

  return (
    <>
      <PageHeader
        title={
          <>
            Request <span className="mono">{shortId(r.id)}</span>
          </>
        }
        sub={
          <>
            {operationLabel(r.operation)} · requested by {r.requested_by} · created <Timestamp value={r.created_at} label /> · updated <Timestamp value={r.updated_at} label />
          </>
        }
      />
      <div className="statusbar">
        <StatusBadge status={r.status} />
        <span>{r.status_reason ?? 'No status reason recorded.'}</span>
      </div>
      {live && <p className="muted small">Live: this page refreshes every 3 seconds while the pipeline is working (paused while the tab is hidden).</p>}
      <div aria-live="polite">{notice && <Notice tone="success" title={notice} live />}</div>
      {r.status === 'git_failed' && (
        <Notice tone="danger" title="Git commit or push failed — the pipeline was not triggered." live>
          <p className="prewrap">{r.git.error ?? gitFailedNote ?? 'No error text recorded.'}</p>
        </Notice>
      )}
      {(r.status === 'rollback_failed' || r.status === 'needs_reconciliation') && (
        <Notice tone="danger" title="The staging environment is frozen for this request.">
          Automatic rollback could not be verified. No other change can run on staging until an administrator reconciles it.
        </Notice>
      )}

      <div className="grid grid--2">
        <Card title="Requested change">
          <PayloadSummary p={d.payload} />
          <p className="muted small">
            Revision {r.revision} · environment scope: {r.environment}
          </p>
        </Card>
        <div className="stack">
          <ActionsCard d={d} onDone={done} />
          {(r.status === 'approved' || d.permissions.deploy) && <DeployCard d={d} onDone={done} />}
        </div>
      </div>

      <Card title="Timeline (UTC)">
        <Timeline audit={d.audit} stages={d.stages} />
      </Card>

      <Card title="Managed rule: before and after">
        {showConnExplain && (
          <Notice tone="info" title="Config state vs active connection state">
            <p>
              <strong>Config state</strong> is whether the rule is enabled or disabled in the firewall configuration. <strong>Active connection state</strong> is whether the firewall still holds live connections that the rule previously allowed. Disabling a rule changes the config state only; existing connections can keep flowing until their states are removed. The revocation tests check both.
            </p>
          </Notice>
        )}
        <RuleDiffs deployments={d.deployments} />
      </Card>

      <div className="grid grid--2">
        <Card title="Git">
          <dl className="kv">
            <div className="kv__row">
              <dt>Commit</dt>
              <dd>
                {r.git.commit_sha ? <code className="break">{r.git.commit_sha}</code> : 'No commit yet'}
                {commitUrl && (
                  <>
                    {' '}
                    <a href={commitUrl} target="_blank" rel="noopener noreferrer">
                      View commit
                    </a>
                  </>
                )}
              </dd>
            </div>
            <div className="kv__row">
              <dt>Path</dt>
              <dd className="mono">{r.git.path}</dd>
            </div>
            <div className="kv__row">
              <dt>Pushed to remote</dt>
              <dd>{r.git.pushed ? 'Yes' : 'No'}</dd>
            </div>
            <div className="kv__row">
              <dt>Git error</dt>
              <dd className="prewrap">{r.git.error ?? 'none'}</dd>
            </div>
            <div className="kv__row">
              <dt>Staging lock released</dt>
              <dd>{r.staging_lock_released_at ? <Timestamp value={r.staging_lock_released_at} label /> : 'No'}</dd>
            </div>
          </dl>
        </Card>
        <Card title="Pipeline run">
          {!r.pipeline ? (
            <p className="muted">No staging pipeline run has started for this request.</p>
          ) : (
            <dl className="kv">
              <div className="kv__row">
                <dt>Run id</dt>
                <dd>
                  <Link to={`/pipelines/${r.pipeline.run_id}`} className="mono">
                    {r.pipeline.run_id}
                  </Link>
                </dd>
              </div>
              <div className="kv__row">
                <dt>Mode</dt>
                <dd>
                  <strong>{modeLabel(r.pipeline.mode)}</strong>
                </dd>
              </div>
              <div className="kv__row">
                <dt>External run</dt>
                <dd>
                  <RunLink run={r.pipeline} />
                </dd>
              </div>
              <div className="kv__row">
                <dt>Status / outcome</dt>
                <dd>
                  <StatusBadge status={r.pipeline.status} /> {r.pipeline.outcome ?? 'no outcome yet'}
                </dd>
              </div>
              <div className="kv__row">
                <dt>Firewall mutation started</dt>
                <dd>{latestRun ? (latestRun.mutation_started ? 'Yes — the firewall was modified' : 'No — the firewall was not modified') : 'unknown'}</dd>
              </div>
            </dl>
          )}
          {d.locks.length > 0 && (
            <ul className="reasons">
              {d.locks.map((l) => (
                <li key={l.environment}>
                  This request {l.state === 'frozen' ? 'froze' : 'holds'} the <strong>{l.environment}</strong> lock since <Timestamp value={l.acquired_at} label />
                  {l.reason ? ` — ${l.reason}` : ''}.
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <Card title="Test results">
        <TestsTable tests={d.tests} />
      </Card>
      <Card title="Pipeline runs">
        <RunsTable runs={d.runs} />
      </Card>
      <Card title="Pipeline stages">
        <StagesTable stages={d.stages} />
      </Card>
      <div className="grid grid--2">
        <Card title="Deployments">
          <DeploymentsTable deployments={d.deployments} />
        </Card>
        <Card title="Approvals and decisions">
          <ApprovalsTable approvals={d.approvals} />
        </Card>
      </div>

      <Card
        title="Canonical request JSON"
        actions={
          <a className="btn btn--secondary" href={`/api/requests/${encodeURIComponent(r.id)}/evidence`} download>
            Download evidence bundle (JSON)
          </a>
        }
      >
        <p>
          Payload hash (SHA-256): <code className="break">{r.payload_hash}</code>
        </p>
        <JsonView value={d.canonical_json} label="Canonical request JSON" />
      </Card>
    </>
  );
}

export default function RequestDetailPage() {
  const { id = '' } = useParams();
  usePageTitle(`Request ${shortId(id)}`);
  const state = useApi<RequestDetail>(`/requests/${encodeURIComponent(id)}`, { pollMs: 3000, pollWhile: (d) => LIVE_STATUSES.has(d.request.status) });
  return (
    <>
      <p className="crumbs">
        <Link to="/requests">← All requests</Link>
      </p>
      <Async state={state} what="request">
        {(d) => <Detail key={d.request.id} d={d} reload={() => state.reload(true)} />}
      </Async>
    </>
  );
}
