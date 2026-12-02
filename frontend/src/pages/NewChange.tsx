import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { api, toApiError, type ApiError } from '../api';
import { useAuth } from '../auth';
import { ErrorBox, Notice, PageHeader, Card, Field, Spinner } from '../components/ui';
import { ValidationMessages } from '../components/ValidationMessages';
import { JsonView } from '../components/JsonView';
import { usePageTitle, useApi } from '../hooks';
import type { Draft, Expectation, MetaResponse, Operation, PreviewResponse, RequestDto } from '../types';

interface Form {
  operation: Operation;
  description: string;
  tracker: string;
  iface: string;
  protocol: 'tcp' | 'udp' | 'icmp';
  srcAddr: string;
  srcPort: string;
  dstAddr: string;
  dstPort: string;
  action: 'pass' | 'block';
  log: boolean;
  reason: string;
  justification: string;
  http: Expectation;
  ssh: Expectation;
  revocation: boolean;
  scenario: string;
}

const EXPECTATIONS: Expectation[] = ['allow', 'deny', 'unchanged'];

// Prefill only populates the form; nothing is ever submitted automatically.
function initialForm(meta: MetaResponse): Form {
  const p = meta.prefill;
  return {
    operation: p?.operation ?? 'enable_rule',
    description: p?.managed_rule.description ?? '',
    tracker: p?.managed_rule.tracker ?? '',
    iface: p?.rule.interface ?? '',
    protocol: p?.rule.protocol ?? 'tcp',
    srcAddr: p?.rule.source.address ?? '',
    srcPort: p?.rule.source.port ?? '',
    dstAddr: p?.rule.destination.address ?? '',
    dstPort: p?.rule.destination.port ?? '',
    action: p?.rule.action ?? 'pass',
    log: p?.rule.log ?? true,
    reason: '',
    justification: '',
    http: 'allow',
    ssh: 'deny',
    revocation: false,
    scenario: '',
  };
}

const orNull = (s: string): string | null => (s.trim() === '' ? null : s.trim());

function buildDraft(f: Form): Draft {
  return {
    operation: f.operation,
    managed_rule: { description: f.operation === 'create_rule' ? null : orNull(f.description), tracker: orNull(f.tracker) },
    rule: {
      interface: f.iface.trim(),
      ip_version: 'ipv4',
      protocol: f.protocol,
      source: { address: f.srcAddr.trim(), port: orNull(f.srcPort) },
      destination: { address: f.dstAddr.trim(), port: orNull(f.dstPort) },
      action: f.action,
      log: f.log,
    },
    reason: f.reason.trim(),
    justification: f.justification.trim(),
    expected: { http: f.http, ssh: f.ssh, revocation_test: f.operation === 'disable_rule' && f.revocation },
    scenario_label: orNull(f.scenario),
  };
}

const isRequestDto = (v: unknown): v is RequestDto => typeof v === 'object' && v !== null && typeof (v as { id?: unknown }).id === 'string' && 'status' in v;

function ChangeForm({ meta }: { meta: MetaResponse }) {
  const { user } = useAuth();
  const nav = useNavigate();
  const readOnly = user?.role === 'administrator';
  const [form, setForm] = useState<Form>(() => initialForm(meta));
  const [dirty, setDirty] = useState(false);
  const [expTouched, setExpTouched] = useState(false);
  const [preview, setPreview] = useState<PreviewResponse | null>(null);
  const [previewError, setPreviewError] = useState<ApiError | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<ApiError | null>(null);
  const seq = useRef(0);

  const set = <K extends keyof Form>(key: K, value: Form[K]) => {
    setDirty(true);
    setForm((f) => ({ ...f, [key]: value }));
  };
  const setExp = <K extends 'http' | 'ssh' | 'revocation'>(key: K, value: Form[K]) => {
    setExpTouched(true);
    set(key, value);
  };

  const draft = useMemo(() => buildDraft(form), [form]);

  const runPreview = useCallback(async (d: Draft) => {
    const id = ++seq.current;
    setPreviewing(true);
    setPreviewError(null);
    try {
      const r = await api<PreviewResponse>('POST', '/requests/preview', d);
      if (id === seq.current) setPreview(r);
    } catch (e) {
      if (id === seq.current) setPreviewError(toApiError(e));
    } finally {
      if (id === seq.current) setPreviewing(false);
    }
  }, []);

  // Debounced auto-preview once the user has changed something.
  useEffect(() => {
    if (!dirty || readOnly) return;
    const t = setTimeout(() => void runPreview(draft), 700);
    return () => clearTimeout(t);
  }, [draft, dirty, readOnly, runPreview]);

  // Until the user edits the expected results they follow the server's policy defaults.
  const defaults = preview?.policy_defaults ?? null;
  useEffect(() => {
    if (expTouched || !defaults) return;
    if (form.http === defaults.http && form.ssh === defaults.ssh && form.revocation === defaults.revocation_test) return;
    setDirty(true); // re-preview so the shown payload matches the adopted defaults
    setForm((f) => ({ ...f, http: defaults.http, ssh: defaults.ssh, revocation: defaults.revocation_test }));
  }, [defaults, expTouched, form.http, form.ssh, form.revocation]);

  const deviates = defaults !== null && (form.http !== defaults.http || form.ssh !== defaults.ssh || (form.operation === 'disable_rule' && form.revocation !== defaults.revocation_test));
  const hasErrors = preview !== null && (!preview.valid || preview.messages.some((m) => m.severity === 'error'));
  const unavailable = meta.operations.filter((o) => !o.available);
  const isCreate = form.operation === 'create_rule';

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setSubmitError(null);
    try {
      const created = await api<RequestDto>('POST', '/requests', draft);
      nav(`/requests/${created.id}`);
    } catch (err) {
      const ae = toApiError(err);
      if (ae.status === 502 && isRequestDto(ae.body)) {
        nav(`/requests/${ae.body.id}`, { state: { gitFailed: ae.body.git.error ?? ae.body.status_reason ?? 'The Git commit or push failed.' } });
        return;
      }
      setSubmitError(ae);
      setSubmitting(false);
    }
  };

  return (
    <form onSubmit={(e) => void submit(e)} className="form" noValidate>
      <fieldset disabled={readOnly || submitting} className="plain">
        <div className="grid grid--2">
          <div className="stack">
            <Card title="1. What to change">
              <div className="field-row">
                <Field label="Operation" required hint={isCreate ? 'Creation is unverified in the lab and only available after a capability check.' : undefined}>
                  {(p) => (
                    <select {...p} value={form.operation} onChange={(e) => set('operation', e.target.value as Operation)}>
                      {meta.operations.map((o) => (
                        <option key={o.id} value={o.id} disabled={!o.available}>
                          {o.label}
                          {o.available ? '' : ' (unavailable)'}
                        </option>
                      ))}
                    </select>
                  )}
                </Field>
                <fieldset className="plain radio-group">
                  <legend>Environment scope</legend>
                  {meta.environments_scope.map((s) => (
                    <label key={s.id} className="check">
                      <input type="radio" name="scope" value={s.id} checked={s.id === 'staging'} disabled={!s.available} onChange={() => undefined} />
                      <span>
                        {s.id === 'staging' ? 'Staging' : 'Target'}
                        {!s.available && <span className="hint"> — unavailable: {s.reason}</span>}
                      </span>
                    </label>
                  ))}
                </fieldset>
              </div>
              {unavailable.length > 0 && (
                <ul className="reasons">
                  {unavailable.map((o) => (
                    <li key={o.id}>
                      <strong>{o.label}</strong> is unavailable{o.reason ? `: ${o.reason}` : '.'}
                    </li>
                  ))}
                </ul>
              )}
              <div className="field-row">
                <Field label="Managed rule description" required={!isCreate} hint={isCreate ? 'Generated by the server for new rules; nothing is sent for this field.' : 'Exact description of the existing managed rule to change.'}>
                  {(p) => <input {...p} type="text" maxLength={120} value={isCreate ? '' : form.description} disabled={isCreate} placeholder={isCreate ? 'Generated by the server' : undefined} onChange={(e) => set('description', e.target.value)} />}
                </Field>
                <Field label="Tracker (optional)" hint="Numeric pfSense rule tracker, if known.">
                  {(p) => <input {...p} type="text" inputMode="numeric" pattern="\d{1,12}" maxLength={12} value={form.tracker} onChange={(e) => set('tracker', e.target.value)} />}
                </Field>
              </div>
            </Card>

            <Card title="2. Rule definition">
              <div className="field-row">
                <Field label="Interface" required hint="pfSense interface id, for example opt1.">
                  {(p) => <input {...p} type="text" maxLength={20} pattern="[A-Za-z][A-Za-z0-9_]{0,19}" value={form.iface} onChange={(e) => set('iface', e.target.value)} />}
                </Field>
                <Field label="IP version">{(p) => <input {...p} type="text" value="IPv4" readOnly disabled />}</Field>
                <Field label="Protocol" required>
                  {(p) => (
                    <select {...p} value={form.protocol} onChange={(e) => set('protocol', e.target.value as Form['protocol'])}>
                      <option value="tcp">TCP</option>
                      <option value="udp">UDP</option>
                      <option value="icmp">ICMP</option>
                    </select>
                  )}
                </Field>
                <Field label="Action" required>
                  {(p) => (
                    <select {...p} value={form.action} onChange={(e) => set('action', e.target.value as Form['action'])}>
                      <option value="pass">Pass (allow)</option>
                      <option value="block">Block</option>
                    </select>
                  )}
                </Field>
              </div>
              <div className="field-row">
                <Field label="Source address" required hint="Single host (/32) inside the lab client network.">
                  {(p) => <input {...p} type="text" spellCheck={false} maxLength={64} value={form.srcAddr} onChange={(e) => set('srcAddr', e.target.value)} />}
                </Field>
                <Field label="Source port" hint="Leave empty for any.">
                  {(p) => <input {...p} type="text" spellCheck={false} maxLength={11} value={form.srcPort} onChange={(e) => set('srcPort', e.target.value)} />}
                </Field>
                <Field label="Destination address" required hint="Single host (/32) inside the lab server network.">
                  {(p) => <input {...p} type="text" spellCheck={false} maxLength={64} value={form.dstAddr} onChange={(e) => set('dstAddr', e.target.value)} />}
                </Field>
                <Field label="Destination port" hint="A port or range, for example 80.">
                  {(p) => <input {...p} type="text" spellCheck={false} maxLength={11} value={form.dstPort} onChange={(e) => set('dstPort', e.target.value)} />}
                </Field>
              </div>
              <label className="check">
                <input type="checkbox" checked={form.log} onChange={(e) => set('log', e.target.checked)} /> Log packets matched by this rule
              </label>
            </Card>

            <Card title="3. Justification">
              <p className="muted small">
                Requested by <strong>{user?.username}</strong> ({user?.role}) — taken from your session and cannot be changed.
              </p>
              <Field label="Reason" required hint="5 to 500 characters.">
                {(p) => <input {...p} type="text" maxLength={500} value={form.reason} onChange={(e) => set('reason', e.target.value)} />}
              </Field>
              <Field label="Justification" required hint="10 to 2000 characters. Approvers read this.">
                {(p) => <textarea {...p} rows={4} maxLength={2000} value={form.justification} onChange={(e) => set('justification', e.target.value)} />}
              </Field>
            </Card>

            <Card title="4. Expected results">
              <p className="muted small">
                What the pipeline must observe after the change. Until you edit these, they follow the policy defaults for this operation and rule.
                {defaults && !deviates && !expTouched && ' Currently using the policy defaults.'}
              </p>
              <div className="field-row">
                <Field label="HTTP" hint={defaults ? `Policy default: ${defaults.http}` : 'Policy default shown after the first preview.'}>
                  {(p) => (
                    <select {...p} value={form.http} onChange={(e) => setExp('http', e.target.value as Expectation)}>
                      {EXPECTATIONS.map((x) => (
                        <option key={x} value={x}>
                          {x}
                        </option>
                      ))}
                    </select>
                  )}
                </Field>
                <Field label="SSH" hint={defaults ? `Policy default: ${defaults.ssh}` : undefined}>
                  {(p) => (
                    <select {...p} value={form.ssh} onChange={(e) => setExp('ssh', e.target.value as Expectation)}>
                      {EXPECTATIONS.map((x) => (
                        <option key={x} value={x}>
                          {x}
                        </option>
                      ))}
                    </select>
                  )}
                </Field>
              </div>
              <label className="check">
                <input type="checkbox" checked={form.operation === 'disable_rule' && form.revocation} disabled={form.operation !== 'disable_rule'} onChange={(e) => setExp('revocation', e.target.checked)} /> Revocation test (persistent connection must be terminated)
              </label>
              <p className="hint">Only meaningful for “Disable managed rule”.{defaults && form.operation === 'disable_rule' ? ` Policy default: ${defaults.revocation_test ? 'on' : 'off'}.` : ''}</p>
              {expTouched && (
                <button
                  type="button"
                  className="btn btn--secondary"
                  disabled={!defaults}
                  onClick={() => {
                    if (!defaults) return;
                    setExpTouched(false);
                    set('http', defaults.http);
                    set('ssh', defaults.ssh);
                    set('revocation', defaults.revocation_test);
                  }}
                >
                  Reset to policy defaults
                </button>
              )}
              <Field label="Scenario label" required={deviates} hint="REQUIRED (at least 5 characters) when the expected results differ from the policy defaults, for example a controlled failure test such as “T5 controlled failure”. Leave empty for a normal change.">
                {(p) => <input {...p} type="text" maxLength={200} value={form.scenario} onChange={(e) => set('scenario', e.target.value)} />}
              </Field>
              {deviates && (
                <Notice tone="warn" live>
                  Your expected results differ from the policy defaults, so a scenario label is required.
                </Notice>
              )}
            </Card>
          </div>

          <div className="stack">
            <Card
              title="Preview"
              actions={
                <button type="button" className="btn btn--secondary" onClick={() => void runPreview(draft)} disabled={previewing || readOnly}>
                  {previewing ? 'Checking…' : 'Preview'}
                </button>
              }
            >
              <div aria-live="polite">
                {previewing && <Spinner label="Validating against policy…" />}
                {previewError && <ErrorBox error={previewError} title="Preview failed" />}
                {!preview && !previewing && !previewError && <p className="muted">Press Preview, or start filling in the form: the server validates your draft against policy and shows the exact payload that would be committed. Nothing is saved by a preview.</p>}
              </div>
              {preview && (
                <>
                  <Notice tone={hasErrors ? 'danger' : 'success'} title={hasErrors ? 'This draft cannot be submitted yet.' : 'No blocking errors.'} />
                  <ValidationMessages messages={preview.messages} />
                  {preview.policy_defaults && (
                    <p>
                      Policy defaults: HTTP <strong>{preview.policy_defaults.http}</strong>, SSH <strong>{preview.policy_defaults.ssh}</strong>, revocation test <strong>{preview.policy_defaults.revocation_test ? 'on' : 'off'}</strong>.
                    </p>
                  )}
                  {preview.payload_hash && (
                    <p>
                      Payload hash (SHA-256): <code className="break">{preview.payload_hash}</code>
                    </p>
                  )}
                  {preview.canonical_json && (
                    <>
                      <h3 className="h3">Canonical JSON</h3>
                      <JsonView value={preview.canonical_json} label="Canonical request JSON preview" />
                    </>
                  )}
                  {preview.note && <p className="muted small">{preview.note}</p>}
                </>
              )}
            </Card>
            {meta.insecure_tls_staging && (
              <Notice tone="warn" title="Staging TLS verification is disabled">
                The staging firewall connection uses an insecure TLS override. This is acceptable only in an isolated lab.
              </Notice>
            )}
            <Card title="Submit">
              <p className="muted small">Submitting commits the request to Git and queues the staging pipeline. The environment scope is always staging; promotion to the target requires a separate approval and deploy confirmation.</p>
              <div aria-live="assertive">
                {submitError && <ErrorBox error={submitError} title={submitError.status === 422 ? 'Submission rejected — nothing was committed' : 'Submission failed'} />}
              </div>
              <button type="submit" className="btn btn--primary" disabled={submitting || hasErrors || readOnly}>
                {submitting ? 'Submitting…' : 'Submit change request'}
              </button>
              {hasErrors && <p className="hint">Submit is disabled while the latest preview contains errors.</p>}
            </Card>
          </div>
        </div>
      </fieldset>
    </form>
  );
}

export default function NewChange() {
  usePageTitle('New Change');
  const { user } = useAuth();
  const meta = useApi<MetaResponse>('/meta');
  return (
    <>
      <PageHeader title="New Change" sub="Request a change to a managed firewall rule. This is not a free-form rule editor." />
      {user?.role === 'administrator' && (
        <Notice tone="info" title="Read-only for administrators">
          Administrators manage users and environments but cannot submit or approve changes. Sign in as a requester or approver to create a change request.
        </Notice>
      )}
      {meta.data === null ? (
        meta.error ? (
          <ErrorBox error={meta.error} title="Could not load form metadata" onRetry={() => void meta.reload(false)} />
        ) : (
          <Spinner label="Loading form…" />
        )
      ) : (
        <>
          {!meta.data.staging_configured && (
            <Notice tone="danger" title="The staging environment is not configured" live>
              <ul>
                {meta.data.staging_errors.map((e) => (
                  <li key={e}>{e}</li>
                ))}
              </ul>
              Requests cannot be validated or submitted until staging is configured.
            </Notice>
          )}
          <ChangeForm meta={meta.data} />
        </>
      )}
    </>
  );
}
