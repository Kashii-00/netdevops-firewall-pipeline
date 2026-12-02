import { useState, type FormEvent } from 'react';
import { api, toApiError, type ApiError } from '../api';
import { useAuth } from '../auth';
import { ConfirmPanel } from '../components/ConfirmPanel';
import { Timestamp } from '../components/Timestamp';
import { Async, Card, EmptyState, ErrorBox, Field, Notice, PageHeader, TableWrap } from '../components/ui';
import { useApi, usePageTitle } from '../hooks';
import { ROLES, type ManagedUser, type Role } from '../types';

type Dialog = { kind: 'password' | 'disable' | 'enable'; user: ManagedUser } | null;

const PASSWORD_HINT = 'At least 12 characters using at least 3 of: lower case, upper case, digits, symbols.';

function CreateUser({ onCreated }: { onCreated: () => void }) {
  const [username, setUsername] = useState('');
  const [role, setRole] = useState<Role>('requester');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [done, setDone] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      await api('POST', '/users', { username: username.trim(), role, password });
      setDone(`User “${username.trim()}” created.`);
      setUsername('');
      setPassword('');
      onCreated();
    } catch (err) {
      setError(toApiError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Create user">
      <form className="form" onSubmit={(e) => void submit(e)}>
        <div className="field-row">
          <Field label="Username" required>
            {(p) => <input {...p} type="text" autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={64} value={username} onChange={(e) => setUsername(e.target.value)} />}
          </Field>
          <Field label="Role" required>
            {(p) => (
              <select {...p} value={role} onChange={(e) => setRole(e.target.value as Role)}>
                {ROLES.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            )}
          </Field>
          <Field label="Initial password" required hint={PASSWORD_HINT}>
            {(p) => <input {...p} type="password" autoComplete="new-password" maxLength={200} value={password} onChange={(e) => setPassword(e.target.value)} />}
          </Field>
        </div>
        <div aria-live="polite">
          {error && <ErrorBox error={error} title="User was not created" />}
          {done && <Notice tone="success" title={done} live />}
        </div>
        <button type="submit" className="btn btn--primary" disabled={busy || username.trim() === '' || password === ''}>
          {busy ? 'Creating…' : 'Create user'}
        </button>
      </form>
    </Card>
  );
}

function UserRow({ u, self, onChange, onDialog }: { u: ManagedUser; self: boolean; onChange: (msg: string) => void; onDialog: (d: Dialog) => void }) {
  const [role, setRole] = useState<Role>(u.role);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  const saveRole = async () => {
    setBusy(true);
    setError(null);
    try {
      await api('PATCH', `/users/${encodeURIComponent(u.id)}`, { role });
      onChange(`Role of “${u.username}” changed to ${role}.`);
    } catch (e) {
      setError(toApiError(e));
      setRole(u.role);
    } finally {
      setBusy(false);
    }
  };

  return (
    <tr>
      <th scope="row">
        {u.username}
        {self && <span className="muted"> (you)</span>}
      </th>
      <td>
        <div className="inline-form">
          <label className="sr-only" htmlFor={`role-${u.id}`}>
            Role of {u.username}
          </label>
          <select id={`role-${u.id}`} value={role} disabled={busy || self} onChange={(e) => setRole(e.target.value as Role)}>
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>
          <button type="button" className="btn btn--secondary" disabled={busy || self || role === u.role} onClick={() => void saveRole()}>
            Change role
          </button>
        </div>
        {self && <p className="hint">You cannot change your own role.</p>}
        {error && <ErrorBox error={error} title="Role not changed" />}
      </td>
      <td>{u.disabled ? <span className="badge badge--neutral">Disabled</span> : <span className="badge badge--success">Active</span>}</td>
      <td>
        <Timestamp value={u.created_at} />
      </td>
      <td>{u.last_login_at ? <Timestamp value={u.last_login_at} /> : <span className="muted">never</span>}</td>
      <td>
        <div className="btn-row">
          <button type="button" className="btn btn--secondary" onClick={() => onDialog({ kind: 'password', user: u })}>
            Reset password
          </button>
          {u.disabled ? (
            <button type="button" className="btn btn--secondary" onClick={() => onDialog({ kind: 'enable', user: u })}>
              Enable
            </button>
          ) : (
            <button type="button" className="btn btn--danger-outline" disabled={self} title={self ? 'You cannot disable yourself' : undefined} onClick={() => onDialog({ kind: 'disable', user: u })}>
              Disable
            </button>
          )}
        </div>
      </td>
    </tr>
  );
}

function UserDialog({ dialog, onClose, onDone }: { dialog: NonNullable<Dialog>; onClose: () => void; onDone: (msg: string) => void }) {
  const { user: u, kind } = dialog;
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const body = kind === 'password' ? { password } : { disabled: kind === 'disable' };
      await api('PATCH', `/users/${encodeURIComponent(u.id)}`, body);
      onDone(kind === 'password' ? `Password of “${u.username}” was reset.` : `User “${u.username}” ${kind === 'disable' ? 'disabled' : 'enabled'}.`);
    } catch (e) {
      setError(toApiError(e));
      setBusy(false);
    }
  };

  return (
    <ConfirmPanel
      title={kind === 'password' ? `Reset password for ${u.username}` : kind === 'disable' ? `Disable ${u.username}` : `Enable ${u.username}`}
      confirmLabel={kind === 'password' ? 'Reset password' : kind === 'disable' ? 'Disable user' : 'Enable user'}
      danger={kind === 'disable'}
      busy={busy}
      disabled={kind === 'password' && password === ''}
      error={error}
      onConfirm={() => void run()}
      onCancel={onClose}
      description={kind === 'disable' ? <p>The user will no longer be able to sign in. Their requests and audit history are kept.</p> : kind === 'enable' ? <p>The user will be able to sign in again.</p> : <p>The new password takes effect immediately. {PASSWORD_HINT}</p>}
    >
      {kind === 'password' && (
        <Field label="New password" required>
          {(p) => <input {...p} type="password" autoComplete="new-password" maxLength={200} value={password} onChange={(e) => setPassword(e.target.value)} />}
        </Field>
      )}
    </ConfirmPanel>
  );
}

export default function Users() {
  usePageTitle('Users');
  const { user: me } = useAuth();
  const state = useApi<{ items: ManagedUser[] }>('/users');
  const [dialog, setDialog] = useState<Dialog>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const changed = (msg: string) => {
    setNotice(msg);
    void state.reload(true);
  };

  return (
    <>
      <PageHeader title="Users" sub="Create accounts, change roles, disable accounts and reset passwords." />
      <Notice tone="info" title="What administrators can and cannot do">
        Administrators manage users and environments. They cannot approve changes, deploy, or bypass any gate, and they cannot disable or demote their own account. Every user change is written to the audit log.
      </Notice>
      <div aria-live="polite">{notice && <Notice tone="success" title={notice} live />}</div>
      <CreateUser onCreated={() => changed('User created.')} />
      <Card title="All users">
        <Async state={state} what="users">
          {(d) =>
            d.items.length === 0 ? (
              <EmptyState title="No users exist." />
            ) : (
              <TableWrap label="Users">
                <thead>
                  <tr>
                    <th scope="col">Username</th>
                    <th scope="col">Role</th>
                    <th scope="col">Status</th>
                    <th scope="col">Created (UTC)</th>
                    <th scope="col">Last login (UTC)</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((u) => (
                    <UserRow key={`${u.id}-${u.role}`} u={u} self={u.id === me?.id} onChange={changed} onDialog={setDialog} />
                  ))}
                </tbody>
              </TableWrap>
            )
          }
        </Async>
      </Card>
      {dialog && (
        <UserDialog
          dialog={dialog}
          onClose={() => setDialog(null)}
          onDone={(m) => {
            setDialog(null);
            changed(m);
          }}
        />
      )}
    </>
  );
}
