import { Link } from 'react-router-dom';
import { shortId } from '../format';
import type { CapabilityEntry, CheckDetail, EnvironmentInfo, LockRow } from '../types';
import { StatusBadge } from './StatusBadge';
import { Timestamp } from './Timestamp';
import { Notice, TableWrap } from './ui';

const CAPABILITY_ORDER: Array<[string, string]> = [
  ['listRules', 'List rules'],
  ['toggleRule', 'Enable / disable rule'],
  ['applyChanges', 'Apply changes'],
  ['listStates', 'List connection states'],
  ['deleteState', 'Delete connection state'],
  ['createRule', 'Create rule'],
  ['deleteRule', 'Delete rule'],
  ['firewallLogs', 'Firewall logs'],
  ['configBackup', 'Configuration backup'],
];

const yn = (b: boolean): string => (b ? 'Yes' : 'No');

export function LockInfo({ lock }: { lock: LockRow | null | undefined }) {
  if (!lock) return <p>Lock: free — no request currently holds this environment.</p>;
  return (
    <p>
      Lock: <StatusBadge status={lock.state} /> by request{' '}
      <Link to={`/requests/${lock.request_id}`} className="mono">
        {shortId(lock.request_id)}
      </Link>{' '}
      since <Timestamp value={lock.acquired_at} label />
      {lock.reason ? ` — ${lock.reason}` : ''}
      {lock.state === 'frozen' && ' (frozen: no other change can run until an administrator reconciles it)'}
    </p>
  );
}

export function EnvConfigView({ env }: { env: EnvironmentInfo }) {
  const n = env.network;
  return (
    <>
      {env.tls?.insecureOverride && (
        <Notice tone="danger" title="TLS certificate verification is DISABLED for this environment (insecure override)">
          Traffic to the firewall API can be intercepted or altered. Use this only in an isolated lab and provide a CA certificate instead.
        </Notice>
      )}
      <dl className="kv">
        <div className="kv__row">
          <dt>API base</dt>
          <dd className="mono">{env.apiBase ?? '—'}</dd>
        </div>
        <div className="kv__row">
          <dt>API key</dt>
          <dd>{env.apiKeyConfigured ? 'Configured (never displayed)' : 'Not configured'}</dd>
        </div>
        {env.tls && (
          <div className="kv__row">
            <dt>TLS verification</dt>
            <dd>
              <strong>{env.tls.verification}</strong>
              {env.tls.caPath && <span className="mono"> · CA {env.tls.caPath}</span>}
              {env.tls.servername && <span className="mono"> · server name {env.tls.servername}</span>}
            </dd>
          </div>
        )}
        {n && (
          <>
            <div className="kv__row">
              <dt>Client network</dt>
              <dd className="mono">
                {n.clientNet} (host {n.clientHost}, interface {n.clientInterface})
              </dd>
            </div>
            <div className="kv__row">
              <dt>Server network</dt>
              <dd className="mono">
                {n.serverNet} (host {n.serverHost})
              </dd>
            </div>
            <div className="kv__row">
              <dt>Test ports</dt>
              <dd className="mono">
                HTTP {n.httpPort}, SSH {n.sshPort}
              </dd>
            </div>
            <div className="kv__row">
              <dt>Management networks (protected)</dt>
              <dd className="mono">{n.managementNets.join(', ') || '—'}</dd>
            </div>
          </>
        )}
        {env.ssh && (
          <>
            <div className="kv__row">
              <dt>SSH test client</dt>
              <dd className="mono">{env.ssh.client}</dd>
            </div>
            <div className="kv__row">
              <dt>SSH test server</dt>
              <dd className="mono">{env.ssh.server}</dd>
            </div>
            <div className="kv__row">
              <dt>SSH key / known hosts</dt>
              <dd className="mono">
                {env.ssh.keyPath} · {env.ssh.knownHostsPath}
              </dd>
            </div>
          </>
        )}
        {env.policy && (
          <>
            <div className="kv__row">
              <dt>Managed rule prefix</dt>
              <dd className="mono">{env.policy.descriptionPrefix}</dd>
            </div>
            <div className="kv__row">
              <dt>Allowed / blocked ports</dt>
              <dd className="mono">
                allow {env.policy.allowPorts.join(', ') || '—'} · block {env.policy.blockPorts.join(', ') || '—'}
              </dd>
            </div>
            <div className="kv__row">
              <dt>Allowed sources</dt>
              <dd className="mono">{env.policy.allowedSources.join(', ') || '—'}</dd>
            </div>
            <div className="kv__row">
              <dt>Allowed destinations</dt>
              <dd className="mono">{env.policy.allowedDestinations.join(', ') || '—'}</dd>
            </div>
            <div className="kv__row">
              <dt>Protected patterns</dt>
              <dd className="mono">{env.policy.protectedPatterns.join(', ') || '—'}</dd>
            </div>
          </>
        )}
        {env.ruleCreate && (
          <div className="kv__row">
            <dt>Rule creation opt-in</dt>
            <dd>{env.ruleCreate.optedIn ? 'Opted in (still unverified in the lab)' : 'Not opted in'}</dd>
          </div>
        )}
      </dl>
    </>
  );
}

function Capability({ k, label, c }: { k: string; label: string; c: CapabilityEntry }) {
  const unverified = (k === 'createRule' || k === 'deleteRule') && !c.verifiedInLab;
  return (
    <tr>
      <th scope="row">
        {label}
        {unverified && <span className="tag tag--warn"> Unverified</span>}
      </th>
      <td>{yn(c.supported)}</td>
      <td>{yn(c.enabled)}</td>
      <td>{c.verifiedInLab ? 'Yes' : 'No — not observed working in the lab'}</td>
      <td>{c.detail}</td>
    </tr>
  );
}

/** Real output of a live read-only check; failures are always shown with their error text. */
export function CheckResult({ detail }: { detail: CheckDetail }) {
  if (detail.status === 'unconfigured') {
    return (
      <div className="check-result">
        <p>
          Checked <Timestamp value={detail.checked_at} label /> — <StatusBadge status="unconfigured" />
        </p>
        <ul>{(detail.errors ?? []).map((e) => <li key={e}>{e}</li>)}</ul>
      </div>
    );
  }
  const api = detail.api;
  const caps = detail.capabilities;
  const sshEntries = Object.entries(detail.ssh ?? {});
  return (
    <div className="check-result">
      <p>
        Checked <Timestamp value={detail.checked_at} label /> — overall <StatusBadge status={detail.status} />
      </p>

      <h4 className="h4">API status</h4>
      {api ? (
        <p>
          <StatusBadge status={api.status} />{' '}
          {api.status === 'ok'
            ? `Changes applied: ${api.applied ? 'yes' : 'no'}${api.pending_subsystems && api.pending_subsystems.length ? `; pending subsystems: ${api.pending_subsystems.join(', ')}` : ''}`
            : `Error: ${api.error ?? 'no error text returned'}`}
        </p>
      ) : (
        <p>
          <StatusBadge status="unknown" /> No API result in this check.
        </p>
      )}

      <h4 className="h4">Managed rules</h4>
      <Notice tone="info" title="Config state vs active connection state">
        <p>
          <strong>Config state</strong> is whether the rule is enabled or disabled in the firewall configuration. <strong>Active connection state</strong> is the number of live connections in the state table that match the rule. A disabled rule can still have live connections until those states are removed.
        </p>
      </Notice>
      {detail.managed_rules === undefined || detail.managed_rules === null ? (
        <p>{detail.rules_error ? `Managed rules could not be read: ${detail.rules_error}` : api?.status === 'unavailable' ? 'Not checked because the API is unavailable.' : 'No managed-rule data in this check.'}</p>
      ) : detail.managed_rules.length === 0 ? (
        <p>No managed rules found ({detail.rule_count ?? 0} rules in total on the firewall).</p>
      ) : (
        <TableWrap label="Managed rules: config state and active connection state">
          <thead>
            <tr>
              <th scope="col">Description</th>
              <th scope="col">Tracker</th>
              <th scope="col">Flow</th>
              <th scope="col" className="col-config">
                Config state
              </th>
              <th scope="col" className="col-active">
                Active connection state
              </th>
            </tr>
          </thead>
          <tbody>
            {detail.managed_rules.map((r) => (
              <tr key={`${r.description}-${r.tracker ?? ''}`}>
                <th scope="row">{r.description}</th>
                <td className="mono">{r.tracker ?? '—'}</td>
                <td className="mono">
                  {r.action} {r.protocol} {r.source} → {r.destination} ({r.interface})
                </td>
                <td className="col-config">
                  <StatusBadge status={r.config_state} />
                </td>
                <td className="col-active">
                  {r.active_connections === null ? (
                    <>
                      <StatusBadge status="unknown" /> {r.connection_state_error ?? 'could not be determined'}
                    </>
                  ) : (
                    <strong>
                      {r.active_connections} matching {r.active_connections === 1 ? 'state' : 'states'}
                    </strong>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </TableWrap>
      )}

      <h4 className="h4">Capabilities</h4>
      {caps ? (
        <TableWrap label="Firewall API capabilities">
          <thead>
            <tr>
              <th scope="col">Capability</th>
              <th scope="col">Supported</th>
              <th scope="col">Enabled</th>
              <th scope="col">Verified in lab</th>
              <th scope="col">Details</th>
            </tr>
          </thead>
          <tbody>
            {CAPABILITY_ORDER.map(([k, label]) => {
              const c = caps[k];
              return c && typeof c === 'object' ? <Capability key={k} k={k} label={label} c={c} /> : null;
            })}
          </tbody>
        </TableWrap>
      ) : (
        <p>{detail.capabilities_error ? `Capabilities could not be read: ${detail.capabilities_error}` : api?.status === 'unavailable' ? 'Not checked because the API is unavailable.' : 'No capability data in this check.'}</p>
      )}

      <h4 className="h4">SSH checks</h4>
      {sshEntries.length === 0 ? (
        <p>No SSH results in this check.</p>
      ) : (
        <TableWrap label="SSH checks">
          <thead>
            <tr>
              <th scope="col">Check</th>
              <th scope="col">Result</th>
              <th scope="col">Detail</th>
            </tr>
          </thead>
          <tbody>
            {sshEntries.map(([k, v]) => (
              <tr key={k}>
                <th scope="row">{k}</th>
                <td>
                  <StatusBadge status={v.status === 'ok' ? 'ok' : 'failed'} />
                </td>
                <td>{v.detail}</td>
              </tr>
            ))}
          </tbody>
        </TableWrap>
      )}
    </div>
  );
}
