import { useId, type ReactNode } from 'react';
import { toApiError, type ApiError } from '../api';
import type { ApiState } from '../hooks';
import { humanize, fmtValue } from '../format';
import { ValidationMessages } from './ValidationMessages';

export function Spinner({ label = 'Loading…' }: { label?: string }) {
  return (
    <div className="spinner-wrap" role="status">
      <span className="spinner" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}

/** Shows the server's message verbatim, plus code, correlation id and any validation messages. */
export function ErrorBox({ error, onRetry, title }: { error: unknown; onRetry?: () => void; title?: string }) {
  const e: ApiError = toApiError(error);
  return (
    <div className="alert alert--danger" role="alert">
      <strong>{title ?? 'Something went wrong'}</strong>
      <p>{e.message}</p>
      {e.retryAfter !== undefined && <p>Retry after {e.retryAfter} seconds.</p>}
      {e.messages && e.messages.length > 0 && <ValidationMessages messages={e.messages} />}
      <p className="alert__meta">
        {e.status > 0 && <>HTTP {e.status} · </>}
        code <code>{e.code}</code>
        {e.correlationId && (
          <>
            {' '}
            · correlation id <code>{e.correlationId}</code>
          </>
        )}
      </p>
      {onRetry && (
        <button type="button" className="btn btn--secondary" onClick={onRetry}>
          Try again
        </button>
      )}
    </div>
  );
}

export function Notice({ tone = 'info', title, children, live }: { tone?: 'info' | 'warn' | 'danger' | 'success'; title?: string; children?: ReactNode; live?: boolean }) {
  return (
    <div className={`alert alert--${tone}`} role={live ? (tone === 'danger' ? 'alert' : 'status') : undefined}>
      {title && <strong>{title}</strong>}
      {children && <div>{children}</div>}
    </div>
  );
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <p className="empty__title">{title}</p>
      {children && <div className="empty__body">{children}</div>}
    </div>
  );
}

export function Card({ title, actions, children, className, headingId }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; headingId?: string }) {
  const auto = useId();
  const id = headingId ?? auto;
  return (
    <section className={`card${className ? ` ${className}` : ''}`} aria-labelledby={title ? id : undefined}>
      {(title || actions) && (
        <header className="card__head">
          {title && (
            <h2 id={id} className="card__title">
              {title}
            </h2>
          )}
          {actions && <div className="card__actions">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

export function PageHeader({ title, children, sub }: { title: ReactNode; children?: ReactNode; sub?: ReactNode }) {
  return (
    <div className="page-head">
      <div>
        <h1 className="page-title">{title}</h1>
        {sub && <p className="page-sub">{sub}</p>}
      </div>
      {children && <div className="page-head__actions">{children}</div>}
    </div>
  );
}

/** Horizontally scrollable, keyboard-focusable table container with an accessible name. */
export function TableWrap({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="table-wrap" role="region" aria-label={label} tabIndex={0}>
      <table className="table">
        <caption className="sr-only">{label}</caption>
        {children}
      </table>
    </div>
  );
}

export function Field({ label, hint, children, required }: { label: ReactNode; hint?: ReactNode; required?: boolean; children: (p: { id: string; 'aria-describedby'?: string; required?: boolean }) => ReactNode }) {
  const id = useId();
  const hintId = `${id}-hint`;
  return (
    <div className="field">
      <label htmlFor={id}>
        {label}
        {required && <span className="req"> (required)</span>}
      </label>
      {children({ id, 'aria-describedby': hint ? hintId : undefined, required })}
      {hint && (
        <p id={hintId} className="hint">
          {hint}
        </p>
      )}
    </div>
  );
}

/** Loading / error / content switch for one API resource. */
export function Async<T>({ state, what, children }: { state: ApiState<T>; what: string; children: (data: T) => ReactNode }) {
  if (state.data === null) {
    if (state.error) return <ErrorBox error={state.error} title={`Could not load ${what}`} onRetry={() => void state.reload(false)} />;
    return <Spinner label={`Loading ${what}…`} />;
  }
  return (
    <>
      {state.error && <ErrorBox error={state.error} title={`Could not refresh ${what}; showing the last data received`} />}
      {children(state.data)}
    </>
  );
}

export function KeyValue({ data, skip }: { data: Record<string, unknown>; skip?: string[] }) {
  const rows = Object.entries(data).filter(([k, v]) => v !== undefined && !(skip ?? []).includes(k));
  return (
    <dl className="kv">
      {rows.map(([k, v]) => (
        <div key={k} className="kv__row">
          <dt>{humanize(k)}</dt>
          <dd>{typeof v === 'boolean' ? (v ? 'yes' : 'no') : v === null ? 'not set' : <span className="mono">{fmtValue(v)}</span>}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Pager({ offset, limit, total, onChange }: { offset: number; limit: number; total: number; onChange: (offset: number) => void }) {
  const from = total === 0 ? 0 : offset + 1;
  const to = Math.min(offset + limit, total);
  return (
    <nav className="pager" aria-label="Pagination">
      <span aria-live="polite">
        Showing {from}–{to} of {total}
      </span>
      <button type="button" className="btn btn--secondary" disabled={offset <= 0} onClick={() => onChange(Math.max(0, offset - limit))}>
        Previous
      </button>
      <button type="button" className="btn btn--secondary" disabled={offset + limit >= total} onClick={() => onChange(offset + limit)}>
        Next
      </button>
    </nav>
  );
}
