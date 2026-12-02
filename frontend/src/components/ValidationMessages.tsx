import type { Severity, ValidationMessage } from '../types';

const ORDER: Severity[] = ['error', 'warning', 'info'];
const TITLES: Record<Severity, string> = { error: 'Errors', warning: 'Warnings', info: 'Information' };

/** Validation messages grouped by severity; every message shows its code, text and path. */
export function ValidationMessages({ messages }: { messages: ValidationMessage[] }) {
  if (messages.length === 0) return null;
  return (
    <div className="vmsgs">
      {ORDER.map((sev) => {
        const list = messages.filter((m) => m.severity === sev);
        if (list.length === 0) return null;
        return (
          <div key={sev} className={`vgroup vgroup--${sev}`}>
            <h3 className="vgroup__title">
              {TITLES[sev]} ({list.length})
            </h3>
            <ul>
              {list.map((m, i) => (
                <li key={`${m.code}-${m.path ?? ''}-${i}`}>
                  <span className="vcode">{m.code}</span> {m.message}
                  {m.path && (
                    <span className="vpath">
                      {' '}
                      — field <code>{m.path}</code>
                    </span>
                  )}
                </li>
              ))}
            </ul>
          </div>
        );
      })}
    </div>
  );
}
