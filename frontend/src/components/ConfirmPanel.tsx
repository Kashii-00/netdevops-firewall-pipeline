import { useEffect, useRef, type FormEvent, type ReactNode } from 'react';
import { ErrorBox } from './ui';

interface Props {
  title: string;
  description?: ReactNode;
  confirmLabel: string;
  danger?: boolean;
  busy?: boolean;
  /** Extra reason the confirm button must stay disabled (for example a comment that is too short). */
  disabled?: boolean;
  error?: unknown;
  children?: ReactNode;
  onConfirm: () => void;
  onCancel: () => void;
}

/** Native modal <dialog>: focus is trapped while open and restored to the trigger on close; Escape cancels. */
export function ConfirmPanel({ title, description, confirmLabel, danger, busy, disabled, error, children, onConfirm, onCancel }: Props) {
  const ref = useRef<HTMLDialogElement>(null);
  const cancelRef = useRef(onCancel);
  cancelRef.current = onCancel;

  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (!d.open) d.showModal();
    return () => {
      if (d.open) d.close();
      previous?.focus();
    };
  }, []);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!busy && !disabled) onConfirm();
  };

  return (
    <dialog
      ref={ref}
      className="dialog"
      aria-labelledby="confirm-title"
      onCancel={(e) => {
        e.preventDefault();
        if (!busy) cancelRef.current();
      }}
    >
      <form onSubmit={submit} className="dialog__form">
        <h2 id="confirm-title" className="dialog__title">
          {title}
        </h2>
        {description && <div className="dialog__desc">{description}</div>}
        {children}
        {error !== undefined && error !== null && <ErrorBox error={error} title="The action was not completed" />}
        <div className="dialog__actions">
          <button type="button" className="btn btn--secondary" onClick={onCancel} disabled={busy}>
            Cancel
          </button>
          <button type="submit" className={`btn ${danger ? 'btn--danger' : 'btn--primary'}`} disabled={busy || disabled} aria-busy={busy}>
            {busy ? 'Working…' : confirmLabel}
          </button>
        </div>
      </form>
    </dialog>
  );
}
