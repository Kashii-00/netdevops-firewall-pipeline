import { formatUtc } from '../format';

/** UTC timestamp such as 2026-12-01 19:57:52Z. Pass `label` to also print the word UTC. */
export function Timestamp({ value, label }: { value: string | null | undefined; label?: boolean }) {
  if (!value) return <span className="muted">—</span>;
  return (
    <time className="mono nowrap" dateTime={value} title={`${value} (UTC)`}>
      {formatUtc(value)}
      {label && ' UTC'}
    </time>
  );
}
