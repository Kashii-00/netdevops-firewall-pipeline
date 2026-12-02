import { fmtValue } from '../format';
import type { RuleView } from '../types';
import { TableWrap } from './ui';

const FIELDS: Array<[keyof RuleView, string]> = [
  ['descr', 'Description'],
  ['tracker', 'Tracker'],
  ['type', 'Action'],
  ['interfaces', 'Interface'],
  ['protocol', 'Protocol'],
  ['source', 'Source'],
  ['sourcePort', 'Source port'],
  ['destination', 'Destination'],
  ['destinationPort', 'Destination port'],
  ['log', 'Log'],
  ['disabled', 'Disabled (config state)'],
];

function describe(r: RuleView | null): string | null {
  if (!r) return 'No snapshot recorded';
  if (!r.present) return 'Managed rule not present in this snapshot';
  return null;
}

/** Field-by-field before/after of the managed rule. Changed fields get a CSS class AND a text marker. */
export function DiffTable({ before, after, label }: { before: RuleView | null; after: RuleView | null; label: string }) {
  const bNote = describe(before);
  const aNote = describe(after);
  return (
    <TableWrap label={label}>
      <thead>
        <tr>
          <th scope="col">Field</th>
          <th scope="col">Before</th>
          <th scope="col">After</th>
          <th scope="col">Change</th>
        </tr>
      </thead>
      <tbody>
        {(bNote || aNote) && (
          <tr>
            <th scope="row">Snapshot</th>
            <td>{bNote ?? 'Rule present'}</td>
            <td>{aNote ?? 'Rule present'}</td>
            <td>{bNote !== aNote ? <strong>Changed</strong> : 'Unchanged'}</td>
          </tr>
        )}
        {FIELDS.map(([key, name]) => {
          const b = before?.present ? fmtValue(before[key]) : '—';
          const a = after?.present ? fmtValue(after[key]) : '—';
          const changed = b !== a;
          return (
            <tr key={key} className={changed ? 'diff-changed' : undefined}>
              <th scope="row">{name}</th>
              <td className="mono">{b}</td>
              <td className="mono">{a}</td>
              <td>{changed ? <strong>▲ Changed</strong> : <span className="muted">Unchanged</span>}</td>
            </tr>
          );
        })}
      </tbody>
    </TableWrap>
  );
}
