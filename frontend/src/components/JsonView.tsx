export function JsonView({ value, label }: { value: unknown; label: string }) {
  const text = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  return (
    <pre className="json" tabIndex={0} aria-label={label}>
      {text}
    </pre>
  );
}

/** Collapsed-by-default JSON for metadata and other structured details. */
export function JsonDetails({ summary, value }: { summary: string; value: unknown }) {
  return (
    <details className="disclosure">
      <summary>{summary}</summary>
      <JsonView value={value} label={summary} />
    </details>
  );
}
