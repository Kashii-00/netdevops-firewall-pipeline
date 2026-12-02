import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { sanitizeOutput } from './redact.js';

export interface ExecResult {
  exitCode: number | null;
  signal: string | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  startedAt: string;
  timedOut: boolean;
  /** Set when the process could not be spawned at all (e.g. ENOENT). */
  spawnError?: string;
}

export interface ExecOptions {
  timeoutMs: number;
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  input?: string;
  maxBytes?: number;
}

/**
 * Runs a fixed executable with an argument array. Never uses a shell, never throws,
 * always bounded by a timeout. Output is sanitised (control chars, secrets, size).
 */
export function execFileSafe(file: string, args: readonly string[], opts: ExecOptions): Promise<ExecResult> {
  return new Promise((resolve) => {
    const startedAt = new Date();
    const t0 = process.hrtime.bigint();
    const maxBytes = opts.maxBytes ?? 256 * 1024;
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let settled = false;
    let timer: NodeJS.Timeout | undefined;

    const finish = (partial: Pick<ExecResult, 'exitCode' | 'signal'> & { spawnError?: string }): void => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolve({
        ...partial,
        stdout: sanitizeOutput(stdout),
        stderr: sanitizeOutput(stderr),
        durationMs: Number((process.hrtime.bigint() - t0) / 1_000_000n),
        startedAt: startedAt.toISOString(),
        timedOut,
      });
    };

    let child: ChildProcessWithoutNullStreams;
    try {
      child = spawn(file, [...args], {
        cwd: opts.cwd,
        env: opts.env ?? process.env,
        shell: false,
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch (err) {
      finish({ exitCode: null, signal: null, spawnError: err instanceof Error ? err.message : String(err) });
      return;
    }

    timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, opts.timeoutMs);

    child.stdout.on('data', (d: Buffer) => {
      if (stdout.length < maxBytes) stdout += d.toString('utf8');
    });
    child.stderr.on('data', (d: Buffer) => {
      if (stderr.length < maxBytes) stderr += d.toString('utf8');
    });
    child.on('error', (err) => finish({ exitCode: null, signal: null, spawnError: err.message }));
    child.on('close', (code, signal) => finish({ exitCode: code, signal }));
    child.stdin.on('error', () => undefined);
    if (opts.input !== undefined) child.stdin.end(opts.input);
    else child.stdin.end();
  });
}

export interface StreamingProcess {
  child: ChildProcessWithoutNullStreams;
  /** Resolves when the process exits. */
  done: Promise<{ exitCode: number | null; signal: string | null; spawnError?: string }>;
}

/** Starts a bounded long-running process and delivers stdout/stderr lines as they arrive. */
export function spawnStreaming(
  file: string,
  args: readonly string[],
  opts: { input?: string; env?: NodeJS.ProcessEnv; onLine: (stream: 'stdout' | 'stderr', line: string) => void },
): StreamingProcess {
  const child = spawn(file, [...args], {
    env: opts.env ?? process.env,
    shell: false,
    windowsHide: true,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const buffers = { stdout: '', stderr: '' };
  const feed = (stream: 'stdout' | 'stderr', chunk: Buffer): void => {
    buffers[stream] += chunk.toString('utf8');
    let idx: number;
    while ((idx = buffers[stream].indexOf('\n')) >= 0) {
      const line = buffers[stream].slice(0, idx).replace(/\r$/, '');
      buffers[stream] = buffers[stream].slice(idx + 1);
      opts.onLine(stream, sanitizeOutput(line, 2000));
    }
  };
  child.stdout.on('data', (d: Buffer) => feed('stdout', d));
  child.stderr.on('data', (d: Buffer) => feed('stderr', d));
  child.stdin.on('error', () => undefined);
  if (opts.input !== undefined) child.stdin.end(opts.input);
  else child.stdin.end();
  const done = new Promise<{ exitCode: number | null; signal: string | null; spawnError?: string }>((resolve) => {
    child.on('error', (err) => resolve({ exitCode: null, signal: null, spawnError: err.message }));
    child.on('close', (code, signal) => {
      for (const s of ['stdout', 'stderr'] as const) {
        if (buffers[s]) opts.onLine(s, sanitizeOutput(buffers[s], 2000));
      }
      resolve({ exitCode: code, signal });
    });
  });
  return { child, done };
}
