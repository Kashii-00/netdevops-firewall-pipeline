import { execFile } from 'node:child_process';
import { CHANGE_FILE_RE } from './schema.js';

const SHA_RE = /^[0-9a-f]{40}$/;

function git(repo: string, args: string[], timeoutMs = 30000): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    execFile('git', ['-C', repo, ...args], { timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024, windowsHide: true, encoding: 'utf8', env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } }, (err, stdout, stderr) => {
      const code = err && typeof (err as NodeJS.ErrnoException).code === 'number' ? ((err as NodeJS.ErrnoException).code as unknown as number) : err ? 1 : 0;
      resolve({ code, stdout: String(stdout), stderr: String(stderr) });
    });
  });
}

/** Reads the exact bytes of a change file as committed in `sha` (not the working tree). */
export async function readCommittedFile(repo: string, sha: string, path: string): Promise<string> {
  if (!SHA_RE.test(sha)) throw new Error('commit must be a full 40-character SHA');
  if (!CHANGE_FILE_RE.test(path)) throw new Error(`path "${path}" is not changes/<uuid>/<revision>.json`);
  const verify = await git(repo, ['cat-file', '-e', `${sha}^{commit}`]);
  if (verify.code !== 0) throw new Error(`commit ${sha} is not present in ${repo}`);
  const r = await git(repo, ['show', `${sha}:${path}`]);
  if (r.code !== 0) throw new Error(`cannot read ${path} at ${sha}: ${r.stderr.trim()}`);
  return r.stdout;
}

/** Finds the single change file added by a push (GitHub Actions `before..sha`). Fails closed on 0 or >1 files. */
export async function detectAddedChangeFile(repo: string, before: string | null, sha: string): Promise<string> {
  if (!SHA_RE.test(sha)) throw new Error('commit must be a full 40-character SHA');
  const noBefore = !before || /^0+$/.test(before);
  if (!noBefore && !SHA_RE.test(before)) throw new Error('before must be a full 40-character SHA');
  const args = noBefore
    ? ['show', '--pretty=format:', '--name-only', '--diff-filter=A', sha, '--', 'changes/']
    : ['diff', '--name-only', '--diff-filter=A', before as string, sha, '--', 'changes/'];
  const r = await git(repo, args);
  if (r.code !== 0) throw new Error(`git failed while detecting the change file: ${r.stderr.trim()}`);
  const files = r.stdout.split('\n').map((l) => l.trim()).filter(Boolean);
  if (files.length !== 1) throw new Error(`expected exactly one added change file in the push, found ${files.length}`);
  return files[0] as string;
}
