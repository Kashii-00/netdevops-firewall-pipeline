import fs from 'node:fs';
import path from 'node:path';
import { changeFilePath, execFileSafe, redact } from '@netdevops/pipeline';

export interface GitConfig {
  repoPath: string;
  remote: string;
  branch: string;
  userName: string;
  userEmail: string;
}

export interface CommitResult {
  sha: string;
  path: string;
  pushed: boolean;
  pushError: string | null;
}

export class GitError extends Error {
  constructor(
    message: string,
    public readonly stage: 'preflight' | 'write' | 'commit' | 'verify',
  ) {
    super(message);
    this.name = 'GitError';
  }
}

const REMOTE_RE = /^[A-Za-z0-9][A-Za-z0-9._@:/~+-]{0,300}$/;
const SHA_RE = /^[0-9a-f]{40}$/;

/**
 * Restricted Git integration: writes exactly one immutable change file, commits only that path under a
 * service identity and pushes to the dedicated branch. Never uses a shell; never stages anything else.
 */
export class GitService {
  private chain: Promise<unknown> = Promise.resolve();

  constructor(private readonly cfg: GitConfig) {
    if (cfg.remote && !REMOTE_RE.test(cfg.remote)) throw new Error('GIT_REMOTE contains unsupported characters');
  }

  private env(): NodeJS.ProcessEnv {
    return {
      ...process.env,
      GIT_TERMINAL_PROMPT: '0',
      GIT_AUTHOR_NAME: this.cfg.userName,
      GIT_AUTHOR_EMAIL: this.cfg.userEmail,
      GIT_COMMITTER_NAME: this.cfg.userName,
      GIT_COMMITTER_EMAIL: this.cfg.userEmail,
    };
  }

  private git(args: string[], timeoutMs = 60_000): Promise<{ code: number | null; out: string; err: string }> {
    const noHooks = process.platform === 'win32' ? 'NUL' : '/dev/null';
    return execFileSafe('git', ['-C', this.cfg.repoPath, '-c', 'commit.gpgsign=false', '-c', `core.hooksPath=${noHooks}`, ...args], { timeoutMs, env: this.env() }).then((r) => ({
      code: r.exitCode,
      out: r.stdout.trim(),
      err: r.spawnError ? `git could not be started: ${r.spawnError}` : r.stderr.trim(),
    }));
  }

  /** Serialise all repository operations in this process. */
  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const p = this.chain.then(fn, fn);
    this.chain = p.catch(() => undefined);
    return p;
  }

  async check(): Promise<{ ok: boolean; errors: string[]; branch: string | null; remote: string | null; head: string | null }> {
    const errors: string[] = [];
    const inside = await this.git(['rev-parse', '--is-inside-work-tree']);
    if (inside.code !== 0 || inside.out !== 'true') {
      return { ok: false, errors: [`${this.cfg.repoPath} is not a git work tree${inside.err ? `: ${inside.err}` : ''}`], branch: null, remote: null, head: null };
    }
    const branch = (await this.git(['rev-parse', '--abbrev-ref', 'HEAD'])).out;
    if (branch !== this.cfg.branch) errors.push(`Repository is on branch "${branch}" but GIT_BRANCH is "${this.cfg.branch}"`);
    const staged = await this.git(['diff', '--cached', '--name-only']);
    if (staged.out) errors.push('The repository has staged changes; refusing to commit alongside unrelated files');
    const head = (await this.git(['rev-parse', 'HEAD'])).out || null;
    return { ok: errors.length === 0, errors, branch, remote: this.cfg.remote || null, head };
  }

  commitChange(requestId: string, revision: number, text: string, meta: { requester: string; payloadHash: string }): Promise<CommitResult> {
    return this.serial(() => this.doCommit(requestId, revision, text, meta));
  }

  private async doCommit(requestId: string, revision: number, text: string, meta: { requester: string; payloadHash: string }): Promise<CommitResult> {
    const rel = changeFilePath(requestId, revision); // validates uuid + revision: no traversal possible
    const status = await this.check();
    if (!status.ok) throw new GitError(status.errors.join('; '), 'preflight');

    const abs = path.resolve(this.cfg.repoPath, rel);
    const changesRoot = path.resolve(this.cfg.repoPath, 'changes') + path.sep;
    if (!abs.startsWith(changesRoot)) throw new GitError('resolved path escapes the changes directory', 'write');
    try {
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, text, { flag: 'wx', encoding: 'utf8' }); // wx: an existing revision can never be overwritten
    } catch (e) {
      throw new GitError(`cannot write ${rel}: ${(e as Error).message}`, 'write');
    }

    const cleanup = async (): Promise<void> => {
      await this.git(['reset', '-q', '--', rel]);
      fs.rmSync(abs, { force: true });
    };
    const add = await this.git(['add', '--', rel]);
    if (add.code !== 0) {
      await cleanup();
      throw new GitError(`git add failed: ${add.err}`, 'commit');
    }
    const safeRequester = meta.requester.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 40);
    const msg = `change: request ${requestId} rev ${revision}\n\nrequested-by: ${safeRequester}\npayload-sha256: ${meta.payloadHash}`;
    const commit = await this.git(['commit', '--no-verify', '-q', '-m', msg, '--', rel]);
    if (commit.code !== 0) {
      await cleanup();
      throw new GitError(`git commit failed: ${commit.err || commit.out}`, 'commit');
    }
    const sha = (await this.git(['rev-parse', 'HEAD'])).out;
    if (!SHA_RE.test(sha)) throw new GitError('could not determine the commit SHA', 'verify');
    const files = (await this.git(['show', '--name-only', '--pretty=format:', sha])).out.split('\n').map((l) => l.trim()).filter(Boolean);
    if (files.length !== 1 || files[0] !== rel) throw new GitError(`commit ${sha} touched unexpected files: ${files.join(', ')}`, 'verify');

    if (!this.cfg.remote) return { sha, path: rel, pushed: false, pushError: null };
    const push = await this.git(['push', '--no-verify', '--', this.cfg.remote, `HEAD:refs/heads/${this.cfg.branch}`], 120_000);
    if (push.code !== 0) return { sha, path: rel, pushed: false, pushError: redact(push.err || push.out || 'git push failed').slice(0, 1000) };
    return { sha, path: rel, pushed: true, pushError: null };
  }
}

/** Display-only link to the commit when the remote is a recognisable GitHub URL. */
export function commitUrl(remote: string, serverUrl: string, sha: string): string | null {
  const m = /^(?:https:\/\/github\.com\/|git@github\.com:)([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+?)(?:\.git)?$/.exec(remote);
  if (!m) return null;
  return `${serverUrl.replace(/\/$/, '')}/${m[1]}/commit/${sha}`;
}
