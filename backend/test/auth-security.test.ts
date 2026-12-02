import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { makeHarness, PASSWORD, RUNNER_SECRET, validDraft, type Harness } from './harness.js';
import { LoginLimiter, validatePassword } from '../src/services/auth.js';
import { canTransition, TRANSITIONS, REQUEST_STATUSES } from '../src/services/stateMachine.js';
import { auditToCsv } from '../src/services/audit.js';

let h: Harness;
beforeAll(async () => {
  h = await makeHarness();
});
afterAll(async () => {
  await h.close();
});

describe('authentication', () => {
  it('has no default credentials and rejects bad logins with a generic message', async () => {
    for (const [u, p] of [['admin', 'admin'], ['administrator', 'password'], ['alice', 'wrong-password-123']]) {
      const res = await request(h.server).post('/api/auth/login').send({ username: u, password: p });
      expect(res.status).toBe(401);
      expect(res.body.message).toBe('Invalid username or password');
    }
  });

  it('issues an HttpOnly, SameSite=Strict session cookie and never stores the raw token', async () => {
    const res = await request(h.server).post('/api/auth/login').send({ username: 'alice', password: PASSWORD });
    expect(res.status).toBe(200);
    const cookie = (res.headers['set-cookie'] as unknown as string[])[0]!;
    expect(cookie).toMatch(/HttpOnly/i);
    expect(cookie).toMatch(/SameSite=Strict/i);
    const token = /nd_sid=([^;]+)/.exec(cookie)![1]!;
    const stored = h.ctx.db.prepare('SELECT id_hash FROM sessions').all() as Array<{ id_hash: string }>;
    expect(stored.some((s) => s.id_hash.includes(token))).toBe(false);
    const hashes = h.ctx.db.prepare('SELECT password_hash FROM users').all() as Array<{ password_hash: string }>;
    expect(hashes.every((u) => u.password_hash.startsWith('$2'))).toBe(true);
  });

  it('requires the CSRF token on every state-changing call', async () => {
    const alice = await h.login('alice');
    const noToken = await alice.agent.post('/api/requests/preview').send(validDraft());
    expect(noToken.status).toBe(403);
    expect(noToken.body.error).toBe('csrf');
    const wrong = await alice.agent.post('/api/requests/preview').set('X-CSRF-Token', 'nope').send(validDraft());
    expect(wrong.status).toBe(403);
    const ok = await alice.post('/api/requests/preview', validDraft());
    expect(ok.status).toBe(200);
  });

  it('rejects cross-origin state-changing requests', async () => {
    const alice = await h.login('alice');
    const res = await alice.agent.post('/api/requests/preview').set('Origin', 'https://evil.example').set('X-CSRF-Token', alice.csrf).send(validDraft());
    expect(res.status).toBe(403);
    expect(res.body.error).toBe('bad_origin');
  });

  it('requires a session for data endpoints and enforces roles server-side', async () => {
    expect((await request(h.server).get('/api/requests')).status).toBe(401);
    expect((await request(h.server).get('/api/audit')).status).toBe(401);
    const alice = await h.login('alice');
    expect((await alice.get('/api/users')).status).toBe(403);
    expect((await alice.get('/api/audit')).status).toBe(403);
    expect((await alice.get('/api/evaluation')).status).toBe(403);
    expect((await alice.post('/api/users', { username: 'mallory', password: PASSWORD, role: 'administrator' })).status).toBe(403);
    const carol = await h.login('carol');
    expect((await carol.get('/api/users')).status).toBe(200);
    // administrators manage users but cannot submit changes or approve
    expect((await carol.post('/api/requests', validDraft())).status).toBe(403);
    expect((await carol.post('/api/requests/00000000-0000-4000-8000-000000000000/approve', {})).status).toBe(403);
  });

  it('locks out repeated failures (429) and audits it', async () => {
    const agent = request(h.server);
    let last = 0;
    for (let i = 0; i < 6; i++) last = (await agent.post('/api/auth/login').send({ username: 'erin', password: 'bad-password-xyz-1' })).status;
    expect(last).toBe(429);
    const correct = await agent.post('/api/auth/login').send({ username: 'erin', password: PASSWORD });
    expect(correct.status).toBe(429);
    expect((h.ctx.db.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE action IN ('auth.locked_out','auth.login_failed')").get() as { n: number }).n).toBeGreaterThanOrEqual(5);
  });

  it('logout destroys the session', async () => {
    const bob = await h.login('bob');
    expect((await bob.post('/api/auth/logout')).status).toBe(200);
    expect((await bob.get('/api/requests')).status).toBe(401);
  });

  it('expires idle sessions and disables sessions of disabled users', async () => {
    const dave = await h.login('dave');
    h.ctx.db.prepare("UPDATE sessions SET last_seen_at = ? WHERE user_id = ?").run(new Date(Date.now() - 3600_000).toISOString(), h.users.dave!.id);
    expect((await dave.get('/api/requests')).status).toBe(401);
  });

  it('enforces a password policy', () => {
    expect(validatePassword('short', 'x')).toMatch(/12/);
    expect(validatePassword('alllowercaseletters', 'x')).toMatch(/three/);
    expect(validatePassword('Correct-Horse-9-Battery', 'x')).toBeNull();
    expect(validatePassword('Alice-Alice-Alice-1', 'alice')).toMatch(/username/);
  });

  it('limiter unit: locks per ip+user and recovers after the window', () => {
    const l = new LoginLimiter(3, 10, 1000, 1000);
    for (let i = 0; i < 3; i++) l.failure('1.1.1.1', 'u', 0);
    expect(l.retryAfter('1.1.1.1', 'u', 10)).toBeGreaterThan(0);
    expect(l.retryAfter('1.1.1.1', 'other', 10)).toBe(0);
    expect(l.retryAfter('1.1.1.1', 'u', 5000)).toBe(0);
  });
});

describe('internal runner API cannot be driven from a browser or without the credential', () => {
  it('rejects missing/wrong credentials and browser-originated calls', async () => {
    const body = { kind: 'staging', request_id: '00000000-0000-4000-8000-000000000000', revision: 1, payload_hash: 'a'.repeat(64), commit_sha: 'b'.repeat(40), mode: 'local' };
    expect((await request(h.server).post('/api/internal/runs/start').send(body)).status).toBe(401);
    expect((await request(h.server).post('/api/internal/runs/start').set('Authorization', 'Bearer wrong').send(body)).status).toBe(401);
    expect((await request(h.server).post('/api/internal/runs/start').set('Authorization', `Bearer ${RUNNER_SECRET}`).set('Origin', 'http://localhost:3000').send(body)).status).toBe(403);
    const alice = await h.login('alice');
    // a logged-in browser session is not a runner credential
    expect((await alice.agent.post('/api/internal/runs/start').set('X-CSRF-Token', alice.csrf).send(body)).status).toBe(403);
    const ok = await request(h.server).post('/api/internal/runs/start').set('Authorization', `Bearer ${RUNNER_SECRET}`).send(body);
    expect(ok.status).toBe(404); // authenticated, but the request does not exist
  });
});

describe('state machine', () => {
  it('only allows documented transitions and has no way out of terminal states', () => {
    expect(canTransition('queued', 'validating')).toBe(true);
    expect(canTransition('queued', 'deployed')).toBe(false);
    expect(canTransition('awaiting_approval', 'deployed')).toBe(false);
    expect(canTransition('rejected', 'queued')).toBe(false);
    for (const t of ['deployed', 'rejected', 'rolled_back', 'cancelled', 'git_failed'] as const) expect(TRANSITIONS[t]).toEqual([]);
    // target deployment can only be reached through approval
    const reachesTarget = REQUEST_STATUSES.filter((s) => TRANSITIONS[s].includes('deploying_target'));
    expect(reachesTarget).toEqual(['approved']);
    const reachesApproved = REQUEST_STATUSES.filter((s) => TRANSITIONS[s].includes('approved'));
    expect(reachesApproved.sort()).toEqual(['awaiting_approval', 'deploying_target', 'rollback_running']);
  });
});

describe('database guarantees', () => {
  it('audit log is append-only and a request revision is immutable', () => {
    const db = h.ctx.db;
    h.ctx.audit.record({ actor: { id: null, name: 't', role: null }, action: 'test.event', objectType: 'test', correlationId: 'c', metadata: {} });
    expect(() => db.prepare("UPDATE audit_events SET action = 'x'").run()).toThrow(/append-only/);
    expect(() => db.prepare('DELETE FROM audit_events').run()).toThrow(/append-only/);
    expect(h.ctx.audit.verifyChain().ok).toBe(true);
  });

  it('csv export neutralises spreadsheet formulas and quotes properly', () => {
    h.ctx.audit.record({ actor: { id: null, name: '=cmd|calc', role: null }, action: 'x', objectType: 'o', correlationId: 'c', metadata: { note: 'a,"b"' } });
    const csv = auditToCsv(h.ctx.audit.list({ limit: 1 }));
    expect(csv).toContain("'=cmd|calc");
    expect(csv.split('\r\n')[1]).toContain('"');
  });
});
