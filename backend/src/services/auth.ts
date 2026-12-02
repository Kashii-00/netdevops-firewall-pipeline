import { createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import bcrypt from 'bcryptjs';
import type { AppConfig } from '../config.js';
import type { Db } from '../db/database.js';
import { nowIso } from '../db/database.js';
import { badRequest, conflict, notFound } from '../util/errors.js';
import type { Actor, AuditService } from './audit.js';

export const ROLES = ['requester', 'approver', 'administrator'] as const;
export type Role = (typeof ROLES)[number];

export interface User {
  id: string;
  username: string;
  role: Role;
  disabled: boolean;
  created_at: string;
  last_login_at: string | null;
}

interface UserRow {
  id: string;
  username: string;
  password_hash: string;
  role: Role;
  disabled: number;
  created_at: string;
  last_login_at: string | null;
}

export interface SessionUser extends User {
  csrf: string;
  sessionId: string;
}

const BCRYPT_COST = 12;
const COMMON_PASSWORDS = new Set(['password1234', 'changemechangeme', '123456789012', 'qwertyuiop12', 'administrator1']);
// Verified against when the user does not exist so response time does not reveal valid usernames.
const DUMMY_HASH = bcrypt.hashSync('netdevops-dummy-password-for-timing', 10);

export function validatePassword(password: string, username: string): string | null {
  if (password.length < 12) return 'Password must be at least 12 characters';
  if (Buffer.byteLength(password, 'utf8') > 72) return 'Password must be at most 72 bytes (bcrypt limit)';
  if (password.toLowerCase().includes(username.toLowerCase())) return 'Password must not contain the username';
  if (COMMON_PASSWORDS.has(password.toLowerCase())) return 'Password is too common';
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(password)).length;
  if (classes < 3) return 'Password must mix at least three of: lower case, upper case, digits, symbols';
  return null;
}

const toUser = (r: UserRow): User => ({ id: r.id, username: r.username, role: r.role, disabled: r.disabled === 1, created_at: r.created_at, last_login_at: r.last_login_at });

export class AuthService {
  constructor(
    private readonly db: Db,
    private readonly audit: AuditService,
    private readonly cfg: Pick<AppConfig, 'SESSION_SECRET' | 'SESSION_TTL_HOURS' | 'SESSION_IDLE_MINUTES'>,
  ) {}

  userCount(): number {
    return (this.db.prepare('SELECT COUNT(*) AS n FROM users').get() as { n: number }).n;
  }

  async createUser(input: { username: string; password: string; role: Role }, actor: Actor, correlationId: string): Promise<User> {
    if (!/^[A-Za-z0-9._-]{3,32}$/.test(input.username)) throw badRequest('invalid_username', 'Username must be 3-32 characters: letters, digits, dot, underscore, hyphen');
    if (!ROLES.includes(input.role)) throw badRequest('invalid_role', 'Unknown role');
    const pwError = validatePassword(input.password, input.username);
    if (pwError) throw badRequest('weak_password', pwError);
    const hash = await bcrypt.hash(input.password, BCRYPT_COST);
    const id = randomUUID();
    const ts = nowIso();
    try {
      this.db.transaction(() => {
        this.db.prepare('INSERT INTO users (id, username, password_hash, role, disabled, created_at, updated_at) VALUES (?, ?, ?, ?, 0, ?, ?)').run(id, input.username, hash, input.role, ts, ts);
        this.audit.record({ actor, action: 'user.created', objectType: 'user', objectId: id, correlationId, metadata: { username: input.username, role: input.role } });
      })();
    } catch (e) {
      if (e instanceof Error && /UNIQUE/.test(e.message)) throw conflict('username_taken', 'That username already exists');
      throw e;
    }
    return this.getUser(id) as User;
  }

  getUser(id: string): User | null {
    const r = this.db.prepare('SELECT * FROM users WHERE id = ?').get(id) as UserRow | undefined;
    return r ? toUser(r) : null;
  }

  listUsers(): User[] {
    return (this.db.prepare('SELECT * FROM users ORDER BY username').all() as UserRow[]).map(toUser);
  }

  async updateUser(id: string, patch: { role?: Role; disabled?: boolean; password?: string }, actor: Actor, correlationId: string): Promise<User> {
    const existing = this.db.prepare('SELECT * FROM users WHERE id = ?').get(id) as UserRow | undefined;
    if (!existing) throw notFound('User');
    if (patch.role !== undefined && !ROLES.includes(patch.role)) throw badRequest('invalid_role', 'Unknown role');
    if (actor.id === id && (patch.disabled === true || (patch.role !== undefined && patch.role !== 'administrator'))) {
      throw badRequest('self_lockout', 'Administrators cannot disable or demote themselves');
    }
    let hash: string | null = null;
    if (patch.password !== undefined) {
      const pwError = validatePassword(patch.password, existing.username);
      if (pwError) throw badRequest('weak_password', pwError);
      hash = await bcrypt.hash(patch.password, BCRYPT_COST);
    }
    this.db.transaction(() => {
      this.db
        .prepare('UPDATE users SET role = COALESCE(?, role), disabled = COALESCE(?, disabled), password_hash = COALESCE(?, password_hash), updated_at = ? WHERE id = ?')
        .run(patch.role ?? null, patch.disabled === undefined ? null : patch.disabled ? 1 : 0, hash, nowIso(), id);
      if (patch.disabled === true || hash) this.db.prepare('DELETE FROM sessions WHERE user_id = ?').run(id);
      this.audit.record({
        actor,
        action: 'user.updated',
        objectType: 'user',
        objectId: id,
        correlationId,
        metadata: { role: patch.role, disabled: patch.disabled, password_reset: hash !== null },
      });
    })();
    return this.getUser(id) as User;
  }

  /** Returns the user on success. Constant-ish time regardless of whether the username exists. */
  async verifyLogin(username: string, password: string): Promise<User | null> {
    const row = this.db.prepare('SELECT * FROM users WHERE username = ?').get(username) as UserRow | undefined;
    const ok = await bcrypt.compare(password.slice(0, 200), row?.password_hash ?? DUMMY_HASH);
    if (!row || !ok || row.disabled === 1) return null;
    return toUser(row);
  }

  private hashToken(token: string): string {
    return createHmac('sha256', this.cfg.SESSION_SECRET).update(token).digest('hex');
  }

  createSession(userId: string, ip: string | undefined, userAgent: string | undefined): { token: string; csrf: string; expiresAt: string } {
    const token = randomBytes(32).toString('base64url');
    const csrf = randomBytes(24).toString('base64url');
    const created = new Date();
    const expires = new Date(created.getTime() + this.cfg.SESSION_TTL_HOURS * 3600_000);
    this.db
      .prepare('INSERT INTO sessions (id_hash, user_id, csrf_token, created_at, last_seen_at, expires_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
      .run(this.hashToken(token), userId, csrf, created.toISOString(), created.toISOString(), expires.toISOString(), ip ?? null, (userAgent ?? '').slice(0, 200));
    this.db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(created.toISOString(), userId);
    return { token, csrf, expiresAt: expires.toISOString() };
  }

  resolveSession(token: string | undefined): SessionUser | null {
    if (!token || token.length > 200) return null;
    const idHash = this.hashToken(token);
    const row = this.db
      .prepare('SELECT s.*, u.username, u.role, u.disabled, u.created_at AS u_created, u.last_login_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id_hash = ?')
      .get(idHash) as
      | { id_hash: string; user_id: string; csrf_token: string; last_seen_at: string; expires_at: string; username: string; role: Role; disabled: number; u_created: string; last_login_at: string | null }
      | undefined;
    if (!row) return null;
    const now = Date.now();
    if (row.disabled === 1 || Date.parse(row.expires_at) <= now || Date.parse(row.last_seen_at) + this.cfg.SESSION_IDLE_MINUTES * 60_000 <= now) {
      this.db.prepare('DELETE FROM sessions WHERE id_hash = ?').run(idHash);
      return null;
    }
    if (now - Date.parse(row.last_seen_at) > 60_000) this.db.prepare('UPDATE sessions SET last_seen_at = ? WHERE id_hash = ?').run(new Date(now).toISOString(), idHash);
    return {
      id: row.user_id,
      username: row.username,
      role: row.role,
      disabled: false,
      created_at: row.u_created,
      last_login_at: row.last_login_at,
      csrf: row.csrf_token,
      sessionId: idHash,
    };
  }

  destroySession(token: string | undefined): void {
    if (token) this.db.prepare('DELETE FROM sessions WHERE id_hash = ?').run(this.hashToken(token));
  }

  purgeExpiredSessions(): void {
    this.db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(nowIso());
  }
}

export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

/** In-memory brute-force limiter: keyed by ip+username and by ip. Lost on restart (documented). */
export class LoginLimiter {
  private readonly hits = new Map<string, { count: number; first: number; lockedUntil: number }>();
  constructor(
    private readonly maxPerKey = 5,
    private readonly maxPerIp = 20,
    private readonly windowMs = 15 * 60_000,
    private readonly lockMs = 15 * 60_000,
  ) {}

  private entry(key: string, now: number): { count: number; first: number; lockedUntil: number } {
    let e = this.hits.get(key);
    if (!e || (e.lockedUntil === 0 && now - e.first > this.windowMs) || (e.lockedUntil !== 0 && now > e.lockedUntil)) {
      e = { count: 0, first: now, lockedUntil: 0 };
      this.hits.set(key, e);
    }
    return e;
  }

  /** Seconds until the caller may retry, or 0 when allowed. */
  retryAfter(ip: string, username: string, now = Date.now()): number {
    const wait = (k: string): number => {
      const e = this.hits.get(k);
      return e && e.lockedUntil > now ? Math.ceil((e.lockedUntil - now) / 1000) : 0;
    };
    return Math.max(wait(`ip:${ip}`), wait(`u:${ip}|${username.toLowerCase()}`));
  }

  failure(ip: string, username: string, now = Date.now()): boolean {
    let locked = false;
    for (const [k, max] of [[`u:${ip}|${username.toLowerCase()}`, this.maxPerKey], [`ip:${ip}`, this.maxPerIp]] as const) {
      const e = this.entry(k, now);
      e.count++;
      if (e.count >= max) {
        e.lockedUntil = now + this.lockMs;
        locked = true;
      }
    }
    if (this.hits.size > 5000) for (const [k, v] of this.hits) if (now - v.first > this.windowMs && v.lockedUntil < now) this.hits.delete(k);
    return locked;
  }

  success(ip: string, username: string): void {
    this.hits.delete(`u:${ip}|${username.toLowerCase()}`);
  }
}
