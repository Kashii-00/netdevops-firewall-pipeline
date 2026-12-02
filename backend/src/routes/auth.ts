import { Router } from 'express';
import { z } from 'zod';
import type { AppContext } from '../context.js';
import { requireAuth, requireRole, SESSION_COOKIE } from '../middleware/http.js';
import { ROLES } from '../services/auth.js';
import { HttpError, badRequest } from '../util/errors.js';

const loginSchema = z.object({ username: z.string().min(1).max(64), password: z.string().min(1).max(200) }).strict();

export function authRoutes(ctx: AppContext): Router {
  const r = Router();
  const cookieOpts = (maxAgeMs: number) => ({
    httpOnly: true,
    sameSite: 'strict' as const,
    secure: ctx.cfg.COOKIE_SECURE,
    path: '/',
    maxAge: maxAgeMs,
  });

  r.post('/auth/login', async (req, res) => {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) throw badRequest('invalid_login', 'username and password are required');
    const { username, password } = parsed.data;
    const ip = req.ip ?? 'unknown';
    const wait = ctx.limiter.retryAfter(ip, username);
    if (wait > 0) {
      res.setHeader('Retry-After', String(wait));
      throw new HttpError(429, 'rate_limited', `Too many failed attempts. Try again in ${wait} seconds.`);
    }
    const user = await ctx.auth.verifyLogin(username, password);
    if (!user) {
      const locked = ctx.limiter.failure(ip, username);
      ctx.db.transaction(() =>
        ctx.audit.record({ actor: { id: null, name: username.slice(0, 64), role: null }, action: locked ? 'auth.locked_out' : 'auth.login_failed', objectType: 'user', correlationId: req.correlationId, metadata: { ip } }),
      )();
      throw new HttpError(401, 'invalid_credentials', 'Invalid username or password');
    }
    ctx.limiter.success(ip, username);
    const session = ctx.auth.createSession(user.id, ip, req.headers['user-agent']);
    ctx.audit.record({ actor: { id: user.id, name: user.username, role: user.role }, action: 'auth.login', objectType: 'user', objectId: user.id, correlationId: req.correlationId, metadata: { ip } });
    res.cookie(SESSION_COOKIE, session.token, cookieOpts(ctx.cfg.SESSION_TTL_HOURS * 3600_000));
    res.json({ user: { id: user.id, username: user.username, role: user.role }, csrf_token: session.csrf, expires_at: session.expiresAt });
  });

  r.post('/auth/logout', requireAuth, (req, res) => {
    const token = (req.cookies as Record<string, string> | undefined)?.[SESSION_COOKIE];
    ctx.auth.destroySession(token);
    ctx.audit.record({ actor: { id: req.user!.id, name: req.user!.username, role: req.user!.role }, action: 'auth.logout', objectType: 'user', objectId: req.user!.id, correlationId: req.correlationId });
    res.clearCookie(SESSION_COOKIE, { path: '/' });
    res.json({ ok: true });
  });

  r.get('/auth/me', (req, res) => {
    if (!req.user) {
      res.json({ authenticated: false, needs_setup: ctx.auth.userCount() === 0 });
      return;
    }
    res.json({ authenticated: true, user: { id: req.user.id, username: req.user.username, role: req.user.role }, csrf_token: req.user.csrf });
  });

  // ---- user administration (administrator only; cannot approve or bypass any gate) -------------
  r.get('/users', requireRole('administrator'), (_req, res) => {
    res.json({ items: ctx.auth.listUsers() });
  });

  const createSchema = z.object({ username: z.string(), password: z.string(), role: z.enum(ROLES) }).strict();
  r.post('/users', requireRole('administrator'), async (req, res) => {
    const p = createSchema.safeParse(req.body);
    if (!p.success) throw badRequest('invalid_user', 'username, password and role are required');
    const u = req.user!;
    const created = await ctx.auth.createUser(p.data, { id: u.id, name: u.username, role: u.role }, req.correlationId);
    res.status(201).json(created);
  });

  const patchSchema = z.object({ role: z.enum(ROLES).optional(), disabled: z.boolean().optional(), password: z.string().optional() }).strict();
  r.patch('/users/:id', requireRole('administrator'), async (req, res) => {
    const p = patchSchema.safeParse(req.body);
    if (!p.success) throw badRequest('invalid_patch', 'Only role, disabled and password may be changed');
    const u = req.user!;
    res.json(await ctx.auth.updateUser(String(req.params.id), p.data, { id: u.id, name: u.username, role: u.role }, req.correlationId));
  });
  return r;
}
