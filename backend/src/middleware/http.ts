import { randomUUID } from 'node:crypto';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { AppContext } from '../context.js';
import { safeEqual, type Role, type SessionUser } from '../services/auth.js';
import { HttpError, forbidden, unauthorized } from '../util/errors.js';
import { ANON_ACTOR } from '../services/audit.js';

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      user?: SessionUser;
      correlationId: string;
    }
  }
}

export const SESSION_COOKIE = 'nd_sid';

export const correlation: RequestHandler = (req, res, next) => {
  req.correlationId = randomUUID();
  res.setHeader('X-Correlation-Id', req.correlationId);
  next();
};

export function sessionMiddleware(ctx: AppContext): RequestHandler {
  return (req, _res, next) => {
    const token = (req.cookies as Record<string, string> | undefined)?.[SESSION_COOKIE];
    const user = ctx.auth.resolveSession(token);
    if (user) req.user = user;
    next();
  };
}

export const requireAuth: RequestHandler = (req, _res, next) => {
  if (!req.user) return next(unauthorized());
  next();
};

export function requireRole(...roles: Role[]): RequestHandler {
  return (req, _res, next) => {
    if (!req.user) return next(unauthorized());
    if (!roles.includes(req.user.role)) return next(forbidden(`This action requires the role: ${roles.join(' or ')}`, 'role_forbidden'));
    next();
  };
}

const UNSAFE = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/** Origin check (defence in depth) + synchroniser-token CSRF check for every state-changing /api request. */
export function csrfProtection(ctx: AppContext): RequestHandler {
  return (req, _res, next) => {
    if (!UNSAFE.has(req.method)) return next();
    const origin = req.headers.origin;
    if (origin) {
      const allowed = new Set<string>([`${req.protocol}://${req.headers.host}`]);
      if (ctx.cfg.APP_ORIGIN) allowed.add(ctx.cfg.APP_ORIGIN.replace(/\/$/, ''));
      if (!allowed.has(origin)) {
        ctx.audit.record({ actor: ANON_ACTOR, action: 'security.origin_rejected', objectType: 'http', correlationId: req.correlationId, metadata: { origin, path: req.path } });
        return next(forbidden('Cross-origin request rejected', 'bad_origin'));
      }
    }
    if (req.path === '/auth/login') return next(); // no session yet; protected by Origin, SameSite=Strict and the JSON-only body
    const sent = req.headers['x-csrf-token'];
    if (!req.user || typeof sent !== 'string' || !safeEqual(sent, req.user.csrf)) {
      return next(new HttpError(403, 'csrf', 'Missing or invalid CSRF token'));
    }
    next();
  };
}

/** Runner credential + loopback restriction. Never reachable with a browser session or cookies. */
export function internalAuth(ctx: AppContext): RequestHandler {
  return (req: Request, _res: Response, next: NextFunction) => {
    const remote = req.socket.remoteAddress ?? '';
    const loopback = remote === '127.0.0.1' || remote === '::1' || remote === '::ffff:127.0.0.1';
    if (!loopback && !ctx.cfg.INTERNAL_ALLOW_REMOTE) return next(new HttpError(403, 'not_loopback', 'The internal API is only reachable from the local host'));
    if (req.headers.origin || req.headers.cookie) return next(new HttpError(403, 'browser_request', 'Browsers may not call the internal API'));
    const h = req.headers.authorization ?? '';
    const token = h.startsWith('Bearer ') ? h.slice(7) : '';
    if (!token || !safeEqual(token, ctx.cfg.RUNNER_CALLBACK_SECRET)) {
      ctx.audit.record({ actor: ANON_ACTOR, action: 'security.internal_auth_failed', objectType: 'http', correlationId: req.correlationId, metadata: { path: req.path, remote } });
      return next(new HttpError(401, 'bad_runner_credential', 'Invalid runner credential'));
    }
    next();
  };
}

export const errorHandler = (err: unknown, req: Request, res: Response, _next: NextFunction): void => {
  if (res.headersSent) return;
  if (err instanceof HttpError) {
    res.status(err.status).json({ error: err.code, message: err.message, ...(err.details !== undefined ? { details: err.details } : {}), correlation_id: req.correlationId });
    return;
  }
  const e = err as { type?: string; status?: number };
  if (e?.type === 'entity.parse.failed') {
    res.status(400).json({ error: 'invalid_json', message: 'Request body is not valid JSON', correlation_id: req.correlationId });
    return;
  }
  if (e?.type === 'entity.too.large') {
    res.status(413).json({ error: 'too_large', message: 'Request body too large', correlation_id: req.correlationId });
    return;
  }
  console.error(`[error] ${req.method} ${req.path} correlation=${req.correlationId}`, err instanceof Error ? err.stack : err);
  res.status(500).json({ error: 'internal_error', message: 'Unexpected server error', correlation_id: req.correlationId });
};
