import { Router } from 'express';
import type { AppContext } from '../context.js';
import { internalAuth } from '../middleware/http.js';
import { badRequest } from '../util/errors.js';
import { startBodySchema } from '../services/runs.js';

/** Runner/worker callback API. Authenticated by the runner credential, loopback only, never by browser sessions. */
export function internalRoutes(ctx: AppContext): Router {
  const r = Router();
  r.use(internalAuth(ctx));

  r.post('/runs/start', (req, res) => {
    const p = startBodySchema.safeParse(req.body);
    if (!p.success) throw badRequest('invalid_start', 'Start request does not match the schema', p.error.issues.slice(0, 5).map((i) => `${i.path.join('.')}: ${i.message}`));
    const out = ctx.runs.start(p.data);
    res.status(out.duplicate ? 200 : 201).json(out);
  });

  r.post('/runs/:id/events', (req, res) => {
    const out = ctx.runs.applyEvent(String(req.params.id), req.body);
    res.status(out.duplicate ? 200 : 201).json(out);
  });

  r.get('/runs/:id/rollback-context', (req, res) => {
    res.json(ctx.runs.rollbackContext(String(req.params.id)));
  });
  return r;
}
