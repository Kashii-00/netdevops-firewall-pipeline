import { Router } from 'express';
import type { AppContext } from '../context.js';
import { requireAuth, requireRole } from '../middleware/http.js';
import { buildEvidenceBundle } from '../services/evaluation.js';

export function requestRoutes(ctx: AppContext): Router {
  const r = Router();
  r.use('/requests', requireAuth);

  r.get('/requests', (req, res) => {
    const q = req.query as Record<string, string | undefined>;
    res.json(ctx.requests.list(req.user!, { status: q.status, q: q.q, mine: q.mine === 'true', limit: Number(q.limit) || 50, offset: Number(q.offset) || 0 }));
  });

  r.post('/requests/preview', requireRole('requester', 'approver'), async (req, res) => {
    res.json(await ctx.requests.preview(req.body, req.user!));
  });

  r.post('/requests', requireRole('requester', 'approver'), async (req, res) => {
    const result = await ctx.requests.create(req.body, req.user!, req.correlationId);
    if (!result.ok) {
      res.status(422).json({ error: 'validation_failed', message: 'The request was rejected by validation; nothing was committed or deployed.', messages: result.messages, correlation_id: req.correlationId });
      return;
    }
    res.status(result.request.status === 'git_failed' ? 502 : 201).json(result.request);
  });

  r.get('/requests/:id', (req, res) => {
    res.json(ctx.requests.detail(String(req.params.id), req.user!));
  });

  r.post('/requests/:id/approve', requireRole('approver'), async (req, res) => {
    res.json(await ctx.requests.approve(String(req.params.id), req.user!, req.body ?? {}, req.correlationId));
  });
  r.post('/requests/:id/reject', requireRole('approver'), async (req, res) => {
    res.json(await ctx.requests.reject(String(req.params.id), req.user!, req.body ?? {}));
  });
  r.post('/requests/:id/cancel', async (req, res) => {
    res.json(await ctx.requests.cancel(String(req.params.id), req.user!, req.body ?? {}));
  });
  r.post('/requests/:id/deploy', requireRole('approver'), async (req, res) => {
    res.json(await ctx.requests.deploy(String(req.params.id), req.user!, req.body ?? {}));
  });
  r.post('/requests/:id/release-staging', requireRole('approver', 'administrator'), async (req, res) => {
    res.json(await ctx.requests.releaseStaging(String(req.params.id), req.user!, req.body ?? {}));
  });
  r.post('/requests/:id/reconcile', requireRole('administrator'), (req, res) => {
    res.json(ctx.requests.reconcile(String(req.params.id), req.user!, req.body ?? {}));
  });

  r.get('/requests/:id/evidence', (req, res) => {
    const id = String(req.params.id);
    const u = req.user!;
    const detail = ctx.requests.detail(id, u);
    ctx.audit.record({ actor: { id: u.id, name: u.username, role: u.role }, action: 'evidence.exported', objectType: 'request', objectId: id, correlationId: id, metadata: {} });
    res.setHeader('Content-Disposition', `attachment; filename="evidence-${id}.json"`);
    res.json(buildEvidenceBundle(ctx.db, ctx.audit, id, detail));
  });
  return r;
}
