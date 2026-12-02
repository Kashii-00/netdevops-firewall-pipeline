import fs from 'node:fs';
import path from 'node:path';
import cookieParser from 'cookie-parser';
import express, { type Express } from 'express';
import helmet from 'helmet';
import type { AppContext } from './context.js';
import { correlation, csrfProtection, errorHandler, sessionMiddleware } from './middleware/http.js';
import { authRoutes } from './routes/auth.js';
import { internalRoutes } from './routes/internal.js';
import { miscRoutes } from './routes/misc.js';
import { requestRoutes } from './routes/requests.js';

export function createApp(ctx: AppContext): Express {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', ctx.cfg.TRUST_PROXY);
  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          'default-src': ["'self'"],
          'script-src': ["'self'"],
          'style-src': ["'self'"],
          'img-src': ["'self'", 'data:'],
          'connect-src': ["'self'"],
          'object-src': ["'none'"],
          'base-uri': ["'self'"],
          'form-action': ["'self'"],
          'frame-ancestors': ["'none'"],
        },
      },
      strictTransportSecurity: ctx.cfg.COOKIE_SECURE ? undefined : false,
      crossOriginResourcePolicy: { policy: 'same-origin' },
    }),
  );
  app.use(correlation);

  // Runner callbacks first: larger bodies (rule snapshots), no cookies, no CSRF (credential-authenticated).
  app.use('/api/internal', express.json({ limit: '4mb' }), internalRoutes(ctx));

  app.use('/api', (req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });
  app.use('/api', express.json({ limit: '100kb' }), cookieParser(), sessionMiddleware(ctx), csrfProtection(ctx), authRoutes(ctx), requestRoutes(ctx), miscRoutes(ctx));
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'not_found', message: 'Unknown API endpoint' });
  });

  const dist = ctx.cfg.frontendDist;
  const index = path.join(dist, 'index.html');
  if (fs.existsSync(index)) {
    app.use(express.static(dist, { index: false, maxAge: '1h' }));
    app.use((req, res, next) => {
      if (req.method !== 'GET' && req.method !== 'HEAD') return next();
      res.sendFile(index);
    });
  } else {
    app.get('/', (_req, res) => {
      res.status(200).type('text/plain').send('NetDevOps API is running. The frontend has not been built: run "npm run build" (or use "npm run dev:frontend").');
    });
  }
  app.use(errorHandler);
  return app;
}
