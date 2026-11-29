import 'dotenv/config';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { pool } from './db.js';
import authRouter from './auth.js';
import walletRouter from './walletRoutes.js';
import adminAuthRouter from './adminAuthRoutes.js';
import adminRouter from './adminRoutes.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = process.env.PORT || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

const OWNER_CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "frame-src 'none'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'none'"
].join('; ');

const CUSTOMER_CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "frame-src 'none'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'none'"
].join('; ');

function parseOrigin(value) {
  if (!value) return null;
  try {
    return new URL(String(value)).origin;
  } catch {
    return null;
  }
}

export function createApp() {
  const app = express();

  // Render sits behind a reverse proxy; hop count 1 ensures req.ip and secure cookies work reliably.
  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  const DEFAULT_ORIGINS = [
    'https://beast-customer.pages.dev',
    'https://beast-money-transfer-f0iy.onrender.com',
    ...(IS_PROD ? [] : ['http://localhost:3000', 'http://127.0.0.1:3000'])
  ];

  const EXTRA_ORIGINS = String(process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const ALLOWED_ORIGINS = new Set([...DEFAULT_ORIGINS, ...EXTRA_ORIGINS]);

  function isAllowedOrigin(origin) {
    return Boolean(origin && ALLOWED_ORIGINS.has(origin));
  }

  app.use(helmet({
    contentSecurityPolicy: false,
    crossOriginResourcePolicy: { policy: 'same-site' },
    frameguard: { action: 'deny' }
  }));

  app.use(express.json({ limit: '256kb' }));

  app.use('/api', (req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    const origin = parseOrigin(req.headers.origin);
    res.setHeader('Vary', 'Origin');

    if (origin) {
      if (!isAllowedOrigin(origin)) {
        if (req.method === 'OPTIONS') {
          return res.status(403).json({
            success: false,
            message: 'Origin not allowed.'
          });
        }
      } else {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Access-Control-Allow-Credentials', 'true');
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept, Idempotency-Key');
      }
    }

    if (req.method === 'OPTIONS') {
      return res.status(204).end();
    }

    next();
  });

  // Strict Origin / CSRF guard on mutating API requests
  app.use('/api', (req, res, next) => {
    const method = req.method.toUpperCase();
    if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
      return next();
    }

    const fetchSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
    if (fetchSite === 'cross-site') {
      return res.status(403).json({
        success: false,
        message: 'Cross-site state-changing requests are not permitted.'
      });
    }

    const origin = parseOrigin(req.headers.origin);
    const refererOrigin = parseOrigin(req.headers.referer);
    const effectiveOrigin = origin || refererOrigin;

    if (effectiveOrigin) {
      if (!isAllowedOrigin(effectiveOrigin)) {
        return res.status(403).json({
          success: false,
          message: 'Untrusted request origin.'
        });
      }
      return next();
    }

    if (req.headers.cookie) {
      return res.status(403).json({
        success: false,
        message: 'Origin header is required for authenticated requests.'
      });
    }

    if (IS_PROD && process.env.ALLOW_ORIGINLESS_POST !== 'true') {
      return res.status(403).json({
        success: false,
        message: 'Origin verification failed.'
      });
    }

    next();
  });

  app.use('/api', rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 300,
    standardHeaders: 'draft-8',
    legacyHeaders: false
  }));

  app.get('/api/health', async (req, res) => {
    let database = 'not_configured';
    if (pool) {
      try {
        await pool.query('SELECT 1');
        database = 'connected';
      } catch {
        database = 'error';
      }
    }

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      application: 'BEAST MONEY TRANSFER',
      environment: process.env.BEAST_TEST_ENV_MODE || 'simulated_test',
      simulated: true,
      status: 'running',
      database
    });
  });

  app.use('/api/auth', authRouter);
  app.use('/api/wallet', walletRouter);
  app.use('/api/admin/auth', adminAuthRouter);
  app.use('/api/admin', adminRouter);

  app.use('/shared', express.static(path.resolve(__dirname, '../../public/shared')));

  app.get(['/customer', '/customer/'], (req, res) => {
    res.setHeader('Content-Security-Policy', CUSTOMER_CSP);
    res.setHeader('Cache-Control', 'no-cache');
    res.sendFile(path.resolve(__dirname, '../../public/customer/index.html'));
  });
  app.use('/customer', express.static(path.resolve(__dirname, '../../public/customer')));

  app.get(['/owner', '/owner/'], (req, res) => {
    res.setHeader('Content-Security-Policy', OWNER_CSP);
    res.setHeader('Cache-Control', 'no-store');
    res.sendFile(path.resolve(__dirname, '../../public/owner/index.html'));
  });
  app.use('/owner', express.static(path.resolve(__dirname, '../../public/owner')));

  app.get('/', (req, res) => {
    res.redirect('/customer/');
  });

  app.use((req, res) => {
    res.status(404).json({
      success: false,
      message: 'Resource not found'
    });
  });

  app.use((err, req, res, _next) => {
    if (err && err.type === 'entity.parse.failed') {
      return res.status(400).json({
        success: false,
        message: 'Invalid JSON request body.'
      });
    }

    const code = err && err.code;
    if (
      code === 'ECONNREFUSED' ||
      code === 'ETIMEDOUT' ||
      code === '57P01' ||
      code === '57P02' ||
      code === '57P03'
    ) {
      console.error('Database connectivity error:', code);
      return res.status(503).json({
        success: false,
        message: 'Service temporarily unavailable. Please try again.'
      });
    }

    console.error('Unhandled server error:', err && err.message ? err.message : err);
    res.status(500).json({
      success: false,
      message: 'An unexpected server error occurred.'
    });
  });

  return app;
}

const app = createApp();
export default app;

if (process.env.BEAST_NO_AUTO_LISTEN !== 'true') {
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`BEAST Phase 2 server running on port ${PORT}`);
  });
}
