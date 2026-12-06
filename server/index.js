import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import dotenv from 'dotenv';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';

import { validateMiddleware } from './middleware/validate.js';
import { ssrfMiddleware } from './middleware/ssrf.js';
import { createHourlyLimiter, createScanLimiter } from './middleware/rateLimit.js';
import { consentMiddleware } from './middleware/consent.js';

import dnsRouter from './routes/dns.js';
import subdomainsRouter from './routes/subdomains.js';
import rdapRouter from './routes/rdap.js';
import ipinfoRouter from './routes/ipinfo.js';
import headersRouter from './routes/headers.js';
import tlsRouter from './routes/tls.js';
import portsRouter from './routes/ports.js';
import exposureRouter from './routes/exposure.js';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

export function createApp(options = {}) {
  const app = express();
  const port = Number(process.env.PORT || 3000);

  // Trust proxy headers only when behind reverse proxy in production
  if (process.env.TRUST_PROXY === 'true') {
    app.set('trust proxy', 1);
  }

  // Security headers via Helmet + explicit Permissions-Policy
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'", 'https://fonts.googleapis.com'],
          imgSrc: ["'self'", 'data:'],
          connectSrc: ["'self'", 'https://api.pwnedpasswords.com'],
          fontSrc: ["'self'", 'https://fonts.gstatic.com'],
          objectSrc: ["'none'"],
          baseUri: ["'self'"],
          frameAncestors: ["'none'"],
          upgradeInsecureRequests: null
        }
      },
      hsts: {
        maxAge: 31536000,
        includeSubDomains: true
      },
      referrerPolicy: { policy: 'strict-origin-when-cross-origin' }
    })
  );

  app.use((req, res, next) => {
    res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
    next();
  });

  // CORS restricted via env variable
  const allowedOrigins = (process.env.CORS_ORIGIN || `http://localhost:${port}`)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  app.use(
    cors({
      origin: (origin, callback) => {
        if (!origin || allowedOrigins.includes(origin)) {
          return callback(null, true);
        }
        return callback(new Error('CORS origin not allowed'));
      }
    })
  );

  // Health check endpoint (before rate limiters)
  app.get('/health', (req, res) => {
    res.json({
      status: 'ok',
      uptimeSeconds: Math.floor(process.uptime()),
      timestamp: new Date().toISOString()
    });
  });

  // Serve zxcvbn browser bundle directly from node_modules for client-side Password Lab
  app.get('/js/vendor/zxcvbn.js', (req, res) => {
    res.sendFile(path.join(ROOT_DIR, 'node_modules', 'zxcvbn', 'dist', 'zxcvbn.js'));
  });

  // Serve static frontend from /public
  app.use(express.static(path.join(ROOT_DIR, 'public')));

  const hourlyLimiter = options.hourlyLimiter || createHourlyLimiter();
  const scanLimiter = options.scanLimiter || createScanLimiter();
  const ssrfGuard = options.ssrfMiddleware || ssrfMiddleware;

  const routers = {
    dns: options.dnsRouter || dnsRouter,
    subdomains: options.subdomainsRouter || subdomainsRouter,
    rdap: options.rdapRouter || rdapRouter,
    ipinfo: options.ipinfoRouter || ipinfoRouter,
    headers: options.headersRouter || headersRouter,
    tls: options.tlsRouter || tlsRouter,
    ports: options.portsRouter || portsRouter,
    exposure: options.exposureRouter || exposureRouter
  };

  // Standard reconnaissance routes
  app.use('/api/dns', hourlyLimiter, validateMiddleware, ssrfGuard, scanLimiter, routers.dns);
  app.use('/api/subdomains', hourlyLimiter, validateMiddleware, ssrfGuard, scanLimiter, routers.subdomains);
  app.use('/api/rdap', hourlyLimiter, validateMiddleware, ssrfGuard, scanLimiter, routers.rdap);
  app.use('/api/ipinfo', hourlyLimiter, validateMiddleware, ssrfGuard, scanLimiter, routers.ipinfo);
  app.use('/api/headers', hourlyLimiter, validateMiddleware, ssrfGuard, scanLimiter, routers.headers);
  app.use('/api/tls', hourlyLimiter, validateMiddleware, ssrfGuard, scanLimiter, routers.tls);
  app.use('/api/exposure', hourlyLimiter, validateMiddleware, ssrfGuard, scanLimiter, routers.exposure);

  // Port scanning strictly enforces explicit user consent BEFORE scan execution
  app.use(
    '/api/ports',
    hourlyLimiter,
    consentMiddleware,
    validateMiddleware,
    ssrfGuard,
    scanLimiter,
    routers.ports
  );

  // API 404 handler
  app.use('/api', (req, res) => {
    res.status(404).json({
      module: 'router',
      target: '',
      status: 'error',
      source: 'server',
      timestamp: new Date().toISOString(),
      data: null,
      error: 'not found',
      message: 'API route not found.'
    });
  });

  // Global error handler — never expose stack traces
  app.use((err, req, res, _next) => {
    const statusCode = err.message === 'CORS origin not allowed' ? 403 : 500;
    res.status(statusCode).json({
      module: 'server',
      target: '',
      status: 'error',
      source: 'server',
      timestamp: new Date().toISOString(),
      data: null,
      error: statusCode === 403 ? 'blocked' : 'upstream API failed',
      message: statusCode === 403 ? 'Origin not allowed by CORS policy.' : 'Internal server error.'
    });
  });

  return app;
}

const isEntrypoint =
  process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntrypoint) {
  const port = Number(process.env.PORT || 3000);
  const app = createApp();
  app.listen(port, () => {
    console.log(`SecOps Console listening on http://localhost:${port}`);
  });
}
