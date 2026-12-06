import { describe, it, expect } from 'vitest';
import request from 'supertest';
import { Router } from 'express';
import { createApp } from '../../server/index.js';
import { createHourlyLimiter, createScanLimiter } from '../../server/middleware/rateLimit.js';

function createStubApp(overrides = {}) {
  const okRouter = () => {
    const r = Router();
    r.get('/', (req, res) =>
      res.json({
        module: 'stub',
        target: req.validatedTarget.target,
        status: 'success',
        source: 'stub',
        timestamp: new Date().toISOString(),
        data: { ok: true },
        error: null
      })
    );
    return r;
  };

  return createApp({
    dnsRouter: okRouter(),
    subdomainsRouter: okRouter(),
    rdapRouter: okRouter(),
    ipinfoRouter: okRouter(),
    headersRouter: okRouter(),
    tlsRouter: okRouter(),
    portsRouter: okRouter(),
    ...overrides
  });
}

describe('Safety middleware integration tests', () => {
  it('GET /health returns 200 ok and security headers from Helmet', async () => {
    const app = createStubApp();
    const res = await request(app).get('/health');
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('ok');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['permissions-policy']).toBeTruthy();
    expect(res.headers['content-security-policy']).toContain("default-src 'self'");
  });

  it('rejects invalid targets with 400 invalid target', async () => {
    const app = createStubApp();
    for (const bad of ['', 'http://', 'bad target.com', 'not_valid']) {
      const res = await request(app).get(`/api/dns?target=${encodeURIComponent(bad)}`);
      expect(res.status).toBe(400);
      expect(res.body.error).toBe('invalid target');
    }
  });

  it('rejects SSRF targets (localhost, 127.0.0.1, 169.254.169.254, ::1) with 403 blocked', async () => {
    const app = createStubApp();
    for (const target of ['localhost', '127.0.0.1', '169.254.169.254', '10.0.0.1', '::1']) {
      const res = await request(app).get(`/api/dns?target=${encodeURIComponent(target)}`);
      expect(res.status).toBe(403);
      expect(res.body.error).toBe('blocked');
    }
  });

  it('returns 403 on /api/ports without consent and 200 with consent', async () => {
    const app = createStubApp({
      ssrfMiddleware: (req, res, next) => {
        req.resolvedIps = ['93.184.216.34'];
        next();
      }
    });

    const denied = await request(app).get('/api/ports?target=example.com');
    expect(denied.status).toBe(403);
    expect(denied.body.error).toBe('blocked');

    const allowed = await request(app).get('/api/ports?target=example.com&consent=true');
    expect(allowed.status).toBe(200);
    expect(allowed.body.status).toBe('success');
  });

  it('enforces scan rate limit and returns 429 on repeat scan within window', async () => {
    const app = createStubApp({
      ssrfMiddleware: (req, res, next) => {
        req.resolvedIps = ['93.184.216.34'];
        next();
      },
      scanLimiter: createScanLimiter({ windowMs: 30000, max: 1 }),
      hourlyLimiter: createHourlyLimiter({ windowMs: 3600000, max: 100 })
    });

    const first = await request(app).get('/api/dns?target=example.com');
    expect(first.status).toBe(200);

    const second = await request(app).get('/api/dns?target=example.com');
    expect(second.status).toBe(429);
    expect(second.body.error).toBe('rate-limited');
  });
});
