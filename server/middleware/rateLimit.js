import rateLimit from 'express-rate-limit';

export function createHourlyLimiter(options = {}) {
  const windowMs = Number(options.windowMs ?? process.env.RATE_LIMIT_HOURLY_WINDOW_MS ?? 3600000);
  const max = Number(options.max ?? process.env.RATE_LIMIT_HOURLY_MAX ?? 100);

  return rateLimit({
    windowMs,
    max,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    handler: (req, res) => {
      res.status(429).json({
        module: req.baseUrl?.replace('/api/', '') || 'rate-limit',
        target: req.validatedTarget?.target || req.query?.target || '',
        status: 'error',
        source: 'rate-limiter',
        timestamp: new Date().toISOString(),
        data: null,
        error: 'rate-limited',
        message: `Rate limit exceeded: maximum ${max} requests per hour per IP.`
      });
    }
  });
}

export function createScanLimiter(options = {}) {
  const windowMs = Number(options.windowMs ?? process.env.RATE_LIMIT_SCAN_WINDOW_MS ?? 30000);
  const max = Number(options.max ?? process.env.RATE_LIMIT_SCAN_MAX ?? 1);

  return rateLimit({
    windowMs,
    max,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    keyGenerator: (req) => `${req.ip}:${req.baseUrl}${req.path}`,
    handler: (req, res) => {
      const seconds = Math.ceil(windowMs / 1000);
      const label = max === 1 ? '1 full scan' : `${max} scans`;
      res.status(429).json({
        module: req.baseUrl?.replace('/api/', '') || 'rate-limit',
        target: req.validatedTarget?.target || req.query?.target || '',
        status: 'error',
        source: 'rate-limiter',
        timestamp: new Date().toISOString(),
        data: null,
        error: 'rate-limited',
        message: `Rate limit exceeded: maximum ${label} per ${seconds} seconds per IP.`
      });
    }
  });
}
