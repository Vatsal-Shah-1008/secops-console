/**
 * Middleware requiring explicit user authorization consent before running active port scans.
 */
export function consentMiddleware(req, res, next) {
  const queryConsent = String(req.query?.consent || '').toLowerCase();
  const headerConsent = String(req.headers['x-scan-consent'] || '').toLowerCase();
  const hasConsent = queryConsent === 'true' || headerConsent === 'true';

  if (!hasConsent) {
    return res.status(403).json({
      module: 'ports',
      target: typeof req.query?.target === 'string' ? req.query.target : '',
      status: 'error',
      source: 'consent-guard',
      timestamp: new Date().toISOString(),
      data: null,
      error: 'blocked',
      message:
        'Port scanning requires explicit confirmation: "I own this system or have written permission to test it."'
    });
  }
  next();
}
