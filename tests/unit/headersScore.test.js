import { describe, it, expect } from 'vitest';
import { scoreSecurityHeaders } from '../../server/routes/headers.js';

describe('HTTP Security Headers scorer', () => {
  it('scores low (F) when a response has no security headers', () => {
    const res = scoreSecurityHeaders({}, [], 'https://example.com');
    // Only cookie check gives 5/5 when no cookies are set
    expect(res.score).toBe(5);
    expect(res.grade).toBe('F');
  });

  it('scores 0 on cookies when insecure cookies are set and no security headers exist', () => {
    const res = scoreSecurityHeaders({}, ['session=abc; Path=/'], 'https://example.com');
    expect(res.score).toBe(0);
    expect(res.grade).toBe('F');
  });

  it('scores high (A+) when all strong security headers and compliant cookies are present', () => {
    const strongHeaders = {
      'strict-transport-security': 'max-age=63072000; includeSubDomains; preload',
      'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
      'x-frame-options': 'DENY',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin-when-cross-origin',
      'permissions-policy': 'geolocation=(), camera=()',
      'cross-origin-opener-policy': 'same-origin',
      'cross-origin-embedder-policy': 'require-corp',
      'cross-origin-resource-policy': 'same-origin'
    };
    const res = scoreSecurityHeaders(
      strongHeaders,
      ['sid=xyz; Secure; HttpOnly; SameSite=Strict'],
      'https://example.com'
    );
    expect(res.score).toBe(100);
    expect(res.grade).toBe('A+');
  });

  it('flags unsafe-inline, unsafe-eval, and wildcard * in CSP', () => {
    const res = scoreSecurityHeaders(
      {
        'content-security-policy': "default-src *; script-src 'unsafe-inline' 'unsafe-eval'"
      },
      [],
      'https://example.com'
    );
    const cspEntry = res.breakdown.find((b) => b.header === 'Content-Security-Policy');
    expect(cspEntry.flags).toContain('unsafe-inline');
    expect(cspEntry.flags).toContain('unsafe-eval');
    expect(cspEntry.flags).toContain('wildcard *');
    expect(cspEntry.earned).toBe(10);
  });
});
