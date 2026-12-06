import { describe, it, expect } from 'vitest';
import { decodeJwt } from '../../public/js/jwt.js';

function b64url(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

describe('JWT decoder', () => {
  it('decodes a valid-window JWT and explicitly states signature is not verified', () => {
    const now = 1700000000;
    const token = `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url({
      sub: '1234',
      iat: now - 60,
      exp: now + 3600
    })}.fakesig`;

    const res = decodeJwt(token, now * 1000);
    expect(res.ok).toBe(true);
    expect(res.header.alg).toBe('HS256');
    expect(res.payload.sub).toBe('1234');
    expect(res.validityStatus).toBe('valid-window');
    expect(res.algNoneWarning).toBe(false);
    expect(res.signatureNotice.toLowerCase()).toContain('not verified');
  });

  it('flags expired tokens and alg: none tokens', () => {
    const now = 1700000000;
    const expiredToken = `${b64url({ alg: 'RS256', typ: 'JWT' })}.${b64url({
      sub: 'user',
      exp: now - 10
    })}.sig`;
    const expRes = decodeJwt(expiredToken, now * 1000);
    expect(expRes.ok).toBe(true);
    expect(expRes.validityStatus).toBe('expired');
    expect(expRes.warnings.some((w) => w.toLowerCase().includes('expired'))).toBe(true);

    const noneToken = `${b64url({ alg: 'none', typ: 'JWT' })}.${b64url({ admin: true })}.`;
    const noneRes = decodeJwt(noneToken, now * 1000);
    expect(noneRes.ok).toBe(true);
    expect(noneRes.algNoneWarning).toBe(true);
    expect(noneRes.warnings.some((w) => w.includes('alg: "none"'))).toBe(true);
  });
});
