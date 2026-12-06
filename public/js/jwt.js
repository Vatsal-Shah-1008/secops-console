function decodeBase64UrlToUtf8(segment) {
  if (!segment || !/^[A-Za-z0-9_-]+$/.test(segment)) {
    throw new Error('Invalid base64url segment');
  }
  const b64 = segment.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64.padEnd(Math.ceil(b64.length / 4) * 4, '=');
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

function formatUnixTimestamp(val) {
  if (typeof val !== 'number' || !Number.isFinite(val)) return null;
  return new Date(val * 1000).toISOString();
}

/**
 * Decode a JWT without verifying its signature.
 * Flags alg: none and expired/not-yet-valid timestamps.
 */
export function decodeJwt(token, nowMs = Date.now()) {
  if (typeof token !== 'string' || !token.trim()) {
    return { ok: false, error: 'JWT token is empty.' };
  }

  const parts = token.trim().split('.');
  if (parts.length !== 3) {
    return { ok: false, error: 'JWT must have 3 dot-separated parts (header.payload.signature).' };
  }

  let header;
  let payload;
  try {
    header = JSON.parse(decodeBase64UrlToUtf8(parts[0]));
  } catch (err) {
    return { ok: false, error: `Invalid JWT header: ${err.message}` };
  }

  try {
    payload = JSON.parse(decodeBase64UrlToUtf8(parts[1]));
  } catch (err) {
    return { ok: false, error: `Invalid JWT payload: ${err.message}` };
  }

  const warnings = [];
  const alg = typeof header?.alg === 'string' ? header.alg : null;
  const algNoneWarning = Boolean(alg && alg.toLowerCase() === 'none');
  if (algNoneWarning) {
    warnings.push('CRITICAL: Token specifies alg: "none" (unsigned token). Reject unless explicitly expected.');
  }

  const nowSec = Math.floor(nowMs / 1000);
  const exp = typeof payload?.exp === 'number' ? payload.exp : null;
  const iat = typeof payload?.iat === 'number' ? payload.iat : null;
  const nbf = typeof payload?.nbf === 'number' ? payload.nbf : null;

  let validityStatus = 'no-exp';
  if (exp !== null) {
    if (nowSec >= exp) {
      validityStatus = 'expired';
      warnings.push(`Token expired at ${formatUnixTimestamp(exp)}.`);
    } else if (nbf !== null && nowSec < nbf) {
      validityStatus = 'not-yet-valid';
      warnings.push(`Token is not valid until ${formatUnixTimestamp(nbf)}.`);
    } else {
      validityStatus = 'valid-window';
    }
  } else if (nbf !== null && nowSec < nbf) {
    validityStatus = 'not-yet-valid';
    warnings.push(`Token is not valid until ${formatUnixTimestamp(nbf)}.`);
  }

  return {
    ok: true,
    header,
    payload,
    signaturePresent: Boolean(parts[2]),
    signatureNotice: 'Signature is NOT verified — decoded client-side for inspection only.',
    alg,
    algNoneWarning,
    claims: {
      iat: iat !== null ? { raw: iat, iso: formatUnixTimestamp(iat) } : null,
      nbf: nbf !== null ? { raw: nbf, iso: formatUnixTimestamp(nbf) } : null,
      exp: exp !== null ? { raw: exp, iso: formatUnixTimestamp(exp) } : null
    },
    validityStatus,
    warnings
  };
}
