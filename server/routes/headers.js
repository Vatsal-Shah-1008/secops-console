import net from 'node:net';
import { Router } from 'express';
import { fetchSafeWithRedirects, UpstreamError } from '../lib/http.js';
import { detectWafCdnFromHeaders } from '../lib/cdn.js';

export function computeGrade(score) {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 70) return 'B';
  if (score >= 55) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

function analyzeCookies(setCookies, isHttps) {
  if (!Array.isArray(setCookies) || setCookies.length === 0) {
    return {
      count: 0,
      cookies: [],
      allCompliant: true,
      earnedPoints: 5,
      note: 'No Set-Cookie headers returned on this response.'
    };
  }

  let compliantCount = 0;
  const parsed = setCookies.map((raw) => {
    const parts = raw.split(';').map((p) => p.trim());
    const name = parts[0]?.split('=')[0] || 'unknown';
    const attrs = parts.slice(1).map((p) => p.toLowerCase());
    const hasSecure = attrs.includes('secure');
    const hasHttpOnly = attrs.includes('httponly');
    const sameSiteAttr = attrs.find((a) => a.startsWith('samesite='));
    const sameSite = sameSiteAttr ? sameSiteAttr.split('=')[1] : null;
    const isCompliant = (!isHttps || hasSecure) && hasHttpOnly && Boolean(sameSite);
    if (isCompliant) compliantCount++;
    return { name, secure: hasSecure, httpOnly: hasHttpOnly, sameSite, compliant: isCompliant };
  });

  const earnedPoints = Math.round((compliantCount / parsed.length) * 5);
  return {
    count: parsed.length,
    cookies: parsed,
    allCompliant: compliantCount === parsed.length,
    earnedPoints,
    note: `${compliantCount}/${parsed.length} cookies set Secure, HttpOnly, and SameSite.`
  };
}

/**
 * Score HTTP security headers out of 100 with documented weights.
 * @param {Record<string, string>} headersMap lowercased headers
 * @param {string[]} setCookies raw Set-Cookie header array
 * @param {string} finalUrl
 */
export function scoreSecurityHeaders(headersMap, setCookies = [], finalUrl = 'https://example.com') {
  const isHttps = finalUrl.startsWith('https://');
  const breakdown = [];

  // 1. HSTS (15 pts)
  const hsts = headersMap['strict-transport-security'] || null;
  let hstsPoints = 0;
  let hstsDetail = 'Missing Strict-Transport-Security header.';
  let hstsMaxAge = null;
  let hstsIncludeSubDomains = false;
  if (hsts && isHttps) {
    const maxAgeMatch = hsts.match(/max-age=(\d+)/i);
    hstsMaxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
    hstsIncludeSubDomains = /includesubdomains/i.test(hsts);
    if (hstsMaxAge >= 31536000 && hstsIncludeSubDomains) {
      hstsPoints = 15;
      hstsDetail = `Strong HSTS (max-age=${hstsMaxAge}, includeSubDomains).`;
    } else if (hstsMaxAge >= 15768000) {
      hstsPoints = 12;
      hstsDetail = `HSTS present (max-age=${hstsMaxAge}${hstsIncludeSubDomains ? ', includeSubDomains' : ', missing includeSubDomains'}).`;
    } else if (hstsMaxAge > 0) {
      hstsPoints = 8;
      hstsDetail = `Short HSTS max-age=${hstsMaxAge} (< 180 days).`;
    } else {
      hstsDetail = 'HSTS max-age is 0 (disabled).';
    }
  } else if (hsts && !isHttps) {
    hstsDetail = 'HSTS ignored over plain HTTP.';
  }
  breakdown.push({
    header: 'Strict-Transport-Security',
    weight: 15,
    earned: hstsPoints,
    present: Boolean(hsts),
    value: hsts,
    flags: { maxAge: hstsMaxAge, includeSubDomains: hstsIncludeSubDomains },
    detail: hstsDetail
  });

  // 2. Content-Security-Policy (25 pts)
  const csp = headersMap['content-security-policy'] || null;
  let cspPoints = 0;
  const cspFlags = [];
  let cspDetail = 'Missing Content-Security-Policy header.';
  if (csp) {
    if (/'unsafe-inline'/i.test(csp)) cspFlags.push('unsafe-inline');
    if (/'unsafe-eval'/i.test(csp)) cspFlags.push('unsafe-eval');
    if (/(?:default-src|script-src|style-src)[^;]*\s\*(?:\s|;|$)/i.test(csp)) {
      cspFlags.push('wildcard *');
    }
    cspPoints = Math.max(10, 25 - cspFlags.length * 5);
    cspDetail =
      cspFlags.length === 0
        ? 'CSP configured without unsafe-inline, unsafe-eval, or wildcard sources.'
        : `CSP present with permissive directives: ${cspFlags.join(', ')}.`;
  }
  breakdown.push({
    header: 'Content-Security-Policy',
    weight: 25,
    earned: cspPoints,
    present: Boolean(csp),
    value: csp,
    flags: cspFlags,
    detail: cspDetail
  });

  // 3. Clickjacking protection: X-Frame-Options or CSP frame-ancestors (15 pts)
  const xfo = headersMap['x-frame-options'] || null;
  const hasFrameAncestors = Boolean(csp && /frame-ancestors\s+[^;]+/i.test(csp));
  let framePoints = 0;
  let frameDetail = 'Neither X-Frame-Options nor CSP frame-ancestors is set.';
  if (hasFrameAncestors || (xfo && /^(deny|sameorigin)$/i.test(xfo.trim()))) {
    framePoints = 15;
    frameDetail = hasFrameAncestors
      ? 'Protected via CSP frame-ancestors.'
      : `Protected via X-Frame-Options: ${xfo}.`;
  } else if (xfo) {
    framePoints = 5;
    frameDetail = `Non-standard X-Frame-Options value: ${xfo}.`;
  }
  breakdown.push({
    header: 'X-Frame-Options / frame-ancestors',
    weight: 15,
    earned: framePoints,
    present: Boolean(xfo || hasFrameAncestors),
    value: xfo || (hasFrameAncestors ? 'CSP frame-ancestors' : null),
    detail: frameDetail
  });

  // 4. X-Content-Type-Options (10 pts)
  const xcto = headersMap['x-content-type-options'] || null;
  const xctoOk = Boolean(xcto && xcto.trim().toLowerCase() === 'nosniff');
  breakdown.push({
    header: 'X-Content-Type-Options',
    weight: 10,
    earned: xctoOk ? 10 : 0,
    present: Boolean(xcto),
    value: xcto,
    detail: xctoOk ? 'nosniff enabled.' : 'Missing X-Content-Type-Options: nosniff.'
  });

  // 5. Referrer-Policy (10 pts)
  const rp = headersMap['referrer-policy'] || null;
  const strictReferrer = new Set([
    'no-referrer',
    'same-origin',
    'strict-origin',
    'strict-origin-when-cross-origin'
  ]);
  let rpPoints = 0;
  let rpDetail = 'Missing Referrer-Policy header.';
  if (rp) {
    const tokens = rp.toLowerCase().split(',').map((t) => t.trim());
    if (tokens.some((t) => strictReferrer.has(t))) {
      rpPoints = 10;
      rpDetail = `Strong Referrer-Policy (${rp}).`;
    } else {
      rpPoints = 5;
      rpDetail = `Permissive Referrer-Policy (${rp}).`;
    }
  }
  breakdown.push({
    header: 'Referrer-Policy',
    weight: 10,
    earned: rpPoints,
    present: Boolean(rp),
    value: rp,
    detail: rpDetail
  });

  // 6. Permissions-Policy (10 pts)
  const pp = headersMap['permissions-policy'] || null;
  breakdown.push({
    header: 'Permissions-Policy',
    weight: 10,
    earned: pp ? 10 : 0,
    present: Boolean(pp),
    value: pp,
    detail: pp ? 'Permissions-Policy restricts browser features.' : 'Missing Permissions-Policy header.'
  });

  // 7. Cross-Origin Isolation: COOP / COEP / CORP (10 pts total: 4 + 3 + 3)
  const coop = headersMap['cross-origin-opener-policy'] || null;
  const coep = headersMap['cross-origin-embedder-policy'] || null;
  const corp = headersMap['cross-origin-resource-policy'] || null;
  const coiPoints = (coop ? 4 : 0) + (coep ? 3 : 0) + (corp ? 3 : 0);
  const coiPresent = [
    coop ? `COOP=${coop}` : null,
    coep ? `COEP=${coep}` : null,
    corp ? `CORP=${corp}` : null
  ].filter(Boolean);
  breakdown.push({
    header: 'COOP / COEP / CORP',
    weight: 10,
    earned: coiPoints,
    present: coiPresent.length > 0,
    value: coiPresent.length > 0 ? coiPresent.join('; ') : null,
    detail:
      coiPresent.length > 0
        ? `Configured: ${coiPresent.join(', ')}.`
        : 'Missing Cross-Origin-Opener-Policy, COEP, and CORP headers.'
  });

  // 8. Cookie flags (5 pts)
  const cookieReport = analyzeCookies(setCookies, isHttps);
  breakdown.push({
    header: 'Set-Cookie Flags',
    weight: 5,
    earned: cookieReport.earnedPoints,
    present: cookieReport.count > 0,
    value: cookieReport.count > 0 ? `${cookieReport.count} cookie(s)` : 'None set',
    detail: cookieReport.note
  });

  const score = breakdown.reduce((sum, item) => sum + item.earned, 0);
  const grade = computeGrade(score);

  return {
    score,
    maxScore: 100,
    grade,
    breakdown,
    cookies: cookieReport
  };
}

export function createHeadersRouter({ fetchImpl = globalThis.fetch, lookupFn } = {}) {
  const router = Router();

  router.get('/', async (req, res) => {
    const { target, type } = req.validatedTarget;
    const timestamp = new Date().toISOString();
    const formattedHost = type === 'ipv6' ? `[${target}]` : target;

    let result = null;
    let usedProtocol = 'https';
    try {
      result = await fetchSafeWithRedirects(`https://${formattedHost}/`, {
        fetchImpl,
        lookupFn,
        maxRedirects: 5,
        headers: { origin: 'https://evil.example' }
      });
    } catch (httpsErr) {
      if (httpsErr.code === 'blocked' || httpsErr.code === 'timeout') {
        return res.status(httpsErr.code === 'blocked' ? 403 : 504).json({
          module: 'headers',
          target,
          status: 'error',
          source: 'Direct HTTP GET',
          timestamp,
          data: null,
          error: httpsErr.code,
          message: httpsErr.message
        });
      }
      // Fallback to HTTP if HTTPS handshake/connection failed
      try {
        usedProtocol = 'http';
        result = await fetchSafeWithRedirects(`http://${formattedHost}/`, {
          fetchImpl,
          lookupFn,
          maxRedirects: 5,
          headers: { origin: 'https://evil.example' }
        });
      } catch (httpErr) {
        const status = httpErr.code === 'blocked' ? 403 : httpErr.code === 'timeout' ? 504 : 502;
        return res.status(status).json({
          module: 'headers',
          target,
          status: 'error',
          source: 'Direct HTTP GET',
          timestamp,
          data: null,
          error: httpErr.code || 'upstream API failed',
          message: `HTTPS failed (${httpsErr.message}); HTTP failed (${httpErr.message})`
        });
      }
    }

    const { response, finalUrl, redirectChain } = result;
    const headersMap = {};
    response.headers.forEach((value, key) => {
      headersMap[key.toLowerCase()] = value;
    });

    const setCookies =
      typeof response.headers.getSetCookie === 'function'
        ? response.headers.getSetCookie()
        : headersMap['set-cookie']
          ? [headersMap['set-cookie']]
          : [];

    // Drain body safely so socket doesn't leak
    try {
      await response.body?.cancel();
    } catch {
      // ignore
    }

    const scoring = scoreSecurityHeaders(headersMap, setCookies, finalUrl);
    const wafCdn = detectWafCdnFromHeaders(headersMap);
    const serverHeader = headersMap['server'] || null;

    const acao = headersMap['access-control-allow-origin'] || null;
    const acac = (headersMap['access-control-allow-credentials'] || '').toLowerCase() === 'true';
    const corsReflection = Boolean(acao && acao.toLowerCase() === 'https://evil.example');
    const corsWildcardCreds = Boolean(acao === '*' && acac);
    const corsRisk = corsReflection && acac
      ? 'high'
      : corsReflection || corsWildcardCreds
        ? 'medium'
        : 'ok';

    return res.json({
      module: 'headers',
      target,
      status: 'success',
      source: `HTTP GET (${finalUrl})`,
      timestamp,
      data: {
        available: true,
        finalUrl,
        statusCode: response.status,
        protocol: usedProtocol,
        redirectCount: redirectChain.length,
        redirects: redirectChain,
        score: scoring.score,
        maxScore: scoring.maxScore,
        grade: scoring.grade,
        breakdown: scoring.breakdown,
        cookies: scoring.cookies,
        cors: {
          acao,
          allowCredentials: acac,
          reflectsArbitraryOrigin: corsReflection,
          risk: corsRisk,
          note:
            corsRisk === 'high'
              ? 'CRITICAL: Server reflects arbitrary Origin with Access-Control-Allow-Credentials: true.'
              : corsRisk === 'medium'
                ? `Permissive CORS policy (${acao}${acac ? ' + credentials' : ''}).`
                : acao
                  ? `CORS Access-Control-Allow-Origin: ${acao}`
                  : 'No permissive CORS headers returned for cross-origin test.'
        },
        wafCdn,
        serverHeader
      },
      error: null
    });
  });

  return router;
}

export default createHeadersRouter();
