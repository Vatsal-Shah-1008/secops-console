import { Router } from 'express';
import { fetchSafeWithRedirects } from '../lib/http.js';

const MAX_BODY_CHARS = 32768;

async function readSafeText(response) {
  try {
    const reader = response.body?.getReader?.();
    if (!reader) return await response.text();
    const chunks = [];
    let total = 0;
    while (total < MAX_BODY_CHARS) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.byteLength;
    }
    try {
      await reader.cancel();
    } catch {
      // ignore
    }
    const merged = new Uint8Array(Math.min(total, MAX_BODY_CHARS));
    let offset = 0;
    for (const c of chunks) {
      const slice = c.subarray(0, merged.length - offset);
      merged.set(slice, offset);
      offset += slice.length;
      if (offset >= merged.length) break;
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(merged);
  } catch {
    return '';
  }
}

function isHtmlLike(contentType, body) {
  const ct = (contentType || '').toLowerCase();
  if (ct.includes('text/html') || ct.includes('application/xhtml')) return true;
  const head = body.trimStart().slice(0, 120).toLowerCase();
  return head.startsWith('<!doctype') || head.startsWith('<html') || head.startsWith('<head');
}

function parseSecurityTxt(body) {
  const fields = {
    contact: [],
    expires: null,
    encryption: [],
    policy: [],
    canonical: [],
    expired: false
  };
  for (const rawLine of body.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const idx = line.indexOf(':');
    if (idx === -1) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();
    if (key === 'contact') fields.contact.push(val);
    else if (key === 'expires') fields.expires = val;
    else if (key === 'encryption') fields.encryption.push(val);
    else if (key === 'policy') fields.policy.push(val);
    else if (key === 'canonical') fields.canonical.push(val);
  }
  if (fields.expires) {
    const expMs = Date.parse(fields.expires);
    if (!Number.isNaN(expMs) && expMs < Date.now()) {
      fields.expired = true;
    }
  }
  return fields;
}

function parseRobotsTxt(body) {
  const disallowed = [];
  const sitemaps = [];
  const userAgents = [];
  for (const rawLine of body.split(/\r?\n/)) {
    const line = rawLine.split('#')[0].trim();
    if (!line) continue;
    const idx = line.indexOf(':');
    if (idx === -1) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();
    if (key === 'user-agent' && val) userAgents.push(val);
    else if (key === 'disallow' && val) disallowed.push(val);
    else if (key === 'sitemap' && val) sitemaps.push(val);
  }
  return {
    userAgents: [...new Set(userAgents)].slice(0, 20),
    disallowed: [...new Set(disallowed)].slice(0, 50),
    sitemaps: [...new Set(sitemaps)].slice(0, 10)
  };
}

async function safeProbe(baseUrl, pathStr, fetchImpl, lookupFn) {
  try {
    const { response, finalUrl } = await fetchSafeWithRedirects(`${baseUrl}${pathStr}`, {
      fetchImpl,
      lookupFn,
      maxRedirects: 3,
      timeoutMs: 6000
    });
    const contentType = response.headers.get('content-type') || '';
    const body = response.status === 200 ? await readSafeText(response) : '';
    if (response.status !== 200) {
      try {
        await response.body?.cancel();
      } catch {
        // ignore
      }
    }
    return {
      ok: true,
      status: response.status,
      finalUrl,
      contentType,
      body
    };
  } catch (err) {
    return {
      ok: false,
      error: err.code || 'upstream API failed',
      message: err.message
    };
  }
}

export function createExposureRouter({ fetchImpl = globalThis.fetch, lookupFn } = {}) {
  const router = Router();

  router.get('/', async (req, res) => {
    const { target, type } = req.validatedTarget;
    const timestamp = new Date().toISOString();
    const host = type === 'ipv6' ? `[${target}]` : target;

    // Determine reachable base URL (HTTPS preferred, HTTP fallback only if HTTPS connect fails)
    let baseUrl = `https://${host}`;
    const rootProbe = await safeProbe(baseUrl, '/', fetchImpl, lookupFn);
    if (!rootProbe.ok && rootProbe.error === 'blocked') {
      return res.status(403).json({
        module: 'exposure',
        target,
        status: 'error',
        source: 'HTTP Exposure Probe',
        timestamp,
        data: null,
        error: 'blocked',
        message: rootProbe.message
      });
    }
    if (!rootProbe.ok && rootProbe.error !== 'timeout') {
      baseUrl = `http://${host}`;
    }

    const [secWellKnown, secRoot, robotsRes, envRes, gitRes, oidcRes] = await Promise.all([
      safeProbe(baseUrl, '/.well-known/security.txt', fetchImpl, lookupFn),
      safeProbe(baseUrl, '/security.txt', fetchImpl, lookupFn),
      safeProbe(baseUrl, '/robots.txt', fetchImpl, lookupFn),
      safeProbe(baseUrl, '/.env', fetchImpl, lookupFn),
      safeProbe(baseUrl, '/.git/HEAD', fetchImpl, lookupFn),
      safeProbe(baseUrl, '/.well-known/openid-configuration', fetchImpl, lookupFn)
    ]);

    // security.txt (RFC 9116)
    const secHit =
      secWellKnown.ok && secWellKnown.status === 200 && !isHtmlLike(secWellKnown.contentType, secWellKnown.body)
        ? secWellKnown
        : secRoot.ok && secRoot.status === 200 && !isHtmlLike(secRoot.contentType, secRoot.body)
          ? secRoot
          : null;

    const securityTxt = secHit
      ? {
          present: true,
          url: secHit.finalUrl,
          ...parseSecurityTxt(secHit.body)
        }
      : { present: false, url: null, contact: [], expires: null, expired: false };

    // robots.txt
    const robotsOk =
      robotsRes.ok &&
      robotsRes.status === 200 &&
      !isHtmlLike(robotsRes.contentType, robotsRes.body) &&
      /(?:user-agent|disallow|allow|sitemap):/i.test(robotsRes.body);

    const robotsTxt = robotsOk
      ? { present: true, url: robotsRes.finalUrl, ...parseRobotsTxt(robotsRes.body) }
      : { present: false, url: null, userAgents: [], disallowed: [], sitemaps: [] };

    // Signature-verified /.env check (never false-positive on custom HTML 404 pages)
    const envExposed =
      envRes.ok &&
      envRes.status === 200 &&
      !isHtmlLike(envRes.contentType, envRes.body) &&
      /^(?:[A-Z0-9_]{2,}=.+)/m.test(envRes.body);

    // Signature-verified /.git/HEAD check
    const gitExposed =
      gitRes.ok &&
      gitRes.status === 200 &&
      !isHtmlLike(gitRes.contentType, gitRes.body) &&
      (/^(?:ref:\s+refs\/|[0-9a-f]{40}\s*$)/i.test(gitRes.body.trim()));

    // OIDC discovery check
    let oidc = { present: false, issuer: null };
    if (oidcRes.ok && oidcRes.status === 200 && !isHtmlLike(oidcRes.contentType, oidcRes.body)) {
      try {
        const oidcJson = JSON.parse(oidcRes.body);
        if (oidcJson && typeof oidcJson.issuer === 'string') {
          oidc = { present: true, issuer: oidcJson.issuer, url: oidcRes.finalUrl };
        }
      } catch {
        // not valid OIDC JSON
      }
    }

    const sensitiveChecks = [
      {
        path: '/.env',
        exposed: envExposed,
        status: envRes.ok ? envRes.status : envRes.error,
        detail: envExposed
          ? 'CRITICAL: .env file appears publicly readable with KEY=VALUE pairs.'
          : 'Not exposed (404/blocked or non-env response).'
      },
      {
        path: '/.git/HEAD',
        exposed: gitExposed,
        status: gitRes.ok ? gitRes.status : gitRes.error,
        detail: gitExposed
          ? 'CRITICAL: .git/HEAD repository metadata is publicly accessible.'
          : 'Not exposed.'
      },
      {
        path: '/.well-known/openid-configuration',
        exposed: oidc.present,
        status: oidcRes.ok ? oidcRes.status : oidcRes.error,
        detail: oidc.present ? `OIDC issuer disclosed: ${oidc.issuer}` : 'Not present.'
      }
    ];

    return res.json({
      module: 'exposure',
      target,
      status: 'success',
      source: `HTTP Probe (${baseUrl})`,
      timestamp,
      data: {
        available: true,
        baseUrl,
        securityTxt,
        robotsTxt,
        oidc,
        sensitiveChecks,
        criticalExposureCount: (envExposed ? 1 : 0) + (gitExposed ? 1 : 0)
      },
      error: null
    });
  });

  return router;
}

export default createExposureRouter();
