import { Router } from 'express';
import { fetchWithTimeoutAndRetry, UpstreamError } from '../lib/http.js';
import { sharedCache } from '../lib/cache.js';

const IANA_DNS_BOOTSTRAP = 'https://data.iana.org/rdap/dns.json';
const BOOTSTRAP_TTL_MS = 24 * 60 * 60 * 1000;

function extractRegistrar(entities) {
  if (!Array.isArray(entities)) return null;
  for (const ent of entities) {
    if (Array.isArray(ent.roles) && ent.roles.includes('registrar')) {
      const vcard = ent.vcardArray?.[1];
      if (Array.isArray(vcard)) {
        const fnEntry = vcard.find((item) => Array.isArray(item) && item[0] === 'fn');
        if (fnEntry && typeof fnEntry[3] === 'string') return fnEntry[3];
      }
      if (ent.handle) return ent.handle;
    }
    const nested = extractRegistrar(ent.entities);
    if (nested) return nested;
  }
  return null;
}

function parseRdapPayload(json) {
  const events = {};
  if (Array.isArray(json.events)) {
    for (const ev of json.events) {
      if (ev.eventAction && ev.eventDate) {
        events[ev.eventAction] = ev.eventDate;
      }
    }
  }

  const expiration = events.expiration || null;
  let daysUntilExpiry = null;
  if (expiration) {
    const expMs = Date.parse(expiration);
    if (!Number.isNaN(expMs)) {
      daysUntilExpiry = Math.floor((expMs - Date.now()) / (1000 * 60 * 60 * 24));
    }
  }

  const nameservers = Array.isArray(json.nameservers)
    ? json.nameservers.map((ns) => ns.ldhName || ns.unicodeName).filter(Boolean)
    : [];

  return {
    available: true,
    handle: json.handle || null,
    ldhName: json.ldhName || json.name || null,
    registrar: extractRegistrar(json.entities),
    status: Array.isArray(json.status) ? json.status : [],
    nameservers,
    events: {
      registration: events.registration || null,
      expiration,
      lastChanged: events['last changed'] || null
    },
    daysUntilExpiry,
    expiryWarning: daysUntilExpiry !== null && daysUntilExpiry < 30
  };
}

async function getRdapBaseForDomain(domain, fetchImpl, cache) {
  let bootstrap = cache.get('iana_rdap_dns');
  if (!bootstrap) {
    const res = await fetchWithTimeoutAndRetry(IANA_DNS_BOOTSTRAP, {
      fetchImpl,
      retries: 1,
      headers: { accept: 'application/json' }
    });
    if (!res.ok) {
      throw new UpstreamError('upstream API failed', `IANA RDAP bootstrap returned HTTP ${res.status}`);
    }
    bootstrap = await res.json();
    cache.set('iana_rdap_dns', bootstrap, BOOTSTRAP_TTL_MS);
  }

  const parts = domain.split('.');
  const tld = parts[parts.length - 1];
  for (const service of bootstrap.services || []) {
    const [tlds, urls] = service;
    if (Array.isArray(tlds) && tlds.includes(tld) && Array.isArray(urls) && urls.length > 0) {
      return urls[0].replace(/\/+$/, '');
    }
  }
  return null;
}

export function createRdapRouter({
  fetchImpl = globalThis.fetch,
  cache = sharedCache
} = {}) {
  const router = Router();

  router.get('/', async (req, res) => {
    const { target, type } = req.validatedTarget;
    const timestamp = new Date().toISOString();

    try {
      const candidates = [];
      if (type === 'domain') {
        let baseUrl = null;
        try {
          baseUrl = await getRdapBaseForDomain(target, fetchImpl, cache);
        } catch {
          baseUrl = null;
        }
        if (baseUrl) {
          candidates.push({
            url: `${baseUrl}/domain/${encodeURIComponent(target)}`,
            source: `IANA RDAP (${new URL(baseUrl).hostname})`
          });
        }
        candidates.push({
          url: `https://rdap.org/domain/${encodeURIComponent(target)}`,
          source: 'rdap.org'
        });
      } else {
        candidates.push({
          url: `https://rdap.org/ip/${encodeURIComponent(target)}`,
          source: 'rdap.org'
        });
      }

      let lastErr = null;
      let notFoundReason = null;

      for (const candidate of candidates) {
        try {
          const rdapRes = await fetchWithTimeoutAndRetry(candidate.url, {
            fetchImpl,
            retries: 1,
            headers: { accept: 'application/rdap+json, application/json' }
          });

          if (rdapRes.status === 404 || rdapRes.status === 400) {
            notFoundReason = `RDAP server returned HTTP ${rdapRes.status} (no RDAP record or unsupported TLD)`;
            continue;
          }
          if (!rdapRes.ok) {
            lastErr = new UpstreamError(
              'upstream API failed',
              `${candidate.source} returned HTTP ${rdapRes.status}`
            );
            continue;
          }

          const json = await rdapRes.json();
          const parsed = parseRdapPayload(json);
          return res.json({
            module: 'rdap',
            target,
            status: 'success',
            source: candidate.source,
            timestamp,
            data: parsed,
            error: null
          });
        } catch (err) {
          lastErr = err;
        }
      }

      if (notFoundReason && !lastErr) {
        return res.json({
          module: 'rdap',
          target,
          status: 'success',
          source: 'IANA RDAP / rdap.org',
          timestamp,
          data: {
            available: false,
            reason: `Not available: ${notFoundReason}`
          },
          error: null
        });
      }

      return res.status(502).json({
        module: 'rdap',
        target,
        status: 'error',
        source: 'IANA RDAP / rdap.org',
        timestamp,
        data: null,
        error: lastErr?.code || 'upstream API failed',
        message: lastErr?.message || notFoundReason || 'RDAP lookup failed.'
      });
    } catch (err) {
      return res.status(502).json({
        module: 'rdap',
        target,
        status: 'error',
        source: 'IANA RDAP / rdap.org',
        timestamp,
        data: null,
        error: err.code || 'upstream API failed',
        message: err.message || 'RDAP lookup failed.'
      });
    }
  });

  return router;
}

export default createRdapRouter();
