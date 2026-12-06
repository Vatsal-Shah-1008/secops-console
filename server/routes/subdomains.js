import { Router } from 'express';
import { fetchWithTimeoutAndRetry, UpstreamError } from '../lib/http.js';
import { queryDoh as defaultQueryDoh } from '../lib/doh.js';

const MAX_SUBDOMAINS = 200;
const RESOLVE_CONCURRENCY = 10;

async function mapWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let idx = 0;

  async function next() {
    while (idx < items.length) {
      const current = idx++;
      results[current] = await worker(items[current], current);
    }
  }

  const runners = Array.from({ length: Math.min(limit, items.length) }, () => next());
  await Promise.all(runners);
  return results;
}

function normalizeCandidateNames(rawNames, domain) {
  const set = new Set();
  const suffix = `.${domain}`;
  for (const raw of rawNames) {
    if (!raw || typeof raw !== 'string') continue;
    const cleaned = raw.trim().toLowerCase().replace(/^\*\./, '').replace(/\.+$/, '');
    if (!cleaned) continue;
    if (cleaned === domain || cleaned.endsWith(suffix)) {
      if (!cleaned.includes('*') && !/\s/.test(cleaned)) {
        set.add(cleaned);
      }
    }
  }
  return [...set].sort();
}

export function createSubdomainsRouter({
  fetchImpl = globalThis.fetch,
  queryDoh = defaultQueryDoh
} = {}) {
  const router = Router();

  router.get('/', async (req, res) => {
    const { target, type } = req.validatedTarget;
    const timestamp = new Date().toISOString();

    if (type !== 'domain') {
      return res.json({
        module: 'subdomains',
        target,
        status: 'success',
        source: 'Certificate Transparency (N/A for IP)',
        timestamp,
        data: {
          available: false,
          reason: 'Not available: Subdomain discovery applies to domain names, not IP addresses.'
        },
        error: null
      });
    }

    let rawNames = null;
    let source = null;
    let primaryErr = null;
    let fallbackErr = null;

    // Source 1: crt.sh
    try {
      const crtUrl = `https://crt.sh/?q=${encodeURIComponent(`%.${target}`)}&output=json`;
      const crtRes = await fetchWithTimeoutAndRetry(crtUrl, {
        fetchImpl,
        retries: 1,
        headers: { accept: 'application/json' }
      });
      if (!crtRes.ok) {
        throw new UpstreamError('upstream API failed', `crt.sh returned HTTP ${crtRes.status}`);
      }
      const crtJson = await crtRes.json();
      if (!Array.isArray(crtJson)) {
        throw new UpstreamError('upstream API failed', 'crt.sh returned non-array JSON');
      }
      rawNames = [];
      for (const entry of crtJson) {
        if (typeof entry.name_value === 'string') {
          rawNames.push(...entry.name_value.split(/\r?\n/));
        }
        if (typeof entry.common_name === 'string') {
          rawNames.push(entry.common_name);
        }
      }
      source = 'crt.sh';
    } catch (err) {
      primaryErr = err;
    }

    // Fallback: Certspotter
    if (rawNames === null) {
      try {
        const csUrl = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(target)}&include_subdomains=true&expand=dns_names`;
        const csRes = await fetchWithTimeoutAndRetry(csUrl, {
          fetchImpl,
          retries: 1,
          headers: { accept: 'application/json' }
        });
        if (!csRes.ok) {
          throw new UpstreamError('upstream API failed', `Certspotter returned HTTP ${csRes.status}`);
        }
        const csJson = await csRes.json();
        if (!Array.isArray(csJson)) {
          throw new UpstreamError('upstream API failed', 'Certspotter returned non-array JSON');
        }
        rawNames = [];
        for (const entry of csJson) {
          if (Array.isArray(entry.dns_names)) {
            rawNames.push(...entry.dns_names);
          }
        }
        source = 'Certspotter';
      } catch (err) {
        fallbackErr = err;
      }
    }

    if (rawNames === null) {
      const errCode =
        primaryErr?.code === 'timeout' || fallbackErr?.code === 'timeout'
          ? 'timeout'
          : 'upstream API failed';
      return res.status(502).json({
        module: 'subdomains',
        target,
        status: 'error',
        source: 'crt.sh / Certspotter',
        timestamp,
        data: null,
        error: errCode,
        message: `Both CT log sources failed. crt.sh: ${primaryErr?.message || 'failed'}; Certspotter: ${fallbackErr?.message || 'failed'}`
      });
    }

    const allDeduped = normalizeCandidateNames(rawNames, target);
    const truncated = allDeduped.length > MAX_SUBDOMAINS;
    const capped = allDeduped.slice(0, MAX_SUBDOMAINS);

    const resolved = await mapWithConcurrency(capped, RESOLVE_CONCURRENCY, async (hostname) => {
      try {
        const aRes = await queryDoh(hostname, 'A');
        const records = aRes.answers.map((a) => ({
          type: a.type === 5 ? 'CNAME' : 'A',
          value: a.data
        }));
        if (records.length > 0) {
          const hasCname = records.some((r) => r.type === 'CNAME');
          const hasA = records.some((r) => r.type === 'A');
          let danglingCname = false;
          if (hasCname && !hasA) {
            const aaaaCheck = await queryDoh(hostname, 'AAAA').catch(() => ({ answers: [] }));
            const hasAaaa = aaaaCheck.answers.some((a) => a.type === 28);
            if (!hasAaaa && aRes.status === 3) {
              danglingCname = true;
            }
          }
          return { hostname, state: 'live', records, danglingCname };
        }
        const aaaaRes = await queryDoh(hostname, 'AAAA');
        const aaaaRecords = aaaaRes.answers.map((a) => ({
          type: a.type === 5 ? 'CNAME' : 'AAAA',
          value: a.data
        }));
        if (aaaaRecords.length > 0) {
          return { hostname, state: 'live', records: aaaaRecords, danglingCname: false };
        }
        return { hostname, state: 'no record', records: [], danglingCname: false };
      } catch {
        return { hostname, state: 'no record', records: [], danglingCname: false };
      }
    });

    const liveCount = resolved.filter((r) => r.state === 'live').length;
    const deadCount = resolved.length - liveCount;
    const danglingCount = resolved.filter((r) => r.danglingCname).length;

    return res.json({
      module: 'subdomains',
      target,
      status: 'success',
      source,
      timestamp,
      data: {
        available: true,
        counts: {
          totalDiscovered: allDeduped.length,
          checked: resolved.length,
          live: liveCount,
          dead: deadCount,
          danglingCnames: danglingCount
        },
        truncated,
        subdomains: resolved
      },
      error: null
    });
  });

  return router;
}

export default createSubdomainsRouter();
