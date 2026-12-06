import dns from 'node:dns';
import net from 'node:net';
import { Router } from 'express';
import { queryDoh as defaultQueryDoh } from '../lib/doh.js';
import { fetchWithTimeoutAndRetry, UpstreamError } from '../lib/http.js';
import { detectCdnByAsn } from '../lib/cdn.js';

function reverseIpv4(ip) {
  return ip.split('.').reverse().join('.');
}

function expandAndReverseIpv6(ip) {
  const parts = ip.split('::');
  const left = parts[0] ? parts[0].split(':') : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  const full = [
    ...left,
    ...Array(parts.length === 2 ? missing : 0).fill('0'),
    ...right
  ]
    .map((g) => g.padStart(4, '0'))
    .join('');
  return full.split('').reverse().join('.');
}

async function resolveTxtWithFallback(hostname, resolveTxtFn, queryDoh) {
  try {
    const records = await resolveTxtFn(hostname);
    if (Array.isArray(records) && records.length > 0) {
      return records.map((chunks) => (Array.isArray(chunks) ? chunks.join('') : String(chunks)));
    }
  } catch {
    // Fallback to DoH TXT when UDP DNS is unavailable
  }

  try {
    const doh = await queryDoh(hostname, 'TXT');
    return doh.answers.map((a) => String(a.data || '').replace(/^"|"$/g, ''));
  } catch {
    return [];
  }
}

async function queryTeamCymru(ip, resolveTxtFn, queryDoh) {
  const queryHost = net.isIPv4(ip)
    ? `${reverseIpv4(ip)}.origin.asn.cymru.com`
    : `${expandAndReverseIpv6(ip)}.origin6.asn.cymru.com`;

  const originTxts = await resolveTxtWithFallback(queryHost, resolveTxtFn, queryDoh);
  if (originTxts.length === 0) return null;

  // Format: "13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"
  const parts = originTxts[0].split('|').map((s) => s.trim());
  const asnStr = (parts[0] || '').split(/\s+/)[0];
  const asnNum = asnStr ? Number(asnStr) : null;
  const prefix = parts[1] || null;
  const registry = parts[3] || null;

  let ispName = null;
  if (asnNum) {
    const asTxts = await resolveTxtWithFallback(`AS${asnNum}.asn.cymru.com`, resolveTxtFn, queryDoh);
    if (asTxts.length > 0) {
      // Format: "13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"
      const asParts = asTxts[0].split('|').map((s) => s.trim());
      ispName = asParts[4] || null;
    }
  }

  return {
    asn: asnNum,
    prefix,
    registry,
    isp: ispName,
    source: 'Team Cymru DNS'
  };
}

async function queryGeo(ip, fetchImpl) {
  // Primary: https://ipwho.is/<ip>
  let primaryErr = null;
  try {
    const res = await fetchWithTimeoutAndRetry(`https://ipwho.is/${encodeURIComponent(ip)}`, {
      fetchImpl,
      retries: 1
    });
    if (!res.ok) {
      throw new UpstreamError('upstream API failed', `ipwho.is returned HTTP ${res.status}`);
    }
    const json = await res.json();
    if (json.success === false) {
      throw new UpstreamError('upstream API failed', json.message || 'ipwho.is reported failure');
    }
    return {
      country: json.country || null,
      countryCode: json.country_code || null,
      region: json.region || null,
      city: json.city || null,
      latitude: json.latitude ?? null,
      longitude: json.longitude ?? null,
      org: json.connection?.org || json.connection?.isp || null,
      asnFromGeo: json.connection?.asn || null,
      source: 'ipwho.is'
    };
  } catch (err) {
    primaryErr = err;
  }

  // Fallback: https://ipapi.co/<ip>/json/
  try {
    const res = await fetchWithTimeoutAndRetry(`https://ipapi.co/${encodeURIComponent(ip)}/json/`, {
      fetchImpl,
      retries: 1
    });
    if (!res.ok) {
      throw new UpstreamError('upstream API failed', `ipapi.co returned HTTP ${res.status}`);
    }
    const json = await res.json();
    if (json.error) {
      throw new UpstreamError('upstream API failed', json.reason || 'ipapi.co reported error');
    }
    return {
      country: json.country_name || null,
      countryCode: json.country_code || null,
      region: json.region || null,
      city: json.city || null,
      latitude: json.latitude ?? null,
      longitude: json.longitude ?? null,
      org: json.org || null,
      asnFromGeo: json.asn ? Number(String(json.asn).replace(/^AS/i, '')) : null,
      source: 'ipapi.co'
    };
  } catch (fallbackErr) {
    return {
      error: fallbackErr?.code || primaryErr?.code || 'upstream API failed',
      reason: `Geolocation unavailable (${primaryErr?.message || 'ipwho.is failed'}; ${fallbackErr?.message || 'ipapi.co failed'})`,
      source: 'ipwho.is / ipapi.co'
    };
  }
}

export function createIpInfoRouter({
  fetchImpl = globalThis.fetch,
  queryDoh = defaultQueryDoh,
  resolveTxtFn = dns.promises.resolveTxt
} = {}) {
  const router = Router();

  router.get('/', async (req, res) => {
    const { target, type } = req.validatedTarget;
    const timestamp = new Date().toISOString();

    let ip = target;
    let ipFamily = type === 'ipv6' ? 'AAAA' : 'A';
    const sources = [];

    if (type === 'domain') {
      try {
        const aRes = await queryDoh(target, 'A');
        const aRec = aRes.answers.find((a) => a.type === 1);
        if (aRec?.data) {
          ip = aRec.data;
          ipFamily = 'A';
          sources.push(aRes.source);
        } else {
          const aaaaRes = await queryDoh(target, 'AAAA');
          const aaaaRec = aaaaRes.answers.find((a) => a.type === 28);
          if (aaaaRec?.data) {
            ip = aaaaRec.data;
            ipFamily = 'AAAA';
            sources.push(aaaaRes.source);
          } else {
            return res.json({
              module: 'ipinfo',
              target,
              status: 'success',
              source: aRes.source,
              timestamp,
              data: {
                available: false,
                reason: 'Not available: Domain has no A or AAAA record.'
              },
              error: null
            });
          }
        }
      } catch (err) {
        return res.status(502).json({
          module: 'ipinfo',
          target,
          status: 'error',
          source: 'Cloudflare DoH / Google DoH',
          timestamp,
          data: null,
          error: err.code || 'upstream API failed',
          message: err.message || 'Could not resolve target IP.'
        });
      }
    }

    const ptrName = net.isIPv4(ip)
      ? `${reverseIpv4(ip)}.in-addr.arpa`
      : `${expandAndReverseIpv6(ip)}.ip6.arpa`;

    const [cymru, geo, ptrRes] = await Promise.all([
      queryTeamCymru(ip, resolveTxtFn, queryDoh),
      queryGeo(ip, fetchImpl),
      queryDoh(ptrName, 'PTR').catch(() => null)
    ]);

    const ptrHost = ptrRes?.answers?.find((a) => a.type === 12)?.data?.replace(/\.$/, '') || null;

    if (cymru) sources.push(cymru.source);
    if (geo?.source && !geo.error) sources.push(geo.source);

    const asn = cymru?.asn ?? geo?.asnFromGeo ?? null;
    const isp = cymru?.isp || geo?.org || null;
    const cdn = detectCdnByAsn(asn);

    return res.json({
      module: 'ipinfo',
      target,
      status: 'success',
      source: sources.join(', ') || 'Team Cymru DNS',
      timestamp,
      data: {
        available: true,
        ip,
        recordType: ipFamily,
        ptr: ptrHost,
        asn,
        prefix: cymru?.prefix || null,
        registry: cymru?.registry || null,
        isp,
        geolocation: geo?.error
          ? { available: false, reason: geo.reason }
          : {
              available: true,
              country: geo.country,
              countryCode: geo.countryCode,
              region: geo.region,
              city: geo.city,
              latitude: geo.latitude,
              longitude: geo.longitude
            },
        cdn
      },
      error: null
    });
  });

  return router;
}

export default createIpInfoRouter();
