import dns from 'node:dns';
import net from 'node:net';
import { queryDoh as defaultQueryDoh } from './doh.js';
import { fetchWithTimeoutAndRetry } from './http.js';

export const KNOWN_CDN_ASNS = {
  13335: 'Cloudflare',
  16509: 'Amazon (CloudFront / AWS)',
  14618: 'Amazon (AWS)',
  20940: 'Akamai',
  54113: 'Fastly'
};

export const CDN_NOTICE =
  'Behind CDN: origin hidden. IP, ASN, and port scan results describe the CDN edge, not the real origin server.';

/**
 * Check if an ASN belongs to a known CDN/cloud edge provider.
 * @param {number|string|null|undefined} asn
 */
export function detectCdnByAsn(asn) {
  if (asn === null || asn === undefined) {
    return { isCdn: false, provider: null, asn: null, notice: null };
  }
  const num = Number(String(asn).replace(/^AS/i, '').trim());
  if (!Number.isFinite(num)) {
    return { isCdn: false, provider: null, asn: null, notice: null };
  }
  const provider = KNOWN_CDN_ASNS[num] || null;
  if (!provider) {
    return { isCdn: false, provider: null, asn: num, notice: null };
  }
  return {
    isCdn: true,
    provider,
    asn: num,
    notice: CDN_NOTICE
  };
}

/**
 * Detect WAF/CDN strictly from real HTTP response headers.
 * @param {Record<string, string>} headersObj lowercased header map
 */
export function detectWafCdnFromHeaders(headersObj) {
  const detected = [];
  const server = (headersObj['server'] || '').toLowerCase();

  if (headersObj['cf-ray'] || server === 'cloudflare' || server.includes('cloudflare')) {
    detected.push({
      provider: 'Cloudflare',
      evidence: headersObj['cf-ray'] ? `cf-ray: ${headersObj['cf-ray']}` : `server: ${headersObj['server']}`
    });
  }

  if (headersObj['x-amz-cf-id']) {
    detected.push({
      provider: 'Amazon CloudFront',
      evidence: `x-amz-cf-id: ${headersObj['x-amz-cf-id']}`
    });
  }

  if (headersObj['x-sucuri-id']) {
    detected.push({
      provider: 'Sucuri WAF',
      evidence: `x-sucuri-id: ${headersObj['x-sucuri-id']}`
    });
  }

  const akamaiKeys = Object.keys(headersObj).filter((k) => k.startsWith('x-akamai-'));
  if (akamaiKeys.length > 0) {
    detected.push({
      provider: 'Akamai',
      evidence: `${akamaiKeys[0]}: ${headersObj[akamaiKeys[0]]}`
    });
  }

  return detected;
}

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

/**
 * Look up ASN and CDN classification for an IP using Team Cymru DNS (with DoH fallback)
 * and ipwho.is ASN fallback if Cymru is unavailable.
 */
export async function lookupAsnAndCdn(
  ip,
  {
    resolveTxtFn = dns.promises.resolveTxt,
    queryDoh = defaultQueryDoh,
    fetchImpl = globalThis.fetch
  } = {}
) {
  if (!ip || !net.isIP(ip)) {
    return { asn: null, isp: null, prefix: null, registry: null, cdn: detectCdnByAsn(null), source: null };
  }

  const queryHost = net.isIPv4(ip)
    ? `${reverseIpv4(ip)}.origin.asn.cymru.com`
    : `${expandAndReverseIpv6(ip)}.origin6.asn.cymru.com`;

  const originTxts = await resolveTxtWithFallback(queryHost, resolveTxtFn, queryDoh);
  if (originTxts.length > 0) {
    const parts = originTxts[0].split('|').map((s) => s.trim());
    const asnStr = (parts[0] || '').split(/\s+/)[0];
    const asnNum = asnStr && /^\d+$/.test(asnStr) ? Number(asnStr) : null;
    const prefix = parts[1] || null;
    const registry = parts[3] || null;

    let ispName = null;
    if (asnNum) {
      const asTxts = await resolveTxtWithFallback(`AS${asnNum}.asn.cymru.com`, resolveTxtFn, queryDoh);
      if (asTxts.length > 0) {
        const asParts = asTxts[0].split('|').map((s) => s.trim());
        ispName = asParts[4] || null;
      }
    }

    return {
      asn: asnNum,
      isp: ispName,
      prefix,
      registry,
      cdn: detectCdnByAsn(asnNum),
      source: 'Team Cymru DNS'
    };
  }

  // Fallback to ipwho.is ASN metadata if Team Cymru DNS is unreachable
  try {
    const res = await fetchWithTimeoutAndRetry(`https://ipwho.is/${encodeURIComponent(ip)}`, {
      fetchImpl,
      retries: 0,
      timeoutMs: 3500
    });
    if (res.ok) {
      const json = await res.json();
      const asnNum = json?.connection?.asn ? Number(json.connection.asn) : null;
      return {
        asn: asnNum,
        isp: json?.connection?.org || json?.connection?.isp || null,
        prefix: null,
        registry: null,
        cdn: detectCdnByAsn(asnNum),
        source: 'ipwho.is'
      };
    }
  } catch {
    // ignore fallback failure
  }

  return { asn: null, isp: null, prefix: null, registry: null, cdn: detectCdnByAsn(null), source: null };
}
