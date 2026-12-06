import { fetchWithTimeoutAndRetry, UpstreamError } from './http.js';

const CLOUDFLARE_DOH = 'https://cloudflare-dns.com/dns-query';
const GOOGLE_DOH = 'https://dns.google/resolve';

/**
 * Query a single DNS record type using Cloudflare DoH with Google DoH fallback.
 * Both use an 8s timeout and 1 retry.
 */
export async function queryDoh(name, type, options = {}) {
  const { fetchImpl = globalThis.fetch, timeoutMs } = options;

  const sources = [
    {
      name: 'Cloudflare DoH',
      url: `${CLOUDFLARE_DOH}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`
    },
    {
      name: 'Google DoH',
      url: `${GOOGLE_DOH}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`
    }
  ];

  let lastErr;
  for (const src of sources) {
    try {
      const res = await fetchWithTimeoutAndRetry(src.url, {
        headers: { accept: 'application/dns-json' },
        retries: 1,
        timeoutMs,
        fetchImpl
      });
      if (!res.ok) {
        lastErr = new UpstreamError('upstream API failed', `${src.name} returned HTTP ${res.status}`);
        continue;
      }
      const json = await res.json();
      if (typeof json.Status !== 'number') {
        lastErr = new UpstreamError('upstream API failed', `${src.name} returned malformed DNS JSON`);
        continue;
      }
      return {
        status: json.Status,
        ad: Boolean(json.AD),
        answers: Array.isArray(json.Answer) ? json.Answer : [],
        authority: Array.isArray(json.Authority) ? json.Authority : [],
        source: src.name
      };
    } catch (err) {
      lastErr = err instanceof UpstreamError
        ? err
        : new UpstreamError('upstream API failed', `${src.name}: ${err.message}`, err);
    }
  }

  throw lastErr || new UpstreamError('upstream API failed', 'All DoH providers failed');
}
