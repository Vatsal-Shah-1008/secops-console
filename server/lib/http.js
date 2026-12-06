import { checkSsrfTarget } from '../middleware/ssrf.js';

export class UpstreamError extends Error {
  constructor(code, message, cause) {
    super(message);
    this.name = 'UpstreamError';
    this.code = code; // 'timeout' | 'upstream API failed' | 'blocked' | 'no data'
    this.cause = cause;
  }
}

export function getRequestTimeoutMs() {
  return Number(process.env.REQUEST_TIMEOUT_MS || 8000);
}

/**
 * Execute fetch with an 8-second timeout and 1 retry on transient failure.
 */
export async function fetchWithTimeoutAndRetry(url, options = {}) {
  const {
    timeoutMs = getRequestTimeoutMs(),
    retries = 1,
    fetchImpl = globalThis.fetch,
    ...fetchOptions
  } = options;

  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetchImpl(url, {
        ...fetchOptions,
        signal: controller.signal
      });
      clearTimeout(timer);
      if (response.status >= 500 && attempt < retries) {
        lastErr = new UpstreamError('upstream API failed', `HTTP ${response.status} from upstream`);
        continue;
      }
      return response;
    } catch (err) {
      clearTimeout(timer);
      if (err?.name === 'AbortError' || err?.code === 'UND_ERR_CONNECT_TIMEOUT') {
        lastErr = new UpstreamError('timeout', `Request timed out after ${timeoutMs}ms`, err);
      } else {
        lastErr = new UpstreamError('upstream API failed', err?.message || 'Fetch failed', err);
      }
      if (attempt < retries) continue;
    }
  }
  throw lastErr;
}

/**
 * Perform a server-side HTTP GET with up to maxRedirects (5),
 * re-checking SSRF on every redirect target, and an 8-second timeout.
 */
export async function fetchSafeWithRedirects(startUrl, options = {}) {
  const {
    maxRedirects = 5,
    timeoutMs = getRequestTimeoutMs(),
    fetchImpl = globalThis.fetch,
    lookupFn,
    headers = {}
  } = options;

  let currentUrl = startUrl;
  const redirectChain = [];

  for (let hop = 0; hop <= maxRedirects; hop++) {
    let parsed;
    try {
      parsed = new URL(currentUrl);
    } catch {
      throw new UpstreamError('invalid target', `Invalid redirect URL: ${currentUrl}`);
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new UpstreamError('blocked', `Blocked non-HTTP protocol in redirect: ${parsed.protocol}`);
    }

    const ssrf = await checkSsrfTarget(parsed.hostname, lookupFn);
    if (!ssrf.allowed) {
      throw new UpstreamError('blocked', `Redirect target blocked by SSRF guard: ${ssrf.reason}`);
    }

    const response = await fetchWithTimeoutAndRetry(currentUrl, {
      method: 'GET',
      redirect: 'manual',
      timeoutMs,
      retries: 1,
      fetchImpl,
      headers: {
        'user-agent': 'SecOps-Console/1.0 (+https://github.com/secops-console)',
        ...headers
      }
    });

    const isRedirect = response.status >= 300 && response.status < 400;
    const location = response.headers.get('location');

    if (isRedirect && location) {
      if (hop === maxRedirects) {
        throw new UpstreamError('upstream API failed', `Exceeded maximum of ${maxRedirects} redirects`);
      }
      const nextUrl = new URL(location, currentUrl).toString();
      redirectChain.push({ from: currentUrl, to: nextUrl, status: response.status });
      currentUrl = nextUrl;
      continue;
    }

    return {
      response,
      finalUrl: currentUrl,
      redirectChain
    };
  }

  throw new UpstreamError('upstream API failed', 'Redirect loop terminated unexpectedly');
}
