import { describe, it, expect } from 'vitest';
import request from 'supertest';
import { createApp } from '../../server/index.js';
import { createHourlyLimiter, createScanLimiter } from '../../server/middleware/rateLimit.js';
import { createDnsRouter } from '../../server/routes/dns.js';
import { createSubdomainsRouter } from '../../server/routes/subdomains.js';
import { createRdapRouter } from '../../server/routes/rdap.js';
import { createIpInfoRouter } from '../../server/routes/ipinfo.js';
import { createHeadersRouter } from '../../server/routes/headers.js';
import { createTlsRouter } from '../../server/routes/tls.js';
import { createPortsRouter } from '../../server/routes/ports.js';
import { createExposureRouter } from '../../server/routes/exposure.js';
import { UpstreamError } from '../../server/lib/http.js';
import { MemoryCache } from '../../server/lib/cache.js';

function makePassThroughSsrf(ips = ['93.184.216.34']) {
  return (req, res, next) => {
    req.resolvedIps = ips;
    req.targetUnresolved = false;
    next();
  };
}

function makeUnlimitedApp(routers) {
  return createApp({
    ssrfMiddleware: makePassThroughSsrf(),
    hourlyLimiter: createHourlyLimiter({ windowMs: 60000, max: 1000 }),
    scanLimiter: createScanLimiter({ windowMs: 60000, max: 1000 }),
    ...routers
  });
}

describe('Backend route integration tests (mocked external APIs)', () => {
  it('GET /api/dns succeeds with mocked DoH and reports timeout on failure', async () => {
    const okApp = makeUnlimitedApp({
      dnsRouter: createDnsRouter({
        queryDoh: async (name, type) => {
          if (type === 'A') {
            return { status: 0, ad: true, answers: [{ name, type: 1, TTL: 300, data: '93.184.216.34' }], source: 'Cloudflare DoH' };
          }
          if (type === 'TXT' && name === 'example.com') {
            return { status: 0, ad: true, answers: [{ name, type: 16, TTL: 300, data: '"v=spf1 -all"' }], source: 'Cloudflare DoH' };
          }
          if (type === 'TXT' && name === '_dmarc.example.com') {
            return { status: 0, ad: true, answers: [{ name, type: 16, TTL: 300, data: '"v=DMARC1; p=reject"' }], source: 'Cloudflare DoH' };
          }
          return { status: 0, ad: true, answers: [], source: 'Cloudflare DoH' };
        }
      })
    });

    const okRes = await request(okApp).get('/api/dns?target=example.com');
    expect(okRes.status).toBe(200);
    expect(okRes.body.status).toBe('success');
    expect(okRes.body.data.dnssec.adFlag).toBe(true);
    expect(okRes.body.data.spf.status).toBe('strong');
    expect(okRes.body.data.dmarc.policy).toBe('reject');

    const failApp = makeUnlimitedApp({
      dnsRouter: createDnsRouter({
        queryDoh: async () => {
          throw new UpstreamError('timeout', 'Request timed out after 8000ms');
        }
      })
    });
    const failRes = await request(failApp).get('/api/dns?target=example.com');
    expect(failRes.status).toBe(502);
    expect(failRes.body.error).toBe('timeout');
  });

  it('GET /api/subdomains succeeds via crt.sh, falls back to Certspotter, and fails cleanly if both error', async () => {
    const appOk = makeUnlimitedApp({
      subdomainsRouter: createSubdomainsRouter({
        fetchImpl: async (url) => {
          if (url.includes('crt.sh')) {
            return new Response(
              JSON.stringify([{ name_value: '*.example.com\nwww.example.com\nmail.example.com' }]),
              { status: 200 }
            );
          }
          return new Response('[]', { status: 500 });
        },
        queryDoh: async (host) => ({
          answers: host === 'www.example.com' ? [{ type: 1, data: '93.184.216.34' }] : []
        })
      })
    });
    const resOk = await request(appOk).get('/api/subdomains?target=example.com');
    expect(resOk.status).toBe(200);
    expect(resOk.body.source).toBe('crt.sh');
    expect(resOk.body.data.counts.live).toBe(1);
    expect(resOk.body.data.counts.dead).toBe(2);

    const appBothFail = makeUnlimitedApp({
      subdomainsRouter: createSubdomainsRouter({
        fetchImpl: async () => new Response('down', { status: 503 })
      })
    });
    const resFail = await request(appBothFail).get('/api/subdomains?target=example.com');
    expect(resFail.status).toBe(502);
    expect(resFail.body.error).toBe('upstream API failed');
  });

  it('GET /api/rdap parses events/expiry and handles TLD with no RDAP ("Not available")', async () => {
    const cache = new MemoryCache();
    const appOk = makeUnlimitedApp({
      rdapRouter: createRdapRouter({
        cache,
        fetchImpl: async (url) => {
          if (url.includes('iana.org')) {
            return new Response(JSON.stringify({ services: [[['com'], ['https://rdap.verisign.com/com/v1/']]] }), { status: 200 });
          }
          return new Response(
            JSON.stringify({
              ldhName: 'example.com',
              status: ['client transfer prohibited'],
              events: [
                { eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' },
                { eventAction: 'expiration', eventDate: new Date(Date.now() + 10 * 86400000).toISOString() }
              ],
              nameservers: [{ ldhName: 'a.iana-servers.net' }],
              entities: [{ roles: ['registrar'], vcardArray: ['vcard', [['fn', {}, 'text', 'RESERVED-IANA']]] }]
            }),
            { status: 200 }
          );
        }
      })
    });
    const okRes = await request(appOk).get('/api/rdap?target=example.com');
    expect(okRes.status).toBe(200);
    expect(okRes.body.data.available).toBe(true);
    expect(okRes.body.data.registrar).toBe('RESERVED-IANA');
    expect(okRes.body.data.expiryWarning).toBe(true);

    const appNoRdap = makeUnlimitedApp({
      rdapRouter: createRdapRouter({
        cache: new MemoryCache(),
        fetchImpl: async (url) => {
          if (url.includes('iana.org')) {
            return new Response(JSON.stringify({ services: [] }), { status: 200 });
          }
          return new Response('Not found', { status: 404 });
        }
      })
    });
    const naRes = await request(appNoRdap).get('/api/rdap?target=example.invalidtld');
    expect(naRes.status).toBe(200);
    expect(naRes.body.data.available).toBe(false);
    expect(naRes.body.data.reason).toContain('Not available');
  });

  it('GET /api/ipinfo detects CDN ASN (13335 Cloudflare) and geolocation', async () => {
    const app = makeUnlimitedApp({
      ipinfoRouter: createIpInfoRouter({
        queryDoh: async () => ({
          source: 'Cloudflare DoH',
          answers: [{ type: 1, data: '104.16.132.229' }]
        }),
        resolveTxtFn: async (host) => {
          if (host.includes('origin.asn.cymru.com')) {
            return [['13335 | 104.16.0.0/12 | US | arin | 2014-03-28']];
          }
          return [['13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US']];
        },
        fetchImpl: async () =>
          new Response(
            JSON.stringify({
              success: true,
              country: 'United States',
              country_code: 'US',
              region: 'California',
              city: 'San Francisco'
            }),
            { status: 200 }
          )
      })
    });

    const res = await request(app).get('/api/ipinfo?target=cloudflare.com');
    expect(res.status).toBe(200);
    expect(res.body.data.asn).toBe(13335);
    expect(res.body.data.cdn.isCdn).toBe(true);
    expect(res.body.data.cdn.notice).toContain('Behind CDN: origin hidden');
  });

  it('GET /api/headers blocks SSRF redirects and scores real headers', async () => {
    const app = makeUnlimitedApp({
      headersRouter: createHeadersRouter({
        lookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
        fetchImpl: async () =>
          new Response('ok', {
            status: 200,
            headers: {
              'strict-transport-security': 'max-age=31536000; includeSubDomains',
              'x-content-type-options': 'nosniff',
              'cf-ray': '12345-DFW'
            }
          })
      })
    });

    const okRes = await request(app).get('/api/headers?target=example.com');
    expect(okRes.status).toBe(200);
    expect(okRes.body.data.wafCdn[0].provider).toBe('Cloudflare');
    expect(okRes.body.data.serverHeader).toBeNull();

    const redirectSsrfApp = makeUnlimitedApp({
      headersRouter: createHeadersRouter({
        lookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
        fetchImpl: async () =>
          new Response('', {
            status: 302,
            headers: { location: 'http://169.254.169.254/latest/meta-data/' }
          })
      })
    });
    const blockedRes = await request(redirectSsrfApp).get('/api/headers?target=example.com');
    expect(blockedRes.status).toBe(403);
    expect(blockedRes.body.error).toBe('blocked');
  });

  it('GET /api/tls returns certificate details and protocol probe results', async () => {
    const app = makeUnlimitedApp({
      tlsRouter: createTlsRouter({
        tlsInspectFn: async () => ({
          authorized: true,
          authorizationError: null,
          protocol: 'TLSv1.3',
          cipher: { name: 'TLS_AES_256_GCM_SHA384', version: 'TLSv1.3' },
          peerCert: {
            subject: { CN: 'example.com' },
            issuer: { CN: 'DigiCert' },
            valid_from: 'Jan  1 00:00:00 2026 GMT',
            valid_to: 'Dec 31 23:59:59 2027 GMT',
            subjectaltname: 'DNS:example.com, DNS:www.example.com',
            bits: 2048,
            fingerprint256: 'AA:BB'
          }
        }),
        probeProtocolFn: async ({ version }) => ({
          version,
          accepted: version === 'TLSv1.2' || version === 'TLSv1.3',
          negotiated: version === 'TLSv1.3' ? 'TLSv1.3' : null,
          note: null
        })
      })
    });

    const res = await request(app).get('/api/tls?target=example.com');
    expect(res.status).toBe(200);
    expect(res.body.data.certificate.subjectCN).toBe('example.com');
    expect(res.body.data.legacyWarning).toBe(false);
    expect(res.body.data.protocols).toHaveLength(4);
  });

  it('GET /api/ports scans 25 ports with consent and reports open/closed/filtered states', async () => {
    const app = makeUnlimitedApp({
      portsRouter: createPortsRouter({
        resolveTxtFn: async () => [],
        queryDoh: async () => ({ answers: [] }),
        fetchImpl: async () => new Response('{}', { status: 404 }),
        probePortFn: async ({ port }) => ({
          port,
          service: port === 443 ? 'HTTPS' : 'Other',
          state: port === 443 ? 'open' : port === 80 ? 'closed' : 'filtered',
          banner: port === 443 ? 'HTTP/1.1 200 OK' : null,
          riskNote: port === 443 ? 'Encrypted web traffic' : null
        })
      })
    });

    const res = await request(app).get('/api/ports?target=example.com&consent=true');
    expect(res.status).toBe(200);
    expect(res.body.data.summary.total).toBe(25);
    expect(res.body.data.summary.open).toBe(1);
    expect(res.body.data.summary.closed).toBe(1);
    expect(res.body.data.summary.filtered).toBe(23);
  });

  it('handles no-data and timeout error paths cleanly across routes without hanging', async () => {
    const app = makeUnlimitedApp({
      ipinfoRouter: createIpInfoRouter({
        queryDoh: async () => ({ source: 'Cloudflare DoH', answers: [] })
      }),
      tlsRouter: createTlsRouter({
        tlsInspectFn: async () => {
          const err = new Error('TLS connection timed out after 8000ms');
          err.code = 'ETIMEDOUT';
          throw err;
        },
        probeProtocolFn: async ({ version }) => ({ version, accepted: false, note: 'timeout' })
      }),
      headersRouter: createHeadersRouter({
        lookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
        fetchImpl: async () => {
          const err = new Error('Aborted');
          err.name = 'AbortError';
          throw err;
        }
      })
    });

    const ipNoData = await request(app).get('/api/ipinfo?target=nodata.example');
    expect(ipNoData.status).toBe(200);
    expect(ipNoData.body.data.available).toBe(false);
    expect(ipNoData.body.data.reason).toContain('Not available');

    const tlsTimeout = await request(app).get('/api/tls?target=example.com');
    expect(tlsTimeout.status).toBe(504);
    expect(tlsTimeout.body.error).toBe('timeout');

    const hdrTimeout = await request(app).get('/api/headers?target=example.com');
    expect(hdrTimeout.status).toBe(504);
    expect(hdrTimeout.body.error).toBe('timeout');
  });

  it('GET /api/exposure parses security.txt, robots.txt, and verifies .env / .git signatures without HTML false positives', async () => {
    const app = makeUnlimitedApp({
      exposureRouter: createExposureRouter({
        lookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
        fetchImpl: async (url) => {
          if (url.endsWith('/.well-known/security.txt')) {
            return new Response('Contact: mailto:sec@example.com\nExpires: 2030-01-01T00:00:00Z\n', {
              status: 200,
              headers: { 'content-type': 'text/plain' }
            });
          }
          if (url.endsWith('/robots.txt')) {
            return new Response('User-agent: *\nDisallow: /admin\nSitemap: https://example.com/sitemap.xml\n', {
              status: 200,
              headers: { 'content-type': 'text/plain' }
            });
          }
          if (url.endsWith('/.env')) {
            // Soft-404 HTML page should NOT trigger a false positive!
            return new Response('<!doctype html><html><body>Not Found</body></html>', {
              status: 200,
              headers: { 'content-type': 'text/html' }
            });
          }
          if (url.endsWith('/.git/HEAD')) {
            return new Response('ref: refs/heads/main\n', {
              status: 200,
              headers: { 'content-type': 'text/plain' }
            });
          }
          return new Response('ok', { status: 404 });
        }
      })
    });

    const res = await request(app).get('/api/exposure?target=example.com');
    expect(res.status).toBe(200);
    expect(res.body.data.securityTxt.present).toBe(true);
    expect(res.body.data.securityTxt.contact).toEqual(['mailto:sec@example.com']);
    expect(res.body.data.robotsTxt.disallowed).toEqual(['/admin']);
    expect(res.body.data.sensitiveChecks.find((c) => c.path === '/.env').exposed).toBe(false);
    expect(res.body.data.sensitiveChecks.find((c) => c.path === '/.git/HEAD').exposed).toBe(true);
    expect(res.body.data.criticalExposureCount).toBe(1);
  });

  it('GET /api/headers detects CORS arbitrary origin reflection with credentials', async () => {
    const app = makeUnlimitedApp({
      headersRouter: createHeadersRouter({
        lookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
        fetchImpl: async () =>
          new Response('ok', {
            status: 200,
            headers: {
              'access-control-allow-origin': 'https://evil.example',
              'access-control-allow-credentials': 'true'
            }
          })
      })
    });

    const res = await request(app).get('/api/headers?target=example.com');
    expect(res.status).toBe(200);
    expect(res.body.data.cors.reflectsArbitraryOrigin).toBe(true);
    expect(res.body.data.cors.risk).toBe('high');
  });
});
