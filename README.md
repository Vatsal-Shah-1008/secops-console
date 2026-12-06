# SecOps Console — Attack Surface & Reconnaissance Dashboard

SecOps Console is a Node.js + Express attack surface and reconnaissance dashboard backed by real DNS-over-HTTPS, Certificate Transparency logs, IANA RDAP, Team Cymru BGP/ASN lookups, HTTP header grading, TLS inspection, and consent-gated TCP port scanning, paired with offline client-side security tools.

> **Authorization Notice:** Use only on systems you own or have written permission to test.

---

## 1. Setup, Run, Test & Docker Commands

### Local Setup
```bash
git clone <your-repo-url> secops-console
cd secops-console
cp .env.example .env
npm install
npm start
```
Open `http://localhost:3000` in your browser.

### Run Tests (Vitest + Supertest)
```bash
npm test
```

### Docker
```bash
docker build -t secops-console .
docker run --rm -p 3000:3000 --env-file .env.example secops-console
```

---

## 2. Deployment (Render / Railway / VPS)

SecOps Console requires a **standard Node.js server** (not a serverless function) because TCP port scanning (`net.Socket`) and TLS inspection (`tls.connect`) require outbound raw sockets.

### Environment Variables (`.env.example`)
| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `3000` | HTTP listen port |
| `NODE_ENV` | `development` | Environment (`production` in cloud deploys) |
| `CORS_ORIGIN` | `http://localhost:3000` | Comma-separated allowed origins |
| `TRUST_PROXY` | `false` (set `true` on Render/Railway/Nginx) | Trust `X-Forwarded-For` for per-IP rate limiting |
| `RATE_LIMIT_SCAN_WINDOW_MS` | `30000` | Cooldown window per IP per route (30s) |
| `RATE_LIMIT_SCAN_MAX` | `1` | Max scans per IP per window |
| `RATE_LIMIT_HOURLY_WINDOW_MS` | `3600000` | Hourly rate-limit window (1h) |
| `RATE_LIMIT_HOURLY_MAX` | `100` | Max API requests per IP per hour |
| `REQUEST_TIMEOUT_MS` | `8000` | Outgoing HTTP/DoH/TLS timeout (ms) |
| `PORT_SCAN_TIMEOUT_MS` | `2000` | TCP connect timeout per port (ms) |
| `PORT_BANNER_TIMEOUT_MS` | `1500` | Banner grab read window (ms) |

### Render / Railway
1. Connect the repository and select the **Docker** runtime (or Node 20+ with `npm install && npm start`).
2. Set `NODE_ENV=production`, `TRUST_PROXY=true`, and `CORS_ORIGIN=https://<your-app-domain>`.
3. Configure the health check path to `/health` (returns HTTP `200` JSON `{ "status": "ok" }`).
4. Note that some PaaS providers restrict outbound connections to certain ports (e.g. `25`, `445`); restricted ports will report `filtered`.

### VPS (Ubuntu + systemd / Docker)
1. Run the Docker container bound to `127.0.0.1:3000`.
2. Terminate TLS with Nginx or Caddy in front of `127.0.0.1:3000` and forward `X-Forwarded-For` with `TRUST_PROXY=true`.
3. Point your uptime monitor at `GET /health`.

---

## 3. Modules & Data Sources

| Module | Route / Mode | Primary Data Source | Fallback / Notes |
| :--- | :--- | :--- | :--- |
| **DNS & Email Security** | `GET /api/dns` | Cloudflare DoH (`cloudflare-dns.com/dns-query`) | Google DoH (`dns.google/resolve`). Checks A, AAAA, MX (with email provider detection), NS, TXT, SOA, CNAME, CAA, DNSSEC (`AD`, `DNSKEY`, `DS`), SPF, DMARC, MTA-STS, TLS-RPT, BIMI, and 6 common DKIM selectors. |
| **Subdomain Discovery** | `GET /api/subdomains` | `crt.sh` JSON API | Certspotter API. Deduplicates, caps at 200, resolves live status via DoH (concurrency 10), and flags dangling CNAMEs. |
| **WHOIS / RDAP** | `GET /api/rdap` | IANA RDAP Bootstrap (`data.iana.org/rdap/dns.json`, cached in memory) | `rdap.org`. Reports "Not available" if TLD has no RDAP. |
| **IP, ASN & Geolocation** | `GET /api/ipinfo` | Team Cymru DNS (`origin.asn.cymru.com`, `asn.cymru.com`) + `ipwho.is` | `ipapi.co` for geolocation + DoH Reverse DNS (`PTR`). Flags known CDN ASNs (13335, 16509, 14618, 20940, 54113). |
| **HTTP Security Headers** | `GET /api/headers` | Direct server-side HTTP GET (max 5 redirects, SSRF check on every hop) | Falls back to HTTP only if HTTPS connection fails; tests CORS arbitrary origin reflection. |
| **SSL / TLS Inspector** | `GET /api/tls` | Node `tls.connect` with SNI + `crypto.X509Certificate` | Probes TLS 1.0, 1.1, 1.2, and 1.3 separately. |
| **TCP Port Scanner** | `GET /api/ports` | Node `net.Socket` (25 ports, concurrency 20, 2s timeout, 1.5s banner) | Requires explicit consent (`consent=true`); shares CDN ASN lookup. |
| **Web Exposure & Files** | `GET /api/exposure` | Direct HTTP GET (SSRF-checked) | Checks RFC 9116 `security.txt`, `robots.txt` disallow paths/sitemaps, OIDC discovery, and signature-verified `/.env` & `/.git/HEAD`. |
| **Password Entropy Lab** | Client-side only | `zxcvbn` + key-space formula + optional HIBP Range API | Password never leaves browser; HIBP sends only first 5 chars of SHA-1. |
| **Hash, Base64 & JWT** | Client-side only | WebCrypto (`SHA-1/256/384/512`, `HMAC-SHA256`) + bundled RFC 1321 MD5 | Decodes JWT claims without verifying signature. |
| **CIDR Calculator** | Client-side only | Pure JS (`uint32` for IPv4, `BigInt` for IPv6) | Supports `/31` (RFC 3021) and `/32` host routes. |
| **IOC Extractor & Defanger** | Client-side only | Pure JS regex + parser | Extracts IPv4s, domains, URLs, emails, CVEs, SHA-256, and MD5 hashes with defanging and one-click target loading. |

---

## 4. HTTP Security Headers Scoring Weights (Total: 100)

| Criterion | Weight | Scoring Rule |
| :--- | :--- | :--- |
| `Strict-Transport-Security` | **15** | `15` if HTTPS & `max-age >= 31536000` & `includeSubDomains`; `12` if `max-age >= 15768000`; `8` if `max-age > 0`; `0` otherwise |
| `Content-Security-Policy` | **25** | `25` if present without `unsafe-inline`, `unsafe-eval`, or wildcard `*`; `-5` per unsafe directive (min `10` if CSP exists); `0` if missing |
| `X-Frame-Options` / `frame-ancestors` | **15** | `15` if CSP `frame-ancestors` or `X-Frame-Options: DENY`/`SAMEORIGIN`; `5` if non-standard; `0` if missing |
| `X-Content-Type-Options` | **10** | `10` if `nosniff`; `0` otherwise |
| `Referrer-Policy` | **10** | `10` for strict policies (`no-referrer`, `same-origin`, `strict-origin`, `strict-origin-when-cross-origin`); `5` if permissive; `0` if missing |
| `Permissions-Policy` | **10** | `10` if present and non-empty; `0` otherwise |
| `COOP` / `COEP` / `CORP` | **10** | `4` for `Cross-Origin-Opener-Policy`, `3` for `Cross-Origin-Embedder-Policy`, `3` for `Cross-Origin-Resource-Policy` |
| `Set-Cookie` Security Flags | **5** | `5` if no cookies set or all cookies include `Secure` (on HTTPS), `HttpOnly`, and `SameSite`; proportional otherwise |

Grade scale: `A+` (95–100), `A` (85–94), `B` (70–84), `C` (55–69), `D` (40–54), `F` (< 40).

---

## 5. Manual Verification Comparison Table

Run these commands against a domain/host you own or are authorized to test to cross-check SecOps Console's accuracy:

| Module | Equivalent CLI Command | What to Compare |
| :--- | :--- | :--- |
| **DNS & Email Security** | `dig +dnssec example.com ANY` / `dig TXT _dmarc.example.com` / `dig TXT default._domainkey.example.com` | Record values, TTLs, `ad` flag in header, SPF/DMARC TXT strings |
| **SSL / TLS Inspector** | `openssl s_client -connect example.com:443 -servername example.com -showcerts` | Subject CN, Issuer, validity dates, SANs, cipher suite, protocol (`-tls1_2`, `-tls1_3`, `-tls1`, `-tls1_1`) |
| **WHOIS / RDAP** | `whois example.com` or `curl -s https://rdap.org/domain/example.com \| jq` | Registrar, creation/expiration dates, nameservers, EPP status codes |
| **TCP Port Scanner** | `nmap -Pn -p 21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1433,1521,3306,3389,5432,5900,6379,8080,8443,27017 <host-you-own>` | `open` / `closed` / `filtered` states and service banners |
