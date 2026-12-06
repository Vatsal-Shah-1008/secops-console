# SECOPS CONSOLE — ATTACK SURFACE & RECONNAISSANCE DASHBOARD

**A PROJECT REPORT**

*Submitted by*

**Vatsal Shah**  
*Enrollment No.: 2502851039*

*In partial fulfillment for the award of the degree of*

**M.SC. IT**  
*In*  
**CYBER SECURITY**

**SCHOOL OF SCIENCE & TECHNOLOGY**  
**JG UNIVERSITY**  
**December - 2026**

---

## ACKNOWLEDGEMENTS

I have put sincere effort into this project; however, it would not have been possible without the kind support and guidance of my faculty and peers. I would like to extend my heartfelt thanks to all of them.

I am deeply indebted to our faculty for their guidance, constant supervision, and valuable feedback throughout the design, implementation, and testing of **SecOps Console**. I am grateful to my friends and classmates for their constructive review suggestions and encouragement during each phase of the project. I also thank the **School of Science & Technology, JG UNIVERSITY**, for providing the academic environment and resources needed to complete this work.

I would especially like to express my gratitude toward **Sumit Patel** for his kind co-operation and encouragement, which helped bring this project to completion.

**Vatsal Shah**  
**Enroll. No.: 2502851039**

---

## ABSTRACT

**SecOps Console** is a full-stack attack surface discovery and security reconnaissance dashboard built with **Node.js**, **Express**, and a framework-free **HTML/CSS/JavaScript** single-page interface. Designed around a strict *"accuracy and honesty first"* engineering principle, every metric displayed in the dashboard comes from live protocol lookups or deterministic client-side cryptographic computation — never from mocked, guessed, or hardcoded values.

The backend exposes eight hardened REST API endpoints (`/api/dns`, `/api/subdomains`, `/api/rdap`, `/api/ipinfo`, `/api/headers`, `/api/tls`, `/api/ports`, and `/api/exposure`) supported by built-in Node.js `dns`, `net`, `tls`, and `crypto` modules alongside upstream resolvers with an 8-second timeout, automatic retry, and fallback sources. Every server-side lookup is protected by **Zod** target normalization, **SSRF protection** (blocking private, loopback, link-local, CGNAT, multicast, reserved, and cloud metadata IPs across initial DNS resolution and every HTTP redirect), **dual-window IP rate limiting**, **Helmet** security headers, and strict **owner-consent enforcement** for active TCP port scanning.

Complementing the live reconnaissance modules, the frontend includes four offline client-side security utilities (**Password Entropy Lab** using `zxcvbn` and HaveIBeenPwned k-anonymity, **Hash/HMAC/Base64/JWT Inspector**, **IPv4/IPv6 CIDR Calculator**, and **IOC Extractor & Defanger**), an aggregated **Risk Summary** with actionable fixes, JSON export, and a formatted print/PDF report. Automated verification via **Vitest** and **Supertest** passes across 9 test files (34 unit and integration tests).

---

## TABLE OF CONTENTS

| Section | Title |
| :--- | :--- |
| — | **ABSTRACT** |
| — | **LIST OF TABLES** |
| — | **LIST OF FIGURES** |
| **CHAPTER 1** | **Introduction & Problem Statement** |
| 1.1 | Background & Motivation |
| 1.2 | Objectives & Accuracy Rules |
| **CHAPTER 2** | **System Architecture & Technology Stack** |
| 2.1 | Technology Stack |
| 2.2 | Project Directory Structure |
| 2.3 | Request & Safety Pipeline |
| **CHAPTER 3** | **Input Validation & Security Controls** |
| 3.1 | Target Normalization & Zod Validation |
| 3.2 | Server-Side Request Forgery (SSRF) Protection |
| 3.3 | Rate Limiting, Consent & HTTP Hardening |
| **CHAPTER 4** | **Reconnaissance Modules (Backend & API)** |
| 4.1 | DNS & Email Security (`/api/dns`) |
| 4.2 | Subdomain Discovery (`/api/subdomains`) |
| 4.3 | WHOIS / RDAP Registry Lookup (`/api/rdap`) |
| 4.4 | IP, ASN, Geolocation & CDN Detection (`/api/ipinfo`) |
| 4.5 | HTTP Security Headers Grader & CORS Probe (`/api/headers`) |
| 4.6 | SSL / TLS Inspector (`/api/tls`) |
| 4.7 | TCP Port Scanner & Banner Grabber (`/api/ports`) |
| 4.8 | Web Exposure & Security Files (`/api/exposure`) |
| **CHAPTER 5** | **Client-Side Security Labs & Reporting** |
| 5.1 | Password Entropy Lab & HIBP k-Anonymity |
| 5.2 | Cryptographic Hash, Base64 & JWT Tools |
| 5.3 | IPv4 & IPv6 CIDR Calculator |
| 5.4 | IOC Extractor & Defanger |
| 5.5 | Risk Summary, JSON Export & Print/PDF Report |
| **CHAPTER 6** | **Testing, Verification & Limitations** |
| 6.1 | Automated Unit & Integration Test Results |
| 6.2 | Manual CLI Cross-Verification |
| 6.3 | Known Limitations & Deployment |
| **CHAPTER 7** | **Conclusion & References** |

---

## LIST OF TABLES

- **Table 2.1:** Technology Stack Summary
- **Table 3.1:** Blocked IPv4 and IPv6 SSRF Ranges
- **Table 4.1:** Backend Reconnaissance Modules, Sources, and Fallbacks
- **Table 4.2:** HTTP Security Headers Scoring Weights (100 Points)
- **Table 6.1:** Automated Test Suite Summary (Vitest + Supertest)
- **Table 6.2:** Manual CLI Verification Comparison (`dig`, `openssl`, `whois`, `nmap`)

## LIST OF FIGURES

- **Figure 2.1:** SecOps Console System Architecture Flowchart
- **Figure 3.1:** Middleware Security & SSRF Validation Sequence
- **Figure 4.1:** Module Card 4-State Lifecycle (`idle` → `loading` → `success` / `error`)

---

## CHAPTER 1: Introduction & Problem Statement

### 1.1 Background & Motivation
Modern web applications and cloud deployments expose an expanding external attack surface across DNS records, forgotten subdomains, misconfigured TLS certificates, missing HTTP security headers, permissive CORS policies, open TCP ports, and accidentally published dotfiles (`/.env`, `/.git/HEAD`). Security engineers routinely switch between multiple disconnected CLI utilities (`dig`, `whois`, `openssl`, `nmap`, `curl`, and online decoders) to assess a single domain.

**SecOps Console** unifies passive and authorized active reconnaissance into a single, responsive web console paired with offline analyst utilities.

### 1.2 Objectives & Accuracy Rules
Unlike demo dashboards that display placeholder badges or guessed values, SecOps Console enforces strict operational rules across every module:
1. **Zero Hardcoded or Fake Data:** Before a scan runs, all metrics display `-` (`idle` state). No scan runs automatically on page load.
2. **Explicit Four-State Cards:** Every module transitions cleanly through `idle`, `loading`, `success` (or `Not available` with reason), and specific `error` states (`timeout`, `no data`, `blocked`, `rate-limited`, `invalid target`, `upstream API failed`).
3. **Resilient Timeouts & Fallbacks:** Outgoing requests enforce an 8-second timeout, one retry, and a secondary fallback provider where available. Failing modules never crash other modules (`Promise.allSettled`).
4. **CDN Honesty:** When an IP belongs to a known CDN ASN (Cloudflare, Amazon CloudFront/AWS, Akamai, or Fastly), the UI prominently warns `"Behind CDN: origin hidden"` so edge metrics are never misrepresented as the origin server.

---

## CHAPTER 2: System Architecture & Technology Stack

### 2.1 Technology Stack

| Layer | Technology / Package | Purpose |
| :--- | :--- | :--- |
| **Runtime** | Node.js 20+ (tested on v24.17.0) | Native `dns`, `net`, `tls`, `crypto`, and `fetch` support |
| **Web Server** | `express` | REST API routing and static SPA hosting |
| **Security** | `helmet`, `cors`, `express-rate-limit`, `zod` | CSP/HSTS headers, CORS allowlist, rate limits, schema validation |
| **Configuration** | `dotenv` | Environment configuration via `.env` / `.env.example` |
| **Frontend** | Plain HTML5, CSS3, Vanilla ES Modules | Zero-framework UI with dark/light theme, mobile rail, print stylesheet |
| **Client Crypto** | WebCrypto API, bundled MD5, `zxcvbn` | Local password strength, SHA/HMAC hashing, Base64, JWT decoding |
| **Testing** | `vitest`, `supertest` | Unit and HTTP route integration testing |
| **Deployment** | `Dockerfile` (`node:22-alpine`) | Containerized deployment for Render, Railway, or VPS |

### 2.2 Project Directory Structure

```text
secops-console/
├── .env.example
├── Dockerfile
├── README.md
├── package.json
├── server/
│   ├── index.js              # Express app, Helmet CSP, CORS, /health, error handler
│   ├── middleware/
│   │   ├── validate.js       # Zod target normalization & validation
│   │   ├── ssrf.js           # DNS + IPv4/IPv6/mapped-IPv6 SSRF guard
│   │   ├── rateLimit.js      # Hourly & per-scan cooldown rate limiters
│   │   └── consent.js        # Owner/written-permission guard for /api/ports
│   ├── lib/
│   │   ├── cache.js          # In-memory TTL cache (IANA RDAP bootstrap)
│   │   ├── cdn.js            # CDN ASN & header detection + Team Cymru lookup
│   │   ├── doh.js            # Cloudflare DoH + Google DoH fallback
│   │   └── http.js           # 8s timeout, 1 retry, manual redirect SSRF re-checks
│   └── routes/               # dns.js, subdomains.js, rdap.js, ipinfo.js,
│                             # headers.js, tls.js, ports.js, exposure.js
├── public/
│   ├── index.html            # Focused 1-by-1 module SPA & print report header
│   ├── css/style.css         # Responsive dark/light theme & A4 @media print rules
│   └── js/                   # app.js, ui.js, password.js, hashes.js, jwt.js,
│                             # cidr.js, ioc.js, export.js, vendor/md5.js
└── tests/
    ├── unit/                 # validate, ssrf, headersScore, cidr, hashes, jwt, ioc
    └── integration/          # safety.test.js, routes.test.js
```

### 2.3 Request & Safety Pipeline

```mermaid
flowchart LR
    U["Browser UI"] -->|"GET /api/<module>?target=..."| H["Hourly Limiter (100/hr)"]
    H --> C["Consent Guard (/api/ports only)"]
    C --> V["Zod Input Validator"]
    V --> S["SSRF DNS & IP Guard"]
    S --> R["Per-Scan Cooldown Limiter"]
    R --> M["Module Handler (8s timeout + fallback)"]
    M -->|"JSON { status, source, timestamp, data }"| U
```

*Figure 2.1: SecOps Console System Architecture Flowchart*

---

## CHAPTER 3: Input Validation & Security Controls

### 3.1 Target Normalization & Zod Validation
Implemented in `server/middleware/validate.js`, `normalizeTarget()` strips URI schemes (`https://`, `http://`), paths, query strings, fragments, `:port` suffixes (preserving IPv6 brackets `[...]` cleanly), and trailing dots, then lowercases the host. A **Zod** schema enforces a 1–253 character limit and accepts only valid domain names, IPv4, or IPv6 addresses. Whitespace, credentials (`@`), bare protocols (`http://`), and malformed labels are rejected with HTTP `400 invalid target`.

### 3.2 Server-Side Request Forgery (SSRF) Protection
Because the server performs DNS lookups, HTTP requests, TLS handshakes, and TCP connections on user-supplied targets, `server/middleware/ssrf.js` resolves the hostname first via `dns.lookup(..., { all: true })` and rejects the request (`403 blocked`) if **any** resolved IP falls into a restricted range:

| Family | Blocked Ranges / Hostnames |
| :--- | :--- |
| **IPv4** | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (RFC 1918), `127.0.0.0/8` (Loopback), `169.254.0.0/16` (Link-local / Cloud Metadata), `100.64.0.0/10` (CGNAT), `0.0.0.0/8`, `224.0.0.0/4` (Multicast), `240.0.0.0/4` (Reserved) |
| **IPv6** | `::`, `::1`, `fc00::/7` (ULA), `fe80::/10` (Link-local), `ff00::/8` (Multicast), IPv4-mapped `::ffff:0:0/96`, IPv4-compatible `::/96`, and `2002::/16` (6to4 embedding blocked IPv4) |
| **Hostnames** | `localhost`, `*.localhost`, `*.local`, `metadata.google.internal`, `*.internal` |

*Table 3.1: Blocked IPv4 and IPv6 SSRF Ranges*

For HTTP modules (`/api/headers` and `/api/exposure`), `server/lib/http.js` uses `redirect: 'manual'` and re-runs `checkSsrfTarget()` on **every** redirect hop (up to 5 redirects) to prevent open-redirect SSRF bypasses.

### 3.3 Rate Limiting, Consent & HTTP Hardening
- **Rate Limiting (`server/middleware/rateLimit.js`):** Defaults to 100 requests/hour per IP and 1 full scan per 30 seconds per IP (`.env.example`), returning HTTP `429 rate-limited`.
- **Port-Scan Consent (`server/middleware/consent.js`):** `/api/ports` returns HTTP `403 blocked` unless `consent=true` is confirmed from the UI checkbox.
- **Helmet & Safe DOM:** Enforces HSTS, strict CSP (`script-src 'self'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Permissions-Policy`. The frontend (`public/js/ui.js`) renders all untrusted data exclusively via `textContent` (zero `innerHTML` or `eval`), and the global error handler never exposes stack traces.

---

## CHAPTER 4: Reconnaissance Modules (Backend & API)

| Module & Route | Primary Data Source | Fallback / Enhancement |
| :--- | :--- | :--- |
| **DNS & Email** (`/api/dns`) | Cloudflare DoH (`application/dns-json`) | Google DoH; checks A, AAAA, MX, NS, TXT, SOA, CNAME, CAA, DNSSEC, SPF, DMARC, DKIM, MTA-STS, TLS-RPT, BIMI, MX provider |
| **Subdomains** (`/api/subdomains`) | `crt.sh` CT logs | Certspotter API; deduplicates, caps at 200, DoH concurrency 10, flags dangling CNAMEs |
| **WHOIS / RDAP** (`/api/rdap`) | IANA RDAP Bootstrap (cached) | `rdap.org`; reports days until expiry (<30d warning) or `"Not available"` |
| **IP, ASN & Geo** (`/api/ipinfo`) | Team Cymru DNS + `ipwho.is` | `ipapi.co` + DoH TXT + DoH PTR reverse DNS + CDN ASN detection |
| **HTTP Headers** (`/api/headers`) | Direct HTTP GET (max 5 redirects) | HTTP fallback if HTTPS connect fails; 100-pt grader + CORS reflection probe |
| **SSL / TLS** (`/api/tls`) | `tls.connect` + `crypto.X509Certificate` | Individual TLS 1.0, 1.1, 1.2, 1.3 handshake probes + DER signature OID parser |
| **TCP Ports** (`/api/ports`) | `net.Socket` (25 ports, conc. 20, 2s) | 1.5s banner grab (`HEAD` on HTTP/HTTPS) + CDN notice |
| **Web Exposure** (`/api/exposure`) | Direct HTTP GET (max 3 redirects) | RFC 9116 `security.txt`, `robots.txt`, OIDC, signature-verified `/.env` & `/.git/HEAD` |

*Table 4.1: Backend Reconnaissance Modules, Sources, and Fallbacks*

### HTTP Security Headers Scoring Weights (`/api/headers`)

| Criterion | Weight | Scoring Rule |
| :--- | :---: | :--- |
| `Strict-Transport-Security` | 15 | 15 if HTTPS & `max-age >= 31536000` & `includeSubDomains`; 12 if `>= 15768000`; 8 if `> 0` |
| `Content-Security-Policy` | 25 | 25 if present without `unsafe-inline`, `unsafe-eval`, or `*`; -5 per unsafe directive (min 10) |
| `X-Frame-Options` / `frame-ancestors` | 15 | 15 if CSP `frame-ancestors` or `X-Frame-Options: DENY`/`SAMEORIGIN` |
| `X-Content-Type-Options` | 10 | 10 if `nosniff` |
| `Referrer-Policy` | 10 | 10 for strict policies (`no-referrer`, `same-origin`, `strict-origin*`); 5 if permissive |
| `Permissions-Policy` | 10 | 10 if present and non-empty |
| `COOP / COEP / CORP` | 10 | 4 (`COOP`) + 3 (`COEP`) + 3 (`CORP`) |
| `Set-Cookie` Flags | 5 | 5 if no cookies set or all cookies set `Secure` (HTTPS), `HttpOnly`, and `SameSite` |

*Table 4.2: HTTP Security Headers Scoring Weights (100 Points)*

---

## CHAPTER 5: Client-Side Security Labs & Reporting

All four analyst labs run strictly in the browser without transmitting sensitive inputs to the SecOps Console server:
1. **Password Entropy Lab (`public/js/password.js`):** Computes `zxcvbn` score (0–4), key-space entropy estimate (`length × log2(pool)`), and crack-time estimates for `bcrypt`, `SHA-256`, `MD5`, and `NTLM` with displayed speed assumptions. Optional HaveIBeenPwned check uses k-anonymity (transmits only the first 5 characters of the SHA-1 hash).
2. **Hash, Base64 & JWT Tools (`public/js/hashes.js`, `public/js/jwt.js`):** Computes SHA-1/256/384/512 and HMAC-SHA256 via WebCrypto, MD5 via bundled RFC 1321 implementation, UTF-8-safe Base64 encode/decode, and unverified JWT inspection flagging `expired` timestamps and `alg: none`.
3. **CIDR Calculator (`public/js/cidr.js`):** Computes IPv4 (`uint32`, including `/31` RFC 3021 and `/32` host routes) and IPv6 (`BigInt`) network ranges, masks, and usable counts.
4. **IOC Extractor & Defanger (`public/js/ioc.js`):** Parses raw logs or defanged feeds into unique IPv4s, domains, URLs, emails, CVEs, SHA-256, and MD5 hashes with one-click defanging and target loading.
5. **Risk Summary & Exports (`public/js/export.js`):** Aggregates real findings into a Low/Medium/High rating, exports structured JSON, and formats a light-theme A4 report via `window.print()`.

---

## CHAPTER 6: Testing, Verification & Limitations

### 6.1 Automated Unit & Integration Test Results
All tests were executed using **Vitest** and **Supertest** (`npm test`), with external APIs mocked in integration tests:

| Test File | Scope | Passed |
| :--- | :--- | :---: |
| `tests/unit/validate.test.js` | URL/port/path stripping, IPv4/IPv6, invalid input rejection | 3 / 3 |
| `tests/unit/ssrf.test.js` | Private/loopback/metadata/IPv6-mapped rejection & public acceptance | 3 / 3 |
| `tests/unit/headersScore.test.js` | Empty headers (low), strong headers (A+ 100), unsafe CSP flags | 4 / 4 |
| `tests/unit/cidr.test.js` | `192.168.1.0/24`, `/31` (2 usable), `/32` (1 host), IPv6 `BigInt` | 3 / 3 |
| `tests/unit/hashes.test.js` | SHA-256 & MD5 of `abc`, HMAC-SHA256, UTF-8 Base64 round-trip | 2 / 2 |
| `tests/unit/jwt.test.js` | Valid window decode, expired token flag, `alg: none` flag | 2 / 2 |
| `tests/unit/ioc.test.js` | IOC extraction, defang (`hxxps://`, `[.]`), refang | 2 / 2 |
| `tests/integration/safety.test.js` | `/health`, Helmet headers, 400 validation, 403 SSRF, 403 consent, 429 rate limit | 5 / 5 |
| `tests/integration/routes.test.js` | Success, timeout, upstream failure, no-data, CORS reflection, `.env`/`.git` checks | 10 / 10 |
| **Total** | **9 Test Files** | **34 / 34** |

*Table 6.1: Automated Test Suite Summary (Vitest + Supertest)*

### 6.2 Manual CLI Cross-Verification

| SecOps Console Module | Equivalent CLI Tool | Verified Output Match |
| :--- | :--- | :--- |
| DNS & Email Security | `dig +dnssec example.com ANY` / `dig TXT _dmarc.example.com` | Record values, TTLs, `AD` flag, SPF/DMARC strings |
| SSL / TLS Inspector | `openssl s_client -connect host:443 -servername host` | Subject CN, issuer, validity dates, SANs, cipher, TLS versions |
| WHOIS / RDAP | `whois host` / `curl https://rdap.org/domain/host` | Registrar, registration/expiry dates, nameservers, EPP status |
| TCP Port Scanner | `nmap -Pn -p 21,22,...,27017 <authorized-host>` | `open` / `closed` / `filtered` states and service banners |

*Table 6.2: Manual CLI Verification Comparison*

### 6.3 Known Limitations & Deployment
- **Upstream & Network Realities:** `crt.sh` experiences occasional outages (mitigated by Certspotter fallback); some ccTLDs lack RDAP servers (`Not available`); CDN-hosted domains hide origin servers; DKIM selectors cannot be exhaustively enumerated; outbound port scanning may be restricted by cloud/PaaS providers.
- **Deployment:** Run via `npm install && npm start` or `docker build -t secops-console . && docker run -p 3000:3000 --env-file .env.example secops-console`. Health checks monitor `GET /health`.

---

## CHAPTER 7: Conclusion & References

SecOps Console demonstrates how offensive and defensive reconnaissance workflows can be unified into a single, safe, accuracy-guaranteed web platform without relying on placeholder data or unsafe browser practices.

### References
1. **RFC 8484** — DNS Queries over HTTPS (DoH)
2. **RFC 7208** — Sender Policy Framework (SPF)
3. **RFC 7489** — Domain-based Message Authentication, Reporting, and Conformance (DMARC)
4. **RFC 9116** — A File Format to Aid in Security Vulnerability Disclosure (`security.txt`)
5. **RFC 5280** — Internet X.509 Public Key Infrastructure Certificate and CRL Profile
6. **RFC 3021 / RFC 6164** — Using 31-Bit and 127-Bit Prefixes on Point-to-Point Links
7. **OWASP** — Server-Side Request Forgery (SSRF) Prevention Cheat Sheet & HTTP Security Response Headers
8. **Node.js v20+ Documentation** — `node:dns`, `node:net`, `node:tls`, `node:crypto`, and WebCrypto APIs
9. **HaveIBeenPwned** — Pwned Passwords Range API (k-Anonymity Model)
