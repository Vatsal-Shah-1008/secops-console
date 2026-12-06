import { el, clearEl, kvGrid, dataTable, noticeBanner, setCardState, getCardBody } from './ui.js';
import { analyzePassword, checkHibpKAnonymity } from './password.js';
import { computeAllHashes, hmacSha256, base64EncodeUtf8, base64DecodeUtf8 } from './hashes.js';
import { decodeJwt } from './jwt.js';
import { calculateCidr } from './cidr.js';
import { extractIocs, defangValue } from './ioc.js';
import { exportReportJson, printReport } from './export.js';

const scanState = {
  target: null,
  consent: false,
  activeView: 'view-summary',
  modules: {},
  summary: null,
  logs: []
};

const MODULES = [
  { id: 'dns', label: 'DNS & Email', cardId: 'card-dns', endpoint: '/api/dns' },
  { id: 'subdomains', label: 'Subdomains', cardId: 'card-subdomains', endpoint: '/api/subdomains' },
  { id: 'rdap', label: 'WHOIS / RDAP', cardId: 'card-rdap', endpoint: '/api/rdap' },
  { id: 'ipinfo', label: 'IP, ASN & Geo', cardId: 'card-ipinfo', endpoint: '/api/ipinfo' },
  { id: 'headers', label: 'HTTP Headers', cardId: 'card-headers', endpoint: '/api/headers' },
  { id: 'tls', label: 'SSL / TLS', cardId: 'card-tls', endpoint: '/api/tls' },
  { id: 'ports', label: 'TCP Ports', cardId: 'card-ports', endpoint: '/api/ports' },
  { id: 'exposure', label: 'Web Exposure', cardId: 'card-exposure', endpoint: '/api/exposure' }
];

const MOD_BY_ID = Object.fromEntries(MODULES.map((m) => [m.id, m]));

function closeMobileMenu() {
  const rail = document.querySelector('.rail');
  const menuBtn = document.getElementById('mobile-menu-btn');
  if (rail) rail.classList.remove('open');
  if (menuBtn) menuBtn.setAttribute('aria-expanded', 'false');
}

function switchView(viewId) {
  scanState.activeView = viewId;
  document.querySelectorAll('.view-panel').forEach((panel) => {
    panel.classList.toggle('hidden', panel.id !== viewId);
  });

  let activeLabel = 'Risk Summary';
  let activeModId = null;
  document.querySelectorAll('.nav[data-view]').forEach((btn) => {
    const isTarget = btn.getAttribute('data-view') === viewId;
    btn.classList.toggle('on', isTarget);
    if (isTarget) {
      activeLabel = btn.getAttribute('data-label') || viewId;
      activeModId = btn.getAttribute('data-mod');
    }
  });

  const indicator = document.getElementById('active-view-indicator');
  if (indicator) {
    indicator.textContent = `Viewing: ${activeLabel}`;
  }

  const selBtn = document.getElementById('scan-selected-btn');
  if (selBtn) {
    if (activeModId && MOD_BY_ID[activeModId]) {
      selBtn.disabled = false;
      selBtn.textContent = `Scan ${MOD_BY_ID[activeModId].label}`;
    } else {
      selBtn.disabled = true;
      selBtn.textContent = 'Scan selected';
    }
  }

  closeMobileMenu();
}

function quickClientValidate(raw) {
  if (typeof raw !== 'string' || !raw.trim()) {
    return 'Validation error (invalid target): Please enter a domain name or IP address.';
  }
  const trimmed = raw.trim();
  if (/\s/.test(trimmed)) {
    return 'Validation error (invalid target): Target must not contain spaces.';
  }
  const stripped = trimmed.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0];
  if (!stripped) {
    return 'Validation error (invalid target): Target cannot be a bare protocol.';
  }
  return null;
}

function showTargetError(msg) {
  const box = document.getElementById('target-feedback');
  if (!box) return;
  if (!msg) {
    box.classList.add('hidden');
    box.textContent = '';
  } else {
    box.textContent = msg;
    box.classList.remove('hidden');
  }
}

function renderLogTable() {
  const navCount = document.getElementById('nav-log-count');
  if (navCount) navCount.textContent = String(scanState.logs.length);

  const tbody = document.getElementById('log-table-body');
  if (!tbody) return;
  clearEl(tbody);

  if (scanState.logs.length === 0) {
    tbody.appendChild(el('tr', {}, el('td', { colspan: '6', className: 'muted', text: 'No requests logged yet.' })));
    return;
  }

  for (const item of scanState.logs) {
    tbody.appendChild(
      el('tr', {}, [
        el('td', { className: 'mono', text: item.time }),
        el('td', { className: 'mono', text: item.module }),
        el('td', { className: 'mono', text: item.target }),
        el('td', { className: 'mono', text: item.status }),
        el('td', { className: 'mono', text: `${item.durationMs}ms` }),
        el('td', { className: 'mono', text: item.detail || '-' })
      ])
    );
  }
}

function appendLog(entry) {
  scanState.logs.unshift(entry);
  renderLogTable();
}

function renderNotAvailable(cardId, payload) {
  setCardState(cardId, 'warn', {
    badgeText: 'Not available',
    source: payload.source || '-',
    timestamp: payload.timestamp || '-'
  });
  const body = getCardBody(cardId);
  clearEl(body);
  body.appendChild(noticeBanner(payload.data?.reason || 'Not available', 'info'));
}

function renderErrorCard(cardId, { source, timestamp, errorType, message }) {
  setCardState(cardId, 'error', {
    badgeText: errorType || 'error',
    source: source || '-',
    timestamp: timestamp || new Date().toISOString()
  });
  const body = getCardBody(cardId);
  clearEl(body);
  body.appendChild(noticeBanner(`${errorType || 'error'}: ${message || 'Request failed.'}`, 'error'));
}

function renderDns(payload) {
  const cardId = 'card-dns';
  const d = payload.data;
  if (!d?.available) return renderNotAvailable(cardId, payload);

  setCardState(cardId, 'success', {
    badgeText: 'Done',
    source: payload.source,
    timestamp: payload.timestamp
  });

  const body = getCardBody(cardId);
  clearEl(body);

  body.appendChild(
    kvGrid([
      ['Records Found', String(d.records.length)],
      ['DNSSEC', d.dnssec.adFlag ? 'Validated (AD)' : d.dnssec.enabled ? 'Keys present (no AD)' : 'Unsigned'],
      ['SPF', `${d.spf.status}${d.spf.records[0] ? '' : ' (none)'}`],
      ['DMARC', d.dmarc.present ? `p=${d.dmarc.policy}` : 'Missing'],
      ['Email Provider (MX)', d.emailProviders?.length ? d.emailProviders.join(', ') : 'None / Custom MX'],
      ['MTA-STS / TLS-RPT', d.mtaSts ? 'Enforced' : 'Not configured']
    ])
  );

  if (d.spf.status === 'weak' || d.spf.status === 'missing') {
    body.appendChild(noticeBanner(d.spf.note, d.spf.severity === 'high' ? 'error' : 'warn'));
  }

  body.appendChild(
    dataTable(
      ['Check', 'Status', 'Detail'],
      d.securityChecks.map((c) => [c.check, c.status, c.detail])
    )
  );

  body.appendChild(
    el('details', { className: 'details-panel', open: '' }, [
      el('summary', { text: `DNS Records (${d.records.length})` }),
      dataTable(
        ['Type', 'Name', 'TTL', 'Value', 'Note'],
        d.records.map((r) => [r.type, r.name, String(r.ttl ?? '-'), r.value, r.securityNote || '-'])
      )
    ])
  );

  body.appendChild(
    el('details', { className: 'details-panel' }, [
      el('summary', { text: `DKIM Common Selectors Checked (${d.dkim.foundCount}/${d.dkim.selectorsChecked.length} found)` }),
      el('p', { className: 'muted', text: d.dkim.note }),
      dataTable(
        ['Selector', 'Host', 'Found', 'Record'],
        d.dkim.results.map((k) => [k.selector, k.host, k.found ? 'Yes' : 'No', k.records.join(' | ') || '-'])
      )
    ])
  );
}

function renderSubdomains(payload) {
  const cardId = 'card-subdomains';
  const d = payload.data;
  if (!d?.available) return renderNotAvailable(cardId, payload);

  setCardState(cardId, 'success', {
    badgeText: 'Done',
    source: payload.source,
    timestamp: payload.timestamp
  });

  const body = getCardBody(cardId);
  clearEl(body);
  body.appendChild(
    kvGrid([
      ['Total Discovered', String(d.counts.totalDiscovered)],
      ['Checked (Cap 200)', String(d.counts.checked)],
      ['Live', String(d.counts.live)],
      ['No Record', String(d.counts.dead)],
      ['Dangling CNAMEs', String(d.counts.danglingCnames || 0)]
    ])
  );

  if ((d.counts.danglingCnames || 0) > 0) {
    body.appendChild(noticeBanner('Potential dangling CNAME detected — verify DNS target ownership to prevent subdomain takeover.', 'warn'));
  }

  if (d.truncated) {
    body.appendChild(noticeBanner('Results capped at 200 unique subdomains.', 'info'));
  }

  body.appendChild(
    dataTable(
      ['Subdomain', 'Status', 'Resolved Records', 'Takeover Risk'],
      d.subdomains.map((s) => [
        s.hostname,
        s.state,
        s.records.length > 0 ? s.records.map((r) => `${r.type}: ${r.value}`).join(', ') : '-',
        s.danglingCname ? 'Dangling CNAME' : '-'
      ])
    )
  );
}

function renderRdap(payload) {
  const cardId = 'card-rdap';
  const d = payload.data;
  if (!d?.available) return renderNotAvailable(cardId, payload);

  setCardState(cardId, 'success', {
    badgeText: 'Done',
    source: payload.source,
    timestamp: payload.timestamp
  });

  const body = getCardBody(cardId);
  clearEl(body);

  if (d.expiryWarning) {
    body.appendChild(noticeBanner(`Domain expires in ${d.daysUntilExpiry} days (< 30 days warning).`, 'warn'));
  }

  body.appendChild(
    kvGrid([
      ['Registrar', d.registrar || 'Not available'],
      ['Registered', d.events.registration || 'Not available'],
      ['Expires', d.events.expiration || 'Not available'],
      ['Last Changed', d.events.lastChanged || 'Not available'],
      ['Days Until Expiry', d.daysUntilExpiry !== null ? String(d.daysUntilExpiry) : 'Not available'],
      ['Status', d.status.length > 0 ? d.status.join(', ') : 'Not available']
    ])
  );

  body.appendChild(dataTable(['Nameservers'], d.nameservers.map((ns) => [ns])));
}

function renderIpInfo(payload) {
  const cardId = 'card-ipinfo';
  const d = payload.data;
  if (!d?.available) return renderNotAvailable(cardId, payload);

  setCardState(cardId, d.cdn?.isCdn ? 'warn' : 'success', {
    badgeText: d.cdn?.isCdn ? 'CDN Edge' : 'Done',
    source: payload.source,
    timestamp: payload.timestamp
  });

  const body = getCardBody(cardId);
  clearEl(body);

  if (d.cdn?.isCdn) {
    body.appendChild(noticeBanner(`${d.cdn.notice} (Detected: ${d.cdn.provider}, AS${d.cdn.asn})`, 'warn'));
  }

  const geoStr = d.geolocation?.available
    ? [d.geolocation.city, d.geolocation.region, d.geolocation.country].filter(Boolean).join(', ')
    : d.geolocation?.reason || 'Not available';

  body.appendChild(
    kvGrid([
      ['IP Address', `${d.ip} (${d.recordType})`],
      ['Reverse DNS (PTR)', d.ptr || 'Not available'],
      ['ASN', d.asn ? `AS${d.asn}` : 'Not available'],
      ['BGP Prefix', d.prefix || 'Not available'],
      ['ISP / Org', d.isp || 'Not available'],
      ['Geolocation', geoStr],
      ['CDN Provider', d.cdn?.isCdn ? d.cdn.provider : 'None detected']
    ])
  );
}

function renderHeaders(payload) {
  const cardId = 'card-headers';
  const d = payload.data;
  if (!d?.available) return renderNotAvailable(cardId, payload);

  setCardState(cardId, 'success', {
    badgeText: `Grade ${d.grade} (${d.score}/100)`,
    source: payload.source,
    timestamp: payload.timestamp
  });

  const body = getCardBody(cardId);
  clearEl(body);

  if (d.cors?.risk === 'high' || d.cors?.risk === 'medium') {
    body.appendChild(noticeBanner(d.cors.note, d.cors.risk === 'high' ? 'error' : 'warn'));
  }

  body.appendChild(
    kvGrid([
      ['Grade', d.grade],
      ['Score', `${d.score} / ${d.maxScore}`],
      ['Status Code', String(d.statusCode)],
      ['Final URL', d.finalUrl],
      ['Server Header', d.serverHeader || 'Not disclosed'],
      ['CORS Probe', d.cors?.note || '-'],
      ['WAF / CDN Headers', d.wafCdn.length > 0 ? d.wafCdn.map((w) => `${w.provider} (${w.evidence})`).join('; ') : 'None detected']
    ])
  );

  body.appendChild(
    el('details', { className: 'details-panel', open: '' }, [
      el('summary', { text: `How this score is calculated (${d.score}/100)` }),
      dataTable(
        ['Header / Check', 'Earned', 'Weight', 'Detail'],
        d.breakdown.map((b) => [b.header, String(b.earned), String(b.weight), b.detail])
      )
    ])
  );
}

function renderTls(payload) {
  const cardId = 'card-tls';
  const d = payload.data;
  if (!d?.available) return renderNotAvailable(cardId, payload);

  setCardState(cardId, d.legacyWarning || !d.authorized ? 'warn' : 'success', {
    badgeText: d.authorized ? 'Authorized' : 'Untrusted',
    source: payload.source,
    timestamp: payload.timestamp
  });

  const body = getCardBody(cardId);
  clearEl(body);

  if (!d.authorized) {
    body.appendChild(noticeBanner(`Certificate not trusted by Node.js: ${d.authorizationError}`, 'error'));
  }
  if (d.legacyWarning) {
    body.appendChild(noticeBanner('Warning: Legacy TLS 1.0 or TLS 1.1 is accepted by this server.', 'warn'));
  }

  body.appendChild(
    kvGrid([
      ['Subject CN', d.certificate.subjectCN || 'Not available'],
      ['Issuer', d.certificate.issuerLabel || 'Not available'],
      ['Valid From', d.certificate.validFrom || '-'],
      ['Valid To', d.certificate.validTo || '-'],
      ['Days Left', d.certificate.daysLeft !== null ? String(d.certificate.daysLeft) : '-'],
      ['Key Type / Size', `${d.certificate.keyType} / ${d.certificate.keySize}`],
      ['Signature Alg', d.certificate.signatureAlgorithm],
      ['Negotiated', `${d.negotiatedProtocol || '-'} (${d.cipher?.name || '-'})`]
    ])
  );

  body.appendChild(
    dataTable(
      ['Protocol', 'Accepted', 'Detail'],
      d.protocols.map((p) => [
        p.label,
        p.accepted === true ? 'YES' : p.accepted === false ? 'NO' : 'Not available',
        p.note || (p.accepted ? 'Handshake succeeded' : 'Rejected')
      ])
    )
  );

  body.appendChild(
    el('details', { className: 'details-panel' }, [
      el('summary', { text: `SANs (${d.certificate.sans.length}) & Certificate Chain (${d.chain.length})` }),
      el('p', { className: 'mono', text: d.certificate.sans.join(', ') || 'None' }),
      dataTable(
        ['Subject', 'Issuer', 'Valid To'],
        d.chain.map((c) => [c.subject || '-', c.issuer || '-', c.validTo || '-'])
      )
    ])
  );
}

function renderPorts(payload) {
  const cardId = 'card-ports';
  const d = payload.data;
  if (!d?.available) return renderNotAvailable(cardId, payload);

  setCardState(cardId, 'success', {
    badgeText: `${d.summary.open} open`,
    source: payload.source,
    timestamp: payload.timestamp
  });

  const body = getCardBody(cardId);
  clearEl(body);

  if (d.cdn?.isCdn) {
    body.appendChild(noticeBanner(`${d.cdn.notice} (Detected: ${d.cdn.provider}, AS${d.cdn.asn})`, 'warn'));
  }

  body.appendChild(
    kvGrid([
      ['Scanned IP', d.scannedIp],
      ['Total Ports', String(d.summary.total)],
      ['Open', String(d.summary.open)],
      ['Closed', String(d.summary.closed)],
      ['Filtered', String(d.summary.filtered)]
    ])
  );

  body.appendChild(
    dataTable(
      ['Port', 'Service', 'State', 'Banner', 'Risk Note'],
      d.ports.map((p) => [String(p.port), p.service, p.state, p.banner || '-', p.riskNote || '-'])
    )
  );
}

function renderExposure(payload) {
  const cardId = 'card-exposure';
  const d = payload.data;
  if (!d?.available) return renderNotAvailable(cardId, payload);

  setCardState(cardId, d.criticalExposureCount > 0 ? 'error' : 'success', {
    badgeText: d.criticalExposureCount > 0 ? `${d.criticalExposureCount} critical` : 'Done',
    source: payload.source,
    timestamp: payload.timestamp
  });

  const body = getCardBody(cardId);
  clearEl(body);

  if (d.criticalExposureCount > 0) {
    body.appendChild(
      noticeBanner('CRITICAL: Sensitive configuration or repository file is publicly exposed!', 'error')
    );
  }
  if (d.securityTxt?.present && d.securityTxt.expired) {
    body.appendChild(noticeBanner(`security.txt expired on ${d.securityTxt.expires}.`, 'warn'));
  }

  body.appendChild(
    kvGrid([
      ['security.txt (RFC 9116)', d.securityTxt?.present ? (d.securityTxt.expired ? 'Present (EXPIRED)' : 'Present') : 'Not found'],
      ['Security Contact', d.securityTxt?.contact?.join(', ') || '-'],
      ['robots.txt', d.robotsTxt?.present ? `${d.robotsTxt.disallowed.length} Disallow rule(s)` : 'Not found'],
      ['OIDC Discovery', d.oidc?.present ? d.oidc.issuer : 'Not present'],
      ['Critical Exposures', String(d.criticalExposureCount || 0)]
    ])
  );

  body.appendChild(
    dataTable(
      ['Path', 'Exposed', 'HTTP Status', 'Detail'],
      d.sensitiveChecks.map((s) => [s.path, s.exposed ? 'YES' : 'No', String(s.status), s.detail])
    )
  );

  if (d.robotsTxt?.present && (d.robotsTxt.disallowed.length > 0 || d.robotsTxt.sitemaps.length > 0)) {
    body.appendChild(
      el('details', { className: 'details-panel' }, [
        el('summary', { text: `robots.txt Disallow Paths (${d.robotsTxt.disallowed.length}) & Sitemaps (${d.robotsTxt.sitemaps.length})` }),
        dataTable(
          ['Type', 'Path / URL'],
          [
            ...d.robotsTxt.disallowed.map((p) => ['Disallow', p]),
            ...d.robotsTxt.sitemaps.map((s) => ['Sitemap', s])
          ]
        )
      ])
    );
  }
}

const RENDERERS = {
  dns: renderDns,
  subdomains: renderSubdomains,
  rdap: renderRdap,
  ipinfo: renderIpInfo,
  headers: renderHeaders,
  tls: renderTls,
  ports: renderPorts,
  exposure: renderExposure
};

function computeRiskSummary(target) {
  const findings = [];
  let highCount = 0;
  let medCount = 0;
  let lowCount = 0;

  const dns = scanState.modules.dns?.data;
  if (dns?.available) {
    if (dns.spf.status === 'weak') {
      const isHigh = dns.spf.severity === 'high';
      if (isHigh) highCount++; else medCount++;
      findings.push({
        cls: isHigh ? 'bad' : 'warn',
        severity: isHigh ? 'High' : 'Medium',
        finding: dns.spf.note,
        fix: 'Replace +all / ?all with ~all or -all listing only authorized mail servers.'
      });
    } else if (dns.spf.status === 'missing') {
      medCount++;
      findings.push({
        cls: 'warn',
        severity: 'Medium',
        finding: 'No SPF TXT record found.',
        fix: 'Publish a v=spf1 TXT record ending with -all or ~all.'
      });
    }
    if (dns.dmarc.status === 'missing' || dns.dmarc.policy === 'none') {
      medCount++;
      findings.push({
        cls: 'warn',
        severity: 'Medium',
        finding: dns.dmarc.note,
        fix: 'Publish _dmarc TXT record with p=quarantine or p=reject to block spoofed email.'
      });
    }
    const caa = dns.securityChecks.find((c) => c.check === 'CAA');
    if (caa && caa.status === 'missing') {
      lowCount++;
      findings.push({
        cls: 'info',
        severity: 'Low',
        finding: 'No CAA record configured.',
        fix: 'Add a CAA DNS record restricting certificate issuance to your chosen CA.'
      });
    }
  }

  const rdap = scanState.modules.rdap?.data;
  if (rdap?.available && rdap.expiryWarning) {
    highCount++;
    findings.push({
      cls: 'bad',
      severity: 'High',
      finding: `Domain registration expires in ${rdap.daysUntilExpiry} days.`,
      fix: 'Renew domain registration immediately and enable auto-renew.'
    });
  }

  const headers = scanState.modules.headers?.data;
  if (headers?.available) {
    if (headers.cors?.risk === 'high') {
      highCount++;
      findings.push({
        cls: 'bad',
        severity: 'High',
        finding: headers.cors.note,
        fix: 'Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.'
      });
    }
    if (headers.score < 70) {
      const isHigh = headers.score < 55;
      if (isHigh) highCount++; else medCount++;
      findings.push({
        cls: isHigh ? 'bad' : 'warn',
        severity: isHigh ? 'High' : 'Medium',
        finding: `HTTP security headers scored ${headers.score}/100 (Grade ${headers.grade}).`,
        fix: 'Add HSTS, a strict Content-Security-Policy, X-Content-Type-Options: nosniff, and Referrer-Policy.'
      });
    }
  }

  const subs = scanState.modules.subdomains?.data;
  if (subs?.available && (subs.counts?.danglingCnames || 0) > 0) {
    highCount++;
    findings.push({
      cls: 'bad',
      severity: 'High',
      finding: `${subs.counts.danglingCnames} subdomain(s) have dangling CNAME records (takeover risk).`,
      fix: 'Remove unused CNAME records or claim the target external service resource.'
    });
  }

  const exposure = scanState.modules.exposure?.data;
  if (exposure?.available && exposure.criticalExposureCount > 0) {
    highCount++;
    findings.push({
      cls: 'bad',
      severity: 'High',
      finding: 'Publicly accessible /.env or /.git/HEAD file detected.',
      fix: 'Block public access to dotfiles and rotate any exposed credentials immediately.'
    });
  }

  const tls = scanState.modules.tls?.data;
  if (tls?.available) {
    if (!tls.authorized) {
      highCount++;
      findings.push({
        cls: 'bad',
        severity: 'High',
        finding: `TLS certificate untrusted (${tls.authorizationError}).`,
        fix: 'Install a valid certificate signed by a trusted public CA covering this hostname.'
      });
    }
    if (tls.certificate.daysLeft !== null && tls.certificate.daysLeft < 15) {
      highCount++;
      findings.push({
        cls: 'bad',
        severity: 'High',
        finding: `TLS certificate expires in ${tls.certificate.daysLeft} days.`,
        fix: 'Renew the TLS certificate and verify automated ACME/renewal jobs.'
      });
    }
    if (tls.legacyWarning) {
      highCount++;
      findings.push({
        cls: 'bad',
        severity: 'High',
        finding: 'Server accepts deprecated TLS 1.0 or TLS 1.1.',
        fix: 'Disable TLS 1.0 and TLS 1.1; allow only TLS 1.2 and TLS 1.3.'
      });
    }
  }

  const ports = scanState.modules.ports?.data;
  if (ports?.available) {
    const riskyPorts = new Set([21, 23, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 27017]);
    const openRisky = ports.ports.filter((p) => p.state === 'open' && riskyPorts.has(p.port));
    if (openRisky.length > 0) {
      highCount++;
      findings.push({
        cls: 'bad',
        severity: 'High',
        finding: `Sensitive port(s) exposed: ${openRisky.map((p) => `${p.port}/${p.service}`).join(', ')}.`,
        fix: 'Restrict sensitive administrative and database ports behind a VPN or firewall allowlist.'
      });
    }
  }

  const rating = highCount > 0 ? 'High' : medCount > 0 ? 'Medium' : 'Low';
  const completedCount = Object.values(scanState.modules).filter((m) => m.status === 'success').length;
  const topFindings = findings.slice(0, 5);

  const gaugeScore = completedCount === 0
    ? null
    : Math.max(5, Math.min(100, 100 - highCount * 25 - medCount * 12 - lowCount * 5));

  scanState.summary = {
    target,
    rating,
    gaugeScore,
    completedCount,
    totalModules: MODULES.length,
    timestamp: new Date().toISOString(),
    findings: topFindings
  };

  document.getElementById('summary-target').textContent = target;
  document.getElementById('summary-modules').textContent = `${completedCount} of ${MODULES.length}`;
  document.getElementById('summary-time').textContent = new Date().toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit'
  });

  const scoreEl = document.getElementById('summary-score');
  const ratingEl = document.getElementById('summary-rating');
  const arcEl = document.getElementById('arc');
  const sumDot = document.querySelector('[data-dot="summary"]');

  if (gaugeScore === null) {
    scoreEl.textContent = '-';
    ratingEl.textContent = 'No completed modules';
    arcEl.style.strokeDashoffset = '578';
    arcEl.style.stroke = 'var(--accent)';
    if (sumDot) sumDot.className = 'dot bad';
  } else {
    const col = rating === 'High' ? 'var(--bad)' : rating === 'Medium' ? 'var(--warn)' : 'var(--ok)';
    scoreEl.textContent = String(gaugeScore);
    ratingEl.textContent = `${rating} risk`;
    arcEl.style.strokeDashoffset = String(578 * (1 - gaugeScore / 100));
    arcEl.style.stroke = col;
    if (sumDot) sumDot.className = `dot ${rating === 'High' ? 'bad' : rating === 'Medium' ? 'warn' : 'done'}`;
  }

  const findingsBox = document.getElementById('summary-findings');
  clearEl(findingsBox);
  if (topFindings.length === 0) {
    findingsBox.appendChild(
      el('div', { className: 'find ok' }, [
        el('div', {}, [
          el('b', {
            text: completedCount > 0 ? 'No high or medium risk issues observed' : 'No completed module results yet'
          }),
          el('p', {
            text: completedCount > 0
              ? 'All finished checks passed without high or medium severity issues.'
              : 'Wait for modules to finish or inspect individual error cards.'
          })
        ])
      ])
    );
  } else {
    for (const f of topFindings) {
      findingsBox.appendChild(
        el('div', { className: `find ${f.cls}` }, [
          el('div', {}, [
            el('b', { text: `[${f.severity}] ${f.finding}` }),
            el('p', { text: f.fix })
          ])
        ])
      );
    }
  }
}

async function runModule(mod, target, consent) {
  const started = performance.now();
  const qs =
    mod.id === 'ports'
      ? `target=${encodeURIComponent(target)}&consent=${consent ? 'true' : 'false'}`
      : `target=${encodeURIComponent(target)}`;

  try {
    const res = await fetch(`${mod.endpoint}?${qs}`);
    const durationMs = Math.round(performance.now() - started);
    let json = null;
    try {
      json = await res.json();
    } catch {
      json = null;
    }

    if (!res.ok || !json || json.status === 'error') {
      const errorType =
        json?.error ||
        (res.status === 429 ? 'rate-limited' : res.status === 403 ? 'blocked' : 'upstream API failed');
      let message = json?.message || `HTTP ${res.status}`;
      if (res.status === 429) {
        const retryAfter = res.headers.get('retry-after') || res.headers.get('ratelimit-reset');
        const waitSec = retryAfter && /^\d+$/.test(retryAfter) ? Number(retryAfter) : 5;
        message = `${message} Wait ${waitSec}s and try again.`;
      }
      scanState.modules[mod.id] = {
        status: 'error',
        error: errorType,
        message,
        timestamp: json?.timestamp || new Date().toISOString()
      };
      renderErrorCard(mod.cardId, {
        source: json?.source || mod.endpoint,
        timestamp: json?.timestamp || new Date().toISOString(),
        errorType,
        message
      });
      appendLog({
        time: new Date().toLocaleTimeString(),
        module: mod.id,
        target,
        status: `${res.status} ${errorType}`,
        durationMs,
        detail: message
      });
      return;
    }

    scanState.modules[mod.id] = json;
    RENDERERS[mod.id](json);
    appendLog({
      time: new Date().toLocaleTimeString(),
      module: mod.id,
      target: json.target || target,
      status: `${res.status} ok`,
      durationMs,
      detail: json.source
    });
  } catch (err) {
    const durationMs = Math.round(performance.now() - started);
    scanState.modules[mod.id] = {
      status: 'error',
      error: 'upstream API failed',
      message: err.message
    };
    renderErrorCard(mod.cardId, {
      source: mod.endpoint,
      timestamp: new Date().toISOString(),
      errorType: 'upstream API failed',
      message: err.message || 'Network request failed'
    });
    appendLog({
      time: new Date().toLocaleTimeString(),
      module: mod.id,
      target,
      status: 'network error',
      durationMs,
      detail: err.message
    });
  }
}

async function executeScan(modulesToRun) {
  const input = document.getElementById('target-input');
  const consentBox = document.getElementById('port-consent');
  const runBtn = document.getElementById('run-scan-btn');
  const selBtn = document.getElementById('scan-selected-btn');

  const raw = input.value;
  const validationErr = quickClientValidate(raw);
  if (validationErr) {
    showTargetError(validationErr);
    input.focus();
    return;
  }
  showTargetError(null);

  const target = raw.trim();
  const consent = Boolean(consentBox?.checked);

  if (scanState.target !== target) {
    scanState.modules = {};
  }
  scanState.target = target;
  scanState.consent = consent;

  runBtn.disabled = true;
  if (selBtn) selBtn.disabled = true;
  runBtn.textContent = 'Scanning...';

  for (const mod of modulesToRun) {
    setCardState(mod.cardId, 'loading', {
      badgeText: 'Running',
      source: 'Querying...',
      timestamp: '-'
    });
    const body = getCardBody(mod.cardId);
    clearEl(body);
    body.appendChild(el('p', { className: 'muted', text: 'Running real-time lookup...' }));
  }

  try {
    await Promise.allSettled(modulesToRun.map((m) => runModule(m, target, consent)));
    const resolvedName =
      Object.values(scanState.modules).find((m) => m?.target)?.target || target;
    computeRiskSummary(resolvedName);
  } finally {
    runBtn.disabled = false;
    runBtn.textContent = 'Run full scan';
    const activeNavBtn = document.querySelector(`.nav[data-view="${scanState.activeView}"]`);
    if (selBtn && activeNavBtn?.getAttribute('data-mod')) {
      selBtn.disabled = false;
    }
  }
}

function wireNavigation() {
  const rail = document.querySelector('.rail');
  const menuBtn = document.getElementById('mobile-menu-btn');
  if (menuBtn && rail) {
    menuBtn.addEventListener('click', () => {
      const isOpen = rail.classList.toggle('open');
      menuBtn.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
    });
  }

  document.querySelectorAll('.nav[data-view]').forEach((btn) => {
    btn.addEventListener('click', () => {
      switchView(btn.getAttribute('data-view'));
    });
  });

  document.querySelectorAll('.mod[data-jump]').forEach((btn) => {
    btn.addEventListener('click', () => {
      switchView(btn.getAttribute('data-jump'));
    });
  });

  document.querySelectorAll('.back-summary-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchView('view-summary'));
  });

  document.querySelectorAll('.single-scan-btn[data-module]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const modId = btn.getAttribute('data-module');
      const mod = MOD_BY_ID[modId];
      if (mod) {
        switchView(mod.cardId);
        executeScan([mod]);
      }
    });
  });

  document.getElementById('scan-selected-btn')?.addEventListener('click', () => {
    const activeNavBtn = document.querySelector(`.nav[data-view="${scanState.activeView}"]`);
    const activeModId = activeNavBtn?.getAttribute('data-mod');
    if (activeModId && MOD_BY_ID[activeModId]) {
      executeScan([MOD_BY_ID[activeModId]]);
    }
  });

  switchView('view-summary');
}

function wireThemeToggle() {
  const btn = document.getElementById('theme-toggle');
  const saved = localStorage.getItem('secops-theme');
  if (saved === 'light' || saved === 'dark') {
    document.documentElement.setAttribute('data-theme', saved);
  }
  const syncLabel = () => {
    const isDark =
      document.documentElement.dataset.theme === 'dark' ||
      (!document.documentElement.dataset.theme &&
        window.matchMedia('(prefers-color-scheme: dark)').matches);
    btn.setAttribute('aria-pressed', isDark ? 'true' : 'false');
    btn.textContent = isDark ? 'Switch to Light theme' : 'Switch to Dark theme';
  };
  syncLabel();
  btn.addEventListener('click', () => {
    const isDark =
      document.documentElement.dataset.theme === 'dark' ||
      (!document.documentElement.dataset.theme &&
        window.matchMedia('(prefers-color-scheme: dark)').matches);
    const next = isDark ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    localStorage.setItem('secops-theme', next);
    syncLabel();
  });
}

function wireLogPanel() {
  document.getElementById('clear-log-btn')?.addEventListener('click', () => {
    scanState.logs = [];
    renderLogTable();
  });
}

function wirePasswordLab() {
  const pwInput = document.getElementById('pw-input');
  const hashSelect = document.getElementById('pw-hash-type');
  const hibpBtn = document.getElementById('pw-hibp-btn');

  const update = () => {
    const res = analyzePassword(pwInput.value, hashSelect.value);
    document.getElementById('pw-score').textContent = res.empty ? '-' : `${res.score} / 4`;
    document.getElementById('pw-entropy').textContent = res.empty ? '-' : res.keyspace.label;
    document.getElementById('pw-crack').textContent = res.crackTime;
    document.getElementById('pw-assumption').textContent = res.assumption;

    const fb = document.getElementById('pw-feedback');
    if (res.empty) {
      fb.textContent = 'Enter a password above to analyze locally.';
    } else {
      const parts = [];
      if (res.feedback?.warning) parts.push(`Warning: ${res.feedback.warning}`);
      if (res.feedback?.suggestions?.length) parts.push(`Suggestions: ${res.feedback.suggestions.join(' ')}`);
      fb.textContent = parts.join(' | ') || 'No obvious dictionary/pattern weaknesses detected by zxcvbn.';
    }
  };

  pwInput.addEventListener('input', update);
  hashSelect.addEventListener('change', update);
  hibpBtn.addEventListener('click', async () => {
    const out = document.getElementById('pw-hibp-result');
    out.textContent = 'Querying HIBP range API (first 5 SHA-1 chars only)...';
    const res = await checkHibpKAnonymity(pwInput.value);
    if (!res.ok) {
      out.textContent = res.error;
    } else if (res.pwned) {
      out.textContent = `EXPOSED: Found ${res.count.toLocaleString('en-US')} times in public breaches (prefix ${res.prefixSent} sent).`;
    } else {
      out.textContent = `Not found in HaveIBeenPwned corpus (prefix ${res.prefixSent} sent).`;
    }
  });
}

function wireCryptoAndJwt() {
  const input = document.getElementById('hash-input');
  const hmacKey = document.getElementById('hmac-key');
  const hashResults = document.getElementById('hash-results');

  document.getElementById('hash-run-btn').addEventListener('click', async () => {
    const text = input.value;
    const hashes = await computeAllHashes(text);
    const entries = Object.entries(hashes);
    if (hmacKey.value) {
      entries.push(['HMAC-SHA256', await hmacSha256(hmacKey.value, text)]);
    }

    clearEl(hashResults);
    for (const [alg, hex] of entries) {
      const copyBtn = el('button', { type: 'button', className: 'btn sm', text: 'Copy' });
      copyBtn.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(hex);
          copyBtn.textContent = 'Copied';
          setTimeout(() => { copyBtn.textContent = 'Copy'; }, 1200);
        } catch {
          copyBtn.textContent = 'Select & Copy';
        }
      });
      hashResults.appendChild(
        el('div', { className: 'hash-row' }, [
          el('span', { className: 'hash-alg', text: alg }),
          el('span', { className: 'hash-val', text: hex }),
          copyBtn
        ])
      );
    }
  });

  const b64Input = document.getElementById('b64-input');
  const b64Out = document.getElementById('b64-results');
  document.getElementById('b64-encode-btn').addEventListener('click', () => {
    b64Out.textContent = base64EncodeUtf8(b64Input.value);
  });
  document.getElementById('b64-decode-btn').addEventListener('click', () => {
    try {
      b64Out.textContent = base64DecodeUtf8(b64Input.value);
    } catch {
      b64Out.textContent = 'Base64 Decode Error: Paste a valid Base64 string only (for example: QWRtaW5AMTIz), not a multi-line hash output.';
    }
  });

  const jwtInput = document.getElementById('jwt-input');
  const jwtOut = document.getElementById('jwt-results');
  document.getElementById('jwt-decode-btn').addEventListener('click', () => {
    const res = decodeJwt(jwtInput.value);
    if (!res.ok) {
      jwtOut.textContent = `JWT Error: ${res.error}`;
      return;
    }
    const lines = [
      res.signatureNotice,
      `Validity: ${res.validityStatus}`,
      res.warnings.length ? `Warnings:\n- ${res.warnings.join('\n- ')}` : 'Warnings: None',
      `Header:\n${JSON.stringify(res.header, null, 2)}`,
      `Payload:\n${JSON.stringify(res.payload, null, 2)}`,
      `Timestamps: iat=${res.claims.iat?.iso || '-'} | nbf=${res.claims.nbf?.iso || '-'} | exp=${res.claims.exp?.iso || '-'}`
    ];
    jwtOut.textContent = lines.join('\n\n');
  });
}

function wireCidr() {
  const form = document.getElementById('cidr-form');
  const input = document.getElementById('cidr-input');
  const errBox = document.getElementById('cidr-error');

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const res = calculateCidr(input.value);
    if (!res.ok) {
      errBox.textContent = res.error;
      errBox.classList.remove('hidden');
      return;
    }
    errBox.classList.add('hidden');
    document.getElementById('cidr-network').textContent = res.network;
    document.getElementById('cidr-broadcast').textContent = res.broadcast;
    document.getElementById('cidr-netmask').textContent = res.netmask;
    document.getElementById('cidr-wildcard').textContent = res.wildcardMask;
    document.getElementById('cidr-first').textContent = res.firstUsable;
    document.getElementById('cidr-last').textContent = res.lastUsable;
    document.getElementById('cidr-total').textContent = res.totalHosts;
    document.getElementById('cidr-usable').textContent = res.usableHosts;
    document.getElementById('cidr-note').textContent = res.note || '';
  });
}

function wireIocExtractor() {
  const input = document.getElementById('ioc-input');
  const results = document.getElementById('ioc-results');
  if (!input || !results) return;

  const render = (defang) => {
    const iocs = extractIocs(input.value);
    clearEl(results);
    if (iocs.totalCount === 0) {
      results.appendChild(el('p', { className: 'muted', text: 'No IPv4s, domains, URLs, emails, CVEs, or hashes found.' }));
      return;
    }

    results.appendChild(
      kvGrid([
        ['IPv4s', String(iocs.ipv4s.length)],
        ['Domains', String(iocs.domains.length)],
        ['URLs', String(iocs.urls.length)],
        ['CVEs / Hashes', String(iocs.cves.length + iocs.sha256.length + iocs.md5.length)]
      ])
    );

    const rows = [
      ...iocs.ipv4s.map((v) => ['IPv4', defang ? defangValue(v) : v, v]),
      ...iocs.domains.map((v) => ['Domain', defang ? defangValue(v) : v, v]),
      ...iocs.urls.map((v) => ['URL', defang ? defangValue(v) : v, v]),
      ...iocs.emails.map((v) => ['Email', defang ? defangValue(v) : v, null]),
      ...iocs.cves.map((v) => ['CVE', v, null]),
      ...iocs.sha256.map((v) => ['SHA-256', v, null]),
      ...iocs.md5.map((v) => ['MD5', v, null])
    ];

    const wrap = el('div', { className: 'table-wrap' });
    const table = el('table', { className: 'data-table' });
    const thead = el('thead', {}, el('tr', {}, [el('th', { text: 'Type' }), el('th', { text: 'Value' }), el('th', { text: 'Action' })]));
    const tbody = el('tbody');
    for (const [kind, displayVal, scanTarget] of rows) {
      const actionCell = el('td');
      if (scanTarget && (kind === 'IPv4' || kind === 'Domain')) {
        const scanBtn = el('button', { type: 'button', className: 'btn sm', text: 'Load in Target' });
        scanBtn.addEventListener('click', () => {
          document.getElementById('target-input').value = scanTarget;
          switchView('view-summary');
        });
        actionCell.appendChild(scanBtn);
      } else {
        actionCell.textContent = '-';
      }
      tbody.appendChild(el('tr', {}, [el('td', { className: 'mono', text: kind }), el('td', { className: 'mono', text: displayVal }), actionCell]));
    }
    table.appendChild(thead);
    table.appendChild(tbody);
    wrap.appendChild(table);
    results.appendChild(wrap);
  };

  document.getElementById('ioc-extract-btn')?.addEventListener('click', () => render(false));
  document.getElementById('ioc-defang-btn')?.addEventListener('click', () => render(true));
}

const initialCardBodies = new Map();

function resetAllToIdle() {
  const input = document.getElementById('target-input');
  if (input) input.value = '';
  const consentBox = document.getElementById('port-consent');
  if (consentBox) consentBox.checked = false;
  showTargetError(null);

  scanState.target = null;
  scanState.consent = false;
  scanState.modules = {};
  scanState.summary = null;
  scanState.logs = [];
  renderLogTable();

  for (const mod of MODULES) {
    setCardState(mod.cardId, 'idle', {
      badgeText: 'Idle',
      source: '-',
      timestamp: '-'
    });
    const body = getCardBody(mod.cardId);
    const snapshot = initialCardBodies.get(mod.cardId);
    if (body && snapshot) {
      clearEl(body);
      for (const child of Array.from(snapshot.cloneNode(true).childNodes)) {
        body.appendChild(child);
      }
    }
  }

  // Reset Risk Summary Hero & Findings
  document.getElementById('summary-target').textContent = '-';
  document.getElementById('summary-modules').textContent = `0 of ${MODULES.length}`;
  document.getElementById('summary-time').textContent = '-';
  document.getElementById('summary-score').textContent = '-';
  document.getElementById('summary-rating').textContent = 'No scan yet';
  const arcEl = document.getElementById('arc');
  if (arcEl) {
    arcEl.style.strokeDashoffset = '578';
    arcEl.style.stroke = 'var(--accent)';
  }
  const sumDot = document.querySelector('[data-dot="summary"]');
  if (sumDot) sumDot.className = 'dot';

  const findingsBox = document.getElementById('summary-findings');
  if (findingsBox) {
    clearEl(findingsBox);
    findingsBox.appendChild(
      el('div', { className: 'empty' }, [
        el('span', { className: 'ic', text: '🛰️' }),
        el('div', {}, 'No findings yet. Enter a target, then pick a module from the sidebar or choose Run full scan.')
      ])
    );
  }

  // Reset client-side lab inputs and outputs
  for (const id of ['pw-input', 'hash-input', 'hmac-key', 'b64-input', 'jwt-input', 'cidr-input', 'ioc-input']) {
    const node = document.getElementById(id);
    if (node) node.value = '';
  }
  for (const id of ['pw-score', 'pw-entropy', 'pw-crack', 'pw-assumption', 'b64-results', 'jwt-results', 'cidr-network', 'cidr-broadcast', 'cidr-netmask', 'cidr-wildcard', 'cidr-first', 'cidr-last', 'cidr-total', 'cidr-usable']) {
    const node = document.getElementById(id);
    if (node) node.textContent = '-';
  }
  document.getElementById('pw-feedback').textContent = 'Enter a password above to analyze locally.';
  document.getElementById('pw-hibp-result').textContent = 'HIBP k-anonymity check sends only the first 5 characters of SHA-1.';
  const hashRes = document.getElementById('hash-results');
  if (hashRes) {
    clearEl(hashRes);
    hashRes.appendChild(el('p', { className: 'muted', text: 'Click "Compute Hashes" to see MD5, SHA-1, SHA-256, SHA-384, and SHA-512.' }));
  }
  document.getElementById('cidr-error')?.classList.add('hidden');
  document.getElementById('cidr-note').textContent = '';
  const iocRes = document.getElementById('ioc-results');
  if (iocRes) {
    clearEl(iocRes);
    iocRes.appendChild(el('p', { className: 'muted', text: 'Paste text above and click "Extract IOCs".' }));
  }
}

function init() {
  for (const mod of MODULES) {
    const body = getCardBody(mod.cardId);
    if (body) initialCardBodies.set(mod.cardId, body.cloneNode(true));
  }

  document.getElementById('scan-form').addEventListener('submit', (e) => {
    e.preventDefault();
    executeScan(MODULES);
  });
  document.getElementById('clear-all-btn')?.addEventListener('click', resetAllToIdle);
  document.getElementById('export-json-btn').addEventListener('click', () => exportReportJson(scanState));
  document.getElementById('print-pdf-btn').addEventListener('click', () => printReport(scanState));

  wireNavigation();
  wireThemeToggle();
  wireLogPanel();
  wirePasswordLab();
  wireCryptoAndJwt();
  wireCidr();
  wireIocExtractor();
}

init();
