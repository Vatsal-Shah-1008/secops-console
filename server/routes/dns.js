import { Router } from 'express';
import { queryDoh as defaultQueryDoh } from '../lib/doh.js';

const RECORD_TYPES = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA', 'CNAME', 'CAA'];
const DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'mail'];
const DNS_TYPE_NAMES = {
  1: 'A',
  2: 'NS',
  5: 'CNAME',
  6: 'SOA',
  15: 'MX',
  16: 'TXT',
  28: 'AAAA',
  46: 'RRSIG',
  48: 'DNSKEY',
  43: 'DS',
  257: 'CAA'
};

function cleanTxtValue(raw) {
  if (typeof raw !== 'string') return '';
  // DoH TXT answers may contain multiple quoted segments: "\"part1\" \"part2\""
  const segments = [];
  const regex = /"((?:[^"\\]|\\.)*)"/g;
  let match;
  while ((match = regex.exec(raw)) !== null) {
    segments.push(match[1].replace(/\\"/g, '"'));
  }
  if (segments.length > 0) return segments.join('');
  return raw.replace(/^"|"$/g, '');
}

function analyzeSpf(txtValues) {
  const spfRecords = txtValues.filter((v) => v.toLowerCase().startsWith('v=spf1'));
  if (spfRecords.length === 0) {
    return {
      present: false,
      records: [],
      status: 'missing',
      severity: 'medium',
      note: 'Missing SPF record — domain may be vulnerable to email spoofing.'
    };
  }
  if (spfRecords.length > 1) {
    return {
      present: true,
      records: spfRecords,
      status: 'invalid',
      severity: 'medium',
      note: 'Multiple SPF records found (RFC 7208 permits only one).'
    };
  }
  const rec = spfRecords[0];
  if (/\+all\b/i.test(rec)) {
    return {
      present: true,
      records: spfRecords,
      status: 'weak',
      severity: 'high',
      note: 'SPF uses "+all", allowing any server on the internet to send email for this domain.'
    };
  }
  if (/\?all\b/i.test(rec)) {
    return {
      present: true,
      records: spfRecords,
      status: 'weak',
      severity: 'medium',
      note: 'SPF uses "?all" (neutral), providing no spoofing protection.'
    };
  }
  if (/~all\b/i.test(rec)) {
    return {
      present: true,
      records: spfRecords,
      status: 'softfail',
      severity: 'low',
      note: 'SPF uses "~all" (softfail); consider "-all" once all senders are verified.'
    };
  }
  if (/-all\b/i.test(rec)) {
    return {
      present: true,
      records: spfRecords,
      status: 'strong',
      severity: 'ok',
      note: 'SPF enforces strict "-all" fail policy.'
    };
  }
  return {
    present: true,
    records: spfRecords,
    status: 'incomplete',
    severity: 'medium',
    note: 'SPF record lacks an explicit "all" mechanism.'
  };
}

function analyzeDmarc(txtValues) {
  const dmarcRecords = txtValues.filter((v) => v.toLowerCase().startsWith('v=dmarc1'));
  if (dmarcRecords.length === 0) {
    return {
      present: false,
      record: null,
      policy: null,
      status: 'missing',
      severity: 'medium',
      note: 'Missing DMARC record at _dmarc.<domain>.'
    };
  }
  const rec = dmarcRecords[0];
  const pMatch = rec.match(/(?:^|;|\s)p=([a-z]+)/i);
  const policy = pMatch ? pMatch[1].toLowerCase() : null;
  if (policy === 'reject') {
    return {
      present: true,
      record: rec,
      policy,
      status: 'strong',
      severity: 'ok',
      note: 'DMARC policy is "reject".'
    };
  }
  if (policy === 'quarantine') {
    return {
      present: true,
      record: rec,
      policy,
      status: 'moderate',
      severity: 'low',
      note: 'DMARC policy is "quarantine".'
    };
  }
  return {
    present: true,
    record: rec,
    policy: policy || 'unknown',
    status: 'weak',
    severity: 'medium',
    note: `DMARC policy is "${policy || 'unknown'}" (monitoring only; does not block spoofed mail).`
  };
}

function detectEmailProviders(mxRecords) {
  const providers = new Set();
  for (const r of mxRecords) {
    const val = (r.value || '').toLowerCase();
    if (val.includes('google.com') || val.includes('googlemail.com')) providers.add('Google Workspace');
    else if (val.includes('protection.outlook.com') || val.includes('hotmail.com')) providers.add('Microsoft 365');
    else if (val.includes('protonmail.ch') || val.includes('proton.ch')) providers.add('Proton Mail');
    else if (val.includes('zoho.com') || val.includes('zoho.in') || val.includes('zoho.eu')) providers.add('Zoho Mail');
    else if (val.includes('amazonses.com')) providers.add('Amazon SES');
    else if (val.includes('mx.cloudflare.net')) providers.add('Cloudflare Email Routing');
    else if (val.includes('mimecast.com')) providers.add('Mimecast');
    else if (val.includes('pphosted.com')) providers.add('Proofpoint');
    else if (val.includes('hostinger.com')) providers.add('Hostinger Mail');
  }
  return [...providers];
}

export function createDnsRouter({ queryDoh = defaultQueryDoh } = {}) {
  const router = Router();

  router.get('/', async (req, res) => {
    const { target, type } = req.validatedTarget;
    const timestamp = new Date().toISOString();

    if (type !== 'domain') {
      return res.json({
        module: 'dns',
        target,
        status: 'success',
        source: 'DoH (N/A for IP)',
        timestamp,
        data: {
          available: false,
          reason: 'Not available: DNS and email security records apply to domain names, not IP addresses.'
        },
        error: null
      });
    }

    try {
      const queries = await Promise.allSettled([
        ...RECORD_TYPES.map((rtype) => queryDoh(target, rtype).then((r) => ({ key: rtype, ...r }))),
        queryDoh(target, 'DNSKEY').then((r) => ({ key: 'DNSKEY', ...r })),
        queryDoh(target, 'DS').then((r) => ({ key: 'DS', ...r })),
        queryDoh(`_dmarc.${target}`, 'TXT').then((r) => ({ key: 'DMARC', ...r })),
        queryDoh(`_mta-sts.${target}`, 'TXT').then((r) => ({ key: 'MTASTS', ...r })),
        queryDoh(`_smtp._tls.${target}`, 'TXT').then((r) => ({ key: 'TLSRPT', ...r })),
        queryDoh(`default._bimi.${target}`, 'TXT').then((r) => ({ key: 'BIMI', ...r })),
        ...DKIM_SELECTORS.map((sel) =>
          queryDoh(`${sel}._domainkey.${target}`, 'TXT').then((r) => ({ key: `DKIM:${sel}`, sel, ...r }))
        )
      ]);

      const succeeded = queries.filter((q) => q.status === 'fulfilled').map((q) => q.value);
      if (succeeded.length === 0) {
        const firstErr = queries[0]?.reason;
        const code = firstErr?.code || 'upstream API failed';
        return res.status(502).json({
          module: 'dns',
          target,
          status: 'error',
          source: 'Cloudflare DoH / Google DoH',
          timestamp,
          data: null,
          error: code,
          message: firstErr?.message || 'All DNS-over-HTTPS queries failed.'
        });
      }

      const sourcesUsed = [...new Set(succeeded.map((s) => s.source))];
      const byKey = Object.fromEntries(succeeded.map((s) => [s.key, s]));

      const records = [];
      const seenRecords = new Set();
      for (const rtype of RECORD_TYPES) {
        const entry = byKey[rtype];
        if (!entry) continue;
        for (const ans of entry.answers) {
          const actualType = DNS_TYPE_NAMES[ans.type] || rtype;
          const value = actualType === 'TXT' ? cleanTxtValue(ans.data) : ans.data;
          const dedupKey = `${actualType}|${ans.name}|${value}`;
          if (seenRecords.has(dedupKey)) continue;
          seenRecords.add(dedupKey);
          records.push({
            type: actualType,
            name: ans.name,
            ttl: ans.TTL,
            value,
            securityNote:
              actualType === 'TXT' && value.toLowerCase().startsWith('v=spf1')
                ? analyzeSpf([value]).status
                : null
          });
        }
      }

      const txtValues = (byKey.TXT?.answers || []).map((a) => cleanTxtValue(a.data));
      const dmarcValues = (byKey.DMARC?.answers || []).map((a) => cleanTxtValue(a.data));

      const spf = analyzeSpf(txtValues);
      const dmarc = analyzeDmarc(dmarcValues);

      const dkimResults = DKIM_SELECTORS.map((sel) => {
        const entry = byKey[`DKIM:${sel}`];
        const recs = (entry?.answers || []).map((a) => cleanTxtValue(a.data)).filter(Boolean);
        return {
          selector: sel,
          host: `${sel}._domainkey.${target}`,
          found: recs.length > 0,
          records: recs
        };
      });

      const dnskeyCount = byKey.DNSKEY?.answers?.length || 0;
      const dsCount = byKey.DS?.answers?.length || 0;
      const adFlag = Boolean(byKey.A?.ad || byKey.SOA?.ad || byKey.NS?.ad);
      const dnssec = {
        adFlag,
        hasDnskey: dnskeyCount > 0,
        hasDs: dsCount > 0,
        enabled: adFlag || dnskeyCount > 0 || dsCount > 0
      };

      const hasCaa = records.some((r) => r.type === 'CAA');
      const mtaStsVals = (byKey.MTASTS?.answers || []).map((a) => cleanTxtValue(a.data)).filter((v) => /^v=STSv1/i.test(v));
      const tlsRptVals = (byKey.TLSRPT?.answers || []).map((a) => cleanTxtValue(a.data)).filter((v) => /^v=TLSRPTv1/i.test(v));
      const bimiVals = (byKey.BIMI?.answers || []).map((a) => cleanTxtValue(a.data)).filter((v) => /^v=BIMI1/i.test(v));
      const mxProviders = detectEmailProviders(records.filter((r) => r.type === 'MX'));

      const securityChecks = [
        {
          check: 'SPF',
          status: spf.status,
          severity: spf.severity,
          detail: spf.note
        },
        {
          check: 'DMARC',
          status: dmarc.status,
          severity: dmarc.severity,
          detail: dmarc.note
        },
        {
          check: 'MTA-STS',
          status: mtaStsVals.length > 0 ? 'present' : 'missing',
          severity: mtaStsVals.length > 0 ? 'ok' : 'low',
          detail: mtaStsVals.length > 0 ? mtaStsVals[0] : 'No _mta-sts TXT record (SMTP TLS enforcement policy not published).'
        },
        {
          check: 'TLS-RPT',
          status: tlsRptVals.length > 0 ? 'present' : 'missing',
          severity: 'ok',
          detail: tlsRptVals.length > 0 ? tlsRptVals[0] : 'No _smtp._tls TLS reporting record.'
        },
        {
          check: 'BIMI',
          status: bimiVals.length > 0 ? 'present' : 'missing',
          severity: 'ok',
          detail: bimiVals.length > 0 ? bimiVals[0] : 'No default._bimi brand indicator record.'
        },
        {
          check: 'CAA',
          status: hasCaa ? 'present' : 'missing',
          severity: hasCaa ? 'ok' : 'low',
          detail: hasCaa
            ? 'CAA record restricts which certificate authorities may issue certs.'
            : 'No CAA record found — any public CA can issue certificates if domain validation succeeds.'
        },
        {
          check: 'DNSSEC',
          status: dnssec.adFlag ? 'validated' : dnssec.enabled ? 'partial' : 'unsigned',
          severity: dnssec.adFlag ? 'ok' : 'low',
          detail: dnssec.adFlag
            ? 'DoH resolver returned AD (Authenticated Data) flag.'
            : 'DNSSEC AD flag not set (zone unsigned or chain incomplete).'
        }
      ];

      return res.json({
        module: 'dns',
        target,
        status: 'success',
        source: sourcesUsed.join(', '),
        timestamp,
        data: {
          available: true,
          records,
          dnssec,
          spf,
          dmarc,
          emailProviders: mxProviders,
          mtaSts: mtaStsVals[0] || null,
          tlsRpt: tlsRptVals[0] || null,
          bimi: bimiVals[0] || null,
          dkim: {
            selectorsChecked: DKIM_SELECTORS,
            results: dkimResults,
            foundCount: dkimResults.filter((d) => d.found).length,
            note: 'DKIM selectors cannot be fully enumerated; only common selectors were checked.'
          },
          securityChecks
        },
        error: null
      });
    } catch (err) {
      return res.status(502).json({
        module: 'dns',
        target,
        status: 'error',
        source: 'Cloudflare DoH / Google DoH',
        timestamp,
        data: null,
        error: err.code || 'upstream API failed',
        message: err.message || 'DNS lookup failed.'
      });
    }
  });

  return router;
}

export default createDnsRouter();
