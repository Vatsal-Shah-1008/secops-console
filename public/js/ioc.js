const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const URL_RE = /\bhttps?:\/\/[^\s"'<>)\]]+/gi;
const EMAIL_RE = /\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b/gi;
const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;
const SHA256_RE = /\b[a-f0-9]{64}\b/gi;
const MD5_RE = /\b[a-f0-9]{32}\b/gi;
const DOMAIN_RE = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b/gi;

export function refangText(raw) {
  return String(raw || '')
    .replace(/hxxps?:\/\//gi, (m) => (m.toLowerCase().startsWith('hxxps') ? 'https://' : 'http://'))
    .replace(/\[\.\]/g, '.')
    .replace(/\(\.\)/g, '.')
    .replace(/\[@\]/g, '@')
    .replace(/\[:\]/g, ':');
}

export function defangValue(val) {
  return String(val || '')
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/\./g, '[.]')
    .replace(/@/g, '[@]');
}

function uniqSorted(arr) {
  return [...new Set(arr)].sort();
}

/**
 * Extract unique IOCs from raw logs, emails, or threat intel text.
 * Supports defanged inputs (e.g. hxxps://evil[.]com).
 */
export function extractIocs(rawText) {
  const normalized = refangText(rawText);

  const urls = uniqSorted(normalized.match(URL_RE) || []);
  const emails = uniqSorted((normalized.match(EMAIL_RE) || []).map((e) => e.toLowerCase()));
  const ipv4s = uniqSorted(normalized.match(IPV4_RE) || []);
  const cves = uniqSorted((normalized.match(CVE_RE) || []).map((c) => c.toUpperCase()));
  const sha256 = uniqSorted((normalized.match(SHA256_RE) || []).map((h) => h.toLowerCase()));
  const md5 = uniqSorted((normalized.match(MD5_RE) || []).map((h) => h.toLowerCase()));

  // Extract domains, excluding pure filenames or already-captured email suffixes if wanted? Keep clean hostnames!
  const emailDomains = new Set(emails.map((e) => e.split('@')[1]));
  const rawDomains = (normalized.match(DOMAIN_RE) || []).map((d) => d.toLowerCase());
  const fileExts = new Set(['json', 'txt', 'xml', 'html', 'js', 'css', 'png', 'jpg', 'pdf', 'log', 'env']);
  const domains = uniqSorted(
    rawDomains.filter((d) => {
      const tld = d.split('.').pop();
      if (fileExts.has(tld)) return false;
      return true;
    })
  );

  // Merge domains from URLs and emails too
  for (const u of urls) {
    try {
      const host = new URL(u).hostname.toLowerCase();
      if (host && !/^\d+\.\d+\.\d+\.\d+$/.test(host) && !domains.includes(host)) {
        domains.push(host);
      }
    } catch {
      // ignore invalid url
    }
  }
  for (const ed of emailDomains) {
    if (!domains.includes(ed)) domains.push(ed);
  }
  domains.sort();

  return {
    ipv4s,
    domains,
    urls,
    emails,
    cves,
    sha256,
    md5,
    totalCount: ipv4s.length + domains.length + urls.length + emails.length + cves.length + sha256.length + md5.length
  };
}
