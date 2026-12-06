import dns from 'node:dns';
import net from 'node:net';

function ipv4ToUint32(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return null;
  }
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

function inCidr4(ipUint, baseStr, prefixLen) {
  const base = ipv4ToUint32(baseStr);
  const mask = prefixLen === 0 ? 0 : (~((1 << (32 - prefixLen)) - 1)) >>> 0;
  return (ipUint & mask) === (base & mask);
}

const BLOCKED_V4_RANGES = [
  ['10.0.0.0', 8, 'private RFC1918 (10.0.0.0/8)'],
  ['172.16.0.0', 12, 'private RFC1918 (172.16.0.0/12)'],
  ['192.168.0.0', 16, 'private RFC1918 (192.168.0.0/16)'],
  ['127.0.0.0', 8, 'loopback (127.0.0.0/8)'],
  ['169.254.0.0', 16, 'link-local / cloud metadata (169.254.0.0/16)'],
  ['100.64.0.0', 10, 'CGNAT (100.64.0.0/10)'],
  ['0.0.0.0', 8, 'unspecified / this-network (0.0.0.0/8)'],
  ['224.0.0.0', 4, 'multicast (224.0.0.0/4)'],
  ['240.0.0.0', 4, 'reserved / broadcast (240.0.0.0/4)']
];

export function checkBlockedIPv4(ip) {
  const uint = ipv4ToUint32(ip);
  if (uint === null) return 'invalid IPv4';
  for (const [base, prefix, label] of BLOCKED_V4_RANGES) {
    if (inCidr4(uint, base, prefix)) return label;
  }
  return null;
}

/**
 * Parse an IPv6 address (with optional %zone) into a 128-bit BigInt.
 * Supports embedded IPv4 tail (e.g. ::ffff:127.0.0.1).
 */
export function ipv6ToBigInt(rawIp) {
  const ip = rawIp.split('%')[0].toLowerCase();
  if (!net.isIPv6(ip)) return null;

  let working = ip;
  // Convert embedded IPv4 suffix if present
  const lastColon = working.lastIndexOf(':');
  const tail = working.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = ipv4ToUint32(tail);
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const parts = working.split('::');
  if (parts.length > 2) return null;

  const left = parts[0] ? parts[0].split(':') : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (parts.length === 1 && left.length !== 8) return null;
  if (parts.length === 2 && missing < 0) return null;

  const groups = [
    ...left,
    ...Array(parts.length === 2 ? missing : 0).fill('0'),
    ...right
  ];

  let result = 0n;
  for (const g of groups) {
    const val = BigInt(parseInt(g || '0', 16));
    result = (result << 16n) | val;
  }
  return result;
}

function uint32ToIpv4(uint) {
  return [
    (uint >>> 24) & 0xff,
    (uint >>> 16) & 0xff,
    (uint >>> 8) & 0xff,
    uint & 0xff
  ].join('.');
}

export function checkBlockedIPv6(ip) {
  const val = ipv6ToBigInt(ip);
  if (val === null) return 'invalid IPv6';

  if (val === 0n) return 'unspecified IPv6 (::)';
  if (val === 1n) return 'loopback IPv6 (::1)';

  // fc00::/7 -> top 7 bits === 1111110 (0xfc or 0xfd in top byte)
  const topByte = Number((val >> 120n) & 0xffn);
  if ((topByte & 0xfe) === 0xfc) return 'unique local IPv6 (fc00::/7)';

  // fe80::/10 -> top 10 bits === 1111111010 (0xfe80..0xfebf)
  const top16 = Number((val >> 112n) & 0xffffn);
  if ((top16 & 0xffc0) === 0xfe80) return 'link-local IPv6 (fe80::/10)';

  // ff00::/8 -> multicast
  if (topByte === 0xff) return 'multicast IPv6 (ff00::/8)';

  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  const upper96 = val >> 32n;
  if (upper96 === 0xffffn) {
    const v4Str = uint32ToIpv4(Number(val & 0xffffffffn));
    const v4Reason = checkBlockedIPv4(v4Str);
    if (v4Reason) return `IPv4-mapped IPv6 (${v4Reason})`;
  }

  // ::/96 (IPv4-compatible IPv6, excluding :: and ::1 already checked)
  if (upper96 === 0n) {
    const v4Str = uint32ToIpv4(Number(val & 0xffffffffn));
    const v4Reason = checkBlockedIPv4(v4Str);
    if (v4Reason) return `IPv4-compatible IPv6 (${v4Reason})`;
  }

  // 2002::/16 (6to4 embedding IPv4 in bits 16..47)
  if (top16 === 0x2002) {
    const embeddedV4 = Number((val >> 80n) & 0xffffffffn);
    const v4Str = uint32ToIpv4(embeddedV4);
    const v4Reason = checkBlockedIPv4(v4Str);
    if (v4Reason) return `6to4 embedded IPv4 (${v4Reason})`;
  }

  return null;
}

export function isBlockedIp(ip) {
  if (net.isIPv4(ip)) return checkBlockedIPv4(ip);
  if (net.isIPv6(ip)) return checkBlockedIPv6(ip);
  return 'unrecognized IP format';
}

export function isBlockedHostname(hostname) {
  const h = hostname.toLowerCase().replace(/\.+$/, '');
  if (
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h.endsWith('.local') ||
    h === 'metadata.google.internal' ||
    h.endsWith('.internal')
  ) {
    return `restricted hostname (${h})`;
  }
  return null;
}

/**
 * Verify a target (domain, IPv4, or IPv6) is safe against SSRF.
 * Resolves hostnames via DNS and rejects if ANY resolved IP is private/reserved/metadata.
 * @param {string} target
 * @param {(host: string, opts: { all: true }) => Promise<Array<{ address: string, family: number }>>} [lookupFn]
 */
export async function checkSsrfTarget(target, lookupFn = dns.promises.lookup) {
  const clean = String(target || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!clean) {
    return { allowed: false, reason: 'empty target', ips: [] };
  }

  const hostReason = isBlockedHostname(clean);
  if (hostReason) {
    return { allowed: false, reason: hostReason, ips: [] };
  }

  if (net.isIP(clean)) {
    const ipReason = isBlockedIp(clean);
    if (ipReason) {
      return { allowed: false, reason: ipReason, ips: [clean] };
    }
    return { allowed: true, reason: null, ips: [clean] };
  }

  try {
    const records = await lookupFn(clean, { all: true });
    if (!records || records.length === 0) {
      return { allowed: true, reason: null, ips: [], unresolved: true };
    }
    const ips = records.map((r) => r.address);
    for (const ip of ips) {
      const ipReason = isBlockedIp(ip);
      if (ipReason) {
        return {
          allowed: false,
          reason: `hostname resolved to blocked IP ${ip} (${ipReason})`,
          ips
        };
      }
    }
    return { allowed: true, reason: null, ips };
  } catch (err) {
    if (err.code === 'ENOTFOUND' || err.code === 'ENODATA') {
      // Unresolved domain: safe from connecting to private IP, route handles no-data cleanly
      return { allowed: true, reason: null, ips: [], unresolved: true };
    }
    return {
      allowed: false,
      reason: `DNS verification failed (${err.code || err.message})`,
      ips: []
    };
  }
}

/**
 * Express middleware enforcing SSRF protection on req.validatedTarget.
 */
export async function ssrfMiddleware(req, res, next) {
  const target = req.validatedTarget?.target;
  const check = await checkSsrfTarget(target);
  if (!check.allowed) {
    return res.status(403).json({
      module: req.baseUrl?.replace('/api/', '') || 'ssrf',
      target,
      status: 'error',
      source: 'ssrf-guard',
      timestamp: new Date().toISOString(),
      data: null,
      error: 'blocked',
      message: `SSRF protection blocked target: ${check.reason}`
    });
  }
  req.resolvedIps = check.ips;
  req.targetUnresolved = Boolean(check.unresolved);
  next();
}
