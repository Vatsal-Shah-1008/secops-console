function parseIpv4ToUint32(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const oct = Number(p);
    if (oct < 0 || oct > 255) return null;
    num = (num * 256) + oct;
  }
  return num >>> 0;
}

function uint32ToIpv4(uint) {
  return [
    (uint >>> 24) & 0xff,
    (uint >>> 16) & 0xff,
    (uint >>> 8) & 0xff,
    uint & 0xff
  ].join('.');
}

function parseIpv6ToBigInt(rawIp) {
  const ip = rawIp.toLowerCase();
  if (!ip.includes(':') || ip.includes('%')) return null;
  const parts = ip.split('::');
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
  if (groups.length !== 8) return null;

  let val = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    val = (val << 16n) | BigInt(parseInt(g, 16));
  }
  return val;
}

function bigIntToExpandedIpv6(val) {
  const groups = [];
  for (let i = 7; i >= 0; i--) {
    const chunk = Number((val >> BigInt(i * 16)) & 0xffffn);
    groups.push(chunk.toString(16).padStart(4, '0'));
  }
  return groups.join(':');
}

function bigIntToCompressedIpv6(val) {
  const groups = [];
  for (let i = 7; i >= 0; i--) {
    const chunk = Number((val >> BigInt(i * 16)) & 0xffffn);
    groups.push(chunk.toString(16));
  }
  // Find longest run of '0's of length >= 2
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === '0') {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) return groups.join(':');
  const before = groups.slice(0, bestStart).join(':');
  const after = groups.slice(bestStart + bestLen).join(':');
  return `${before}::${after}`;
}

export function calculateCidr(input) {
  if (typeof input !== 'string' || !input.trim()) {
    return { ok: false, error: 'CIDR input is required (e.g. 192.168.1.0/24 or 2001:db8::/64).' };
  }

  const trimmed = input.trim();
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx === -1) {
    return { ok: false, error: 'Missing prefix length (e.g. /24 for IPv4 or /64 for IPv6).' };
  }

  const addrStr = trimmed.slice(0, slashIdx).trim();
  const prefixStr = trimmed.slice(slashIdx + 1).trim();
  if (!/^\d{1,3}$/.test(prefixStr)) {
    return { ok: false, error: 'Prefix length must be a valid integer.' };
  }
  const prefix = Number(prefixStr);

  // Try IPv4
  if (!addrStr.includes(':')) {
    const ipUint = parseIpv4ToUint32(addrStr);
    if (ipUint === null) {
      return { ok: false, error: 'Invalid IPv4 address.' };
    }
    if (prefix < 0 || prefix > 32) {
      return { ok: false, error: 'IPv4 prefix length must be between 0 and 32.' };
    }

    const mask = prefix === 0 ? 0 : (~((1 << (32 - prefix)) - 1)) >>> 0;
    const wildcard = (~mask) >>> 0;
    const network = (ipUint & mask) >>> 0;
    const broadcast = (network | wildcard) >>> 0;
    const totalHosts = 2 ** (32 - prefix);

    let usableHosts;
    let firstUsable;
    let lastUsable;

    if (prefix === 32) {
      usableHosts = 1;
      firstUsable = uint32ToIpv4(network);
      lastUsable = uint32ToIpv4(network);
    } else if (prefix === 31) {
      // RFC 3021 point-to-point link
      usableHosts = 2;
      firstUsable = uint32ToIpv4(network);
      lastUsable = uint32ToIpv4(broadcast);
    } else {
      usableHosts = Math.max(0, totalHosts - 2);
      firstUsable = uint32ToIpv4((network + 1) >>> 0);
      lastUsable = uint32ToIpv4((broadcast - 1) >>> 0);
    }

    return {
      ok: true,
      family: 'IPv4',
      cidr: `${uint32ToIpv4(network)}/${prefix}`,
      prefix,
      network: uint32ToIpv4(network),
      broadcast: uint32ToIpv4(broadcast),
      netmask: uint32ToIpv4(mask),
      wildcardMask: uint32ToIpv4(wildcard),
      firstUsable,
      lastUsable,
      totalHosts: String(totalHosts),
      usableHosts: String(usableHosts),
      note: prefix === 31 ? 'RFC 3021 point-to-point /31 (2 usable hosts).' : prefix === 32 ? 'Single host /32 route.' : null
    };
  }

  // IPv6 with BigInt
  const ipBig = parseIpv6ToBigInt(addrStr);
  if (ipBig === null) {
    return { ok: false, error: 'Invalid IPv6 address.' };
  }
  if (prefix < 0 || prefix > 128) {
    return { ok: false, error: 'IPv6 prefix length must be between 0 and 128.' };
  }

  const allOnes = (1n << 128n) - 1n;
  const hostBits = BigInt(128 - prefix);
  const wildcard = (1n << hostBits) - 1n;
  const mask = allOnes ^ wildcard;
  const network = ipBig & mask;
  const endAddr = network | wildcard;
  const totalHosts = 1n << hostBits;

  let usableHosts = totalHosts;
  let firstUsable = network;
  let lastUsable = endAddr;

  if (prefix < 127) {
    firstUsable = network + 1n;
    lastUsable = endAddr;
    usableHosts = totalHosts - 1n; // subnet-router anycast reserved at network::0
  }

  return {
    ok: true,
    family: 'IPv6',
    cidr: `${bigIntToCompressedIpv6(network)}/${prefix}`,
    prefix,
    network: bigIntToCompressedIpv6(network),
    networkExpanded: bigIntToExpandedIpv6(network),
    broadcast: 'N/A (IPv6 has no broadcast)',
    netmask: `/${prefix} (${bigIntToCompressedIpv6(mask)})`,
    wildcardMask: bigIntToCompressedIpv6(wildcard),
    firstUsable: bigIntToCompressedIpv6(firstUsable),
    lastUsable: bigIntToCompressedIpv6(lastUsable),
    totalHosts: totalHosts.toLocaleString('en-US'),
    usableHosts: usableHosts.toLocaleString('en-US'),
    note: prefix === 128 ? 'Single IPv6 host (/128).' : prefix === 127 ? 'RFC 6164 point-to-point /127 (2 usable addresses).' : null
  };
}
