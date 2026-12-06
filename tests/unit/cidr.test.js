import { describe, it, expect } from 'vitest';
import { calculateCidr } from '../../public/js/cidr.js';

describe('CIDR calculator (IPv4 & IPv6)', () => {
  it('calculates 192.168.1.0/24 accurately', () => {
    const res = calculateCidr('192.168.1.0/24');
    expect(res.ok).toBe(true);
    expect(res.network).toBe('192.168.1.0');
    expect(res.broadcast).toBe('192.168.1.255');
    expect(res.netmask).toBe('255.255.255.0');
    expect(res.wildcardMask).toBe('0.0.0.255');
    expect(res.firstUsable).toBe('192.168.1.1');
    expect(res.lastUsable).toBe('192.168.1.254');
    expect(res.totalHosts).toBe('256');
    expect(res.usableHosts).toBe('254');
  });

  it('handles /31 (RFC 3021: 2 usable) and /32 (1 host)', () => {
    const r31 = calculateCidr('10.0.0.0/31');
    expect(r31.ok).toBe(true);
    expect(r31.usableHosts).toBe('2');
    expect(r31.firstUsable).toBe('10.0.0.0');
    expect(r31.lastUsable).toBe('10.0.0.1');

    const r32 = calculateCidr('10.0.0.5/32');
    expect(r32.ok).toBe(true);
    expect(r32.usableHosts).toBe('1');
    expect(r32.totalHosts).toBe('1');
    expect(r32.firstUsable).toBe('10.0.0.5');
    expect(r32.lastUsable).toBe('10.0.0.5');
  });

  it('supports IPv6 with BigInt and rejects invalid CIDR strings', () => {
    const v6 = calculateCidr('2001:db8::/64');
    expect(v6.ok).toBe(true);
    expect(v6.family).toBe('IPv6');
    expect(v6.network).toBe('2001:db8::');
    expect(v6.totalHosts).toBe((1n << 64n).toLocaleString('en-US'));

    expect(calculateCidr('999.0.0.1/24').ok).toBe(false);
    expect(calculateCidr('192.168.1.0/33').ok).toBe(false);
    expect(calculateCidr('192.168.1.0').ok).toBe(false);
  });
});
