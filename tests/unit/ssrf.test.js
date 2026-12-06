import { describe, it, expect } from 'vitest';
import { checkSsrfTarget, isBlockedIp } from '../../server/middleware/ssrf.js';

describe('SSRF protection validator', () => {
  it('rejects loopback, private, link-local/metadata, CGNAT, multicast, and IPv6-mapped blocked IPs', async () => {
    const blockedCases = [
      '127.0.0.1',
      '10.0.0.1',
      '172.16.0.1',
      '192.168.1.1',
      '169.254.169.254',
      '100.64.0.1',
      '0.0.0.0',
      '224.0.0.1',
      'localhost',
      'sub.localhost',
      '::1',
      'fc00::1',
      'fd12:3456:789a::1',
      'fe80::1',
      'ff02::1',
      '::ffff:127.0.0.1',
      '::ffff:169.254.169.254',
      '::ffff:10.0.0.1'
    ];

    for (const target of blockedCases) {
      const res = await checkSsrfTarget(target);
      expect(res.allowed, `Expected ${target} to be blocked`).toBe(false);
    }
  });

  it('rejects hostnames that resolve to any private IP', async () => {
    const fakeLookup = async () => [
      { address: '93.184.216.34', family: 4 },
      { address: '10.0.0.5', family: 4 }
    ];
    const res = await checkSsrfTarget('evil-rebind.example', fakeLookup);
    expect(res.allowed).toBe(false);
    expect(res.reason).toContain('10.0.0.5');
  });

  it('accepts public IP addresses and public domains', async () => {
    const fakeLookup = async () => [{ address: '93.184.216.34', family: 4 }];
    const domainRes = await checkSsrfTarget('example.com', fakeLookup);
    expect(domainRes.allowed).toBe(true);
    expect(domainRes.ips).toEqual(['93.184.216.34']);

    expect(isBlockedIp('1.1.1.1')).toBeNull();
    expect(isBlockedIp('8.8.8.8')).toBeNull();
    expect(isBlockedIp('2606:4700:4700::1111')).toBeNull();
  });
});
