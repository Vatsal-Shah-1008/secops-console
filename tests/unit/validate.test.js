import { describe, it, expect } from 'vitest';
import { normalizeTarget, validateTarget } from '../../server/middleware/validate.js';

describe('Input validator (validateTarget & normalizeTarget)', () => {
  it('strips https://, paths, query strings, ports, and trailing dots, and lowercases', () => {
    expect(normalizeTarget('https://Example.COM:8443/login?next=/home#top')).toBe('example.com');
    expect(normalizeTarget('http://Sub.Domain.Org./test/path')).toBe('sub.domain.org');
    expect(validateTarget('https://EXAMPLE.com/foo/bar:123')).toEqual({
      ok: true,
      target: 'example.com',
      type: 'domain'
    });
    expect(validateTarget('https://Example.COM:8443/path?a=1')).toEqual({
      ok: true,
      target: 'example.com',
      type: 'domain'
    });
  });

  it('accepts valid IPv4 and IPv6 addresses (including bracketed IPv6 with port)', () => {
    expect(validateTarget('1.1.1.1')).toEqual({ ok: true, target: '1.1.1.1', type: 'ipv4' });
    expect(validateTarget('2606:4700:4700::1111')).toEqual({
      ok: true,
      target: '2606:4700:4700::1111',
      type: 'ipv6'
    });
    expect(validateTarget('https://[2606:4700:4700::1111]:443/dns-query')).toEqual({
      ok: true,
      target: '2606:4700:4700::1111',
      type: 'ipv6'
    });
  });

  it('rejects empty inputs, bare protocols, spaces, and invalid domain names', () => {
    expect(validateTarget('').ok).toBe(false);
    expect(validateTarget('   ').ok).toBe(false);
    expect(validateTarget('http://').ok).toBe(false);
    expect(validateTarget('https://').ok).toBe(false);
    expect(validateTarget('bad domain.com').ok).toBe(false);
    expect(validateTarget('-badlabel.com').ok).toBe(false);
    expect(validateTarget('foo..bar.com').ok).toBe(false);
    expect(validateTarget('not_a_domain.com').ok).toBe(false);
    expect(validateTarget('user:pass@example.com').ok).toBe(false);
    expect(validateTarget('a'.repeat(254) + '.com').ok).toBe(false);
  });
});
