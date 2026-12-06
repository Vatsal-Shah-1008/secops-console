import { describe, it, expect } from 'vitest';
import { extractIocs, defangValue, refangText } from '../../public/js/ioc.js';

describe('IOC Extractor & Defanger', () => {
  it('extracts and refangs IPv4s, domains, URLs, emails, CVEs, and SHA-256 hashes', () => {
    const sample =
      'Alert: hxxps://evil[.]example/login from 8.8.8.8 by sec[@]evil[.]example exploiting CVE-2024-3094 hash ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
    const res = extractIocs(sample);

    expect(res.ipv4s).toEqual(['8.8.8.8']);
    expect(res.urls).toEqual(['https://evil.example/login']);
    expect(res.emails).toEqual(['sec@evil.example']);
    expect(res.domains).toContain('evil.example');
    expect(res.cves).toEqual(['CVE-2024-3094']);
    expect(res.sha256).toHaveLength(1);
  });

  it('defangs and refangs URLs and IPs cleanly', () => {
    expect(defangValue('https://evil.example/a')).toBe('hxxps://evil[.]example/a');
    expect(defangValue('1.1.1.1')).toBe('1[.]1[.]1[.]1');
    expect(refangText('hxxps://evil[.]example')).toBe('https://evil.example');
  });
});
