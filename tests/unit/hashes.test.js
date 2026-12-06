import { describe, it, expect } from 'vitest';
import {
  computeAllHashes,
  hmacSha256,
  base64EncodeUtf8,
  base64DecodeUtf8
} from '../../public/js/hashes.js';

describe('Hash & Base64 tools', () => {
  it('computes exact SHA-256 and MD5 for "abc"', async () => {
    const hashes = await computeAllHashes('abc');
    expect(hashes['SHA-256']).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    );
    expect(hashes.MD5).toBe('900150983cd24fb0d6963f7d28e17f72');
    expect(hashes['SHA-1']).toBe('a9993e364706816aba3e25717850c26c9cd0d89d');
  });

  it('computes HMAC-SHA256 and UTF-8 Base64 round-trips cleanly', async () => {
    const mac = await hmacSha256('secret', 'hello');
    expect(mac).toBe('88aab3ede8d3adf94d26ab90d3bafd4a2083070c3bcce9c014ee04a443847c0b');

    const original = 'SecOps 🔐 UTF-8 test!';
    const encoded = base64EncodeUtf8(original);
    expect(base64DecodeUtf8(encoded)).toBe(original);
  });
});
