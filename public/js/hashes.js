import { md5 } from './vendor/md5.js';

function bufferToHex(buf) {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function digestText(algorithm, text) {
  if (algorithm === 'MD5') {
    return md5(text);
  }
  const data = new TextEncoder().encode(text);
  const hashBuf = await globalThis.crypto.subtle.digest(algorithm, data);
  return bufferToHex(hashBuf);
}

export async function computeAllHashes(text) {
  const [sha1, sha256, sha384, sha512] = await Promise.all([
    digestText('SHA-1', text),
    digestText('SHA-256', text),
    digestText('SHA-384', text),
    digestText('SHA-512', text)
  ]);
  return {
    MD5: md5(text),
    'SHA-1': sha1,
    'SHA-256': sha256,
    'SHA-384': sha384,
    'SHA-512': sha512
  };
}

export async function hmacSha256(keyText, messageText) {
  const enc = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    enc.encode(keyText),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await globalThis.crypto.subtle.sign('HMAC', key, enc.encode(messageText));
  return bufferToHex(sig);
}

export function base64EncodeUtf8(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = '';
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary);
}

export function base64DecodeUtf8(b64) {
  const cleaned = String(b64).trim().replace(/-/g, '+').replace(/_/g, '/');
  const padded = cleaned.padEnd(Math.ceil(cleaned.length / 4) * 4, '=');
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}
