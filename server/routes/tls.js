import tls from 'node:tls';
import crypto from 'node:crypto';
import net from 'node:net';
import { Router } from 'express';
import { getRequestTimeoutMs } from '../lib/http.js';

const SIG_OID_MAP = {
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.113549.1.1.10': 'RSASSA-PSS',
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
  '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448'
};

function readDerLength(buf, offset) {
  const first = buf[offset];
  if (first < 0x80) return { length: first, bytesRead: 1 };
  const numBytes = first & 0x7f;
  let length = 0;
  for (let i = 0; i < numBytes; i++) {
    length = (length << 8) | buf[offset + 1 + i];
  }
  return { length, bytesRead: 1 + numBytes };
}

function decodeOid(buf) {
  if (!buf || buf.length === 0) return null;
  const first = buf[0];
  const parts = [Math.floor(first / 40), first % 40];
  let val = 0;
  for (let i = 1; i < buf.length; i++) {
    val = (val << 7) | (buf[i] & 0x7f);
    if ((buf[i] & 0x80) === 0) {
      parts.push(val);
      val = 0;
    }
  }
  return parts.join('.');
}

/**
 * Extract signatureAlgorithm OID from X.509 DER Certificate:
 * Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm SEQUENCE { algorithm OID }, signatureValue }
 */
export function extractSignatureAlgorithm(rawDer) {
  try {
    if (!Buffer.isBuffer(rawDer) || rawDer.length < 16) return null;
    let pos = 0;
    if (rawDer[pos++] !== 0x30) return null; // outer Certificate SEQUENCE
    const outerLen = readDerLength(rawDer, pos);
    pos += outerLen.bytesRead;

    // 1st element: tbsCertificate SEQUENCE
    if (rawDer[pos++] !== 0x30) return null;
    const tbsLen = readDerLength(rawDer, pos);
    pos += tbsLen.bytesRead + tbsLen.length;

    // 2nd element: signatureAlgorithm SEQUENCE
    if (rawDer[pos++] !== 0x30) return null;
    const sigAlgLen = readDerLength(rawDer, pos);
    pos += sigAlgLen.bytesRead;

    // Inside signatureAlgorithm: first element must be OID (0x06)
    if (rawDer[pos++] !== 0x06) return null;
    const oidLen = readDerLength(rawDer, pos);
    pos += oidLen.bytesRead;
    const oidBytes = rawDer.subarray(pos, pos + oidLen.length);
    const oid = decodeOid(oidBytes);
    return SIG_OID_MAP[oid] || oid;
  } catch {
    return null;
  }
}

function formatSubject(obj) {
  if (!obj || typeof obj !== 'object') return null;
  return obj.CN || obj.O || Object.entries(obj).map(([k, v]) => `${k}=${v}`).join(', ') || null;
}

function extractCertChain(peerCert) {
  const chain = [];
  const seen = new Set();
  let current = peerCert;
  while (current && current.raw) {
    const fp = current.fingerprint256 || current.fingerprint;
    if (fp && seen.has(fp)) break;
    if (fp) seen.add(fp);

    chain.push({
      subject: formatSubject(current.subject),
      issuer: formatSubject(current.issuer),
      validFrom: current.valid_from || null,
      validTo: current.valid_to || null,
      fingerprint256: current.fingerprint256 || null
    });

    if (!current.issuerCertificate || current.issuerCertificate === current) break;
    current = current.issuerCertificate;
  }
  return chain;
}

function defaultTlsInspect({ host, servername, timeoutMs }) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const opts = {
      host,
      port: 443,
      rejectUnauthorized: false,
      timeout: timeoutMs
    };
    if (servername) opts.servername = servername;

    const socket = tls.connect(opts, () => {
      if (settled) return;
      settled = true;
      const peerCert = socket.getPeerCertificate(true);
      const protocol = socket.getProtocol();
      const cipher = socket.getCipher();
      const authorized = socket.authorized;
      const authorizationError = socket.authorizationError || null;
      socket.end();
      resolve({ peerCert, protocol, cipher, authorized, authorizationError });
    });

    socket.setTimeout(timeoutMs, () => {
      if (settled) return;
      settled = true;
      socket.destroy();
      const err = new Error(`TLS connection timed out after ${timeoutMs}ms`);
      err.code = 'ETIMEDOUT';
      reject(err);
    });

    socket.on('error', (err) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(err);
    });
  });
}

function defaultProbeProtocol({ host, servername, version, timeoutMs }) {
  return new Promise((resolve) => {
    let settled = false;
    const isLegacy = version === 'TLSv1' || version === 'TLSv1.1';
    const opts = {
      host,
      port: 443,
      minVersion: version,
      maxVersion: version,
      rejectUnauthorized: false,
      timeout: timeoutMs
    };
    if (servername) opts.servername = servername;
    if (isLegacy) opts.ciphers = 'DEFAULT@SECLEVEL=0';

    try {
      const socket = tls.connect(opts, () => {
        if (settled) return;
        settled = true;
        const negotiated = socket.getProtocol();
        socket.end();
        resolve({ version, accepted: true, negotiated, note: null });
      });

      socket.setTimeout(timeoutMs, () => {
        if (settled) return;
        settled = true;
        socket.destroy();
        resolve({ version, accepted: false, negotiated: null, note: 'timeout' });
      });

      socket.on('error', (err) => {
        if (settled) return;
        settled = true;
        socket.destroy();
        const msg = String(err?.message || '');
        if (err?.code === 'ERR_SSL_NO_PROTOCOLS_AVAILABLE' || /no protocols available/i.test(msg)) {
          resolve({
            version,
            accepted: null,
            negotiated: null,
            note: 'Cannot probe locally (disabled in host OpenSSL build)'
          });
        } else {
          resolve({
            version,
            accepted: false,
            negotiated: null,
            note: err?.code || 'rejected'
          });
        }
      });
    } catch (err) {
      resolve({
        version,
        accepted: null,
        negotiated: null,
        note: err?.message || 'unsupported by local OpenSSL'
      });
    }
  });
}

export function createTlsRouter({
  tlsInspectFn = defaultTlsInspect,
  probeProtocolFn = defaultProbeProtocol
} = {}) {
  const router = Router();

  router.get('/', async (req, res) => {
    const { target, type } = req.validatedTarget;
    const timestamp = new Date().toISOString();
    const timeoutMs = getRequestTimeoutMs();

    const host = req.resolvedIps?.[0] || target;
    const servername = type === 'domain' ? target : undefined;

    if (req.targetUnresolved && type === 'domain') {
      return res.json({
        module: 'tls',
        target,
        status: 'success',
        source: 'Node.js TLS (port 443)',
        timestamp,
        data: {
          available: false,
          reason: 'Not available: Hostname did not resolve to any IP address.'
        },
        error: null
      });
    }

    try {
      const [mainResult, p10, p11, p12, p13] = await Promise.all([
        tlsInspectFn({ host: net.isIP(host) ? host : target, servername, timeoutMs }),
        probeProtocolFn({ host: net.isIP(host) ? host : target, servername, version: 'TLSv1', timeoutMs: 4000 }),
        probeProtocolFn({ host: net.isIP(host) ? host : target, servername, version: 'TLSv1.1', timeoutMs: 4000 }),
        probeProtocolFn({ host: net.isIP(host) ? host : target, servername, version: 'TLSv1.2', timeoutMs: 4000 }),
        probeProtocolFn({ host: net.isIP(host) ? host : target, servername, version: 'TLSv1.3', timeoutMs: 4000 })
      ]);

      const { peerCert, protocol, cipher, authorized, authorizationError } = mainResult;
      if (!peerCert || (!peerCert.raw && !peerCert.subject)) {
        return res.status(502).json({
          module: 'tls',
          target,
          status: 'error',
          source: 'Node.js TLS (port 443)',
          timestamp,
          data: null,
          error: 'no data',
          message: 'Server did not present a peer certificate.'
        });
      }

      let keyType = null;
      let keySize = peerCert.bits || null;
      let sigAlg = null;
      let x509ValidFrom = peerCert.valid_from || null;
      let x509ValidTo = peerCert.valid_to || null;

      if (peerCert.raw) {
        try {
          const x509 = new crypto.X509Certificate(peerCert.raw);
          keyType = x509.publicKey.asymmetricKeyType || null;
          const details = x509.publicKey.asymmetricKeyDetails || {};
          keySize = details.modulusLength || details.namedCurve || peerCert.bits || peerCert.asn1Curve || null;
          x509ValidFrom = x509.validFrom || x509ValidFrom;
          x509ValidTo = x509.validTo || x509ValidTo;
          sigAlg = extractSignatureAlgorithm(peerCert.raw);
        } catch {
          // fallback to peerCert fields
        }
      }

      let daysLeft = null;
      if (x509ValidTo) {
        const expMs = Date.parse(x509ValidTo);
        if (!Number.isNaN(expMs)) {
          daysLeft = Math.floor((expMs - Date.now()) / (1000 * 60 * 60 * 24));
        }
      }

      const sans = peerCert.subjectaltname
        ? peerCert.subjectaltname
            .split(',')
            .map((s) => s.trim().replace(/^DNS:/i, '').replace(/^IP Address:/i, ''))
            .filter(Boolean)
        : [];

      const protocols = [
        { label: 'TLS 1.0', ...p10 },
        { label: 'TLS 1.1', ...p11 },
        { label: 'TLS 1.2', ...p12 },
        { label: 'TLS 1.3', ...p13 }
      ];
      const legacyWarning = p10.accepted === true || p11.accepted === true;

      return res.json({
        module: 'tls',
        target,
        status: 'success',
        source: 'Node.js TLS (port 443)',
        timestamp,
        data: {
          available: true,
          negotiatedProtocol: protocol || null,
          cipher: cipher ? { name: cipher.name, version: cipher.version } : null,
          authorized: Boolean(authorized),
          authorizationError: authorized ? null : String(authorizationError || 'untrusted'),
          certificate: {
            subjectCN: peerCert.subject?.CN || null,
            subject: peerCert.subject || {},
            issuer: peerCert.issuer || {},
            issuerLabel: formatSubject(peerCert.issuer),
            validFrom: x509ValidFrom,
            validTo: x509ValidTo,
            daysLeft,
            sans,
            keyType: keyType || (peerCert.asn1Curve ? 'ec' : 'rsa'),
            keySize: keySize || 'Not available',
            signatureAlgorithm: sigAlg || 'Not available'
          },
          chain: extractCertChain(peerCert),
          protocols,
          legacyWarning
        },
        error: null
      });
    } catch (err) {
      const isTimeout = err.code === 'ETIMEDOUT' || /timed out/i.test(err.message || '');
      return res.status(isTimeout ? 504 : 502).json({
        module: 'tls',
        target,
        status: 'error',
        source: 'Node.js TLS (port 443)',
        timestamp,
        data: null,
        error: isTimeout ? 'timeout' : 'upstream API failed',
        message: err.message || 'TLS inspection failed.'
      });
    }
  });

  return router;
}

export default createTlsRouter();
