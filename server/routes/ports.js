import net from 'node:net';
import tls from 'node:tls';
import dns from 'node:dns';
import { Router } from 'express';
import { lookupAsnAndCdn } from '../lib/cdn.js';

export const SCAN_PORTS = [
  21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 3306, 3389,
  5432, 5900, 6379, 8080, 8443, 27017
];

const SERVICE_CATALOG = {
  21: { service: 'FTP', risk: 'Cleartext file transfer protocol; credentials and data are unencrypted.' },
  22: { service: 'SSH', risk: 'Remote shell access; verify key-based auth and disable root password login.' },
  23: { service: 'Telnet', risk: 'High risk: unencrypted remote login exposes credentials in plaintext.' },
  25: { service: 'SMTP', risk: 'Mail transfer port; ensure open relay is disabled and STARTTLS enforced.' },
  53: { service: 'DNS', risk: 'DNS service exposed; verify recursion is disabled on authoritative servers.' },
  80: { service: 'HTTP', risk: 'Unencrypted web traffic; redirect to HTTPS and enforce HSTS.' },
  110: { service: 'POP3', risk: 'Unencrypted mail retrieval; prefer POP3S (995).' },
  111: { service: 'RPCbind', risk: 'SunRPC portmapper; should not be exposed to the public internet.' },
  135: { service: 'MSRPC', risk: 'Windows RPC endpoint mapper; high attack surface if publicly reachable.' },
  139: { service: 'NetBIOS-SSN', risk: 'Legacy SMB/NetBIOS session service; restrict from public internet.' },
  143: { service: 'IMAP', risk: 'Unencrypted mail access; prefer IMAPS (993).' },
  443: { service: 'HTTPS', risk: 'Encrypted web traffic; inspect TLS configuration and security headers.' },
  445: { service: 'SMB', risk: 'Critical risk: SMB file sharing exposed publicly (ransomware/lateral movement target).' },
  993: { service: 'IMAPS', risk: 'Encrypted IMAP mail access.' },
  995: { service: 'POP3S', risk: 'Encrypted POP3 mail access.' },
  1433: { service: 'MSSQL', risk: 'High risk: Microsoft SQL Server database exposed publicly.' },
  1521: { service: 'Oracle DB', risk: 'High risk: Oracle Database listener exposed publicly.' },
  3306: { service: 'MySQL', risk: 'High risk: MySQL/MariaDB database port exposed publicly.' },
  3389: { service: 'RDP', risk: 'Critical risk: Remote Desktop exposed publicly; prime target for brute-force/exploits.' },
  5432: { service: 'PostgreSQL', risk: 'High risk: PostgreSQL database port exposed publicly.' },
  5900: { service: 'VNC', risk: 'High risk: VNC remote desktop exposed publicly; often weakly authenticated.' },
  6379: { service: 'Redis', risk: 'Critical risk: Redis in-memory store exposed; frequently lacks auth by default.' },
  8080: { service: 'HTTP-Alt', risk: 'Alternate HTTP/proxy port; verify authentication and TLS.' },
  8443: { service: 'HTTPS-Alt', risk: 'Alternate HTTPS service.' },
  27017: { service: 'MongoDB', risk: 'Critical risk: MongoDB database port exposed publicly.' }
};

function formatCleanBanner(raw) {
  if (!raw) return null;
  const cleaned = raw.trim();
  if (!cleaned) return null;
  if (cleaned.startsWith('HTTP/')) {
    const lines = cleaned.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const status = lines[0];
    const important = lines
      .slice(1)
      .filter((l) => /^(server|location|content-type|www-authenticate|via):/i.test(l))
      .slice(0, 3);
    return [status, ...important].join(' | ').slice(0, 220);
  }
  return cleaned.replace(/\s+/g, ' ').slice(0, 220);
}

async function mapWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let idx = 0;
  async function next() {
    while (idx < items.length) {
      const current = idx++;
      results[current] = await worker(items[current], current);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => next()));
  return results;
}

function defaultProbePort({ host, target, port, connectTimeoutMs, bannerTimeoutMs }) {
  const isHttpPlain = port === 80 || port === 8080;
  const isHttps = port === 443 || port === 8443;
  const meta = SERVICE_CATALOG[port] || { service: 'Unknown', risk: 'Open port detected.' };

  return new Promise((resolve) => {
    let settled = false;
    let state = null;
    let bannerData = '';
    let bannerTimer = null;

    const finish = (finalState, banner) => {
      if (settled) return;
      settled = true;
      if (bannerTimer) clearTimeout(bannerTimer);
      resolve({
        port,
        service: meta.service,
        state: finalState,
        banner: formatCleanBanner(banner),
        riskNote: finalState === 'open' ? meta.risk : null
      });
    };

    const socket = new net.Socket();
    socket.setTimeout(connectTimeoutMs);

    socket.on('connect', () => {
      state = 'open';
      socket.setTimeout(0);

      if (isHttps) {
        const tlsOpts = { socket, rejectUnauthorized: false };
        if (net.isIP(target) === 0) tlsOpts.servername = target;
        const tlsSock = tls.connect(tlsOpts, () => {
          tlsSock.write(`HEAD / HTTP/1.0\r\nHost: ${target}\r\nConnection: close\r\n\r\n`);
        });
        tlsSock.on('data', (chunk) => {
          bannerData += chunk.toString('utf8');
          if (bannerData.length >= 1024) tlsSock.destroy();
        });
        tlsSock.on('close', () => finish('open', bannerData));
        tlsSock.on('error', () => finish('open', bannerData));
        bannerTimer = setTimeout(() => {
          tlsSock.destroy();
          finish('open', bannerData);
        }, bannerTimeoutMs);
        return;
      }

      if (isHttpPlain) {
        socket.write(`HEAD / HTTP/1.0\r\nHost: ${target}\r\nConnection: close\r\n\r\n`);
      }

      bannerTimer = setTimeout(() => {
        socket.destroy();
        finish('open', bannerData);
      }, bannerTimeoutMs);
    });

    socket.on('data', (chunk) => {
      bannerData += chunk.toString('utf8').replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, '.');
      if (bannerData.length >= 1024) {
        socket.destroy();
      }
    });

    socket.on('timeout', () => {
      socket.destroy();
      finish('filtered', null);
    });

    socket.on('error', (err) => {
      socket.destroy();
      if (state === 'open') {
        finish('open', bannerData);
      } else if (err.code === 'ECONNREFUSED') {
        finish('closed', null);
      } else {
        finish('filtered', null);
      }
    });

    socket.on('close', () => {
      if (!settled) {
        finish(state === 'open' ? 'open' : 'filtered', bannerData);
      }
    });

    socket.connect(port, host);
  });
}

export function createPortsRouter({
  probePortFn = defaultProbePort,
  resolveTxtFn = dns.promises.resolveTxt,
  queryDoh,
  fetchImpl = globalThis.fetch
} = {}) {
  const router = Router();

  router.get('/', async (req, res) => {
    const { target, type } = req.validatedTarget;
    const timestamp = new Date().toISOString();
    const connectTimeoutMs = Number(process.env.PORT_SCAN_TIMEOUT_MS || 2000);
    const bannerTimeoutMs = Number(process.env.PORT_BANNER_TIMEOUT_MS || 1500);

    const host = req.resolvedIps?.[0] || target;
    if (req.targetUnresolved && type === 'domain') {
      return res.json({
        module: 'ports',
        target,
        status: 'success',
        source: 'TCP Connect (net.Socket)',
        timestamp,
        data: {
          available: false,
          reason: 'Not available: Hostname did not resolve to any IP address.'
        },
        error: null
      });
    }

    const [results, asnInfo] = await Promise.all([
      mapWithConcurrency(SCAN_PORTS, 20, (port) =>
        probePortFn({ host, target, port, connectTimeoutMs, bannerTimeoutMs })
      ),
      lookupAsnAndCdn(host, { resolveTxtFn, queryDoh, fetchImpl })
    ]);

    const summary = {
      total: results.length,
      open: results.filter((r) => r.state === 'open').length,
      closed: results.filter((r) => r.state === 'closed').length,
      filtered: results.filter((r) => r.state === 'filtered').length
    };

    return res.json({
      module: 'ports',
      target,
      status: 'success',
      source: 'TCP Connect (net.Socket)',
      timestamp,
      data: {
        available: true,
        scannedIp: host,
        summary,
        cdn: asnInfo.cdn,
        ports: results
      },
      error: null
    });
  });

  return router;
}

export default createPortsRouter();
