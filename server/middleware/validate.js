import net from 'node:net';
import { z } from 'zod';

const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

/**
 * Normalize a user-supplied target by stripping protocol, path, query,
 * fragment, port, and trailing dot, and lowercasing it.
 * Returns null if the input is structurally invalid (e.g., contains whitespace or credentials).
 */
export function normalizeTarget(raw) {
  if (typeof raw !== 'string') return '';
  let s = raw.trim().toLowerCase();
  if (!s) return '';

  // Reject any internal whitespace or userinfo (@)
  if (/\s/.test(s) || s.includes('@')) return '';

  // Strip leading scheme (e.g. https://, http://, ftp://)
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
  if (!s) return '';

  // Strip path, query string, or fragment
  const sepIdx = s.search(/[/?#]/);
  if (sepIdx !== -1) {
    s = s.slice(0, sepIdx);
  }
  if (!s) return '';

  // Handle bracketed IPv6 like [2001:db8::1]:443
  if (s.startsWith('[')) {
    const bracketMatch = s.match(/^\[([^\]]+)\](?::(\d{1,5}))?$/);
    if (!bracketMatch) return '';
    if (bracketMatch[2]) {
      const portNum = Number(bracketMatch[2]);
      if (portNum < 1 || portNum > 65535) return '';
    }
    s = bracketMatch[1];
  } else if (net.isIPv6(s) === false && s.includes(':')) {
    // Strip :port only for non-IPv6 inputs
    const lastColon = s.lastIndexOf(':');
    const portPart = s.slice(lastColon + 1);
    if (!/^\d{1,5}$/.test(portPart)) return '';
    const portNum = Number(portPart);
    if (portNum < 1 || portNum > 65535) return '';
    s = s.slice(0, lastColon);
  }

  // Strip trailing dot (FQDN root dot)
  s = s.replace(/\.+$/, '');
  return s;
}

export function isValidDomain(host) {
  if (!host || host.length > 253) return false;
  if (host === 'localhost') return true; // Passed to SSRF guard for explicit blocking
  const labels = host.split('.');
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (!DOMAIN_LABEL_RE.test(label)) return false;
  }
  const tld = labels[labels.length - 1];
  return TLD_RE.test(tld);
}

const targetSchema = z
  .string()
  .min(1, 'Target is required')
  .max(253, 'Target exceeds maximum length of 253 characters')
  .refine((val) => net.isIPv4(val) || net.isIPv6(val) || isValidDomain(val), {
    message: 'Target must be a valid domain name, IPv4, or IPv6 address'
  });

/**
 * Validate and classify a raw target string.
 * @param {string} rawTarget
 * @returns {{ ok: true, target: string, type: 'ipv4'|'ipv6'|'domain' } | { ok: false, error: string }}
 */
export function validateTarget(rawTarget) {
  if (typeof rawTarget !== 'string' || !rawTarget.trim()) {
    return { ok: false, error: 'Target parameter is required' };
  }
  const normalized = normalizeTarget(rawTarget);
  const parsed = targetSchema.safeParse(normalized);
  if (!parsed.success) {
    return {
      ok: false,
      error: parsed.error.issues[0]?.message || 'Invalid target'
    };
  }
  const value = parsed.data;
  const type = net.isIPv4(value) ? 'ipv4' : net.isIPv6(value) ? 'ipv6' : 'domain';
  return { ok: true, target: value, type };
}

/**
 * Express middleware validating req.query.target.
 * Attaches req.validatedTarget = { target, type }.
 */
export function validateMiddleware(req, res, next) {
  const result = validateTarget(req.query.target);
  if (!result.ok) {
    return res.status(400).json({
      module: req.baseUrl?.replace('/api/', '') || 'validation',
      target: typeof req.query.target === 'string' ? req.query.target : '',
      status: 'error',
      source: 'input-validator',
      timestamp: new Date().toISOString(),
      data: null,
      error: 'invalid target',
      message: result.error
    });
  }
  req.validatedTarget = { target: result.target, type: result.type };
  next();
}
