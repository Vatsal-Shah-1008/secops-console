export const HASH_SPEEDS_GPS = {
  MD5: { label: 'MD5 (fast unsalted)', guessesPerSec: 1e11, assumption: '100 billion guesses/sec (GPU rig)' },
  NTLM: { label: 'NTLM (Windows MD4)', guessesPerSec: 2e11, assumption: '200 billion guesses/sec (GPU rig)' },
  'SHA-256': { label: 'SHA-256 (unsalted)', guessesPerSec: 2e10, assumption: '20 billion guesses/sec (GPU rig)' },
  bcrypt: { label: 'bcrypt (cost 10)', guessesPerSec: 1e5, assumption: '100,000 guesses/sec (GPU cluster)' }
};

export function estimateKeyspaceEntropy(password) {
  if (!password) {
    return { poolSize: 0, bits: 0, label: '0 bits (estimate)' };
  }
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(password)) pool += 32;
  if (pool === 0) pool = 1;

  const bits = password.length * Math.log2(pool);
  return {
    poolSize: pool,
    bits: Number(bits.toFixed(1)),
    label: `${bits.toFixed(1)} bits (key-space estimate: length × log2(${pool}))`
  };
}

export function formatDurationSeconds(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0.001) return 'instant (<1ms)';
  if (seconds < 1) return `${Math.round(seconds * 1000)} ms`;
  if (seconds < 60) return `${seconds.toFixed(1)} seconds`;
  const mins = seconds / 60;
  if (mins < 60) return `${mins.toFixed(1)} minutes`;
  const hours = mins / 60;
  if (hours < 24) return `${hours.toFixed(1)} hours`;
  const days = hours / 24;
  if (days < 365) return `${days.toFixed(1)} days`;
  const years = days / 365;
  if (years < 1e6) return `${Math.round(years).toLocaleString('en-US')} years`;
  if (years < 1e9) return `${(years / 1e6).toFixed(1)} million years`;
  return 'centuries (>1 billion years)';
}

export function analyzePassword(password, hashType = 'bcrypt') {
  if (!password) {
    return {
      empty: true,
      score: null,
      feedback: null,
      keyspace: { poolSize: 0, bits: 0, label: '-' },
      crackTime: '-',
      assumption: HASH_SPEEDS_GPS[hashType]?.assumption || '-'
    };
  }

  const zxcvbnFn = globalThis.zxcvbn;
  const zx = typeof zxcvbnFn === 'function' ? zxcvbnFn(password) : null;
  const keyspace = estimateKeyspaceEntropy(password);
  const speedCfg = HASH_SPEEDS_GPS[hashType] || HASH_SPEEDS_GPS.bcrypt;

  // Use zxcvbn guesses estimate if available, fallback to keyspace 2^bits
  const estimatedGuesses = zx ? zx.guesses : 2 ** Math.min(keyspace.bits, 100);
  // Average time to find in space is ~guesses / speed
  const seconds = estimatedGuesses / speedCfg.guessesPerSec;

  return {
    empty: false,
    score: zx ? zx.score : null,
    guessesLog10: zx ? Number(zx.guesses_log10.toFixed(2)) : null,
    feedback: zx ? zx.feedback : { warning: '', suggestions: [] },
    keyspace,
    crackTime: formatDurationSeconds(seconds),
    assumption: speedCfg.assumption
  };
}

/**
 * Check password exposure using HaveIBeenPwned k-anonymity range API.
 * ONLY the first 5 characters of the SHA-1 hash are transmitted.
 */
export async function checkHibpKAnonymity(password) {
  if (!password) return { ok: false, error: 'Enter a password first.' };

  const bytes = new TextEncoder().encode(password);
  const hashBuf = await globalThis.crypto.subtle.digest('SHA-1', bytes);
  const sha1Hex = Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();

  const prefix = sha1Hex.slice(0, 5);
  const suffix = sha1Hex.slice(5);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
      signal: controller.signal
    });
    clearTimeout(timer);
    if (!res.ok) {
      return { ok: false, error: `HIBP API returned HTTP ${res.status}` };
    }
    const text = await res.text();
    const lines = text.split(/\r?\n/);
    for (const line of lines) {
      const [hashSuffix, countStr] = line.split(':');
      if (hashSuffix && hashSuffix.trim().toUpperCase() === suffix) {
        return {
          ok: true,
          pwned: true,
          count: Number(countStr.trim()),
          prefixSent: prefix
        };
      }
    }
    return { ok: true, pwned: false, count: 0, prefixSent: prefix };
  } catch (err) {
    clearTimeout(timer);
    return {
      ok: false,
      error: err.name === 'AbortError' ? 'HIBP check timed out (8s).' : `HIBP check failed: ${err.message}`
    };
  }
}
