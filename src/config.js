// Settings come from environment variables (see .env.example).
const path = require('path');

const DECOYS = ['admin', 'wordpress', 'phpmyadmin', 'env', 'git', 'logs', 'traps', 'exploits', 'fake-crawlers', '404-burst', 'traversal', 'attacks'];
const list = (value) => String(value || '').split(',').map((s) => s.trim()).filter(Boolean);

function number(value, fallback, name) {
  if (value === undefined || value === '') return fallback;
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) throw new Error(`${name} must be a number, 0 or more`);
  return n;
}

function fromEnv(env = process.env) {
  const decoys = env.HONEYPOT_DECOYS === undefined ? DECOYS : list(env.HONEYPOT_DECOYS);
  const unknown = decoys.filter((d) => !DECOYS.includes(d));
  if (unknown.length) throw new Error(`HONEYPOT_DECOYS: unknown ${unknown.join(', ')} (known: ${DECOYS.join(', ')})`);
  return {
    report: env.HONEYPOT_REPORT === '1',
    apiKey: env.ABUSEIPDB_KEY || '',
    trustProxy: env.TRUST_PROXY || 'none',
    originSecret: env.ORIGIN_SECRET || '',
    trustedProxies: list(env.TRUSTED_PROXIES),
    allowlist: list(env.HONEYPOT_ALLOWLIST),
    decoys,
    traps: list(env.HONEYPOT_TRAPS ?? '/private-archive/,/security_hp.php'),
    redact: list(env.HONEYPOT_REDACT),
    observeAsns: list(env.OBSERVE_ASNS),
    dailyCap: number(env.HONEYPOT_DAILY_CAP, 200, 'HONEYPOT_DAILY_CAP'),
    banMinutes: number(env.HONEYPOT_BAN_MINUTES, 15, 'HONEYPOT_BAN_MINUTES'),
    probeDelayMs: 10 * 60 * 1000,
    scanLimit: number(env.HONEYPOT_404_LIMIT, 15, 'HONEYPOT_404_LIMIT'),
    baitSecret: env.BAIT_SECRET || '',
    payloadsPath: env.PAYLOADS_PATH || '',
    dataDir: env.DATA_DIR || path.join(process.cwd(), 'data'),
  };
}

module.exports = { fromEnv, DECOYS };
