// Optional Cloudflare Worker for sites behind Anubis (https://anubis.techaro.lol). Anubis answers its own
// honeypot links, so the server behind it never sees them.
// Passes the request on unchanged and reports the visitor to AbuseIPDB as a Bad Web Bot.
// Dry-run unless HONEYPOT_REPORT=1 and the ABUSEIPDB_KEY secret are set.
// HONEYPOT_ALLOWLIST: comma-separated IPs or CIDRs that are never reported.

const MAZE = /\/\.within\.website\/x\/cmd\/anubis\/api\/honeypot\/[0-9a-f-]{36}\/(init|[0-9a-f-]{36})$/;
const PREVIEW_AGENTS = /discordbot|telegrambot|whatsapp|twitterbot|facebookexternalhit|facebot|slackbot|linkedinbot|googlebot|google-inspectiontool|bingbot|duckduckbot|applebot|yandexbot/i;
// The same text every time, so AbuseIPDB merges repeats within 24 hours.
const COMMENT = 'Honeypot: requested a hidden link (Anubis maze) disallowed in robots.txt.';

// An address as [number of bits, value], or null if it is not one.
function parseIp(ip) {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return [32, ip.split('.').reduce((n, p) => (n << 8n) | BigInt(p), 0n)];
  if (!/^[0-9a-f:]+$/i.test(ip) || !ip.includes(':')) return null;
  const [head, tail] = ip.split('::').map((s) => s.split(':').filter(Boolean));
  const groups = tail ? [...head, ...Array(Math.max(0, 8 - head.length - tail.length)).fill('0'), ...tail] : head;
  if (groups.length !== 8) return null;
  return [128, groups.reduce((n, g) => (n << 16n) | BigInt('0x' + g), 0n)];
}

function allowed(ip, list) {
  const addr = parseIp(ip);
  return !!addr && (list || '').split(',').some((entry) => {
    const [base, bits] = entry.trim().split('/');
    const net = parseIp(base);
    if (!net || net[0] !== addr[0]) return false;
    const length = bits === undefined ? net[0] : Number(bits);
    if (!Number.isInteger(length) || length < 1 || length > net[0]) return false;
    const shift = BigInt(net[0] - length);
    return addr[1] >> shift === net[1] >> shift;
  });
}

// Returns a reason not to report, or null.
function skipReason(request, ip, env) {
  const h = (name) => request.headers.get(name) || '';
  if (request.method !== 'GET' || !MAZE.test(new URL(request.url).pathname)) return 'not-a-maze-link';
  if (!ip) return 'no-client-ip';
  if (allowed(ip, env.HONEYPOT_ALLOWLIST)) return 'allowlisted';
  if (['cross-site', 'same-site'].includes(h('sec-fetch-site'))) return 'cross-origin';
  if (h('referer') && !h('referer').startsWith(new URL(request.url).origin + '/')) return 'cross-origin';
  if (/prefetch|prerender/i.test(`${h('sec-purpose')} ${h('purpose')}`)) return 'prefetch';
  if (PREVIEW_AGENTS.test(h('user-agent'))) return 'preview-or-search-bot';
  return null;
}

async function report(ip, env, origin) {
  // Once per address per day. This cache is per Cloudflare location, not global.
  const seen = new Request(`${origin}/__honeypot-reported/${encodeURIComponent(ip)}`);
  if (await caches.default.match(seen)) return;
  await caches.default.put(seen, new Response('1', { headers: { 'Cache-Control': 'max-age=86400' } }));
  const r = await fetch('https://api.abuseipdb.com/api/v2/report', {
    method: 'POST',
    headers: { Key: env.ABUSEIPDB_KEY, Accept: 'application/json' },
    body: new URLSearchParams({ ip, categories: '19', comment: COMMENT }),
  });
  console.log(JSON.stringify({ ip, action: r.ok ? 'reported' : 'report-failed', status: r.status }));
}

export default {
  async fetch(request, env, ctx) {
    ctx.passThroughOnException();
    const ip = request.headers.get('cf-connecting-ip') || '';
    if (!skipReason(request, ip, env)) {
      if (env.HONEYPOT_REPORT === '1' && env.ABUSEIPDB_KEY) ctx.waitUntil(report(ip, env, new URL(request.url).origin).catch((e) => console.log('report failed:', e.message)));
      else console.log(JSON.stringify({ ip, action: 'dry-run' }));
    }
    return fetch(request);
  },
};
