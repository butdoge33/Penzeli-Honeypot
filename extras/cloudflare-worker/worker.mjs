// Optional Cloudflare Worker for sites behind Anubis (https://anubis.techaro.lol). Anubis answers its own
// honeypot links, so the server behind it never sees them.
// Passes the request on unchanged and reports the visitor to AbuseIPDB as a Bad Web Bot.
// Dry-run unless HONEYPOT_REPORT=1 and the ABUSEIPDB_KEY secret are set.
// HONEYPOT_ALLOWLIST: comma-separated IPs or CIDRs that are never reported.
// OBSERVE_ASNS: networks sent from the maze to the home page instead of being reported (see extras/anubis).
//
// On a schedule it also reports what Cloudflare itself stopped, which never reaches your server: exploits blocked by
// the managed WAF rules, and floods (100+ requests from one address stopped by rate limiting or DDoS protection
// within 15 minutes). That needs ZONE_ID and the CF_API_TOKEN secret (only "Zone > Analytics > Read").

const MAZE = /\/\.within\.website\/x\/cmd\/anubis\/api\/honeypot\/[0-9a-f-]{36}\/(init|[0-9a-f-]{36})$/;
const PREVIEW_AGENTS = /discordbot|telegrambot|whatsapp|twitterbot|facebookexternalhit|facebot|slackbot|linkedinbot|googlebot|google-inspectiontool|bingbot|duckduckbot|applebot|yandexbot/i;
// The same text every time, so AbuseIPDB merges repeats within 24 hours.
const COMMENT = 'Honeypot: requested a hidden link (Anubis maze) disallowed in robots.txt.';

// Only rules that name an attack.
const EXPLOIT_RULE = /CVE|RCE|injection|SQLi|XSS|traversal|remote code|deserialization|SSRF|Log4j|shellshock/i;
const SHARED = ['2a06:98c0:3600::103']; // Cloudflare's address for requests made by other people's Workers
const WINDOW_MS = 15 * 60 * 1000; // the same as the cron in wrangler.toml
const LAG_MS = 5 * 60 * 1000; // analytics arrive a little late
const MAX_PER_RUN = 20;
const FLOOD_MIN = 100; // someone reloading a page too fast gets a handful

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

// The firewall events in [from, to) that match the filter.
async function firewallEvents(env, from, to, filter) {
  const query = `query($zone: string, $from: Time, $to: Time) { viewer { zones(filter: { zoneTag: $zone }) {
    firewallEventsAdaptive(limit: 5000, orderBy: [datetime_ASC],
      filter: { datetime_geq: $from, datetime_lt: $to, ${filter} }) {
      datetime description clientIP clientRequestHTTPMethodName clientRequestPath } } } }`;
  const r = await fetch('https://api.cloudflare.com/client/v4/graphql', {
    method: 'POST',
    headers: { Authorization: `Bearer ${env.CF_API_TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ query, variables: { zone: env.ZONE_ID, from: from.toISOString(), to: to.toISOString() } }),
  });
  const body = await r.json();
  const events = body.data?.viewer?.zones?.[0]?.firewallEventsAdaptive;
  if (!events) throw new Error(`analytics query failed: ${r.status} ${body.errors?.[0]?.message || ''}`);
  return events;
}

// ip -> its first event and how many, leaving out addresses that are never reported.
function byAddress(events, env) {
  const found = new Map();
  for (const e of events) {
    const ip = e.clientIP;
    if (!parseIp(ip) || SHARED.includes(ip) || allowed(ip, env.HONEYPOT_ALLOWLIST)) continue;
    const seen = found.get(ip);
    if (seen) seen.count++;
    else found.set(ip, { ...e, count: 1 });
  }
  return found;
}

// One report per address for the blocks in [from, to). The windows do not overlap, so nothing is sent twice.
async function reportBlocked(env, from, to) {
  const exploits = byAddress((await firewallEvents(env, from, to, 'source: "firewallManaged", action: "block"'))
    .filter((e) => EXPLOIT_RULE.test(e.description)), env);
  const floods = byAddress(await firewallEvents(env, from, to, 'source_in: ["ratelimit", "l7ddos"]'), env);

  const reports = [...exploits].map(([ip, e]) => ({ ip, e, categories: '15,21',
    comment: `Exploit attempt blocked by Cloudflare WAF: ${e.clientRequestHTTPMethodName} ${e.clientRequestPath.slice(0, 100)} matched rule "${e.description}", ${e.count} request(s).` }));
  for (const [ip, e] of floods) {
    if (e.count < FLOOD_MIN || exploits.has(ip)) continue;
    reports.push({ ip, e, categories: '4',
      comment: `Request flood stopped by Cloudflare: at least ${e.count} requests blocked within 15 minutes, first ${e.clientRequestHTTPMethodName} ${e.clientRequestPath.slice(0, 100)}.` });
  }

  for (const { ip, e, categories, comment } of reports.slice(0, MAX_PER_RUN)) {
    if (env.HONEYPOT_REPORT !== '1' || !env.ABUSEIPDB_KEY) {
      console.log(JSON.stringify({ ip, action: 'dry-run', comment }));
      continue;
    }
    const sent = await fetch('https://api.abuseipdb.com/api/v2/report', {
      method: 'POST',
      headers: { Key: env.ABUSEIPDB_KEY, Accept: 'application/json' },
      body: new URLSearchParams({ ip, categories, comment, timestamp: e.datetime }),
    });
    console.log(JSON.stringify({ ip, action: sent.ok ? 'reported-waf' : 'report-failed', status: sent.status }));
  }
}

export default {
  async scheduled(event, env, ctx) {
    if (!env.CF_API_TOKEN || !env.ZONE_ID) return;
    const to = new Date(event.scheduledTime - LAG_MS);
    ctx.waitUntil(reportBlocked(env, new Date(to - WINDOW_MS), to));
  },

  async fetch(request, env, ctx) {
    ctx.passThroughOnException();
    const ip = request.headers.get('cf-connecting-ip') || '';
    const url = new URL(request.url);
    // Anubis serves the maze without looking at its rules, and the maze only links to itself.
    if (MAZE.test(url.pathname) && (env.OBSERVE_ASNS || '').split(',').includes(String(request.cf?.asn))) {
      console.log(JSON.stringify({ ip, action: 'observe', path: url.pathname }));
      return Response.redirect(new URL('/', url).href, 302);
    }
    if (!skipReason(request, ip, env)) {
      if (env.HONEYPOT_REPORT === '1' && env.ABUSEIPDB_KEY) ctx.waitUntil(report(ip, env, new URL(request.url).origin).catch((e) => console.log('report failed:', e.message)));
      else console.log(JSON.stringify({ ip, action: 'dry-run' }));
    }
    return fetch(request);
  },
};
