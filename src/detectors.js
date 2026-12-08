// Three bot detectors: traceable bait passwords, fake search engine crawlers and 404 scanning bursts.
const crypto = require('crypto');
const dns = require('dns').promises;
const net = require('net');

// ---------- Traceable bait ----------
// Each visitor of a bait file gets a different password. It is that visitor's address and the date,
// encrypted, so a later login tells who took the file, even after a restart, with nothing stored.
// A password is recognised for a week, then it is just another wrong password.
const BAIT_DAYS = 7;
function ipBytes(ip) {
  if (net.isIPv4(ip)) return [4, Buffer.from(ip.split('.').map(Number))];
  if (!net.isIPv6(ip)) return [0, Buffer.alloc(0)];
  const [head, tail] = ip.split('%')[0].split('::').map((s) => s.split(':').filter(Boolean));
  const groups = tail ? [...head, ...Array(Math.max(0, 8 - head.length - tail.length)).fill('0'), ...tail] : head;
  return [6, Buffer.from(groups.slice(0, 4).map((g) => g.padStart(4, '0')).join(''), 'hex')]; // the /64
}

// The address as published or compared: IPv6 visitors change addresses inside their /64.
function network(ip) {
  const [type, bytes] = ipBytes(ip);
  if (type === 4) return [...bytes].join('.');
  if (type === 6) return bytes.toString('hex').match(/.{4}/g).map((g) => parseInt(g, 16).toString(16)).join(':') + '::/64';
  return 'unknown';
}

function createTracer(secret) {
  const key = crypto.createHash('sha256').update('bait:' + secret).digest();
  const tag = (block) => crypto.createHmac('sha256', key).update(block.subarray(0, 11)).digest().subarray(0, 5);
  const aes = (make, data) => {
    const c = make('aes-256-ecb', key, null).setAutoPadding(false); // exactly one block
    return Buffer.concat([c.update(data), c.final()]);
  };
  return {
    // `slot` makes the passwords in one file differ.
    password(ip, slot = 0) {
      const block = Buffer.alloc(16);
      const [type, bytes] = ipBytes(ip);
      block[0] = slot * 16 + type;
      bytes.copy(block, 1);
      block.writeUInt16BE(Math.floor(Date.now() / 86_400_000), 9);
      tag(block).copy(block, 11);
      return aes(crypto.createCipheriv, block).toString('base64url');
    },
    // Returns { from, date, slot } for a password made here in the last week, else null.
    read(password) {
      if (!/^[\w-]{22}$/.test(password)) return null;
      const block = aes(crypto.createDecipheriv, Buffer.from(password, 'base64url'));
      if (!crypto.timingSafeEqual(tag(block), block.subarray(11))) return null;
      if (Math.floor(Date.now() / 86_400_000) - block.readUInt16BE(9) > BAIT_DAYS) return null;
      const type = block[0] % 16;
      const from = type === 4 ? [...block.subarray(1, 5)].join('.')
        : type === 6 ? block.subarray(1, 9).toString('hex').match(/.{4}/g).map((g) => parseInt(g, 16).toString(16)).join(':') + '::/64'
          : 'unknown';
      return { from, date: new Date(block.readUInt16BE(9) * 86_400_000).toISOString().slice(0, 10), slot: block[0] >> 4 };
    },
  };
}

// ---------- Fake search engines ----------
// "fake" needs both checks to fail: the address is not in the published ranges, and reverse DNS does not
// confirm it. If either check cannot be done, the answer is "unknown" and nothing happens.
const GOOGLE = 'https://developers.google.com/static/crawling/ipranges/';
const VENDORS = {
  google: {
    name: 'Googlebot',
    agent: /googlebot/i,
    lists: ['common-crawlers', 'special-crawlers', 'user-triggered-fetchers', 'user-triggered-fetchers-google']
      .map((n) => `${GOOGLE}${n}.json`),
    domains: ['.googlebot.com', '.google.com'],
  },
  bing: {
    name: 'Bingbot',
    agent: /bingbot/i,
    lists: ['https://www.bing.com/toolbox/bingbot.json'],
    domains: ['.search.msn.com'],
  },
};
const RANGES_MS = 24 * 60 * 60 * 1000;
const RETRY_MS = 10 * 60 * 1000;

function createCrawlerCheck({ get = (url) => fetch(url, { signal: AbortSignal.timeout(10_000) }), resolver = dns } = {}) {
  const ranges = new Map(); // vendor -> { list, until }
  const verdicts = new Map(); // "vendor ip" -> { value, until }

  async function download(vendor) {
    const list = new net.BlockList();
    let count = 0;
    for (const url of VENDORS[vendor].lists) {
      const res = await get(url);
      if (!res.ok) throw new Error(`${url}: ${res.status}`);
      for (const p of (await res.json()).prefixes) {
        const [ip, bits] = String(p.ipv4Prefix || p.ipv6Prefix).split('/');
        list.addSubnet(ip, Number(bits), p.ipv4Prefix ? 'ipv4' : 'ipv6');
        count++;
      }
    }
    if (count < 5) throw new Error(`${vendor}: only ${count} ranges`);
    return list;
  }

  function rangesFor(vendor) {
    const cached = ranges.get(vendor);
    if (cached && cached.until > Date.now()) return cached.list;
    const entry = { until: Date.now() + RANGES_MS };
    entry.list = download(vendor).catch((e) => {
      console.error('crawler ranges:', e.message);
      entry.until = Date.now() + RETRY_MS;
      return null;
    });
    ranges.set(vendor, entry);
    return entry.list;
  }

  async function confirmedByDns(ip, domains) {
    try {
      const family = net.isIPv6(ip) ? 'ipv6' : 'ipv4';
      for (const host of await resolver.reverse(ip)) {
        if (!domains.some((d) => host.toLowerCase().endsWith(d))) continue;
        const back = new net.BlockList(); // compares addresses however they are written
        for (const a of await resolver.lookup(host, { all: true })) back.addAddress(a.address, a.family === 6 ? 'ipv6' : 'ipv4');
        if (back.check(ip, family)) return true;
      }
      return false;
    } catch (e) {
      return e.code === 'ENOTFOUND' || e.code === 'ENODATA' ? false : null;
    }
  }

  async function check(ip, vendor) {
    const list = await rangesFor(vendor);
    if (!list) return 'unknown';
    if (list.check(ip, net.isIPv6(ip) ? 'ipv6' : 'ipv4')) return 'real';
    const confirmed = await confirmedByDns(ip, VENDORS[vendor].domains);
    return confirmed === null ? 'unknown' : confirmed ? 'real' : 'fake';
  }

  return {
    claimed: (agent) => Object.keys(VENDORS).find((v) => VENDORS[v].agent.test(agent || '')) || null,
    name: (vendor) => VENDORS[vendor].name,
    // The verdict already known, without waiting.
    known(ip, vendor) {
      const v = verdicts.get(`${vendor} ${ip}`);
      return v && v.until > Date.now() ? v.value : null;
    },
    async verify(ip, vendor) {
      const key = `${vendor} ${ip}`;
      if (verdicts.size >= 10_000) verdicts.clear();
      verdicts.set(key, { value: 'checking', until: Date.now() + 60_000 });
      const value = await check(ip, vendor).catch(() => 'unknown');
      verdicts.set(key, { value, until: Date.now() + (value === 'unknown' ? RETRY_MS : RANGES_MS) });
      return value;
    },
  };
}

// ---------- 404 bursts ----------
// Missing files that browsers and well-behaved tools ask for on their own.
const HARMLESS = /^\/(?:favicon[\w.-]*|apple-touch-icon[\w.-]*|robots\.txt|sitemap[\w.-]*|ads\.txt|app-ads\.txt|humans\.txt|manifest\.json|site\.webmanifest|\.well-known\/.*)$|\.map$/i;

// hit() returns the number of different missing paths once an address reaches the limit, else 0.
function createScanCounter({ limit = 15, windowMs = 5 * 60 * 1000 } = {}) {
  const seen = new Map(); // ip -> Map(path -> time)
  return {
    hit(ip, path, headers) {
      if (!limit || HARMLESS.test(path)) return 0;
      // Broken links, images or scripts on a page are not a scan.
      if (headers.referer || ['image', 'script', 'style', 'font'].includes(headers['sec-fetch-dest'])) return 0;
      const now = Date.now();
      if (seen.size >= 10_000) seen.clear();
      const paths = seen.get(ip) || new Map();
      for (const [p, t] of paths) if (now - t >= windowMs) paths.delete(p);
      paths.set(path, now);
      seen.set(ip, paths);
      if (paths.size < limit) return 0;
      seen.delete(ip);
      return paths.size;
    },
  };
}

// ---------- Path traversal ----------
// Attempts to read system files, e.g. /?../../../../etc/passwd or ?page=..%2F..%2F..%2Fboot.ini
const SYSTEM_FILE = /\/(etc\/+(?:passwd|shadow)|proc\/+self\/+environ|windows\/+win\.ini|boot\.ini)(?![\w-])/i;

// Returns what the URL tried, or null. Looks through up to two layers of URL encoding.
function traversal(url) {
  let text = String(url);
  for (let i = 0; i < 2; i++) text = text.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
  text = text.replace(/\\/g, '/');
  const file = text.match(SYSTEM_FILE);
  if (file) return `path traversal attempt for /${file[1].replace(/\/+/g, '/').toLowerCase()}`;
  return /(?:\.\.\/){3}/.test(text) ? 'path traversal attempt with ../ sequences' : null;
}

// ---------- Attack payloads ----------
// Things no visitor sends by accident. Every pattern is bounded, so checking them cannot be slowed down on purpose.
const ATTACKS = [
  { name: 'Log4Shell attempt (JNDI lookup)', categories: '15,21', pattern: /\$\{(?:jndi:|\$\{)/i },
  { name: 'SQL injection attempt', categories: '16,21', pattern: /\bunion\b[\s/*()]{1,20}(?:all[\s/*]{1,20})?select\b|['")\d]\s{0,5}\bor\b\s{1,5}['"]?(\w{1,20})['"]?\s{0,3}=\s{0,3}['"]?\1\b|\b(?:sleep|pg_sleep|benchmark)\s{0,3}\(\s{0,3}\d|\bwaitfor\s{1,5}delay\b|\binformation_schema\b|\b(?:extractvalue|updatexml)\s{0,3}\(|;\s{0,3}drop\s{1,5}table\b/i },
  { name: 'cross-site scripting attempt', categories: '21', pattern: /<\/?script[\s/>]|<(?:img|svg|iframe|body)\b[^<>]{0,100}\bon(?:error|load)\s{0,3}=|javascript:\s{0,3}(?:alert|eval|document\.)/i },
  // A regular expression with nested repetition, like (a+)+, or one character repeated a thousand times.
  { name: 'ReDoS attempt', categories: '21', pattern: /\([^()]{0,30}[+*]\)(?:[+*]|\{\d)|([^\s])\1{999}/ },
];

// Returns the kind of attack in a URL or header, or null. Looks through up to two layers of URL encoding.
function attack(value) {
  let text = String(value || '').slice(0, 8000).replace(/\+/g, ' ');
  for (let i = 0; i < 2; i++) text = text.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
  return ATTACKS.find((a) => a.pattern.test(text)) || null;
}

module.exports = { createTracer, createCrawlerCheck, createScanCounter, network, traversal, attack };
