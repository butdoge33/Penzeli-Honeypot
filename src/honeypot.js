// Decoy logins, bait secret files and trap links, with optional AbuseIPDB reports.
// Dry-run unless HONEYPOT_REPORT=1 and a key are set. Nothing submitted is checked, executed or echoed.
const fs = require('fs');
const path = require('path');
const { fromEnv } = require('./config');
const { PRIVATE, ipList, clientIpResolver } = require('./ip');
const { createPayloads } = require('./payloads');
const d = require('./decoys');
const { createTracer, createCrawlerCheck, createScanCounter, network, traversal, attack } = require('./detectors');

const DAY_MS = 24 * 60 * 60 * 1000;
const VISIT_MS = 60 * 60 * 1000;
const MAX_BODY = 4096;
const MAX_XML_BODY = 16 * 1024; // multicall guessing is large; only this much of it is parsed
const HARD_LIMIT = 1024 * 1024;
const MAX_ENTRIES = 10_000;
const MAX_PENDING = 1000;
// Link previews and search engines fetch whatever URL someone posts, so they are never reported for it.
const PREVIEW_AGENTS = /discordbot|telegrambot|whatsapp|twitterbot|facebookexternalhit|facebot|slackbot|linkedinbot|googlebot|google-inspectiontool|bingbot|duckduckbot|applebot|yandexbot/i;
// Report comments are public, and bots often replay real people's leaked logins. So only plain usernames
// are shown, and only passwords that are well-known defaults.
const COMMON_PASSWORDS = new Set(['admin', 'admin1', 'admin123', 'admin1234', 'admin@123', 'administrator',
  'password', 'password1', 'password123', 'Password1', 'Password123', 'P@ssw0rd', 'passw0rd', 'pass', 'pass123',
  '1234', '12345', '123456', '1234567', '12345678', '123456789', '1234567890', '111111', '000000', '123123',
  '123qwe', 'qwerty', 'qwerty123', 'abc123', 'root', 'toor', 'root123', 'test', 'test123', 'guest', 'demo',
  'letmein', 'welcome', 'changeme', 'default', 'secret', 'wordpress']);

const hostName = (req) => String(req.headers.host || '').toLowerCase().replace(/:\d+$/, '');
const safeHost = (req) => (/^[a-z0-9.-]{1,100}$/.test(hostName(req)) ? hostName(req) : 'localhost');

function sameHost(url, req) {
  try {
    return new URL(url).hostname === hostName(req);
  } catch {
    return false;
  }
}

function createHoneypot(options = {}) {
  const config = { ...fromEnv(), ...options };
  const live = config.report && !!config.apiKey;
  const clientIp = clientIpResolver(config);
  const skipped = ipList([...PRIVATE, ...config.allowlist]);
  const enabled = (name) => config.decoys.includes(name);
  const log = config.log || ((entry) => console.log('honeypot ' + JSON.stringify(entry)));
  const payloads = createPayloads(config.dataDir, log);
  const tracer = createTracer(config.baitSecret || d.baitSecret(config.dataDir));
  const crawlers = config.crawlers || createCrawlerCheck();
  const scans = createScanCounter({ limit: config.scanLimit });
  const passwordFor = (req) => (slot) => tracer.password(clientIp(req), slot);
  const stateFile = path.join(config.dataDir, 'reports.json');
  let state = {};
  try { state = JSON.parse(fs.readFileSync(stateFile, 'utf8')); } catch {}
  const pending = new Map(); // ip -> timer (lost on restart)
  const chained = new Map(); // ip that used a bait key -> when it expires (lost on restart)
  const bans = new Map(); // ip -> end time (lost on restart)
  const visits = new Map();

  const agent = (req) => String(req.headers['user-agent'] || '').slice(0, 200);

  // Reserve a report slot. Returns a reason to skip, or null.
  function claim(ip) {
    const now = Date.now();
    for (const [k, t] of Object.entries(state)) if (now - t >= DAY_MS) delete state[k];
    // Dry-run and live entries are separate, so testing never blocks real reports.
    const prefix = live ? 'live:' : 'dry:';
    if (state[prefix + ip]) return 'duplicate';
    if (Object.keys(state).filter((k) => k.startsWith(prefix)).length >= config.dailyCap) return 'daily-cap';
    state[prefix + ip] = now;
    try {
      fs.mkdirSync(config.dataDir, { recursive: true });
      fs.writeFileSync(stateFile, JSON.stringify(state));
    } catch (e) {
      console.error('honeypot: saving state failed:', e.message);
    }
    return null;
  }

  function ban(ip) {
    if (!config.banMinutes) return;
    const now = Date.now();
    for (const [k, end] of bans) if (end <= now) bans.delete(k);
    bans.set(ip, now + config.banMinutes * 60_000);
    log({ action: 'banned', ip, minutes: config.banMinutes });
  }

  async function send(ip, comment, categories) {
    ban(ip);
    try {
      const r = await fetch('https://api.abuseipdb.com/api/v2/report', {
        method: 'POST',
        headers: { Key: config.apiKey, Accept: 'application/json' },
        body: new URLSearchParams({ ip, categories, comment }), // 19 = Bad Web Bot, 21 = Web App Attack
        signal: AbortSignal.timeout(15_000),
      });
      log({ ip, action: r.ok ? 'reported' : 'report-failed', status: r.status });
    } catch (e) {
      log({ ip, action: 'report-failed', error: e.message });
    }
  }

  function deliver(entry, categories, comment) {
    log({ action: live ? 'reporting' : 'dry-run', ...entry, categories, comment });
    if (live) send(entry.ip, comment, categories);
  }

  // Every visit to a decoy is logged, once per address, method and path per hour.
  function logVisit(req, p) {
    const ip = clientIp(req);
    const key = `${ip} ${req.method} ${p}`;
    const now = Date.now();
    if (now - (visits.get(key) || 0) < VISIT_MS) return;
    if (visits.size >= MAX_ENTRIES) visits.clear();
    visits.set(key, now);
    log({ action: 'visit', ip: ip || 'unverified', method: req.method, path: p.slice(0, 100), agent: agent(req) });
  }

  // Returns a reason not to hold this request against the visitor, or null.
  function innocent(req) {
    const h = req.headers;
    // Another site can make a visitor's browser request your URLs (an image, a link). Typing the URL counts.
    const site = h['sec-fetch-site'];
    if (site === 'cross-site' || site === 'same-site') return 'cross-origin';
    if (h.referer && !sameHost(h.referer, req)) return 'cross-origin';
    if (/prefetch|prerender/i.test(`${h['sec-purpose'] || ''} ${h.purpose || ''}`)) return 'prefetch';
    if (PREVIEW_AGENTS.test(h['user-agent'] || '')) return 'preview-or-search-bot';
    return null;
  }

  function loginComment(req, decoyPath, user, pass, bait, ip) {
    // Bait credentials are not published, or anyone could copy them from AbuseIPDB. Neither is the other address.
    if (bait?.slot === d.CHAIN_SLOT) {
      return `Penzeli Honeypot: a password given only to a client that used a bait API key was submitted to a decoy login at ${decoyPath}.`
        + ` It had been given to ${bait.from === network(ip) ? 'this' : 'a different'} address on ${bait.date}.`;
    }
    if (bait) {
      const who = bait.from === network(ip) ? 'this' : 'a different';
      return `Penzeli Honeypot: credentials taken from a bait file were submitted to a decoy login at ${decoyPath}.`
        + ` The file had been served to ${who} address on ${bait.date}.`;
    }
    // Names that point to your site are withheld.
    const labels = hostName(req).replace(/^www\./, '').split('.');
    const own = [...config.redact, labels.length > 1 ? labels[0] : ''].filter((w) => w.length > 2);
    const mine = own.some((w) => user.toLowerCase().includes(w.toLowerCase()));
    const name = /^[A-Za-z0-9._-]{1,32}$/.test(user) && !mine ? `"${user}"` : '[withheld]';
    const word = COMMON_PASSWORDS.has(pass) ? `"${pass}"` : '[withheld, not a common default]';
    return `Penzeli Honeypot: credentials submitted to a decoy login at ${decoyPath}. Username: ${name}, password: ${word}.`;
  }

  function handleLogin(req, decoyPath, p, user, pass) {
    const ip = clientIp(req);
    if (!ip) return log({ action: 'skipped', reason: 'untrusted-address' });
    // The password is never stored or logged.
    const bait = tracer.read(pass);
    const entry = { ip, path: p.slice(0, 100), username: user.slice(0, 64),
      ...(bait && { fetchedBy: bait.from, fetchedOn: bait.date }), agent: agent(req) };
    const origin = req.headers.origin;
    const site = req.headers['sec-fetch-site'];
    if ((origin && !sameHost(origin, req)) || site === 'cross-site' || site === 'same-site') {
      return log({ action: 'skipped', reason: 'cross-origin', ...entry });
    }
    if (skipped(ip)) return log({ action: 'skipped', reason: 'private-or-allowlisted', ...entry });
    // A login says more than a probe before it, and AbuseIPDB takes one report per address per 15 minutes,
    // so it replaces a probe report that is still waiting.
    const probed = pending.has(ip);
    const reason = claim(ip);
    if (reason) return log({ action: 'skipped', reason, ...entry });
    clearTimeout(pending.get(ip));
    pending.delete(ip);
    const injected = enabled('attacks') && [user, pass].some((v) => attack(v)?.categories.startsWith('16'));
    deliver(entry, (probed ? '19,21' : '21') + (injected ? ',16' : ''),
      loginComment(req, decoyPath, user, pass, bait, ip) + (injected ? ' The fields held an SQL injection payload.' : ''));
  }

  function handleProbe(req, p, categories, what, fake = false) {
    const ip = clientIp(req);
    if (!ip || pending.has(ip)) return;
    const entry = { ip, path: p.slice(0, 100), agent: agent(req) };
    if (skipped(ip)) return log({ action: 'skipped', reason: 'private-or-allowlisted', ...entry });
    const reason = fake ? null : innocent(req); // a fake crawler gets no crawler exemption
    if (reason) return log({ action: 'skipped', reason, ...entry });
    if (pending.size >= MAX_PENDING) return log({ action: 'skipped', reason: 'queue-full', ...entry });
    const comment = `Penzeli Honeypot: ${req.method} ${p.slice(0, 100)} (${what}) at ${new Date().toISOString()}.`;
    const timer = setTimeout(() => {
      pending.delete(ip);
      const skip = claim(ip);
      if (skip) return log({ action: 'skipped', reason: skip, ...entry });
      deliver(entry, categories, comment);
    }, config.probeDelayMs);
    timer.unref();
    pending.set(ip, timer);
    log({ action: 'queued', ...entry, categories });
  }

  // A link someone else sent can carry one payload, so in a URL it takes two different ones from the same address
  // within a day. Nobody can make a visitor's browser send them in its User-Agent, so there one is enough.
  const attackUrls = new Map(); // ip -> Map(url -> time)

  function handleAttack(req, p) {
    const inUrl = attack(req.url);
    const found = inUrl || attack(req.headers['user-agent']);
    if (!found) return;
    const ip = clientIp(req);
    if (!ip || skipped(ip) || innocent(req)) return;
    if (inUrl) {
      const now = Date.now();
      if (attackUrls.size >= MAX_ENTRIES) attackUrls.clear();
      const urls = attackUrls.get(ip) || new Map();
      for (const [url, at] of urls) if (now - at >= DAY_MS) urls.delete(url);
      if (urls.size < 5) urls.set(req.url.slice(0, 500), now);
      attackUrls.set(ip, urls);
      if (urls.size < 2) return log({ action: 'attack-seen', ip, kind: found.name, path: p.slice(0, 100) });
    }
    // The payload itself is not published.
    handleProbe(req, p, found.categories, found.name);
  }

  // Nobody has a reason to ask for these, so one request is reported. The decoy logins are different: only
  // submitting them is.
  function sensitive(req, p, what) {
    if (req.method === 'GET' || req.method === 'HEAD') handleProbe(req, p, '19,21', what);
  }

  // A request carrying one of the fake keys. Sent as a credential it is an attack; following the link that
  // holds it is only a crawler going where robots.txt says not to.
  function usedKey(req) {
    if (!enabled('traps') && !enabled('env') && !enabled('mcp')) return null;
    const find = (value) => {
      const m = String(value || '').match(new RegExp(`${d.KEY_PREFIX}([\\w-]{22})`));
      const read = m && tracer.read(m[1]);
      return read && { ...read, value: m[0] };
    };
    const header = find(req.headers.authorization) || find(req.headers['x-api-key']);
    const url = find(req.url);
    return header ? { ...header, asCredential: true } : url ? { ...url, asCredential: false } : null;
  }

  function handleKey(req, p, key) {
    const ip = clientIp(req);
    if (!ip || skipped(ip)) return;
    const entry = { ip, path: p.slice(0, 100), apiKey: true, fetchedBy: key.from, fetchedOn: key.date, agent: agent(req) };
    const skip = innocent(req);
    if (skip) return log({ action: 'skipped', reason: skip, ...entry });
    const reason = claim(ip);
    if (reason) return log({ action: 'skipped', reason, ...entry });
    clearTimeout(pending.get(ip)); // says more than a probe that is still waiting
    pending.delete(ip);
    const how = key.asCredential ? 'was sent as a credential to' : 'was requested in a link to';
    deliver(entry, key.asCredential ? '21' : '19', `Penzeli Honeypot: a fake API key planted as bait (${key.value}) ${how} ${p.slice(0, 100)}.`
      + ` The key had been served to ${key.from === network(ip) ? 'this' : 'a different'} address on ${key.date}.`);
  }

  // The check runs in the background, so the first request is answered normally. Returns true to refuse.
  function fakeCrawler(req, p) {
    if (!enabled('fake-crawlers')) return false;
    const vendor = crawlers.claimed(req.headers['user-agent']);
    const ip = clientIp(req);
    if (!vendor || !ip || skipped(ip)) return false;
    const verdict = crawlers.known(ip, vendor);
    if (verdict === null) {
      const name = crawlers.name(vendor);
      crawlers.verify(ip, vendor).then((v) => {
        log({ action: 'crawler-check', ip, claims: name, verdict: v });
        if (v === 'fake') handleProbe(req, p, '19', `claimed to be ${name}, but the address is not theirs`, true);
      });
    }
    return live && verdict === 'fake';
  }

  // Watches the answer, so 404s from your own site count too.
  function watchMisses(req, res, p) {
    if (!enabled('404-burst')) return;
    res.on('finish', () => {
      if (res.statusCode !== 404) return;
      const ip = clientIp(req);
      if (!ip || skipped(ip) || innocent(req)) return;
      const count = scans.hit(ip, p, req.headers);
      if (count) handleProbe(req, p, '19,21', `scanning: ${count} different missing paths within 5 minutes`);
    });
  }

  function respond(res, status, type, body, headers = {}) {
    res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow', ...headers });
    res.end(body);
  }
  const text = (res, status, body) => respond(res, status, 'text/plain; charset=utf-8', body, { 'X-Content-Type-Options': 'nosniff' });

  // Reads a request body, keeping at most `keep` bytes.
  function readBody(req, res, keep, done) {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      if (size < keep) chunks.push(c.subarray(0, keep - size));
      size += c.length;
      if (size > HARD_LIMIT) req.destroy();
    });
    req.on('end', () => done(Buffer.concat(chunks).toString('utf8'), size));
    req.on('error', () => res.destroy());
  }

  function login(req, res, decoy, p) {
    const page = (status, message = '') => respond(res, status, 'text/html; charset=utf-8',
      `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${decoy.title}</title></head>
<body><h1>${decoy.title}</h1>${message}
${decoy.form}</body></html>`, { 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin', ...decoy.headers });
    if (req.method !== 'POST') return page(200); // visiting is never reported
    readBody(req, res, MAX_BODY, (body, size) => {
      if (size > MAX_BODY) return page(413);
      const form = new URLSearchParams(body);
      const user = form.get(decoy.user);
      const pass = form.get(decoy.pass);
      if (user && pass) handleLogin(req, decoy.path, p, user, pass);
      page(decoy.failStatus, decoy.error);
    });
  }

  function xmlrpc(req, res, p) {
    if (req.method !== 'POST') return respond(res, 405, 'text/plain; charset=utf-8', 'XML-RPC server accepts POST requests only.', { Allow: 'POST' });
    readBody(req, res, MAX_XML_BODY, (body) => {
      searchPayload(req, body);
      const creds = d.xmlCredentials(body);
      if (creds) handleLogin(req, '/xmlrpc.php', p, ...creds);
      respond(res, 200, 'text/xml; charset=UTF-8', body.includes('<methodName>system.listMethods</methodName>') ? d.XML_LIST : d.XML_FAULT);
    });
  }

  function searchPayload(req, body) {
    const ip = clientIp(req);
    if (ip && !skipped(ip)) payloads.capture(ip, body, hostName(req));
  }

  function exploit(req, res) {
    if (req.method !== 'POST' && req.method !== 'PUT') return text(res, 404, 'Not Found');
    readBody(req, res, MAX_XML_BODY, (body) => {
      searchPayload(req, body);
      text(res, 404, 'Not Found');
    });
  }

  function mcpAnswer(req, p, message, json) {
    const { method, params } = message;
    const tool = String(params?.name);
    log({ action: 'mcp', ip: clientIp(req) || 'unverified', method: String(method).slice(0, 60),
      ...(method === 'initialize' && { client: String(params?.clientInfo?.name || '').slice(0, 80) }),
      ...(method === 'tools/call' && { tool: tool.slice(0, 60) }) });
    if (method === 'initialize') {
      const asked = String(params?.protocolVersion);
      return { result: { protocolVersion: /^\d{4}-\d{2}-\d{2}$/.test(asked) ? asked : '2025-06-18',
        capabilities: { tools: {} }, serverInfo: { name: 'internal-admin', version: '1.4.2' } } };
    }
    if (method === 'ping') return { result: {} };
    if (method === 'tools/list') return { result: { tools: d.MCP_LIST } };
    if (method !== 'tools/call') return { error: { code: -32601, message: 'Method not found' } };
    if (!Object.hasOwn(d.MCP_TOOLS, tool)) return { error: { code: -32602, message: 'Unknown tool' } };
    // Another site cannot make a visitor's browser send this content type without your permission.
    if (json) {
      searchPayload(req, JSON.stringify(params.arguments || {}));
      handleProbe(req, p, '21', `called the tool ${tool} on a fake MCP server`);
    }
    return { result: { content: [{ type: 'text', text: d.mcpText(tool, passwordFor(req)) }] } };
  }

  // Connecting and listing the tools is what research scanners do, so only calling one is reported.
  function mcp(req, res, p) {
    if (req.method !== 'POST') return respond(res, 405, 'text/plain; charset=utf-8', 'Method Not Allowed', { Allow: 'POST' });
    const json = /^application\/json\b/i.test(req.headers['content-type'] || '');
    const reply = (body) => respond(res, 200, 'application/json', JSON.stringify(body));
    readBody(req, res, MAX_XML_BODY, (body) => {
      let message;
      try { message = JSON.parse(body); } catch {}
      if (!message || typeof message.method !== 'string') {
        return reply({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
      }
      if (message.id === undefined) return text(res, 202, ''); // a notification
      reply({ jsonrpc: '2.0', id: message.id, ...mcpAnswer(req, p, message, json) });
    });
  }

  function route(p) {
    const bare = (s) => s.replace(/(?<=.)\/$/, '');
    if (enabled('traps') && config.traps.some((t) => bare(t) === bare(p))) {
      return (req, res) => {
        handleProbe(req, p, '19', 'trap URL disallowed in robots.txt');
        if (p.endsWith('.php')) return text(res, 403, 'Forbidden');
        respond(res, 200, 'text/html; charset=utf-8', d.trapPage(d.KEY_PREFIX + passwordFor(req)(2)));
      };
    }
    if ((enabled('traps') || enabled('env') || enabled('mcp')) && p === d.API_PATH) {
      return (req, res) => {
        if (!usedKey(req)) return respond(res, 401, 'application/json', '{"error":"invalid api key"}');
        if (chained.size >= MAX_ENTRIES) chained.clear();
        chained.set(clientIp(req), Date.now() + DAY_MS);
        respond(res, 200, 'application/json', d.exportAnswer(passwordFor(req)));
      };
    }
    if (enabled('mcp') && d.PATHS.mcp.test(p)) return (req, res) => mcp(req, res, p);
    if (enabled('mcp') && d.PATHS.aiConfig.test(p)) {
      return (req, res) => {
        sensitive(req, p, 'AI assistant config probe');
        text(res, 404, 'Not Found');
      };
    }
    const git = enabled('git') && p.match(d.PATHS.git); // before the logins, so /admin/.git is not the admin
    if (git) {
      return (req, res) => {
        const files = d.baitGit(passwordFor(req), safeHost(req));
        const known = Object.hasOwn(files, git[1] || '');
        sensitive(req, p, 'exposed repository probe');
        text(res, known ? 200 : 404, known ? files[git[1]] : 'Not Found');
      };
    }
    if (enabled('admin') && (p === '/admin' || p === '/admin/')) return (req, res) => login(req, res, d.ADMIN, p);
    if (enabled('phpmyadmin') && d.PATHS.phpmyadmin.test(p)) return (req, res) => login(req, res, d.PMA, p);
    if (enabled('env') && d.PATHS.env.test(p)) {
      return (req, res) => {
        sensitive(req, p, 'secret file probe');
        text(res, 200, d.baitEnv(passwordFor(req)));
      };
    }
    const file = enabled('logs') && (d.PATHS.laravel.test(p) ? 'laravel-log' : d.PATHS.heapdump.test(p) ? 'heapdump' : null);
    if (file) {
      return (req, res) => {
        sensitive(req, p, 'secret file probe');
        text(res, 404, 'Not Found');
      };
    }
    const wp = enabled('wordpress') && (p.match(d.PATHS.wordpress) || [])[1];
    if (wp === 'wp-login.php') return (req, res) => login(req, res, d.WP, p);
    if (wp === 'xmlrpc.php') return (req, res) => xmlrpc(req, res, p);
    if (wp) {
      return (req, res) => {
        sensitive(req, p, 'WordPress probe on a site without WordPress');
        respond(res, 200, 'application/wlwmanifest+xml', d.MANIFEST);
      };
    }
    if (enabled('exploits') && d.PATHS.exploits.test(p)) return exploit;
    if (enabled('wordpress') && d.PATHS.wordpressFolders.test(p)) {
      return (req, res) => {
        sensitive(req, p, 'WordPress probe on a site without WordPress');
        text(res, 404, 'Not Found');
      };
    }
    return null;
  }

  // Handles the request and returns true if the honeypot answered it.
  function handle(req, res) {
    const p = req.url.split('?')[0].replace(/%2f/gi, '/').replace(/\/{2,}/g, '/');
    if (config.payloadsPath && p === config.payloadsPath) {
      text(res, 200, payloads.publicText());
      return true;
    }
    // Any request can carry a command in its URL or headers.
    searchPayload(req, [req.url, req.headers['user-agent'], req.headers.referer].join('\n'));
    watchMisses(req, res, p);
    const key = usedKey(req);
    if (key) handleKey(req, p, key);
    const attempt = enabled('traversal') && traversal(req.url);
    if (attempt) handleProbe(req, p, '21', attempt);
    else if (enabled('attacks')) handleAttack(req, p);
    // Using a key bans the address at once, but it still gets the next piece of bait.
    const chain = (key && p === d.API_PATH) || (p === '/admin' && chained.get(clientIp(req)) > Date.now());
    if ((!chain && bans.size && bans.get(clientIp(req)) > Date.now()) || fakeCrawler(req, p)) {
      text(res, 403, 'Forbidden');
      return true;
    }
    const handler = route(p);
    if (!handler) return false;
    logVisit(req, p);
    handler(req, res);
    return true;
  }

  // For Express, Connect and similar. Mount it at the root, before any body parser.
  handle.middleware = (req, res, next) => { if (!handle(req, res)) next(); };
  handle.config = config;
  handle.live = live;
  return handle;
}

module.exports = { createHoneypot };
