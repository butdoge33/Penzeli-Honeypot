// Collects the download commands (wget, curl) that exploit attempts send. Nothing is downloaded or executed.
// The public list shows defanged URLs with no IP addresses, and is emptied every day at 00:00 UTC.
const fs = require('fs');
const path = require('path');

const PER_IP = 5; // new URLs per sender per day
const MAX_TOTAL = 200;

// wget/curl, a few options, then a URL: either with a scheme or as host/path.
const HOST = String.raw`(?:\d{1,3}(?:\.\d{1,3}){3}|(?:[a-z0-9-]+\.)+[a-z]{2,})(?::\d{1,5})?`;
const COMMAND = new RegExp(String.raw`\b(wget|curl)\s[^;|&\n\r<>()'"\x60]{0,100}?(?<![\w./-])["']?`
  + String.raw`((?:https?|ftp):\/\/[^\s;|&'"\x60<>()$\\]{3,300}|${HOST}\/[^\s;|&'"\x60<>()$\\]{0,300})`, 'g');

// Payloads arrive URL-encoded, often with $IFS in place of spaces.
const decode = (s) => s.replace(/\+/g, ' ')
  .replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)))
  .replace(/\$\{IFS\}|\$IFS(?:\$\d)?/g, ' ');

// `ownHost` is skipped, so nobody can put your own site on the list.
function extract(text, ownHost = '') {
  const own = ownHost.toLowerCase().replace(/:\d+$/, '').replace(/^www\./, '');
  const found = new Map(); // url -> tool
  for (const variant of [text, decode(text)]) {
    for (const [, tool, raw] of variant.matchAll(COMMAND)) {
      try {
        const url = new URL(/^[a-z]+:\/\//i.test(raw) ? raw : 'http://' + raw);
        if (own && (url.hostname === own || url.hostname.endsWith('.' + own))) continue;
        found.set(url.href, tool);
      } catch {}
    }
  }
  return found;
}

// What may be published: no IP addresses, credentials or query string, nothing clickable.
const IPV4 = /\d{1,3}(?:[._-]\d{1,3}){3}/g;
function publicForm(href) {
  const u = new URL(href);
  const isIp = u.hostname.startsWith('[') || /^[\d.]+$/.test(u.hostname);
  const host = isIp ? '[ip]' : u.hostname.replace(IPV4, '[ip]').replace(/\./g, '[.]');
  const file = u.pathname.replace(IPV4, '[ip]').replace(/[^\w./~[\]-]/g, '_').slice(0, 100);
  const scheme = u.protocol.replace('http', 'hxxp').replace('ftp', 'fxp');
  return `${scheme}//${host}${u.port ? ':' + u.port : ''}${file}`;
}

function createPayloads(dataDir, log) {
  const file = path.join(dataDir, 'payloads.json');
  const today = () => new Date().toISOString().slice(0, 10);
  const empty = () => ({ day: today(), urls: [], lines: [] });
  let state = empty();
  try { state = JSON.parse(fs.readFileSync(file, 'utf8')); } catch {}
  const senders = new Map(); // ip -> new URLs today

  function save() {
    try {
      fs.mkdirSync(dataDir, { recursive: true });
      fs.writeFileSync(file, JSON.stringify(state));
    } catch (e) {
      console.error('payloads: saving failed:', e.message);
    }
  }
  function purge() {
    if (state.day === today()) return;
    state = empty();
    senders.clear();
    save();
  }
  purge();
  setInterval(purge, 60 * 1000).unref();

  return {
    // `ip` must already be verified by the caller.
    capture(ip, text, ownHost) {
      const found = extract(text, ownHost);
      if (!found.size) return;
      purge();
      let changed = false;
      for (const [url, tool] of found) {
        const count = senders.get(ip) || 0;
        if (state.urls.includes(url) || count >= PER_IP || state.urls.length >= MAX_TOTAL) continue;
        senders.set(ip, count + 1);
        state.urls.push(url);
        state.lines.push(`${new Date().toISOString().slice(11, 16)}Z ${tool} ${publicForm(url)}`);
        changed = true;
        log({ action: 'payload-url', ip, tool, url }); // private log: the full URL
      }
      if (changed) save();
    },
    publicText() {
      purge();
      return `# Download commands sent by exploit attempts, ${state.day} (UTC).\n`
        + '# URLs are defanged and may point to malware. Emptied every day at 00:00 UTC.\n'
        + state.lines.map((l) => l + '\n').join('');
    },
  };
}

module.exports = { createPayloads, extract, publicForm };
