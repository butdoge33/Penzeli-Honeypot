// Standalone mode. With UPSTREAM set, everything that is not a decoy is passed to your site.
const http = require('http');
const https = require('https');

try { process.loadEnvFile('.env'); } catch (e) { if (e.code !== 'ENOENT') throw e; }
const { createHoneypot } = require('./src/honeypot');

const HOP_BY_HOP = ['connection', 'keep-alive', 'proxy-authorization', 'proxy-connection', 'te', 'trailer',
  'transfer-encoding', 'upgrade'];

function proxy(upstream) {
  const target = new URL(upstream);
  const transport = target.protocol === 'https:' ? https : http;
  return (req, res) => {
    const headers = { ...req.headers };
    for (const name of [...HOP_BY_HOP, 'x-origin-secret']) delete headers[name];
    const peer = String(req.socket.remoteAddress || '').replace(/^::ffff:/, '');
    headers['x-forwarded-for'] = [req.headers['x-forwarded-for'], peer].filter(Boolean).join(', ');
    const out = transport.request({
      protocol: target.protocol,
      hostname: target.hostname,
      port: target.port,
      method: req.method,
      path: req.url,
      headers,
      servername: target.hostname,
    }, (answer) => {
      const back = { ...answer.headers };
      for (const name of HOP_BY_HOP) delete back[name];
      res.writeHead(answer.statusCode, back);
      answer.pipe(res);
      answer.on('error', () => res.destroy());
    });
    out.setTimeout(60_000, () => out.destroy(new Error('upstream timeout')));
    out.on('error', (e) => {
      console.error('proxy:', e.message);
      if (res.headersSent) return res.destroy();
      res.writeHead(502, { 'Content-Type': 'text/plain' });
      res.end('Bad Gateway');
    });
    res.on('close', () => { if (!res.writableFinished) out.destroy(); });
    req.pipe(out);
  };
}

function createServer(honeypot, upstream) {
  const pass = upstream ? proxy(upstream) : (req, res) => {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not Found');
  };
  return http.createServer((req, res) => {
    try {
      if (!honeypot(req, res)) pass(req, res);
    } catch (e) {
      console.error('request failed:', e.message);
      res.destroy();
    }
  });
}

module.exports = { createServer };

if (require.main === module) {
  const honeypot = createHoneypot();
  const port = Number(process.env.PORT) || 8080;
  createServer(honeypot, process.env.UPSTREAM).listen(port, () => {
    console.log(`penzeli-honeypot on :${port}, reporting ${honeypot.live ? 'ON' : 'OFF (dry-run)'}, `
      + `client address from ${honeypot.config.trustProxy}, upstream ${process.env.UPSTREAM || 'none'}`);
  });
}
