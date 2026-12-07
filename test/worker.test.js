const test = require('node:test');
const assert = require('node:assert');

test('the worker reports exploits and floods Cloudflare blocked, not allowlisted or light ones', async (t) => {
  const { default: worker } = await import('../extras/cloudflare-worker/worker.mjs');
  const event = (clientIP, description = '') => ({ datetime: '2026-01-01T11:41:00Z', description, clientIP,
    clientRequestHTTPMethodName: 'GET', clientRequestPath: '/' });
  const sent = [];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    if (!url.includes('graphql')) {
      sent.push([options.body.get('ip'), options.body.get('categories')]);
      return new Response('{}');
    }
    const events = JSON.parse(options.body).query.includes('ratelimit')
      ? [...Array(150).fill(event('198.51.100.1')), ...Array(8).fill(event('198.51.100.2')), ...Array(150).fill(event('192.0.2.1'))]
      : [event('198.51.100.3', 'React - RCE')];
    return Response.json({ data: { viewer: { zones: [{ firewallEventsAdaptive: events }] } } });
  });
  t.mock.method(console, 'log', () => {});
  const env = { CF_API_TOKEN: 't', ZONE_ID: 'z', HONEYPOT_ALLOWLIST: '192.0.2.1', ABUSEIPDB_KEY: 'k' };
  const run = async (extra) => {
    const waiting = [];
    await worker.scheduled({ scheduledTime: Date.parse('2026-01-01T12:00:00Z') }, { ...env, ...extra }, { waitUntil: (p) => waiting.push(p) });
    await Promise.all(waiting);
  };
  await run({});
  assert.deepEqual(sent, []); // dry-run
  await run({ HONEYPOT_REPORT: '1' });
  assert.deepEqual(sent, [['198.51.100.3', '15,21'], ['198.51.100.1', '4']]);
});
