# Penzeli Honeypot

A small web honeypot that catches abusive bots and, if you want, reports them to
[AbuseIPDB](https://www.abuseipdb.com/). Node.js, no dependencies.

Run it in front of your site, or plug it into your Node app.

## What it does

| Decoy | Reported when |
| --- | --- |
| Fake logins: `/admin`, WordPress (including `xmlrpc.php`), phpMyAdmin | credentials are submitted (Web App Attack) |
| Bait files: `.env`, `.git`, Laravel log, heap dump | one is requested (Bad Web Bot, Web App Attack) |
| WordPress folders: `wp-admin`, `wp-includes`, `wp-content` | one is requested (Bad Web Bot, Web App Attack) |
| Fake MCP server at `/mcp`, and AI assistant config files | a tool is called (Web App Attack) or a config file is requested; connecting and listing the tools is only logged |
| Hidden trap links | the link is followed (Bad Web Bot). The page also carries made-up text off screen, for crawlers that collect it for AI |
| Fake Googlebot or Bingbot | the address is not in the published ranges **and** reverse DNS does not confirm it (Bad Web Bot) |
| 404 bursts | 15 different missing paths within 5 minutes (Bad Web Bot, Web App Attack) |
| Traceable bait | every visitor of a bait file gets a different password; a login using it is reported, and the log says who downloaded it |
| Path traversal, e.g. `/?../../../etc/passwd` | the URL asks for a system file or climbs with `../` (Web App Attack) |
| Fake API key, in the `.env` and on trap pages | it is sent as a credential (Web App Attack) or its link is followed (Bad Web Bot); the log says who got it. Bait keys and passwords are traced for a week. The report comment shows the fake key, never a password |
| SQL injection, XSS, Log4Shell, ReDoS | two different payloads in URLs from one address, so a single link sent to someone is not enough; one in the User-Agent; SQL injection typed into a fake login |
| Chained bait | using the fake key returns a password for the fake `/admin`; a login with it is reported, and the log says who used the key |
| Exploit paths | never reported by itself; `wget`/`curl` URLs in requests are recorded, **never downloaded** |

Care against false reports:

- **Dry-run by default.** Nothing is sent until you turn it on.
- Forwarding headers are only trusted from the proxy you configure.
- Private and allowlisted addresses are never reported.
- Simply visiting a login page is not reported. Secret files and WordPress folders are, on the first request.
- Trap and bait hits from other sites, prefetches, link previews and search engines are ignored.
- One report per address per day, with a daily cap.
- Public comments leave out passwords that are not common defaults, and usernames that look personal or name your site.

## Quick start

Needs Node 22 or newer.

```sh
git clone https://github.com/butdoge33/penzeli-honeypot
cd penzeli-honeypot
cp .env.example .env   # edit it
npm start
```

Or with Docker:

```sh
cp .env.example .env   # edit it
docker build -t penzeli-honeypot .
docker run --env-file .env -p 8080:8080 -v penzeli-data:/data penzeli-honeypot
```

Set `UPSTREAM=http://127.0.0.1:3000` (your site) and send your traffic to the honeypot.
It answers the decoys and passes everything else through. HTTPS is left to the proxy or CDN in front,
and WebSockets are not passed through.

### Or as middleware

```js
const { createHoneypot } = require('./penzeli-honeypot');

app.use(createHoneypot().middleware); // Express: at the root, before any body parser
```

With plain `http`: `if (honeypot(req, res)) return;`. Settings come from the same environment variables.

## Before you turn reporting on

1. **Remove the decoys your site really uses** from `HONEYPOT_DECOYS`. On a WordPress site, `wordpress`
   would catch your own users. The same goes for a real `/admin`, and for `mcp` if you run an MCP server.
2. **Set `TRUST_PROXY`** to match your setup (below). If it is wrong, you see `untrusted-address` or
   `private-or-allowlisted` in the log, or every visitor with your proxy's address.
3. **Add your own addresses** to `HONEYPOT_ALLOWLIST`.
4. **Read the dry-run log** for a few days. Would you stand behind each line?
5. Then set `HONEYPOT_REPORT=1` and `ABUSEIPDB_KEY`.

False reports hurt real people and can get your AbuseIPDB account suspended. You are responsible for what you report.

## Client address

| Setup | Settings |
| --- | --- |
| Visitors connect directly | `TRUST_PROXY=none` (requests carrying forwarding headers are not reported) |
| Behind nginx, Caddy, a load balancer | `TRUST_PROXY=proxy`, `TRUSTED_PROXIES=` your proxy's addresses |
| On Railway (its own domains, no Cloudflare proxy) | `TRUST_PROXY=railway` |
| Behind Cloudflare | `TRUST_PROXY=cloudflare`, `ORIGIN_SECRET=` a long random string |

For Cloudflare, add a Request Header Transform Rule that **sets** `x-origin-secret` to the same string.
Without the secret, anyone who finds your server's address could forge `CF-Connecting-IP` and make you
report someone else.

## Trap links

Pick your own paths in `HONEYPOT_TRAPS` (the defaults are public). Disallow them in `robots.txt`, so
well-behaved crawlers stay away:

```
User-agent: *
Disallow: /private-archive/
Disallow: /security_hp.php
Disallow: /api/internal/
Disallow: /mcp
```

Then add hidden links to your pages:

```html
<div hidden><a href="/private-archive/" rel="nofollow" tabindex="-1">archive</a></div>
```

The fake crawler check downloads the range lists from Google and Bing once a day. If they or DNS cannot be
reached, nobody is reported.

The trap pages show a fake key for `/api/internal/v1/export`. If your site has that path, turn off `traps`.

## Settings

Everything is explained in [`.env.example`](.env.example).

State lives in `DATA_DIR`: recent reports, the key for the bait passwords (random, different in every install)
and captured URLs. Pending reports and bans are kept in memory and are lost on restart.

## Extras for Anubis users

- [`extras/cloudflare-worker`](extras/cloudflare-worker): reports visitors of
  [Anubis](https://anubis.techaro.lol/) honeypot links. Edit `wrangler.toml`; it is dry-run too. With `ZONE_ID` and `CF_API_TOKEN` it also reports exploits and floods
  that Cloudflare blocked.
- [`extras/anubis`](extras/anubis): policy rule that lets scanners reach the decoys.

## Tests

```sh
npm test
```

## License

[MIT](LICENSE)
