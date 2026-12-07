// Client address handling. A report is only as good as the address in it, so headers are trusted
// only when the configuration says who is allowed to set them.
const net = require('net');
const crypto = require('crypto');

const PRIVATE = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
  '192.168.0.0/16', '224.0.0.0/3', '::/127', 'fc00::/7', 'fe80::/10', 'ff00::/8'];

const FORWARDED = ['x-forwarded-for', 'x-real-ip', 'forwarded', 'cf-connecting-ip', 'true-client-ip', 'via'];

const family = (ip) => (net.isIPv6(ip) ? 'ipv6' : 'ipv4');
const normalize = (ip) => String(ip || '').trim().replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i, '');

// A list of IPs or CIDRs. Bad entries throw, so a typo in an allowlist is noticed at startup.
function ipList(entries) {
  const list = new net.BlockList();
  for (const entry of entries) {
    const [ip, bits, extra] = entry.split('/');
    try {
      if (extra !== undefined || bits === '') throw new Error();
      if (bits === undefined) list.addAddress(ip, family(ip));
      else list.addSubnet(ip, Number(bits), family(ip));
    } catch {
      throw new Error(`invalid IP or CIDR: ${JSON.stringify(entry)}`);
    }
  }
  return (ip) => net.isIP(ip) > 0 && list.check(ip, family(ip));
}

function sameSecret(got, want) {
  const a = Buffer.from(String(got || ''));
  const b = Buffer.from(want);
  return b.length > 0 && a.length === b.length && crypto.timingSafeEqual(a, b);
}

// Returns a function giving the client address of a request, or '' when it cannot be trusted.
function clientIpResolver({ trustProxy, originSecret, trustedProxies }) {
  if (trustProxy === 'cloudflare') {
    if (!originSecret) throw new Error('TRUST_PROXY=cloudflare needs ORIGIN_SECRET');
    return (req) => {
      if (!sameSecret(req.headers['x-origin-secret'], originSecret)) return '';
      const ip = normalize(req.headers['cf-connecting-ip']);
      return net.isIP(ip) ? ip : '';
    };
  }
  if (trustProxy === 'railway') {
    // Railway rewrites X-Forwarded-For as "<visitor>, <its own edge>", so the usual walk from the right
    // would name the edge. The visitor is the first entry, and X-Real-IP has to agree.
    const internal = ipList(['100.64.0.0/10']);
    const edge = ipList(['152.233.0.0/16', '79.127.224.0/24', '212.102.36.0/24']); // seen as edge hops, never a visitor to report
    return (req) => {
      if (!internal(normalize(req.socket.remoteAddress))) return '';
      const ip = normalize(String(req.headers['x-forwarded-for'] || '').split(',')[0]);
      const real = normalize(req.headers['x-real-ip']);
      return net.isIP(ip) && !edge(ip) && (!real || real === ip) ? ip : '';
    };
  }
  if (trustProxy === 'proxy') {
    if (!trustedProxies.length) throw new Error('TRUST_PROXY=proxy needs TRUSTED_PROXIES');
    const trusted = ipList(trustedProxies);
    return (req) => {
      if (!trusted(normalize(req.socket.remoteAddress))) return '';
      // Read X-Forwarded-For from the right: anything left of the first untrusted hop may be forged.
      const hops = String(req.headers['x-forwarded-for'] || '').split(',').map(normalize).reverse();
      for (const hop of hops) {
        if (!net.isIP(hop)) return '';
        if (!trusted(hop)) return hop;
      }
      return '';
    };
  }
  if (trustProxy !== 'none') throw new Error('TRUST_PROXY must be none, proxy, railway or cloudflare');
  // Forwarding headers mean there may be a proxy in front after all, and then the peer is that proxy.
  // Better to report nobody than the wrong one.
  return (req) => {
    if (FORWARDED.some((name) => req.headers[name] !== undefined)) return '';
    const ip = normalize(req.socket.remoteAddress);
    return net.isIP(ip) ? ip : '';
  };
}

module.exports = { PRIVATE, ipList, normalize, clientIpResolver };
