/**
 * TRUST_PROXY → Fastify's `trustProxy`. It decides whether `request.ip`
 * (the key of the login and anonymous-form rate limits) is the TCP peer or the
 * client address a reverse proxy reports in X-Forwarded-For.
 *
 *   unset / false / 0 / no / off   the TCP peer. The default, and what a
 *                                  deployment WITHOUT a proxy must keep: nobody
 *                                  can invent an X-Forwarded-For to dodge limits.
 *   true / yes / on                the proxy sits on a private or loopback address
 *                                  (127.0.0.0/8, ::1, 10/8, 172.16/12, 192.168/16,
 *                                  169.254/16, fc00::/7) — nginx/Caddy on the same
 *                                  host, Traefik or a proxy container on the docker
 *                                  network. Only a connection FROM such an address
 *                                  is believed, and then only the entry that proxy
 *                                  appended to X-Forwarded-For, never what a client
 *                                  put in front of it.
 *   10.1.2.3, 172.20.0.0/16        explicit proxy addresses/CIDRs (also proxy-addr's
 *                                  names loopback, linklocal, uniquelocal).
 *
 * Fastify 5 never trusts a bare hop count ("1"): that would let a client that
 * reaches the app directly forge its address. So it is refused here, loudly.
 *
 * Without any of this, behind a proxy every visitor shares the proxy's address,
 * and ten sign-ins a minute from ANYONE lock everyone out.
 */
import type { IncomingMessage } from 'node:http';
import { BlockList, isIP, isIPv4, isIPv6 } from 'node:net';

export type TrustProxySetting = false | string[];

const PRIVATE_AND_LOOPBACK = ['loopback', 'linklocal', 'uniquelocal'];

export function parseTrustProxy(raw: string | undefined): TrustProxySetting {
  const value = (raw ?? '').trim().toLowerCase();
  if (!value || ['false', '0', 'no', 'off'].includes(value)) return false;
  if (['true', 'yes', 'on'].includes(value)) return PRIVATE_AND_LOOPBACK;
  if (/^\d+$/.test(value)) {
    throw new Error(`TRUST_PROXY=${value}: a hop count is not supported (a client could forge its address). Use true, or the proxy's address/CIDR list.`);
  }
  return value.split(',').map((part) => part.trim()).filter(Boolean);
}

function normalizeIp(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.toLowerCase().startsWith('::ffff:')) {
    const v4 = trimmed.slice('::ffff:'.length);
    if (isIPv4(v4)) return v4;
  }
  return trimmed;
}

function lastHeaderEntry(val: string | string[] | undefined): string {
  if (val === undefined) return '';
  const combined = Array.isArray(val) ? val.join(',') : val;
  const idx = combined.lastIndexOf(',');
  return (idx === -1 ? combined : combined.slice(idx + 1)).trim();
}

/**
 * Builds a raw-`IncomingMessage` client identity extractor (for WebSocket upgrades)
 * matching Fastify's CIDR `trustProxy` semantics: X-Forwarded-* headers are honored
 * ONLY when `req.socket.remoteAddress` matches one of `cidrs`.
 */
export function createTrustedClientIdentityExtractor(
  cidrs: readonly string[],
): (req: IncomingMessage) => { ip: string; host: string; proto: 'http' | 'https' } {
  const trusted = new BlockList();
  for (const raw of cidrs) {
    const entry = raw.trim();
    if (!entry) continue;
    const slash = entry.indexOf('/');
    if (slash === -1) {
      const addr = normalizeIp(entry);
      if (isIPv4(addr)) trusted.addAddress(addr, 'ipv4');
      else if (isIPv6(addr)) trusted.addAddress(addr, 'ipv6');
    } else {
      const addr = normalizeIp(entry.slice(0, slash));
      const prefix = Number(entry.slice(slash + 1));
      if (isIPv4(addr) && Number.isSafeInteger(prefix) && prefix >= 0 && prefix <= 32) {
        trusted.addSubnet(addr, prefix, 'ipv4');
      } else if (isIPv6(addr) && Number.isSafeInteger(prefix) && prefix >= 0 && prefix <= 128) {
        trusted.addSubnet(addr, prefix, 'ipv6');
      }
    }
  }

  const isTrusted = (addr: string): boolean => {
    const norm = normalizeIp(addr);
    if (isIPv4(norm)) return trusted.check(norm, 'ipv4');
    if (isIPv6(norm)) return trusted.check(norm, 'ipv6');
    return false;
  };

  return (req: IncomingMessage) => {
    const peer = normalizeIp(req.socket.remoteAddress ?? '127.0.0.1');
    const peerTrusted = isTrusted(peer);
    const socketEncrypted = Boolean((req.socket as { encrypted?: boolean }).encrypted);

    let ip = peer;
    if (peerTrusted) {
      const xffRaw = req.headers['x-forwarded-for'];
      if (xffRaw !== undefined) {
        const parts = (Array.isArray(xffRaw) ? xffRaw.join(',') : xffRaw)
          .split(',')
          .map((p) => normalizeIp(p))
          .filter((p) => isIP(p) !== 0);
        // Walk right-to-left across trusted proxy hops, stopping at the rightmost untrusted client IP.
        for (let i = parts.length - 1; i >= 0; i -= 1) {
          const hop = parts[i]!;
          ip = hop;
          if (!isTrusted(hop)) break;
        }
      }
    }

    let proto: 'http' | 'https' = socketEncrypted ? 'https' : 'http';
    if (peerTrusted) {
      const xfp = lastHeaderEntry(req.headers['x-forwarded-proto']).toLowerCase();
      if (xfp === 'https' || xfp === 'http') proto = xfp;
    }

    let host = typeof req.headers.host === 'string' && req.headers.host ? req.headers.host : 'localhost';
    if (peerTrusted) {
      const xfh = lastHeaderEntry(req.headers['x-forwarded-host']);
      if (xfh) host = xfh;
    }

    return { ip, host, proto };
  };
}
