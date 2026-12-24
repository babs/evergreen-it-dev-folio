/**
 * Pod-local loopback HTTP/HTTPS proxy and SSH guard for Git subprocesses (issue #39, docs/HANDOFF.md).
 *
 * Git's `http.curloptResolve` is bypassed by operator proxy environment variables and varies across Git
 * versions. Instead, cluster-mode Git subprocesses run with proxy env vars stripped and route through
 * this short-lived loopback proxy (`http://folio:<per-call-token>@127.0.0.1:<ephemeral>`):
 *  - Every request requires matching `Proxy-Authorization: Basic` credentials.
 *  - Handles both `CONNECT host:port` (`https://` remotes) and absolute-URI HTTP (`http://` remotes).
 *  - Direct mode: resolves DNS once, validates every IP + port with `ssrfGuard`, connects directly to
 *    the pinned validated IP.
 *  - Operator proxy mode (`trustOperatorProxyDns === false`, default): validates locally and tunnels
 *    via `CONNECT <validated_ip>:<port>` so the corporate proxy cannot re-resolve to a private/metadata IP.
 *    Fails closed (`502`) if local DNS fails or the operator proxy rejects IP/non-443 `CONNECT`.
 *  - Opt-in (`trustOperatorProxyDns === true`): blocks metadata names locally and forwards hostnames to
 *    the operator proxy.
 *  - The operator proxy itself may be neither a metadata address nor the cluster internal port (`checkedOperatorProxy`).
 *  - SSH guard refuses `ssh://` and SCP-style `user@host:path` by default in cluster mode; when opted in
 *    (`FOLIO_CLUSTER_ALLOW_GIT_SSH=1`), pins `-o HostName=<validated_ip> -o HostKeyAlias=<host> -o BatchMode=yes`.
 */
import { randomBytes, timingSafeEqual } from 'node:crypto';
import * as dns from 'node:dns';
import * as http from 'node:http';
import * as net from 'node:net';
import { clusterConfig, isClusterMode } from '../cluster/index.js';
import {
  assertAllowedIp,
  checkedOperatorProxy,
  getClusterInternalPort,
  isIpInCidr,
  isMetadataAddress,
  isMetadataHostname,
  isPublicAddress,
  SsrfGuardError,
  type SsrfHostResolver,
  type SsrfLookupEntry,
  type SsrfPolicyOptions,
} from './ssrfGuard.js';

export interface GitLoopbackProxyOptions {
  /** Operator HTTP proxy URL (defaults to `process.env.HTTP_PROXY || process.env.http_proxy`). */
  httpProxy?: string;
  /** Operator HTTPS proxy URL (defaults to `process.env.HTTPS_PROXY || process.env.https_proxy`). */
  httpsProxy?: string;
  /** Operator NO_PROXY list (defaults to `process.env.NO_PROXY || process.env.no_proxy`). */
  noProxy?: string;
  /** Opt-in to delegate egress DNS/SSRF filtering to operator proxy (default: `clusterConfig()?.trustOperatorProxyDns ?? false`). */
  trustOperatorProxyDns?: boolean;
  /** Custom DNS resolver for tests; defaults to `dns.promises.lookup(host, { all: true })`. */
  resolve?: SsrfHostResolver;
  /** Explicit allowlist entries (defaults to `ssrfGuard`'s configured allowlist). */
  allowlistEntries?: readonly string[];
  /** Override cluster internal-port blocking (defaults to `true`). */
  blockClusterInternalPort?: boolean;
  /** Override cluster internal port (defaults to `getClusterInternalPort()`). */
  clusterInternalPort?: number;
  /** Permit non-allowlisted private/loopback targets (default: `false` — fail-closed). */
  allowPrivate?: boolean;
  /** Upstream connect / tunnel handshake timeout in ms (default: 15_000). */
  connectTimeoutMs?: number;
}

export interface GitLoopbackProxy {
  proxyUrl: string;
  token: string;
  port: number;
  close(): Promise<void>;
}

export interface GitSshTarget {
  host: string;
  port: number;
  user?: string;
  syntax: 'ssh-url' | 'scp';
}

export interface GitSshGuardOptions {
  /** Override whether cluster mode rules apply (defaults to `isClusterMode()`). */
  clusterMode?: boolean;
  /** Override `FOLIO_CLUSTER_ALLOW_GIT_SSH` (defaults to `clusterConfig()?.allowGitSsh ?? env`). */
  allowGitSsh?: boolean;
  /** Custom DNS resolver for tests. */
  resolve?: SsrfHostResolver;
  /** Explicit allowlist entries. */
  allowlistEntries?: readonly string[];
  /** Override cluster internal-port blocking (defaults to `clusterMode`). */
  blockClusterInternalPort?: boolean;
  /** Override cluster internal port. */
  clusterInternalPort?: number;
  /** Permit private/loopback targets without allowlist (defaults to `!clusterMode`). */
  allowPrivate?: boolean;
}

export interface ParsedOperatorProxy {
  host: string;
  port: number;
  authHeader?: string;
}

const defaultResolve: SsrfHostResolver = (host) => dns.promises.lookup(host, { all: true });
const MAX_CONNECT_RESPONSE_BYTES = 16 * 1024;
const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

// Safe SSH hostname / username characters: strictly rejects leading `-` (option injection) and shell metacharacters.
const SAFE_SSH_USER_RE = /^[A-Za-z0-9._][A-Za-z0-9._-]{0,127}$/;
const SAFE_SSH_HOST_RE = /^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/;

class OperatorProxyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OperatorProxyError';
  }
}

function normalizeHost(raw: string): string {
  return raw.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
}

function formatHostPort(host: string, port: number): string {
  const bare = host.replace(/^\[|\]$/g, '');
  return net.isIPv6(bare) ? `[${bare}]:${port}` : `${bare}:${port}`;
}

function parseConnectAuthority(raw: string | undefined): { host: string; port: number } | null {
  if (!raw || /[\s\r\n]/.test(raw)) return null;
  let host: string;
  let portStr: string;
  if (raw.startsWith('[')) {
    const m = /^\[([^\]]+)\]:(\d+)$/.exec(raw);
    if (!m) return null;
    host = m[1]!;
    portStr = m[2]!;
    if (!net.isIPv6(host)) return null;
  } else {
    const colon = raw.lastIndexOf(':');
    if (colon <= 0) return null;
    host = raw.slice(0, colon);
    portStr = raw.slice(colon + 1);
    if (host.includes(':')) return null;
  }
  if (!/^\d+$/.test(portStr)) return null;
  const port = Number(portStr);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65_535) return null;
  if (!host) return null;
  if (!raw.startsWith('[')) {
    // Canonicalize non-bracketed hosts via WHATWG URL so integer/hex/octal IPv4 forms (e.g. 2852039166) cannot evade SSRF checks.
    let parsed: URL;
    try {
      parsed = new URL(`http://${host}:${port}/`);
    } catch {
      return null;
    }
    if (parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) return null;
    const canonical = parsed.hostname.replace(/^\[|\]$/g, '');
    if (!canonical) return null;
    host = canonical;
  }
  return { host, port };
}

export function parseOperatorProxyUrl(raw: string | undefined): ParsedOperatorProxy | null {
  const trimmed = raw?.trim();
  if (!trimmed) return null;
  let u: URL;
  try {
    u = new URL(trimmed);
  } catch {
    throw new OperatorProxyError(`Invalid operator proxy URL: "${trimmed}"`);
  }
  if (u.protocol !== 'http:') {
    throw new OperatorProxyError(`Unsupported operator proxy scheme "${u.protocol}" (expected http:)`);
  }
  const host = u.hostname.replace(/^\[|\]$/g, '');
  const port = u.port ? Number(u.port) : 80;
  if (!host || !Number.isSafeInteger(port) || port < 1 || port > 65_535) {
    throw new OperatorProxyError(`Invalid operator proxy host or port in "${trimmed}"`);
  }
  let authHeader: string | undefined;
  if (u.username || u.password) {
    const user = decodeURIComponent(u.username);
    const pass = decodeURIComponent(u.password);
    authHeader = `Basic ${Buffer.from(`${user}:${pass}`, 'utf8').toString('base64')}`;
  }
  return { host, port, authHeader };
}

/** Evaluates standard `NO_PROXY` rules against a target host and port. */
export function matchesNoProxy(targetHost: string, targetPort: number, noProxy: string | undefined): boolean {
  if (!noProxy?.trim()) return false;
  const host = normalizeHost(targetHost);
  if (!host) return false;
  const hostIsIp = net.isIP(host) !== 0;

  for (const rawItem of noProxy.split(',')) {
    const item = rawItem.trim().toLowerCase();
    if (!item) continue;
    if (item === '*') return true;

    let pattern = item;
    let requiredPort: number | undefined;
    if (pattern.startsWith('[')) {
      const m = /^\[([^\]]+)\](?::(\d+))?$/.exec(pattern);
      if (!m) continue;
      pattern = m[1]!;
      if (m[2]) requiredPort = Number(m[2]);
    } else if (!pattern.includes('/')) {
      const colon = pattern.lastIndexOf(':');
      if (colon > 0 && pattern.indexOf(':') === colon && /^\d+$/.test(pattern.slice(colon + 1))) {
        requiredPort = Number(pattern.slice(colon + 1));
        pattern = pattern.slice(0, colon);
      }
    }

    if (requiredPort !== undefined && requiredPort !== targetPort) continue;

    if (pattern.includes('/')) {
      if (hostIsIp && isIpInCidr(host, pattern)) return true;
      continue;
    }

    const cleanPattern = pattern.replace(/^\.+/, '').replace(/\.+$/, '');
    if (!cleanPattern) continue;
    if (net.isIP(cleanPattern) !== 0) {
      if (hostIsIp && isIpInCidr(host, cleanPattern)) return true;
      continue;
    }
    if (!hostIsIp && (host === cleanPattern || host.endsWith(`.${cleanPattern}`))) return true;
  }
  return false;
}

async function resolveAndValidateTarget(
  rawHost: string,
  port: number,
  policy: SsrfPolicyOptions,
  resolveFn: SsrfHostResolver,
): Promise<SsrfLookupEntry> {
  const host = normalizeHost(rawHost);
  if (!host || !Number.isSafeInteger(port) || port < 1 || port > 65_535) {
    throw new SsrfGuardError('invalid_url', `Invalid target host or port: ${rawHost}:${port}`);
  }
  if (isMetadataHostname(host)) {
    throw new SsrfGuardError('metadata', 'This address is a cloud metadata or link-local address and cannot be used');
  }

  const ipKind = net.isIP(host);
  if (ipKind !== 0) {
    assertAllowedIp(host, { ...policy, hostname: host, port });
    return { address: host, family: ipKind };
  }

  let list: SsrfLookupEntry[];
  try {
    list = await resolveFn(host);
  } catch (err) {
    throw new SsrfGuardError('dns_error', `DNS lookup failed for ${host}: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (list.length === 0) {
    throw new SsrfGuardError('dns_error', `DNS lookup returned no addresses for ${host}`);
  }
  for (const entry of list) {
    assertAllowedIp(entry.address, { ...policy, hostname: host, port });
  }
  return list[0]!;
}

function assertTrustProxyMinimalSafety(rawHost: string, port: number, policy: SsrfPolicyOptions): void {
  const host = normalizeHost(rawHost);
  if (!host) throw new SsrfGuardError('invalid_url', 'Target host is empty');
  if (isMetadataHostname(host) || isMetadataAddress(host)) {
    throw new SsrfGuardError('metadata', 'This address is a cloud metadata or link-local address and cannot be used');
  }
  const blockInternalPort = policy.blockClusterInternalPort ?? isClusterMode();
  const internalPort = policy.clusterInternalPort ?? getClusterInternalPort();
  if (blockInternalPort && port === internalPort) {
    if (host === 'localhost' || host.endsWith('.localhost') || (net.isIP(host) !== 0 && !isPublicAddress(host))) {
      throw new SsrfGuardError('internal_port', 'This address targets the cluster internal port and cannot be used');
    }
  }
}

export function openOperatorConnectTunnel(
  opProxy: ParsedOperatorProxy,
  connectHost: string,
  connectPort: number,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<{ socket: net.Socket; leftover: Buffer }> {
  return new Promise((resolve, reject) => {
    const abortReason = (): unknown => signal?.reason ?? new DOMException('The operation was aborted.', 'AbortError');
    if (signal?.aborted) {
      reject(abortReason());
      return;
    }
    const authority = formatHostPort(connectHost, connectPort);
    const socket = net.connect({ host: opProxy.host, port: opProxy.port });
    let settled = false;
    let buf = Buffer.alloc(0);

    const fail = (err: unknown) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(err);
    };

    const timer = setTimeout(() => {
      cleanupHandshakeListeners();
      fail(new OperatorProxyError(`Operator proxy CONNECT to ${authority} timed out`));
    }, timeoutMs);
    const onAbort = () => {
      cleanupHandshakeListeners();
      fail(abortReason());
    };
    const cleanupHandshakeListeners = () => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('end', onEnd);
      socket.off('close', onClose);
    };

    const onError = (err: Error) => {
      cleanupHandshakeListeners();
      fail(new OperatorProxyError(`Operator proxy connection failed: ${err.message}`));
    };
    const onEnd = () => {
      cleanupHandshakeListeners();
      fail(new OperatorProxyError('Operator proxy closed connection during CONNECT handshake'));
    };
    const onClose = () => {
      cleanupHandshakeListeners();
      fail(new OperatorProxyError('Operator proxy closed socket during CONNECT handshake'));
    };

    const onData = (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      const headerEnd = buf.indexOf('\r\n\r\n');
      if (headerEnd === -1) {
        if (buf.length > MAX_CONNECT_RESPONSE_BYTES) {
          cleanupHandshakeListeners();
          fail(new OperatorProxyError('Operator proxy CONNECT response headers too large'));
        }
        return;
      }
      cleanupHandshakeListeners();
      const headText = buf.subarray(0, headerEnd).toString('latin1');
      const statusLine = headText.split('\r\n', 1)[0] ?? '';
      if (!/^HTTP\/1\.[01]\s+200(?:\s|$)/i.test(statusLine)) {
        fail(new OperatorProxyError(`Operator proxy rejected CONNECT ${authority}: ${statusLine}`));
        return;
      }
      settled = true;
      const leftover = buf.subarray(headerEnd + 4);
      resolve({ socket, leftover });
    };

    signal?.addEventListener('abort', onAbort, { once: true });
    socket.on('error', onError);
    socket.on('end', onEnd);
    socket.on('close', onClose);
    socket.on('data', onData);
    socket.once('connect', () => {
      const lines = [`CONNECT ${authority} HTTP/1.1`, `Host: ${authority}`];
      if (opProxy.authHeader) lines.push(`Proxy-Authorization: ${opProxy.authHeader}`);
      lines.push('', '');
      socket.write(lines.join('\r\n'));
    });
  });
}

function writeSocketHttpError(socket: net.Socket, status: number, reason: string, extraHeaders = ''): void {
  if (socket.destroyed || !socket.writable) return;
  socket.end(`HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\n${extraHeaders}\r\n`);
}

function buildForwardHeaders(rawHeaders: http.IncomingHttpHeaders, hostHeader: string): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const [key, value] of Object.entries(rawHeaders)) {
    if (value === undefined) continue;
    const low = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(low)) continue;
    out[low] = value;
  }
  out.host = hostHeader;
  return out;
}

/**
 * Starts a per-call loopback HTTP/HTTPS proxy on `127.0.0.1:0` authenticated with a fresh random token.
 * Callers must pass `-c http.proxy=<proxyUrl>` to Git with proxy env vars stripped, and call `close()` in `finally`.
 */
export async function startGitLoopbackProxy(options: GitLoopbackProxyOptions = {}): Promise<GitLoopbackProxy> {
  const token = randomBytes(32).toString('hex');
  const expectedAuthBuf = Buffer.from(`Basic ${Buffer.from(`folio:${token}`, 'utf8').toString('base64')}`, 'utf8');
  const resolveFn = options.resolve ?? defaultResolve;
  const connectTimeoutMs = options.connectTimeoutMs ?? 15_000;
  const trustOperatorProxyDns = options.trustOperatorProxyDns ?? clusterConfig()?.trustOperatorProxyDns ?? false;

  const rawHttpProxy = options.httpProxy ?? process.env.HTTP_PROXY ?? process.env.http_proxy;
  const rawHttpsProxy = options.httpsProxy ?? process.env.HTTPS_PROXY ?? process.env.https_proxy;
  const rawNoProxy = options.noProxy ?? process.env.NO_PROXY ?? process.env.no_proxy;

  const httpOperatorProxy = parseOperatorProxyUrl(rawHttpProxy);
  const httpsOperatorProxy = parseOperatorProxyUrl(rawHttpsProxy) ?? httpOperatorProxy;

  const ssrfPolicy: SsrfPolicyOptions = {
    allowlist: true,
    allowlistEntries: options.allowlistEntries,
    allowPrivate: options.allowPrivate ?? false,
    blockClusterInternalPort: options.blockClusterInternalPort ?? true,
    clusterInternalPort: options.clusterInternalPort,
  };
  const checkedProxy = (proxy: ParsedOperatorProxy) =>
    checkedOperatorProxy(proxy, {
      resolve: resolveFn,
      blockClusterInternalPort: ssrfPolicy.blockClusterInternalPort,
      clusterInternalPort: ssrfPolicy.clusterInternalPort,
    });

  const verifyAuth = (header: string | string[] | undefined): 'ok' | 'missing' | 'invalid' => {
    const raw = Array.isArray(header) ? header[0] : header;
    if (!raw) return 'missing';
    const provided = Buffer.from(raw, 'utf8');
    if (provided.length !== expectedAuthBuf.length) return 'invalid';
    return timingSafeEqual(provided, expectedAuthBuf) ? 'ok' : 'invalid';
  };

  const openSockets = new Set<net.Socket>();
  const trackSocket = (sock: net.Socket) => {
    openSockets.add(sock);
    sock.once('close', () => openSockets.delete(sock));
  };

  const server = http.createServer((req, res) => {
    const authState = verifyAuth(req.headers['proxy-authorization']);
    if (authState === 'missing') {
      res.writeHead(407, { 'Proxy-Authenticate': 'Basic realm="folio-git-proxy"', Connection: 'close' });
      res.end('Proxy authentication required');
      return;
    }
    if (authState === 'invalid') {
      res.writeHead(403, { Connection: 'close' });
      res.end('Forbidden');
      return;
    }

    let parsed: URL;
    try {
      parsed = new URL(req.url ?? '');
    } catch {
      res.writeHead(400, { Connection: 'close' });
      res.end('Expected absolute http:// request URI');
      return;
    }
    if (parsed.protocol !== 'http:' || !parsed.hostname) {
      res.writeHead(400, { Connection: 'close' });
      res.end('Only absolute http:// URLs are supported on HTTP proxy requests');
      return;
    }

    const targetHost = parsed.hostname.replace(/^\[|\]$/g, '');
    const targetPort = parsed.port ? Number(parsed.port) : 80;
    const pathAndQuery = `${parsed.pathname}${parsed.search}`;
    const forwardHeaders = buildForwardHeaders(req.headers, parsed.host);

    // Track incoming request chunks & end synchronously so an already-ended GET never hangs waiting for pipe().
    const bufferedChunks: Buffer[] = [];
    let reqEnded = req.readableEnded;
    let reqErrored: Error | null = null;
    let attachedUpstream: http.ClientRequest | null = null;

    req.on('data', (chunk: Buffer) => {
      if (attachedUpstream) {
        if (!attachedUpstream.write(chunk)) req.pause();
      } else {
        bufferedChunks.push(chunk);
        if (bufferedChunks.length >= 16) req.pause();
      }
    });
    req.on('end', () => {
      reqEnded = true;
      if (attachedUpstream) attachedUpstream.end();
    });
    req.on('error', (err) => {
      reqErrored = err;
      if (attachedUpstream) attachedUpstream.destroy(err);
    });

    const useOperatorProxy = httpOperatorProxy !== null && !matchesNoProxy(targetHost, targetPort, rawNoProxy);

    void (async () => {
      try {
        let upstreamReq: http.ClientRequest;

        if (!useOperatorProxy) {
          const validated = await resolveAndValidateTarget(targetHost, targetPort, ssrfPolicy, resolveFn);
          upstreamReq = http.request({
            host: validated.address,
            port: targetPort,
            method: req.method ?? 'GET',
            path: pathAndQuery,
            headers: { ...forwardHeaders, connection: 'close' },
            agent: false,
            timeout: connectTimeoutMs,
          });
        } else if (trustOperatorProxyDns) {
          assertTrustProxyMinimalSafety(targetHost, targetPort, ssrfPolicy);
          const opProxy = await checkedProxy(httpOperatorProxy);
          const opHeaders: Record<string, string | string[]> = { ...forwardHeaders, connection: 'close' };
          if (opProxy.authHeader) opHeaders['proxy-authorization'] = opProxy.authHeader;
          upstreamReq = http.request({
            host: opProxy.host,
            port: opProxy.port,
            method: req.method ?? 'GET',
            path: parsed.toString(),
            headers: opHeaders,
            agent: false,
            timeout: connectTimeoutMs,
          });
        } else {
          // Default: validate locally and tunnel via CONNECT <validated_ip>:<port> so the operator proxy never re-resolves DNS.
          const validated = await resolveAndValidateTarget(targetHost, targetPort, ssrfPolicy, resolveFn);
          const { socket: tunnelSocket, leftover } = await openOperatorConnectTunnel(
            await checkedProxy(httpOperatorProxy),
            validated.address,
            targetPort,
            connectTimeoutMs,
          );
          trackSocket(tunnelSocket);
          if (leftover.length > 0) tunnelSocket.unshift(leftover);
          const tunnelAgent = new http.Agent({ keepAlive: false });
          tunnelAgent.createConnection = () => tunnelSocket;
          upstreamReq = http.request({
            agent: tunnelAgent,
            method: req.method ?? 'GET',
            path: pathAndQuery,
            headers: { ...forwardHeaders, connection: 'close' },
            timeout: connectTimeoutMs,
          });
        }

        upstreamReq.on('response', (upstreamRes) => {
          res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.statusMessage, upstreamRes.headers);
          upstreamRes.pipe(res);
        });
        upstreamReq.on('timeout', () => upstreamReq.destroy(new Error('Upstream HTTP request timed out')));
        upstreamReq.on('error', (err) => {
          if (!res.headersSent) {
            res.writeHead(502, { Connection: 'close' });
            res.end(`Bad gateway: ${err.message}`);
          } else {
            res.destroy(err);
          }
        });

        if (reqErrored) {
          upstreamReq.destroy(reqErrored);
          return;
        }
        attachedUpstream = upstreamReq;
        upstreamReq.on('drain', () => req.resume());
        for (const chunk of bufferedChunks) upstreamReq.write(chunk);
        bufferedChunks.length = 0;
        if (reqEnded) {
          upstreamReq.end();
        } else {
          req.resume();
        }
      } catch (err) {
        req.resume();
        if (res.headersSent) {
          res.destroy();
          return;
        }
        if (err instanceof SsrfGuardError) {
          const status = err.code === 'dns_error' ? 502 : 403;
          res.writeHead(status, { Connection: 'close' });
          res.end(err.message);
          return;
        }
        res.writeHead(502, { Connection: 'close' });
        res.end(err instanceof Error ? err.message : 'Bad gateway');
      }
    })();
  });

  server.on('connection', (sock) => trackSocket(sock));

  server.on('connect', (req, clientSocket, head) => {
    const client = clientSocket as net.Socket;
    trackSocket(client);
    client.on('error', () => {});

    const authState = verifyAuth(req.headers['proxy-authorization']);
    if (authState === 'missing') {
      writeSocketHttpError(client, 407, 'Proxy Authentication Required', 'Proxy-Authenticate: Basic realm="folio-git-proxy"\r\n');
      return;
    }
    if (authState === 'invalid') {
      writeSocketHttpError(client, 403, 'Forbidden');
      return;
    }

    const authority = parseConnectAuthority(req.url);
    if (!authority) {
      writeSocketHttpError(client, 400, 'Bad Request');
      return;
    }

    const useOperatorProxy = httpsOperatorProxy !== null && !matchesNoProxy(authority.host, authority.port, rawNoProxy);

    void (async () => {
      try {
        let upstream: net.Socket;
        let leftover: Buffer = Buffer.alloc(0);

        if (!useOperatorProxy) {
          const validated = await resolveAndValidateTarget(authority.host, authority.port, ssrfPolicy, resolveFn);
          upstream = await new Promise<net.Socket>((resolve, reject) => {
            const sock = net.connect({ host: validated.address, port: authority.port });
            const timer = setTimeout(() => {
              sock.destroy();
              reject(new Error('Upstream TCP connect timed out'));
            }, connectTimeoutMs);
            sock.once('connect', () => {
              clearTimeout(timer);
              resolve(sock);
            });
            sock.once('error', (err) => {
              clearTimeout(timer);
              reject(err);
            });
          });
        } else if (trustOperatorProxyDns) {
          assertTrustProxyMinimalSafety(authority.host, authority.port, ssrfPolicy);
          const tunnel = await openOperatorConnectTunnel(await checkedProxy(httpsOperatorProxy), authority.host, authority.port, connectTimeoutMs);
          upstream = tunnel.socket;
          leftover = tunnel.leftover;
        } else {
          // Default: validate locally and tunnel CONNECT <validated_ip>:<port>; fail closed on DNS or proxy rejection.
          const validated = await resolveAndValidateTarget(authority.host, authority.port, ssrfPolicy, resolveFn);
          const tunnel = await openOperatorConnectTunnel(await checkedProxy(httpsOperatorProxy), validated.address, authority.port, connectTimeoutMs);
          upstream = tunnel.socket;
          leftover = tunnel.leftover;
        }

        trackSocket(upstream);
        if (client.destroyed) {
          upstream.destroy();
          return;
        }

        client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (leftover.length > 0) client.write(leftover);
        if (head.length > 0) upstream.write(head);

        upstream.pipe(client);
        client.pipe(upstream);

        upstream.on('error', () => client.destroy());
        client.on('error', () => upstream.destroy());
        upstream.on('close', () => {
          if (!client.destroyed) client.end();
        });
        client.on('close', () => {
          if (!upstream.destroyed) upstream.end();
        });
      } catch (err) {
        if (err instanceof SsrfGuardError) {
          const status = err.code === 'dns_error' ? 502 : 403;
          writeSocketHttpError(client, status, status === 502 ? 'Bad Gateway' : 'Forbidden');
          return;
        }
        writeSocketHttpError(client, 502, 'Bad Gateway');
      }
    })();
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });

  const addr = server.address() as net.AddressInfo;
  return {
    proxyUrl: `http://folio:${token}@127.0.0.1:${addr.port}`,
    token,
    port: addr.port,
    close: async () => {
      for (const sock of openSockets) sock.destroy();
      openSockets.clear();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

/**
 * Parses `ssh://[user@]host[:port]/path` (incl. `git+ssh://`, `ssh+git://`) and SCP-style `[user@]host:path`
 * Git remote URLs. Returns `null` for non-SSH remotes (`http://`, `https://`, local paths, etc.).
 */
export function parseGitSshTarget(remoteUrl: string): GitSshTarget | null {
  const trimmed = remoteUrl.trim();
  if (!trimmed) return null;

  if (/^(?:ssh|git\+ssh|ssh\+git):\/\//i.test(trimmed)) {
    // Reject raw URLs containing control characters or whitespace before URL parsing.
    if (/[\s\r\n\0]/.test(trimmed)) {
      throw new SsrfGuardError('invalid_url', 'Invalid SSH remote URL');
    }
    const normalizedScheme = trimmed.replace(/^(?:git\+ssh|ssh\+git):\/\//i, 'ssh://');
    let u: URL;
    try {
      u = new URL(normalizedScheme);
    } catch {
      throw new SsrfGuardError('invalid_url', 'Invalid SSH remote URL');
    }
    const host = u.hostname.replace(/^\[|\]$/g, '');
    const port = u.port ? Number(u.port) : 22;
    if (!host || !Number.isSafeInteger(port) || port < 1 || port > 65_535) {
      throw new SsrfGuardError('invalid_url', 'Invalid SSH remote host or port');
    }
    const user = u.username ? decodeURIComponent(u.username) : undefined;
    return { host, port, user, syntax: 'ssh-url' };
  }

  // Anything starting with another scheme (http://, https://, file://, git://) or local path is not SCP-style SSH.
  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(trimmed)) return null;
  if (trimmed.startsWith('/') || trimmed.startsWith('./') || trimmed.startsWith('../') || trimmed.startsWith('~')) return null;
  // Windows drive path (e.g. C:\repo)
  if (/^[A-Za-z]:[\\/]/.test(trimmed)) return null;

  const scpMatch = /^(?:([^@/:]+)@)?(\[[^\]]+\]|[^/:]+):(.*)$/.exec(trimmed);
  if (!scpMatch) return null;
  const user = scpMatch[1];
  const rawHost = scpMatch[2]!;
  const host = rawHost.startsWith('[') && rawHost.endsWith(']') ? rawHost.slice(1, -1) : rawHost;
  return { host, port: 22, user, syntax: 'scp' };
}

function assertSafeSshTokens(target: GitSshTarget): void {
  if (target.user !== undefined) {
    if (target.user.startsWith('-') || !SAFE_SSH_USER_RE.test(target.user)) {
      throw new SsrfGuardError('invalid_url', 'Invalid SSH user in Git remote URL');
    }
  }
  const bareHost = target.host.replace(/^\[|\]$/g, '');
  if (bareHost.startsWith('-')) {
    throw new SsrfGuardError('invalid_url', 'SSH host must not start with "-"');
  }
  if (net.isIP(bareHost) === 0 && !SAFE_SSH_HOST_RE.test(bareHost)) {
    throw new SsrfGuardError('invalid_url', 'Invalid SSH host in Git remote URL');
  }
}

/**
 * Validates an SSH Git remote (`ssh://` or SCP-style `git@host:path`) and returns a safe `GIT_SSH_COMMAND`
 * pinning `-o HostName=<validated_ip> -o HostKeyAlias=<original_host> -o BatchMode=yes`.
 *
 * Returns `null` when `remoteUrl` is not an SSH remote.
 * Throws `SsrfGuardError` when SSH is disallowed in cluster mode, option injection is detected, or the target
 * fails SSRF validation.
 */
export async function validateAndBuildGitSshCommand(
  remoteUrl: string,
  options: GitSshGuardOptions = {},
): Promise<string | null> {
  const target = parseGitSshTarget(remoteUrl);
  if (!target) return null;

  assertSafeSshTokens(target);

  const inCluster = options.clusterMode ?? isClusterMode();
  const allowGitSsh =
    options.allowGitSsh ?? clusterConfig()?.allowGitSsh ?? (process.env.FOLIO_CLUSTER_ALLOW_GIT_SSH?.trim() === '1');

  if (inCluster && !allowGitSsh) {
    throw new SsrfGuardError('scheme', 'SSH Git remotes are disabled in cluster mode; use https:// or set FOLIO_CLUSTER_ALLOW_GIT_SSH=1');
  }

  const ssrfPolicy: SsrfPolicyOptions = {
    allowlist: true,
    allowlistEntries: options.allowlistEntries,
    allowPrivate: options.allowPrivate ?? !inCluster,
    blockClusterInternalPort: options.blockClusterInternalPort ?? inCluster,
    clusterInternalPort: options.clusterInternalPort,
  };
  const resolveFn = options.resolve ?? defaultResolve;
  const validated = await resolveAndValidateTarget(target.host, target.port, ssrfPolicy, resolveFn);

  const originalHost = target.host.replace(/^\[|\]$/g, '');
  return `ssh -o BatchMode=yes -o HostName=${validated.address} -o HostKeyAlias=${originalHost}`;
}
