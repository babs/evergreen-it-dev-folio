/**
 * Dedicated mutual-TLS + HMAC-authenticated internal Fastify listener and raw `/collab`
 * WebSocket upgrade handler for Active/Active clustering (issue #39, docs/HANDOFF.md).
 *
 * Mounts zero unsigned routes (no `/healthz` or `/metrics`) and injects verified
 * `x-folio-client-*` identity onto Fastify's `request` and `auditContextAls`.
 */
import * as https from 'node:https';
import type { IncomingMessage } from 'node:http';
import { isIP } from 'node:net';
import type { Duplex } from 'node:stream';
import type { TLSSocket } from 'node:tls';
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import { runWithAuditContext } from '../audit.js';
import {
  HTTP_CANONICAL_SIGNED_HEADERS,
  NonceCache,
  verifyInternalRequestCrypto,
  WS_CANONICAL_SIGNED_HEADERS,
} from './internalAuth.js';
import { type MtlsManager, normalizeCertFingerprint } from './mtls.js';

const CRLF_OR_SPACE_RE = /[\r\n\s]/;
const RFC1123_HOSTNAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;
const INTERNAL_RPC_PREFIX = '/internal/rpc/';
const UPGRADE_CLOSE_FALLBACK_MS = 1_000;

/** Internal response header marking cluster pod-to-pod auth rejections (never forwarded externally). */
export const INTERNAL_AUTH_ERROR_HEADER = 'x-folio-internal-auth-error';

export interface VerifiedInternalMeta {
  senderPod: string;
  targetPod: string;
  certFp: string;
  clientIp: string | null;
  clientHost: string | null;
  clientProto: 'http' | 'https' | null;
}

export type InternalCollabUpgradeHandler = (
  req: IncomingMessage,
  socket: Duplex,
  head: Buffer,
  meta: VerifiedInternalMeta,
) => Promise<void> | void;

export interface InternalServerOptions {
  mtls: MtlsManager;
  podId: string | (() => string);
  onCollabUpgrade?: InternalCollabUpgradeHandler;
  nonceCache?: NonceCache;
  secretOverride?: string;
  now?: () => number;
  bodyLimit?: number;
  keepAliveTimeoutMs?: number;
}

export interface InternalServerHandle {
  readonly app: FastifyInstance;
  readonly httpsServer: https.Server;
  readonly nonceCache: NonceCache;
  listen(port: number, host?: string): Promise<string>;
  address(): { address: string; port: number } | null;
  close(): Promise<void>;
}

const requestMetaMap = new WeakMap<FastifyRequest, VerifiedInternalMeta>();
const upgradeMetaMap = new WeakMap<IncomingMessage, VerifiedInternalMeta>();

export function getInternalRequestMeta(request: FastifyRequest): VerifiedInternalMeta | undefined {
  return requestMetaMap.get(request);
}

export function getInternalUpgradeMeta(req: IncomingMessage): VerifiedInternalMeta | undefined {
  return upgradeMetaMap.get(req);
}

/** Standard internal `421 Misdirected Request` response (never exposed directly to external clients). */
export function sendMisdirected(reply: FastifyReply, reason = 'not_space_owner'): FastifyReply {
  return reply.status(421).send({ error: 'misdirected', reason });
}

/** Writes an HTTP error response onto a raw upgrade socket and flushes cleanly before fallback destroy. */
export function writeUpgradeRejection(
  socket: Duplex,
  statusCode: number,
  statusText: string,
  extraHeaders: Record<string, string> = {},
): void {
  if (socket.destroyed || !socket.writable) return;
  const lines = [`HTTP/1.1 ${statusCode} ${statusText}`, 'Connection: close'];
  for (const [k, v] of Object.entries(extraHeaders)) {
    lines.push(`${k}: ${v}`);
  }
  const timer = setTimeout(() => {
    if (!socket.destroyed) socket.destroy();
  }, UPGRADE_CLOSE_FALLBACK_MS);
  timer.unref?.();
  socket.once('close', () => clearTimeout(timer));
  socket.end(`${lines.join('\r\n')}\r\n\r\n`);
}

function extractSingleHeader(headers: IncomingMessage['headers'], name: string): string | null {
  const val = headers[name];
  if (val === undefined || Array.isArray(val)) return null;
  return val;
}

function extractHostnameFromHost(host: string): string {
  if (host.startsWith('[')) {
    const close = host.indexOf(']');
    if (close > 0) return host.slice(0, close + 1);
    return host;
  }
  const colon = host.indexOf(':');
  return colon === -1 ? host : host.slice(0, colon);
}

/** Validates an injected external Host header (IPv4, bracketed IPv6, or strict RFC 1123 DNS hostname, optional port). */
export function validateHostHeader(host: string): boolean {
  if (!host || host.length > 255 || CRLF_OR_SPACE_RE.test(host)) return false;
  if (host.startsWith('[')) {
    const m = /^\[([^\]]+)\](?::(\d+))?$/.exec(host);
    if (!m || isIP(m[1]!) !== 6) return false;
    if (m[2] !== undefined) {
      const port = Number(m[2]);
      if (!Number.isSafeInteger(port) || port < 1 || port > 65_535) return false;
    }
    return true;
  }
  const colon = host.indexOf(':');
  let hostPart = host;
  if (colon !== -1) {
    if (host.indexOf(':', colon + 1) !== -1) return false;
    const portStr = host.slice(colon + 1);
    if (!/^\d+$/.test(portStr)) return false;
    const port = Number(portStr);
    if (!Number.isSafeInteger(port) || port < 1 || port > 65_535) return false;
    hostPart = host.slice(0, colon);
  }
  if (!hostPart || hostPart.length > 253) return false;
  return isIP(hostPart) === 4 || RFC1123_HOSTNAME_RE.test(hostPart);
}

interface ParsedClientIdentity {
  ok: true;
  clientIp: string | null;
  clientHost: string | null;
  clientProto: 'http' | 'https' | null;
}

function parseClientIdentityHeaders(
  headers: IncomingMessage['headers'],
  requireAll: boolean,
): ParsedClientIdentity | { ok: false; reason: string } {
  const ip = extractSingleHeader(headers, 'x-folio-client-ip');
  const host = extractSingleHeader(headers, 'x-folio-client-host');
  const proto = extractSingleHeader(headers, 'x-folio-client-proto');

  const anyPresent = ip !== null || host !== null || proto !== null;
  if (!anyPresent) {
    return requireAll
      ? { ok: false, reason: 'missing_client_identity' }
      : { ok: true, clientIp: null, clientHost: null, clientProto: null };
  }

  if (!ip || isIP(ip) === 0) {
    return { ok: false, reason: 'invalid_client_ip' };
  }
  if (!host || !validateHostHeader(host)) {
    return { ok: false, reason: 'invalid_client_host' };
  }
  if (proto !== 'http' && proto !== 'https') {
    return { ok: false, reason: 'invalid_client_proto' };
  }

  return { ok: true, clientIp: ip, clientHost: host, clientProto: proto };
}

function extractVerifiedPeerCertFp(socket: Duplex): string | null {
  const tlsSock = socket as TLSSocket;
  if (!tlsSock.authorized || typeof tlsSock.getPeerCertificate !== 'function') {
    return null;
  }
  const peerCert = tlsSock.getPeerCertificate(false);
  if (!peerCert || !peerCert.fingerprint256) return null;
  const fp = normalizeCertFingerprint(peerCert.fingerprint256);
  return fp.length === 64 ? fp : null;
}

function injectClientIdentity(request: FastifyRequest, clientIp: string, clientHost: string, clientProto: 'http' | 'https'): void {
  const hostname = extractHostnameFromHost(clientHost);
  Object.defineProperty(request, 'ip', { value: clientIp, configurable: true, enumerable: true });
  Object.defineProperty(request, 'host', { value: clientHost, configurable: true, enumerable: true });
  Object.defineProperty(request, 'hostname', { value: hostname, configurable: true, enumerable: true });
  Object.defineProperty(request, 'protocol', { value: clientProto, configurable: true, enumerable: true });
  request.headers.host = clientHost;
}

export function createInternalServer(opts: InternalServerOptions): InternalServerHandle {
  const { mtls, onCollabUpgrade, secretOverride } = opts;
  const nonceCache = opts.nonceCache ?? new NonceCache();
  const now = opts.now ?? (() => Date.now());
  const getPodId = typeof opts.podId === 'function' ? opts.podId : () => opts.podId as string;

  let httpsServer!: https.Server;

  const app = Fastify({
    trustProxy: false,
    ...(opts.bodyLimit !== undefined ? { bodyLimit: opts.bodyLimit } : {}),
    serverFactory: (handler) => {
      const mat = mtls.material;
      const server = https.createServer(
        {
          ca: mat.ca,
          cert: mat.cert,
          key: mat.key,
          requestCert: true,
          rejectUnauthorized: true,
          minVersion: 'TLSv1.2',
        },
        handler,
      );
      server.keepAliveTimeout = opts.keepAliveTimeoutMs ?? 65_000;
      server.headersTimeout = Math.max(server.keepAliveTimeout + 5_000, 70_000);
      httpsServer = server;
      return server;
    },
  });

  if (!httpsServer) {
    throw new Error('Fastify serverFactory did not initialize internal https.Server');
  }
  mtls.attachTlsServer(httpsServer);

  const verifyHttpRequest = async (request: FastifyRequest, reply: FastifyReply): Promise<VerifiedInternalMeta | null> => {
    const presentedFp = extractVerifiedPeerCertFp(request.raw.socket);
    if (!presentedFp) {
      await reply
        .status(401)
        .header(INTERNAL_AUTH_ERROR_HEADER, 'missing_client_cert')
        .send({ error: 'internal_auth_failed', reason: 'missing_client_cert' });
      return null;
    }

    const nowMs = now();
    // Step 1: Verify HMAC cryptographically before touching NonceCache.
    const ver = verifyInternalRequestCrypto({
      method: request.raw.method ?? request.method,
      pathAndQuery: request.raw.url ?? request.url,
      headers: request.raw.headers,
      headerSet: HTTP_CANONICAL_SIGNED_HEADERS,
      expectedTargetPod: getPodId(),
      nowMs,
      secretOverride,
    });
    if (!ver.ok) {
      await reply
        .status(ver.statusCode)
        .header(INTERNAL_AUTH_ERROR_HEADER, ver.reason)
        .send({ error: 'internal_auth_failed', reason: ver.reason });
      return null;
    }

    // Step 2: Verify presented mTLS cert belongs to the claimed live sender pod.
    const certAllowed = await mtls.verifyPeerClientCert(ver.senderPod, presentedFp);
    if (!certAllowed) {
      await reply
        .status(401)
        .header(INTERNAL_AUTH_ERROR_HEADER, 'peer_cert_mismatch')
        .send({ error: 'internal_auth_failed', reason: 'peer_cert_mismatch' });
      return null;
    }

    // Step 3: Record nonce only after BOTH HMAC and sender mTLS cert-fp succeed.
    if (!nonceCache.checkAndRecord(ver.senderPod, ver.nonce, nowMs)) {
      await reply
        .status(401)
        .header(INTERNAL_AUTH_ERROR_HEADER, 'replayed_nonce')
        .send({ error: 'internal_auth_failed', reason: 'replayed_nonce' });
      return null;
    }

    const pathname = (request.raw.url ?? request.url).split('?')[0] ?? '/';
    const requireClientIdentity = !pathname.startsWith(INTERNAL_RPC_PREFIX);
    const identity = parseClientIdentityHeaders(request.raw.headers, requireClientIdentity);
    if (!identity.ok) {
      await reply.status(400).send({ error: 'internal_auth_failed', reason: identity.reason });
      return null;
    }

    if (identity.clientIp && identity.clientHost && identity.clientProto) {
      injectClientIdentity(request, identity.clientIp, identity.clientHost, identity.clientProto);
    }

    const meta: VerifiedInternalMeta = {
      senderPod: ver.senderPod,
      targetPod: ver.targetPod,
      certFp: presentedFp,
      clientIp: identity.clientIp,
      clientHost: identity.clientHost,
      clientProto: identity.clientProto,
    };
    requestMetaMap.set(request, meta);
    return meta;
  };

  // Callback-style hook so runWithAuditContext propagates AsyncLocalStorage into route handlers.
  app.addHook('onRequest', (request, reply, done) => {
    void verifyHttpRequest(request, reply).then(
      (meta) => {
        if (!meta) return;
        if (meta.clientIp) {
          runWithAuditContext({ clientIp: meta.clientIp }, () => done());
        } else {
          done();
        }
      },
      (err) => done(err),
    );
  });

  httpsServer.on('upgrade', (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    // Attach error/close handlers synchronously before any await to prevent unhandled socket errors.
    let socketClosed = socket.destroyed;
    const markClosed = () => {
      socketClosed = true;
    };
    socket.on('error', markClosed);
    socket.once('close', markClosed);

    void (async () => {
      const presentedFp = extractVerifiedPeerCertFp(socket);
      if (!presentedFp) {
        writeUpgradeRejection(socket, 401, 'Unauthorized', { [INTERNAL_AUTH_ERROR_HEADER]: 'missing_client_cert' });
        return;
      }

      const nowMs = now();
      const ver = verifyInternalRequestCrypto({
        method: req.method ?? 'GET',
        pathAndQuery: req.url ?? '/',
        headers: req.headers,
        headerSet: WS_CANONICAL_SIGNED_HEADERS,
        expectedTargetPod: getPodId(),
        nowMs,
        secretOverride,
      });
      if (!ver.ok) {
        writeUpgradeRejection(socket, ver.statusCode, ver.statusCode === 400 ? 'Bad Request' : 'Unauthorized', {
          [INTERNAL_AUTH_ERROR_HEADER]: ver.reason,
        });
        return;
      }

      const certAllowed = await mtls.verifyPeerClientCert(ver.senderPod, presentedFp);
      if (socketClosed || socket.destroyed) return;
      if (!certAllowed) {
        writeUpgradeRejection(socket, 401, 'Unauthorized', { [INTERNAL_AUTH_ERROR_HEADER]: 'peer_cert_mismatch' });
        return;
      }

      if (!nonceCache.checkAndRecord(ver.senderPod, ver.nonce, nowMs)) {
        writeUpgradeRejection(socket, 401, 'Unauthorized', { [INTERNAL_AUTH_ERROR_HEADER]: 'replayed_nonce' });
        return;
      }

      const identity = parseClientIdentityHeaders(req.headers, true);
      if (!identity.ok) {
        writeUpgradeRejection(socket, 400, 'Bad Request');
        return;
      }

      if (identity.clientHost) {
        req.headers.host = identity.clientHost;
      }

      const meta: VerifiedInternalMeta = {
        senderPod: ver.senderPod,
        targetPod: ver.targetPod,
        certFp: presentedFp,
        clientIp: identity.clientIp,
        clientHost: identity.clientHost,
        clientProto: identity.clientProto,
      };
      upgradeMetaMap.set(req, meta);

      if (!onCollabUpgrade) {
        writeUpgradeRejection(socket, 404, 'Not Found');
        return;
      }

      if (meta.clientIp) {
        await runWithAuditContext({ clientIp: meta.clientIp }, () => onCollabUpgrade(req, socket, head, meta));
      } else {
        await onCollabUpgrade(req, socket, head, meta);
      }
    })().catch(() => {
      if (!socketClosed && !socket.destroyed) {
        writeUpgradeRejection(socket, 500, 'Internal Server Error');
      }
    });
  });

  return {
    app,
    httpsServer,
    nonceCache,
    async listen(port: number, host = '0.0.0.0'): Promise<string> {
      return app.listen({ port, host });
    },
    address(): { address: string; port: number } | null {
      const addr = httpsServer.address();
      if (!addr || typeof addr === 'string') return null;
      return { address: addr.address, port: addr.port };
    },
    async close(): Promise<void> {
      const closed = app.close();
      // Streams and downloads relayed by peers would otherwise keep the listener up until their readers leave.
      httpsServer.closeAllConnections();
      await closed;
    },
  };
}
