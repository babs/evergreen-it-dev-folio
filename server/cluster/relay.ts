/**
 * Transparent mTLS + HMAC client relay (HTTP streaming & `/collab` WebSocket) and
 * internal JSON RPC client for Active/Active clustering (issue #39, docs/HANDOFF.md).
 *
 * Enforces the strict retry contract:
 *  - `421 Misdirected Request` & connect-before-send errors invalidate cache and replay if body not streamed away.
 *  - Mid-flight socket drops after bytes sent retry ONLY safe methods (`GET`/`HEAD`/`OPTIONS`);
 *    mutating methods (`POST`/`PUT`/`PATCH`/`DELETE`) NEVER retry and return `503 Retry-After: 2`.
 *  - External clients never see `421`.
 */
import * as https from 'node:https';
import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from 'node:http';
import type { Duplex } from 'node:stream';
import type { TLSSocket } from 'node:tls';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { HttpError } from '../errors.js';
import {
  filterForwardHeaders,
  HTTP_CANONICAL_SIGNED_HEADERS,
  InternalHeaderError,
  signInternalRequest,
  WS_CANONICAL_SIGNED_HEADERS,
} from './internalAuth.js';
import { INTERNAL_AUTH_ERROR_HEADER, writeUpgradeRejection } from './internalServer.js';
import type { MtlsManager, MtlsPeerTarget } from './mtls.js';
import { SpaceClaimLostError, type LiveOwnerResult, type OwnedSpace } from './spaceOwners.js';

export const REPLAY_BODY_LIMIT_BYTES = 1_048_576; // 1 MiB
const DEFAULT_MAX_ATTEMPTS = 3;
const MAX_SAFE_MIDFLIGHT_RETRIES = 2;
const DEFAULT_HANDOVER_TIMEOUT_MS = 25_000;
const DEFAULT_WS_HANDSHAKE_TIMEOUT_MS = 15_000;
const DEFAULT_CONNECT_TIMEOUT_MS = 5_000;
const DEFAULT_PEER_LIVENESS_INTERVAL_MS = 5_000;
const SAFE_HTTP_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
/** GET routes that answer with a file or an export: the body takes as long as the reader's connection needs. */
const DOWNLOAD_PATH_RE = /^\/(?:files|art)\/|^\/share\/[^/?]+\.md(?:\?|$)|^\/api\/[^?]*\/(?:export(?:\.[a-z]+)?|file|download)(?:\?|$)/;
/** Assistant streams, whatever the client says in `Accept`. */
const STREAM_PATH_RE = /^\/api\/[^?]*\/(?:runs\/[^/?]+\/events|chat\/stream)(?:\?|$)/;
const JSON_CONTENT_TYPE_RE = /^application\/(?:[a-z0-9.+-]+\+)?json(?:\s*;|$)/i;

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms).unref?.());

const activeRelayedCollabSockets = new Set<Duplex>();

function trackRelayedCollabSocket(sock: Duplex): void {
  if (sock.destroyed) return;
  activeRelayedCollabSockets.add(sock);
  sock.once('close', () => {
    activeRelayedCollabSockets.delete(sock);
  });
}

/** Destroys all currently open relayed `/collab` client and upstream sockets (shutdown / fence). */
export function closeAllRelayedCollabSockets(): void {
  for (const sock of [...activeRelayedCollabSockets]) {
    activeRelayedCollabSockets.delete(sock);
    if (!sock.destroyed) sock.destroy();
  }
}

/** Aborts each relayed HTTP request in progress, on both the client and the upstream side, by the listener it came in on. */
const activeRelayedHttpAborts = new Map<() => void, FastifyInstance['server']>();

/** Listeners that are closing: a request they admitted earlier must not open a relayed stream any more. */
const closingServers = new WeakSet<FastifyInstance['server']>();

/** Ends the relayed HTTP exchanges still in progress: those of `app`, which is closing and opens no more, or all of them without it. */
export function closeAllRelayedHttpStreams(app?: FastifyInstance): void {
  if (app) closingServers.add(app.server);
  for (const [abort, server] of [...activeRelayedHttpAborts]) {
    if (!app || server === app.server) abort();
  }
}

/** Per bounded agent: sockets handed out, and the grants of the requests waiting for one, in arrival order. */
const agentSlots = new WeakMap<https.Agent, { active: number; waiting: Set<() => void> }>();

/** Requests waiting for a socket of `agent`. Tests only. */
export function agentWaitersForTests(agent: https.Agent): number {
  return agentSlots.get(agent)?.waiting.size ?? 0;
}

/**
 * Waits for a free socket of `agent` before its request is made, and returns what gives the slot back (the request's
 * 'close'). Null after `timeoutMs` (0: no limit), or once `client` has gone. Node keeps a destroyed request in
 * `agent.requests` until a socket frees; a waiter that gives up here leaves nothing behind.
 */
async function takeAgentSlot(agent: https.Agent, timeoutMs: number, client?: ServerResponse): Promise<(() => void) | null> {
  if (!Number.isFinite(agent.maxSockets)) return () => undefined;
  const slots = agentSlots.get(agent) ?? { active: 0, waiting: new Set<() => void>() };
  agentSlots.set(agent, slots);
  if (slots.active < agent.maxSockets) {
    slots.active += 1;
  } else {
    const granted = await new Promise<boolean>((resolve) => {
      const settle = (ok: boolean) => {
        clearTimeout(timer);
        client?.off('close', giveUp);
        slots.waiting.delete(grant);
        resolve(ok);
      };
      const grant = () => settle(true);
      const giveUp = () => settle(false);
      const timer = timeoutMs > 0 ? setTimeout(giveUp, timeoutMs) : undefined;
      timer?.unref?.();
      client?.once('close', giveUp);
      slots.waiting.add(grant);
    });
    if (!granted) return null;
  }
  let released = false;
  return () => {
    if (released) return;
    released = true;
    // The slot goes straight to the next waiter, so a newcomer cannot overtake it.
    const next = slots.waiting.values().next().value;
    if (next) next();
    else slots.active -= 1;
  };
}

/** What is left of a timeout after `waitedMs`; 0 and undefined stay "no limit". */
const timeLeft = (ms: number, waitedMs: number): number => (ms > 0 ? Math.max(1, ms - waitedMs) : ms);

const RESPONSE_HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

export interface RelayCoordinator {
  readonly podId: string;
  resolveLiveOwner(space: string, opts?: { bypassCache?: boolean }): Promise<LiveOwnerResult>;
  waitForOwnerChange(space: string, maxWaitMs?: number): Promise<LiveOwnerResult>;
  invalidateOwnerCache(space?: string): void;
  acquireSpace(space: string): Promise<OwnedSpace>;
  getOwnedSpace?(space: string): OwnedSpace | undefined;
  enterInFlight?(space: string): boolean;
  leaveInFlight?(space: string): void;
}

export interface ClientIdentity {
  ip: string;
  host: string;
  proto: 'http' | 'https';
}

export interface RelayHttpOptions {
  request: FastifyRequest;
  reply: FastifyReply;
  mtls: MtlsManager;
  coordinator: RelayCoordinator;
  space?: string;
  targetPodId?: string;
  onLocal: (bufferedBody?: Buffer) => Promise<void> | void;
  initialBufferedBody?: Buffer;
  actorHeader?: string;
  clientIdentity?: ClientIdentity;
  handoverTimeoutMs?: number;
  maxAttempts?: number;
  connectTimeoutMs?: number;
  requestTimeoutMs?: number;
  peerLivenessIntervalMs?: number;
  secretOverride?: string;
}

export interface RelayCollabUpgradeOptions {
  req: IncomingMessage;
  socket: Duplex;
  head: Buffer;
  space: string;
  mtls: MtlsManager;
  coordinator: RelayCoordinator;
  clientIdentity: ClientIdentity;
  onLocal: () => Promise<void> | void;
  handoverTimeoutMs?: number;
  maxAttempts?: number;
  requestTimeoutMs?: number;
  secretOverride?: string;
}

export interface CallInternalRpcJsonOptions {
  mtls: MtlsManager;
  coordinator: RelayCoordinator;
  space?: string;
  targetPodId?: string;
  path: string;
  body: unknown;
  actorHeader?: string;
  clientIdentity?: ClientIdentity;
  /** True only for read-only/idempotent RPCs. Default false: mutating RPCs NEVER retry on mid-flight drop. */
  idempotent?: boolean;
  maxAttempts?: number;
  handoverTimeoutMs?: number;
  connectTimeoutMs?: number;
  requestTimeoutMs?: number;
  peerLivenessIntervalMs?: number;
  secretOverride?: string;
}

export interface InternalRpcResponse<T> {
  statusCode: number;
  data: T;
  headers: IncomingHttpHeaders;
}

export class InternalRpcUnavailableError extends HttpError {
  readonly statusCode = 503;
  readonly reason: string;

  constructor(reason: string, cause?: unknown) {
    super(503, `Internal RPC unavailable (${reason})`, 'internal_rpc_unavailable');
    this.name = 'InternalRpcUnavailableError';
    this.reason = reason;
    this.retryAfter = 2;
    if (cause !== undefined) this.cause = cause;
  }
}

export function parseHostPort(addr: string): { hostname: string; port: number } {
  if (addr.startsWith('[')) {
    const m = /^\[([^\]]+)\]:(\d+)$/.exec(addr);
    if (!m) throw new Error(`Invalid internal peer address "${addr}"`);
    return { hostname: m[1]!, port: Number(m[2]) };
  }
  const colon = addr.lastIndexOf(':');
  if (colon <= 0) throw new Error(`Invalid internal peer address "${addr}"`);
  return { hostname: addr.slice(0, colon), port: Number(addr.slice(colon + 1)) };
}

function sendExternalUnavailable(reply: FastifyReply, reason = 'cluster_relay_unavailable'): void {
  if (reply.raw.headersSent) {
    reply.raw.destroy();
    return;
  }
  void reply.status(503).header('Retry-After', '2').send({ error: 'service_unavailable', reason });
}

function extractClientIdentityFromRequest(request: FastifyRequest, override?: ClientIdentity): ClientIdentity {
  if (override) return override;
  const host = request.host || (typeof request.headers.host === 'string' ? request.headers.host : '') || 'localhost';
  const proto: 'http' | 'https' = request.protocol === 'https' ? 'https' : 'http';
  return { ip: request.ip || '127.0.0.1', host, proto };
}

function filterResponseHeaders(headers: IncomingHttpHeaders): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue;
    const lower = k.toLowerCase();
    if (RESPONSE_HOP_BY_HOP.has(lower) || lower === INTERNAL_AUTH_ERROR_HEADER) continue;
    out[k] = v;
  }
  return out;
}

function isClientReplyClosed(reply: FastifyReply): boolean {
  return reply.raw.destroyed || reply.raw.writableEnded || Boolean(reply.raw.socket?.destroyed);
}

async function readStreamToBuffer(stream: IncomingMessage, maxBytes: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of stream) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as string);
    total += buf.length;
    if (total > maxBytes) {
      throw new Error(`Request body exceeded replay buffer limit (${maxBytes} bytes)`);
    }
    chunks.push(buf);
  }
  return chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, total);
}

function serializeParsedBody(body: unknown, contentType: string): Buffer | null {
  if (Buffer.isBuffer(body)) return body;
  if (typeof body === 'string') return Buffer.from(body, 'utf8');
  if (JSON_CONTENT_TYPE_RE.test(contentType)) {
    return Buffer.from(JSON.stringify(body), 'utf8');
  }
  if (contentType.startsWith('application/x-www-form-urlencoded') && body && typeof body === 'object') {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(body as Record<string, unknown>)) {
      if (Array.isArray(v)) {
        for (const item of v) params.append(k, String(item));
      } else if (v !== undefined && v !== null) {
        params.append(k, String(v));
      }
    }
    return Buffer.from(params.toString(), 'utf8');
  }
  return null;
}

type BodyMode = { kind: 'empty' } | { kind: 'buffer'; data: Buffer } | { kind: 'stream'; stream: IncomingMessage };

type ResolvedPeerStep =
  | { kind: 'local' }
  | { kind: 'peer'; peer: MtlsPeerTarget }
  | { kind: 'retry' }
  | { kind: 'unavailable'; reason: string };

async function resolveTargetForRelay(
  coordinator: RelayCoordinator,
  mtls: MtlsManager,
  opts: { space?: string; targetPodId?: string; bypassCache: boolean; handoverTimeoutMs: number; allowAcquire: boolean },
): Promise<ResolvedPeerStep> {
  if (opts.targetPodId !== undefined) {
    if (opts.targetPodId === coordinator.podId) return { kind: 'local' };
    const rec = await mtls.getPeerCert(opts.targetPodId, { bypassCache: opts.bypassCache });
    if (!rec || !rec.live || !rec.addr || !rec.certFp) {
      return { kind: 'unavailable', reason: 'target_pod_unavailable' };
    }
    return {
      kind: 'peer',
      peer: {
        podId: rec.podId,
        addr: rec.addr,
        certFp: rec.certFp,
        prevCertFp: rec.prevCertFp,
        certRotatedAt: rec.certRotatedAtMs,
      },
    };
  }

  const space = opts.space;
  if (!space) return { kind: 'unavailable', reason: 'missing_target' };

  let owner = await coordinator.resolveLiveOwner(space, { bypassCache: opts.bypassCache });
  if (owner.status === 'draining') {
    owner = await coordinator.waitForOwnerChange(space, opts.handoverTimeoutMs);
    if (owner.status === 'draining') {
      return { kind: 'unavailable', reason: 'owner_draining_timeout' };
    }
  }

  if (owner.status === 'unowned') {
    if (!opts.allowAcquire) {
      return { kind: 'unavailable', reason: 'space_unowned' };
    }
    try {
      await coordinator.acquireSpace(space);
      return { kind: 'local' };
    } catch (err) {
      if (err instanceof SpaceClaimLostError && err.reason === 'owned') {
        coordinator.invalidateOwnerCache(space);
        return { kind: 'retry' };
      }
      // eslint-disable-next-line no-console
      console.warn(`[cluster/relay] failed to acquire space "${space}": ${err instanceof Error ? err.message : String(err)}`);
      return { kind: 'unavailable', reason: 'space_acquire_failed' };
    }
  }

  if (owner.podId === coordinator.podId) {
    if (coordinator.getOwnedSpace) {
      const localOwned = coordinator.getOwnedSpace(space);
      if (localOwned?.state === 'acquiring' || (!localOwned && opts.allowAcquire)) {
        try {
          await coordinator.acquireSpace(space);
        } catch (err) {
          if (err instanceof SpaceClaimLostError && err.reason === 'owned') {
            coordinator.invalidateOwnerCache(space);
            return { kind: 'retry' };
          }
          // eslint-disable-next-line no-console
          console.warn(`[cluster/relay] failed to acquire space "${space}": ${err instanceof Error ? err.message : String(err)}`);
          return { kind: 'unavailable', reason: 'space_acquire_failed' };
        }
      }
    }
    return { kind: 'local' };
  }

  if (!owner.addr || !owner.certFp) {
    return { kind: 'unavailable', reason: 'owner_missing_endpoint' };
  }

  return {
    kind: 'peer',
    peer: {
      podId: owner.podId,
      addr: owner.addr,
      certFp: owner.certFp,
      prevCertFp: owner.prevCertFp,
      certRotatedAt: owner.certRotatedAt,
    },
  };
}

interface SingleHttpAttemptResult {
  outcome: 'responded' | 'misdirected' | 'internal_auth_error' | 'client_aborted' | 'error';
  bytesSent: boolean;
  bodyStreamedAway: boolean;
  timedOut?: boolean;
  error?: Error;
}

async function sendSingleHttpAttempt(opts: {
  peer: MtlsPeerTarget;
  mtls: MtlsManager;
  agent: https.Agent;
  method: string;
  pathAndQuery: string;
  headers: Record<string, string | string[]>;
  bodyMode: BodyMode;
  reply: FastifyReply;
  isSse: boolean;
  connectTimeoutMs?: number;
  requestTimeoutMs?: number;
  peerLivenessIntervalMs?: number;
}): Promise<SingleHttpAttemptResult> {
  if (isClientReplyClosed(opts.reply)) {
    return { outcome: 'client_aborted', bytesSent: false, bodyStreamedAway: false };
  }

  const { hostname, port } = parseHostPort(opts.peer.addr);
  const connectBudgetMs = Math.min(
    opts.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS,
    opts.requestTimeoutMs ?? Infinity,
  );
  const queuedAt = performance.now();
  const dropClient = () => void opts.reply.raw.destroy();
  activeRelayedHttpAborts.set(dropClient, opts.reply.server.server);
  const releaseSlot = await takeAgentSlot(opts.agent, connectBudgetMs, opts.reply.raw);
  activeRelayedHttpAborts.delete(dropClient);
  if (isClientReplyClosed(opts.reply)) {
    releaseSlot?.();
    return { outcome: 'client_aborted', bytesSent: false, bodyStreamedAway: false };
  }
  if (!releaseSlot) {
    return { outcome: 'error', bytesSent: false, bodyStreamedAway: false, error: new Error('No relay socket became free in time') };
  }
  const waitedMs = performance.now() - queuedAt;
  const connectTimeoutMs = timeLeft(connectBudgetMs, waitedMs);
  const headerTimeoutMs = opts.requestTimeoutMs === undefined ? undefined : timeLeft(opts.requestTimeoutMs, waitedMs);
  const peerLivenessIntervalMs = opts.peerLivenessIntervalMs ?? DEFAULT_PEER_LIVENESS_INTERVAL_MS;

  return new Promise<SingleHttpAttemptResult>((resolve) => {
    let settled = false;
    let bytesSent = false;
    let bodyStreamedAway = false;
    let responseStarted = false;
    let timedOut = false;
    let clientClosed = false;
    let activeUpstreamRes: IncomingMessage | null = null;

    const stream = opts.bodyMode.kind === 'stream' ? opts.bodyMode.stream : null;

    const upstreamReq = https.request({
      hostname,
      port,
      path: opts.pathAndQuery,
      method: opts.method,
      headers: opts.headers,
      agent: opts.agent,
      ...(headerTimeoutMs !== undefined && headerTimeoutMs > 0 ? { timeout: headerTimeoutMs } : {}),
    });
    upstreamReq.once('close', releaseSlot);

    let hasSocket = false;
    // Node reports a destroyed request only once it gets a socket: one still queued for the pool must be settled here.
    const abortUpstream = (err: Error) => {
      upstreamReq.destroy(err);
      if (!hasSocket) onUpstreamError(err);
    };

    let connectTimer: ReturnType<typeof setTimeout> | undefined;
    let headerTimer: ReturnType<typeof setTimeout> | undefined;
    let peerCheckTimer: ReturnType<typeof setInterval> | undefined;

    const clearConnectTimer = () => {
      if (connectTimer) {
        clearTimeout(connectTimer);
        connectTimer = undefined;
      }
    };
    const clearHeaderTimer = () => {
      if (headerTimer) {
        clearTimeout(headerTimer);
        headerTimer = undefined;
      }
    };
    const clearPeerCheckTimer = () => {
      if (peerCheckTimer) {
        clearInterval(peerCheckTimer);
        peerCheckTimer = undefined;
      }
    };

    const onClientAbort = () => {
      clientClosed = true;
      if (stream && bodyStreamedAway) {
        stream.unpipe(upstreamReq);
      }
      abortUpstream(new Error('Client aborted request'));
    };
    const onClientClose = () => {
      if (stream && !stream.complete) {
        clientClosed = true;
        if (bodyStreamedAway) {
          stream.unpipe(upstreamReq);
        }
        abortUpstream(new Error('Client closed stream before completion'));
      }
    };
    const onStreamError = (err: Error) => {
      abortUpstream(err);
    };

    const cleanupStreamListeners = () => {
      if (!stream) return;
      stream.off('aborted', onClientAbort);
      stream.off('close', onClientClose);
      stream.off('error', onStreamError);
    };

    const onReplyClose = () => {
      if (opts.reply.raw.writableFinished) return;
      clientClosed = true;
      if (stream && bodyStreamedAway) {
        stream.unpipe(upstreamReq);
      }
      if (activeUpstreamRes && !activeUpstreamRes.destroyed) {
        activeUpstreamRes.destroy();
      }
      if (!upstreamReq.destroyed) {
        abortUpstream(new Error('Client closed connection'));
      }
      finish({ outcome: responseStarted ? 'responded' : 'client_aborted', bytesSent, bodyStreamedAway });
    };

    const onReplyFinish = () => {
      finish({ outcome: 'responded', bytesSent: true, bodyStreamedAway });
    };

    const abortBoth = () => {
      onReplyClose();
      opts.reply.raw.destroy();
    };

    const finish = (res: SingleHttpAttemptResult) => {
      if (settled) return;
      settled = true;
      activeRelayedHttpAborts.delete(abortBoth);
      clearConnectTimer();
      clearHeaderTimer();
      clearPeerCheckTimer();
      cleanupStreamListeners();
      opts.reply.raw.off('close', onReplyClose);
      opts.reply.raw.off('finish', onReplyFinish);
      resolve(res);
    };

    activeRelayedHttpAborts.set(abortBoth, opts.reply.server.server);
    // Attach client disconnect listener BEFORE sending upstream so early aborts free the 64-socket pool immediately.
    opts.reply.raw.once('close', onReplyClose);

    if (connectTimeoutMs > 0) {
      connectTimer = setTimeout(() => {
        abortUpstream(new Error('Upstream relay connect timed out'));
      }, connectTimeoutMs);
      connectTimer.unref?.();
    }

    if (headerTimeoutMs !== undefined && headerTimeoutMs > 0) {
      headerTimer = setTimeout(() => {
        timedOut = true;
        abortUpstream(new Error('Upstream relay request timed out'));
      }, headerTimeoutMs);
      headerTimer.unref?.();
    }

    // Periodically abort in-flight relay requests if the target peer's PG lease expires, is fenced, or is purged.
    if (peerLivenessIntervalMs > 0) {
      peerCheckTimer = setInterval(() => {
        if (settled) return;
        void opts.mtls
          .getPeerCert(opts.peer.podId, { bypassCache: true })
          .then((rec) => {
            if (!settled && (!rec || !rec.live)) {
              abortUpstream(new Error('Upstream peer lease expired, fenced, or purged'));
            }
          })
          .catch(() => undefined);
      }, peerLivenessIntervalMs);
      peerCheckTimer.unref?.();
    }

    if (stream) {
      stream.on('aborted', onClientAbort);
      stream.on('close', onClientClose);
      stream.on('error', onStreamError);
      if (stream.destroyed) {
        clientClosed = true;
        abortUpstream(new Error('Client request stream already destroyed'));
      }
    }

    const startStreamingBody = () => {
      if (!stream || bodyStreamedAway || settled || clientClosed) return;
      if (stream.destroyed) {
        clientClosed = true;
        abortUpstream(new Error('Client request stream destroyed before pipe'));
        return;
      }
      bodyStreamedAway = true;
      bytesSent = true;
      stream.pipe(upstreamReq);
    };

    upstreamReq.on('socket', (sock) => {
      hasSocket = true;
      const tlsSock = sock as TLSSocket;
      if (tlsSock.authorized && !tlsSock.connecting) {
        // Reused keep-alive socket: handshake already passed, request bytes leave immediately.
        clearConnectTimer();
        bytesSent = true;
        startStreamingBody();
        return;
      }
      tlsSock.once('secureConnect', () => {
        clearConnectTimer();
        if (tlsSock.authorized) {
          bytesSent = true;
          startStreamingBody();
        }
      });
    });

    upstreamReq.on('timeout', () => {
      timedOut = true;
      abortUpstream(new Error('Upstream relay request timed out'));
    });

    function onUpstreamError(err: Error): void {
      if (clientClosed) {
        finish({ outcome: responseStarted ? 'responded' : 'client_aborted', bytesSent, bodyStreamedAway });
        return;
      }
      if (responseStarted) {
        opts.reply.raw.destroy(err);
        finish({ outcome: 'responded', bytesSent: true, bodyStreamedAway, error: err });
        return;
      }
      finish({ outcome: 'error', bytesSent, bodyStreamedAway, timedOut, error: err });
    }
    upstreamReq.on('error', onUpstreamError);

    upstreamReq.on('response', (upstreamRes) => {
      clearConnectTimer();
      clearHeaderTimer();
      if (settled || clientClosed || isClientReplyClosed(opts.reply)) {
        upstreamRes.destroy();
        upstreamReq.destroy();
        finish({ outcome: 'client_aborted', bytesSent, bodyStreamedAway });
        return;
      }

      const isInternalAuthError =
        upstreamRes.statusCode === 401 && upstreamRes.headers[INTERNAL_AUTH_ERROR_HEADER] !== undefined;
      if (upstreamRes.statusCode === 421 || isInternalAuthError) {
        upstreamRes.resume();
        if (stream && bodyStreamedAway) {
          stream.unpipe(upstreamReq);
          upstreamReq.destroy();
        }
        finish({
          outcome: isInternalAuthError ? 'internal_auth_error' : 'misdirected',
          bytesSent,
          bodyStreamedAway,
        });
        return;
      }

      activeUpstreamRes = upstreamRes;
      responseStarted = true;
      opts.reply.hijack();
      const outHeaders = filterResponseHeaders(upstreamRes.headers);
      opts.reply.raw.writeHead(upstreamRes.statusCode ?? 502, outHeaders);
      if (opts.isSse) {
        opts.reply.raw.flushHeaders?.();
      }

      upstreamRes.on('error', (err) => {
        opts.reply.raw.destroy(err);
        finish({ outcome: 'responded', bytesSent: true, bodyStreamedAway, error: err });
      });

      upstreamRes.once('close', () => {
        if (!settled && !upstreamRes.complete) {
          opts.reply.raw.destroy();
          finish({ outcome: 'responded', bytesSent: true, bodyStreamedAway });
        }
      });

      opts.reply.raw.once('finish', onReplyFinish);
      upstreamRes.pipe(opts.reply.raw);
    });

    if (isClientReplyClosed(opts.reply)) {
      clientClosed = true;
      abortUpstream(new Error('Client closed connection before upstream send'));
      finish({ outcome: 'client_aborted', bytesSent: false, bodyStreamedAway: false });
      return;
    }

    if (opts.bodyMode.kind === 'buffer') {
      upstreamReq.end(opts.bodyMode.data);
    } else if (opts.bodyMode.kind === 'empty') {
      upstreamReq.end();
    }
    // For `stream`, piping starts inside `secureConnect` so TLS handshake/cert-fp failures never consume request.raw.
  }).catch((err: unknown) => {
    // https.request threw: there is no request whose 'close' would give the slot back.
    releaseSlot();
    throw err;
  });
}

async function prepareBodyModeForRelay(
  request: FastifyRequest,
  opts: { isSafeMethod: boolean; contentLength: number | null; isChunked: boolean; contentType: string; isStreamContentType: boolean },
): Promise<BodyMode | { errorStatus: 415 }> {
  const { isSafeMethod, contentLength, isChunked, contentType, isStreamContentType } = opts;

  if (isSafeMethod || (contentLength === 0 && !isChunked)) {
    return { kind: 'empty' };
  }
  // Per RFC 9112 §6.3, a request with neither Content-Length nor Transfer-Encoding: chunked has no body.
  if (!isChunked && contentLength === null && request.body === undefined) {
    return { kind: 'empty' };
  }
  if (request.raw.readableEnded && request.body !== undefined && request.body !== null) {
    const serialized = serializeParsedBody(request.body, contentType);
    if (!serialized) return { errorStatus: 415 };
    return { kind: 'buffer', data: serialized };
  }
  if (!isStreamContentType && !isChunked && contentLength !== null && contentLength > 0 && contentLength <= REPLAY_BODY_LIMIT_BYTES) {
    const data = await readStreamToBuffer(request.raw, REPLAY_BODY_LIMIT_BYTES);
    return { kind: 'buffer', data };
  }
  if (!isChunked && contentLength === null && request.raw.readableEnded) {
    return { kind: 'empty' };
  }
  return { kind: 'stream', stream: request.raw };
}

/** Relays an external Fastify HTTP request to the target space's owner (or executes locally). */
export async function relayHttpToOwner(opts: RelayHttpOptions): Promise<void> {
  const {
    request,
    reply,
    mtls,
    coordinator,
    space,
    targetPodId,
    onLocal,
    initialBufferedBody,
    actorHeader,
    secretOverride,
    connectTimeoutMs,
    requestTimeoutMs,
    peerLivenessIntervalMs,
  } = opts;
  const maxAttempts = opts.maxAttempts ?? DEFAULT_MAX_ATTEMPTS;
  const handoverTimeoutMs = opts.handoverTimeoutMs ?? DEFAULT_HANDOVER_TIMEOUT_MS;
  const method = request.method.toUpperCase();
  const isSafeMethod = SAFE_HTTP_METHODS.has(method);
  const pathAndQuery = request.raw.url ?? request.url;
  const clientIdentity = extractClientIdentityFromRequest(request, opts.clientIdentity);

  const contentLengthRaw = request.headers['content-length'];
  const contentLength =
    typeof contentLengthRaw === 'string' && /^\d+$/.test(contentLengthRaw) ? Number(contentLengthRaw) : null;
  const transferEncoding = String(request.headers['transfer-encoding'] ?? '').toLowerCase();
  const isChunked = transferEncoding.includes('chunked');
  const contentType = String(request.headers['content-type'] ?? '').toLowerCase();
  const acceptHeader = String(request.headers.accept ?? '').toLowerCase();
  const isSse = acceptHeader.includes('text/event-stream');
  const isStreamContentType = contentType.startsWith('multipart/') || contentType.startsWith('application/octet-stream');
  const useLongAgent =
    isSse ||
    acceptHeader.includes('application/x-ndjson') ||
    STREAM_PATH_RE.test(pathAndQuery) ||
    (isSafeMethod && DOWNLOAD_PATH_RE.test(pathAndQuery)) ||
    isChunked ||
    isStreamContentType ||
    (contentLength !== null && contentLength > REPLAY_BODY_LIMIT_BYTES);

  // Lazily initialized on the first remote peer step so local execution (`onLocal`) always sees untouched `request.raw`.
  let bodyMode: BodyMode | undefined = initialBufferedBody ? { kind: 'buffer', data: initialBufferedBody } : undefined;
  let safeMidFlightRetries = 0;
  let attempts = 0;

  const { server } = reply.server;
  let refused = false;
  const refuse = () => {
    if (refused) return;
    refused = true;
    // Kept alive, the client's connection would hold up app.close() after the answer; an incomplete body read is also destroyed once the 503 flushes so relayHttpToOwner returns and drops its callback.
    const abortIncompleteRead = () => {
      if (!request.raw.readableEnded && !request.raw.destroyed) request.raw.destroy();
    };
    if (reply.raw.writableEnded || reply.raw.destroyed) {
      abortIncompleteRead();
    } else {
      reply.raw.once('finish', abortIncompleteRead);
      reply.raw.once('close', abortIncompleteRead);
    }
    void reply.header('Connection', 'close');
    sendExternalUnavailable(reply, 'server_closing');
  };

  while (attempts < maxAttempts) {
    if (closingServers.has(server)) refuse();
    if (refused || isClientReplyClosed(reply)) return;
    const bypassCache = attempts > 0 || safeMidFlightRetries > 0;
    // Finding the owner can take the whole handover timeout: a closing server answers without waiting for it.
    activeRelayedHttpAborts.set(refuse, server);
    const step = await resolveTargetForRelay(coordinator, mtls, {
      space,
      targetPodId,
      bypassCache,
      handoverTimeoutMs,
      allowAcquire: true,
    }).finally(() => activeRelayedHttpAborts.delete(refuse));
    if (closingServers.has(server)) refuse();
    if (refused || isClientReplyClosed(reply)) return;

    if (step.kind === 'local') {
      await onLocal(bodyMode?.kind === 'buffer' ? bodyMode.data : undefined);
      return;
    }
    if (step.kind === 'retry') {
      attempts += 1;
      if (attempts < maxAttempts) {
        await sleep(Math.min(250, 50 * attempts + Math.floor(Math.random() * 25)));
      }
      continue;
    }
    if (step.kind === 'unavailable') {
      sendExternalUnavailable(reply, step.reason);
      return;
    }

    if (bodyMode === undefined) {
      let prepared: Awaited<ReturnType<typeof prepareBodyModeForRelay>>;
      // A client that never finishes its body must not hold up the close or keep the read suspended: refuse flushes 503 + Connection: close and destroys request.raw.
      activeRelayedHttpAborts.set(refuse, server);
      try {
        prepared = await prepareBodyModeForRelay(request, {
          isSafeMethod,
          contentLength,
          isChunked,
          contentType,
          isStreamContentType,
        });
      } catch (err) {
        if (refused) return;
        throw err;
      } finally {
        activeRelayedHttpAborts.delete(refuse);
      }
      if (refused) return;
      if ('errorStatus' in prepared) {
        void reply.status(prepared.errorStatus).send({ error: 'unsupported_media_type' });
        return;
      }
      bodyMode = prepared;
    }

    const fwdHeaders = filterForwardHeaders(request.raw.headers);
    fwdHeaders.host = clientIdentity.host;
    fwdHeaders['x-folio-client-ip'] = clientIdentity.ip;
    fwdHeaders['x-folio-client-host'] = clientIdentity.host;
    fwdHeaders['x-folio-client-proto'] = clientIdentity.proto;
    if (actorHeader !== undefined) {
      fwdHeaders['x-folio-actor'] = actorHeader;
    }

    // Align Content-Length / Transfer-Encoding explicitly before signing so Node's wire framing matches the HMAC.
    if (bodyMode.kind === 'buffer') {
      fwdHeaders['content-length'] = String(bodyMode.data.length);
      delete fwdHeaders['transfer-encoding'];
    } else if (bodyMode.kind === 'empty') {
      delete fwdHeaders['transfer-encoding'];
      if (!isSafeMethod) {
        fwdHeaders['content-length'] = '0';
      } else {
        delete fwdHeaders['content-length'];
      }
    } else {
      if (contentLength !== null && !isChunked) {
        fwdHeaders['content-length'] = String(contentLength);
        delete fwdHeaders['transfer-encoding'];
      } else {
        delete fwdHeaders['content-length'];
        fwdHeaders['transfer-encoding'] = 'chunked';
      }
    }

    let authHeaders: Record<string, string>;
    try {
      authHeaders = {
        ...signInternalRequest({
          method,
          pathAndQuery,
          headers: fwdHeaders,
          headerSet: HTTP_CANONICAL_SIGNED_HEADERS,
          senderPod: coordinator.podId,
          targetPod: step.peer.podId,
          secretOverride,
        }),
      };
    } catch (err) {
      if (err instanceof InternalHeaderError) {
        void reply.status(400).send({ error: 'bad_request', reason: 'invalid_header_crlf' });
        return;
      }
      throw err;
    }

    const signedHeaders: Record<string, string | string[]> = { ...fwdHeaders, ...authHeaders };
    const agent = useLongAgent ? mtls.getLongAgent(step.peer) : mtls.getShortAgent(step.peer);

    const attemptRes = await sendSingleHttpAttempt({
      peer: step.peer,
      mtls,
      agent,
      method,
      pathAndQuery,
      headers: signedHeaders,
      bodyMode,
      reply,
      isSse,
      connectTimeoutMs,
      requestTimeoutMs,
      peerLivenessIntervalMs,
    });

    if (attemptRes.outcome === 'responded' || attemptRes.outcome === 'client_aborted') {
      return;
    }

    if (space) coordinator.invalidateOwnerCache(space);
    mtls.invalidatePeerCert(step.peer.podId);
    if (targetPodId && targetPodId !== step.peer.podId) mtls.invalidatePeerCert(targetPodId);

    if (attemptRes.outcome === 'misdirected' || attemptRes.outcome === 'internal_auth_error') {
      if (attemptRes.bodyStreamedAway) {
        sendExternalUnavailable(
          reply,
          attemptRes.outcome === 'internal_auth_error' ? 'internal_auth_after_stream' : 'misdirected_after_stream',
        );
        return;
      }
      attempts += 1;
      if (attempts < maxAttempts) {
        await sleep(Math.min(250, 50 * attempts + Math.floor(Math.random() * 25)));
      }
      continue;
    }

    if (!attemptRes.bytesSent) {
      if (attemptRes.bodyStreamedAway || attemptRes.timedOut) {
        sendExternalUnavailable(reply, attemptRes.timedOut ? 'upstream_timeout' : 'connect_error_after_stream');
        return;
      }
      attempts += 1;
      continue;
    }

    // Mid-flight socket drop AFTER bytes were sent: NEVER retry mutating methods or local requestTimeoutMs aborts!
    if (isSafeMethod && !attemptRes.bodyStreamedAway && !attemptRes.timedOut && safeMidFlightRetries < MAX_SAFE_MIDFLIGHT_RETRIES) {
      safeMidFlightRetries += 1;
      continue;
    }

    sendExternalUnavailable(
      reply,
      attemptRes.timedOut ? 'upstream_timeout' : isSafeMethod ? 'upstream_drop' : 'mutating_upstream_drop',
    );
    return;
  }

  sendExternalUnavailable(reply, 'relay_retries_exhausted');
}

function formatRawUpgradeResponse(res: IncomingMessage): string {
  const lines = [`HTTP/1.1 ${res.statusCode ?? 101} ${res.statusMessage || 'Switching Protocols'}`];
  for (let i = 0; i < res.rawHeaders.length; i += 2) {
    lines.push(`${res.rawHeaders[i]}: ${res.rawHeaders[i + 1]}`);
  }
  return `${lines.join('\r\n')}\r\n\r\n`;
}

/** Relays a `/collab/<pageId>` WebSocket upgrade over mTLS to the space owner (or handles locally). */
export async function relayCollabUpgrade(opts: RelayCollabUpgradeOptions): Promise<void> {
  const { req, socket, head, space, mtls, coordinator, clientIdentity, onLocal, secretOverride } = opts;
  const maxAttempts = opts.maxAttempts ?? DEFAULT_MAX_ATTEMPTS;
  const handoverTimeoutMs = opts.handoverTimeoutMs ?? DEFAULT_HANDOVER_TIMEOUT_MS;
  const handshakeTimeoutMs = opts.requestTimeoutMs ?? DEFAULT_WS_HANDSHAKE_TIMEOUT_MS;
  const pathAndQuery = req.url ?? '/';

  // Attach client socket listeners synchronously before any await so disconnect/error aborts cleanly.
  let clientGone = socket.destroyed;
  const activeUpstream: { req: ReturnType<typeof https.request> | null } = { req: null };
  const onClientGone = () => {
    clientGone = true;
    activeUpstream.req?.destroy();
  };
  socket.on('error', onClientGone);
  socket.once('close', onClientGone);

  try {
    for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
      if (clientGone || socket.destroyed) return;

      const step = await resolveTargetForRelay(coordinator, mtls, {
        space,
        bypassCache: attempt > 0,
        handoverTimeoutMs,
        allowAcquire: true,
      });
      if (clientGone || socket.destroyed) return;

      if (step.kind === 'local') {
        await onLocal();
        return;
      }
      if (step.kind === 'retry') {
        continue;
      }
      if (step.kind === 'unavailable') {
        writeUpgradeRejection(socket, 503, 'Service Unavailable', { 'Retry-After': '2' });
        return;
      }

      const fwdHeaders = filterForwardHeaders(req.headers);
      delete fwdHeaders['content-length'];
      delete fwdHeaders['transfer-encoding'];
      fwdHeaders.host = clientIdentity.host;
      fwdHeaders.connection = 'Upgrade';
      fwdHeaders.upgrade = 'websocket';
      fwdHeaders['x-folio-client-ip'] = clientIdentity.ip;
      fwdHeaders['x-folio-client-host'] = clientIdentity.host;
      fwdHeaders['x-folio-client-proto'] = clientIdentity.proto;
      for (const wsKey of ['sec-websocket-key', 'sec-websocket-version', 'sec-websocket-protocol', 'sec-websocket-extensions'] as const) {
        const val = req.headers[wsKey];
        if (val !== undefined) fwdHeaders[wsKey] = val;
      }

      let authHeaders: Record<string, string>;
      try {
        authHeaders = {
          ...signInternalRequest({
            method: 'GET',
            pathAndQuery,
            headers: fwdHeaders,
            headerSet: WS_CANONICAL_SIGNED_HEADERS,
            senderPod: coordinator.podId,
            targetPod: step.peer.podId,
            secretOverride,
          }),
        };
      } catch {
        writeUpgradeRejection(socket, 400, 'Bad Request');
        return;
      }

      const signedHeaders: Record<string, string | string[]> = { ...fwdHeaders, ...authHeaders };
      const { hostname, port } = parseHostPort(step.peer.addr);
      const agent = mtls.getLongAgent(step.peer);

      const outcome = await new Promise<'upgraded' | 'misdirected' | 'internal_auth_error' | 'rejected' | 'error'>((resolve) => {
        let settled = false;
        const done = (v: 'upgraded' | 'misdirected' | 'internal_auth_error' | 'rejected' | 'error') => {
          if (settled) return;
          settled = true;
          activeUpstream.req = null;
          resolve(v);
        };

        if (clientGone || socket.destroyed) {
          done('rejected');
          return;
        }

        const upstreamReq = https.request({
          hostname,
          port,
          path: pathAndQuery,
          method: 'GET',
          headers: signedHeaders,
          agent,
          timeout: handshakeTimeoutMs,
        });
        activeUpstream.req = upstreamReq;

        upstreamReq.on('timeout', () => {
          upstreamReq.destroy(new Error('WebSocket relay handshake timed out'));
        });

        upstreamReq.on('upgrade', (upstreamRes, upstreamSocket, upstreamHead) => {
          // Clear handshake timeout once upgraded so idle collab rooms stay open indefinitely.
          upstreamSocket.setTimeout(0);
          if (clientGone || socket.destroyed) {
            upstreamSocket.destroy();
            done('upgraded');
            return;
          }
          socket.write(formatRawUpgradeResponse(upstreamRes));
          if (upstreamHead.length > 0) socket.write(upstreamHead);
          if (head.length > 0) upstreamSocket.write(head);

          trackRelayedCollabSocket(socket);
          trackRelayedCollabSocket(upstreamSocket);

          const teardown = () => {
            if (!socket.destroyed) socket.destroy();
            if (!upstreamSocket.destroyed) upstreamSocket.destroy();
          };
          socket.once('error', teardown);
          upstreamSocket.once('error', teardown);
          socket.once('close', () => {
            if (!upstreamSocket.destroyed) upstreamSocket.destroy();
          });
          upstreamSocket.once('close', () => {
            if (!socket.destroyed) socket.destroy();
          });

          socket.pipe(upstreamSocket);
          upstreamSocket.pipe(socket);
          done('upgraded');
        });

        upstreamReq.on('response', (upstreamRes) => {
          upstreamRes.resume();
          const isInternalAuthError =
            upstreamRes.statusCode === 401 && upstreamRes.headers[INTERNAL_AUTH_ERROR_HEADER] !== undefined;
          if (upstreamRes.statusCode === 421 || isInternalAuthError) {
            done(isInternalAuthError ? 'internal_auth_error' : 'misdirected');
            return;
          }
          const status = upstreamRes.statusCode ?? 502;
          const msg = upstreamRes.statusMessage || 'Bad Gateway';
          writeUpgradeRejection(socket, status, msg);
          done('rejected');
        });

        upstreamReq.on('error', () => {
          done('error');
        });

        upstreamReq.end();
      });

      if (outcome === 'upgraded' || outcome === 'rejected') {
        return;
      }

      coordinator.invalidateOwnerCache(space);
      mtls.invalidatePeerCert(step.peer.podId);
      if ((outcome === 'misdirected' || outcome === 'internal_auth_error') && attempt + 1 < maxAttempts) {
        await sleep(Math.min(250, 50 * (attempt + 1) + Math.floor(Math.random() * 25)));
      }
    }

    if (!clientGone && !socket.destroyed) {
      writeUpgradeRejection(socket, 503, 'Service Unavailable', { 'Retry-After': '2' });
    }
  } finally {
    activeUpstream.req?.destroy();
    activeUpstream.req = null;
    socket.off('close', onClientGone);
  }
}

/**
 * Signed mTLS JSON RPC helper for `/internal/rpc/*` calls.
 * Retries cleanly on `421` and connect-before-send errors; NEVER retries mutating RPCs on mid-flight drop.
 */
export async function callInternalRpcJson<T = unknown>(opts: CallInternalRpcJsonOptions): Promise<InternalRpcResponse<T>> {
  const {
    mtls,
    coordinator,
    space,
    targetPodId,
    path: rpcPath,
    body,
    actorHeader,
    clientIdentity,
    secretOverride,
    connectTimeoutMs,
    requestTimeoutMs,
    peerLivenessIntervalMs,
  } = opts;
  const idempotent = opts.idempotent === true;
  const maxAttempts = opts.maxAttempts ?? DEFAULT_MAX_ATTEMPTS;
  const handoverTimeoutMs = opts.handoverTimeoutMs ?? DEFAULT_HANDOVER_TIMEOUT_MS;
  const connectBudgetMs = Math.min(connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS, requestTimeoutMs ?? Infinity);
  const effectivePeerLivenessIntervalMs = peerLivenessIntervalMs ?? DEFAULT_PEER_LIVENESS_INTERVAL_MS;
  const payloadBuf = Buffer.from(JSON.stringify(body ?? {}), 'utf8');

  let safeMidFlightRetries = 0;

  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    const bypassCache = attempt > 0 || safeMidFlightRetries > 0;
    const step = await resolveTargetForRelay(coordinator, mtls, {
      space,
      targetPodId,
      bypassCache,
      handoverTimeoutMs,
      allowAcquire: false,
    });

    if (step.kind === 'local') {
      throw new InternalRpcUnavailableError('target_is_local_pod');
    }
    if (step.kind === 'retry') {
      continue;
    }
    if (step.kind === 'unavailable') {
      throw new InternalRpcUnavailableError(step.reason);
    }

    const { hostname, port } = parseHostPort(step.peer.addr);
    const headers: Record<string, string> = {
      host: clientIdentity?.host ?? step.peer.addr,
      'content-type': 'application/json',
      'content-length': String(payloadBuf.length),
    };
    if (actorHeader !== undefined) {
      headers['x-folio-actor'] = actorHeader;
    }
    if (clientIdentity) {
      headers['x-folio-client-ip'] = clientIdentity.ip;
      headers['x-folio-client-host'] = clientIdentity.host;
      headers['x-folio-client-proto'] = clientIdentity.proto;
    }

    const authHeaders = signInternalRequest({
      method: 'POST',
      pathAndQuery: rpcPath,
      headers,
      headerSet: HTTP_CANONICAL_SIGNED_HEADERS,
      senderPod: coordinator.podId,
      targetPod: step.peer.podId,
      secretOverride,
    });

    const agent = mtls.getRpcAgent(step.peer);
    const queuedAt = performance.now();
    const releaseSlot = await takeAgentSlot(agent, connectBudgetMs);
    if (!releaseSlot) continue;
    const waitedMs = performance.now() - queuedAt;
    const effectiveConnectTimeoutMs = timeLeft(connectBudgetMs, waitedMs);
    const effectiveTimeoutMs = requestTimeoutMs === undefined ? undefined : timeLeft(requestTimeoutMs, waitedMs);
    const attemptResult = await new Promise<
      | { outcome: 'ok'; statusCode: number; rawBody: string; headers: IncomingHttpHeaders }
      | { outcome: 'misdirected'; reason?: string }
      | { outcome: 'internal_auth_error'; reason?: string }
      | { outcome: 'error'; bytesSent: boolean; timedOut: boolean; error: Error }
    >((resolve) => {
      let settled = false;
      let bytesSent = false;
      let timedOut = false;
      let connectTimer: ReturnType<typeof setTimeout> | undefined;
      let headerTimer: ReturnType<typeof setTimeout> | undefined;
      let peerCheckTimer: ReturnType<typeof setInterval> | undefined;

      const clearConnectTimer = () => {
        if (connectTimer) {
          clearTimeout(connectTimer);
          connectTimer = undefined;
        }
      };
      const clearHeaderTimer = () => {
        if (headerTimer) {
          clearTimeout(headerTimer);
          headerTimer = undefined;
        }
      };
      const clearPeerCheckTimer = () => {
        if (peerCheckTimer) {
          clearInterval(peerCheckTimer);
          peerCheckTimer = undefined;
        }
      };

      const done = (v: Parameters<typeof resolve>[0]) => {
        if (settled) return;
        settled = true;
        clearConnectTimer();
        clearHeaderTimer();
        clearPeerCheckTimer();
        resolve(v);
      };

      const req = https.request({
        hostname,
        port,
        path: rpcPath,
        method: 'POST',
        headers: { ...headers, ...authHeaders },
        agent,
        ...(effectiveTimeoutMs !== undefined && effectiveTimeoutMs > 0 ? { timeout: effectiveTimeoutMs } : {}),
      });
      req.once('close', releaseSlot);

      let hasSocket = false;
      // Same as in sendSingleHttpAttempt: a request still queued for the pool never emits its own 'error'.
      const abortReq = (err: Error) => {
        req.destroy(err);
        if (!hasSocket) done({ outcome: 'error', bytesSent, timedOut, error: err });
      };

      if (effectiveConnectTimeoutMs > 0) {
        connectTimer = setTimeout(() => {
          abortReq(new Error('Internal RPC connect timed out'));
        }, effectiveConnectTimeoutMs);
        connectTimer.unref?.();
      }
      if (effectiveTimeoutMs !== undefined && effectiveTimeoutMs > 0) {
        headerTimer = setTimeout(() => {
          timedOut = true;
          abortReq(new Error('Internal RPC timed out'));
        }, effectiveTimeoutMs);
        headerTimer.unref?.();
      }
      if (effectivePeerLivenessIntervalMs > 0) {
        peerCheckTimer = setInterval(() => {
          if (settled) return;
          void mtls
            .getPeerCert(step.peer.podId, { bypassCache: true })
            .then((rec) => {
              if (!settled && (!rec || !rec.live)) {
                abortReq(new Error('Internal RPC peer lease expired, fenced, or purged'));
              }
            })
            .catch(() => undefined);
        }, effectivePeerLivenessIntervalMs);
        peerCheckTimer.unref?.();
      }

      req.on('socket', (sock) => {
        hasSocket = true;
        const tlsSock = sock as TLSSocket;
        if (tlsSock.authorized && !tlsSock.connecting) {
          clearConnectTimer();
          bytesSent = true;
          return;
        }
        tlsSock.once('secureConnect', () => {
          clearConnectTimer();
          if (tlsSock.authorized) bytesSent = true;
        });
      });

      req.on('timeout', () => {
        timedOut = true;
        abortReq(new Error('Internal RPC timed out'));
      });
      req.on('error', (err) => done({ outcome: 'error', bytesSent, timedOut, error: err }));

      req.on('response', (res) => {
        clearConnectTimer();
        clearHeaderTimer();
        const internalAuthHeader = res.headers[INTERNAL_AUTH_ERROR_HEADER];
        if (res.statusCode === 401 && internalAuthHeader !== undefined) {
          res.resume();
          done({
            outcome: 'internal_auth_error',
            reason: typeof internalAuthHeader === 'string' ? internalAuthHeader : String(internalAuthHeader),
          });
          return;
        }
        if (res.statusCode === 421) {
          // Read small 421 body (up to 4 KiB) to detect mid-flight `space_ownership_lost` on mutating RPCs.
          const chunks: Buffer[] = [];
          let total = 0;
          res.on('data', (c: Buffer) => {
            if (total < 4096) {
              chunks.push(c);
              total += c.length;
            }
          });
          res.on('error', () => done({ outcome: 'misdirected' }));
          res.on('end', () => {
            let reason: string | undefined;
            try {
              const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { reason?: unknown };
              if (typeof parsed?.reason === 'string') reason = parsed.reason;
            } catch {
              /* ignore non-JSON 421 bodies */
            }
            done({ outcome: 'misdirected', reason });
          });
          return;
        }
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('error', (err) => done({ outcome: 'error', bytesSent: true, timedOut, error: err }));
        res.on('end', () => {
          done({
            outcome: 'ok',
            statusCode: res.statusCode ?? 502,
            rawBody: Buffer.concat(chunks).toString('utf8'),
            headers: res.headers,
          });
        });
      });

      req.end(payloadBuf);
    }).catch((err: unknown) => {
      releaseSlot();
      throw err;
    });

    if (attemptResult.outcome === 'ok') {
      const parsed = attemptResult.rawBody ? (JSON.parse(attemptResult.rawBody) as T) : (undefined as T);
      return { statusCode: attemptResult.statusCode, data: parsed, headers: attemptResult.headers };
    }

    if (space) coordinator.invalidateOwnerCache(space);
    mtls.invalidatePeerCert(step.peer.podId);
    if (targetPodId && targetPodId !== step.peer.podId) mtls.invalidatePeerCert(targetPodId);

    if (attemptResult.outcome === 'internal_auth_error') {
      if (attempt + 1 < maxAttempts) {
        await sleep(Math.min(250, 50 * (attempt + 1) + Math.floor(Math.random() * 25)));
      }
      continue;
    }

    if (attemptResult.outcome === 'misdirected') {
      // Never replay a mutating RPC whose owner lost ownership after execution may have started.
      if (!idempotent && attemptResult.reason === 'space_ownership_lost') {
        throw new InternalRpcUnavailableError('rpc_mutating_ownership_lost');
      }
      if (attempt + 1 < maxAttempts) {
        await sleep(Math.min(250, 50 * (attempt + 1) + Math.floor(Math.random() * 25)));
      }
      continue;
    }

    if (!attemptResult.bytesSent) {
      if (attemptResult.timedOut) {
        throw new InternalRpcUnavailableError('rpc_timeout', attemptResult.error);
      }
      continue;
    }

    if (idempotent && !attemptResult.timedOut && safeMidFlightRetries < MAX_SAFE_MIDFLIGHT_RETRIES) {
      safeMidFlightRetries += 1;
      attempt -= 1;
      continue;
    }

    throw new InternalRpcUnavailableError(
      attemptResult.timedOut ? 'rpc_timeout' : idempotent ? 'rpc_upstream_drop' : 'rpc_mutating_drop',
      attemptResult.error,
    );
  }

  throw new InternalRpcUnavailableError('rpc_retries_exhausted');
}
