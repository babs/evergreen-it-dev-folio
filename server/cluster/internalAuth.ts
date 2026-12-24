/**
 * Canonical HMAC signing/verification, per-sender fail-closed nonce replay cache,
 * and public header stripping for internal cluster HTTP/WS relay and RPC calls (issue #39, docs/HANDOFF.md).
 */
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import type { IncomingHttpHeaders } from 'node:http';
import type { FastifyInstance } from 'fastify';
import { deriveSecretKey, SECRET_KEY_LABELS } from '../secretCrypto.js';

export const INTERNAL_RPC_VERSION = '1';
export const INTERNAL_RPC_MAX_SKEW_SEC = 30;
export const NONCE_TTL_MS = 60_000;
export const NONCE_MAX_ENTRIES = 100_000;
export const NONCE_MAX_SENDERS = 4_096;
export const NONCE_MAX_LENGTH = 128;

const CRLF_RE = /[\r\n]/;
const INT_RE = /^\d+$/;
// 32-byte SHA-256 HMAC encoded as unpadded base64url is always exactly 43 characters.
const CANONICAL_SIG_RE = /^[A-Za-z0-9_-]{43}$/;

/** Sorted lowercase canonical signed headers for internal HTTP relay & RPC calls. */
export const HTTP_CANONICAL_SIGNED_HEADERS = [
  'authorization',
  'content-length',
  'content-type',
  'cookie',
  'host',
  'if-match',
  'if-none-match',
  'origin',
  'transfer-encoding',
  'x-folio-actor',
  'x-folio-client-host',
  'x-folio-client-ip',
  'x-folio-client-proto',
  'x-folio-rpc-v',
] as const;

/** Sorted lowercase canonical signed headers for internal `/collab` WebSocket upgrade relay. */
export const WS_CANONICAL_SIGNED_HEADERS = [
  'authorization',
  'connection',
  'content-length',
  'content-type',
  'cookie',
  'host',
  'if-match',
  'if-none-match',
  'origin',
  'sec-websocket-extensions',
  'sec-websocket-key',
  'sec-websocket-protocol',
  'sec-websocket-version',
  'transfer-encoding',
  'upgrade',
  'x-folio-actor',
  'x-folio-client-host',
  'x-folio-client-ip',
  'x-folio-client-proto',
  'x-folio-rpc-v',
] as const;

/**
 * Headers stripped unconditionally on the public listener (HTTP + WS upgrades).
 * Strips exact `x-folio-actor` and all `x-folio-{client,actor,rpc,relay}-*` while
 * preserving legitimate client headers like `x-folio-visitor` and `x-folio-offline-account`.
 */
export const PUBLIC_STRIP_HEADER_RE = /^x-folio-(client|actor|rpc|relay)(-|$)/i;

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

/** End-to-end security/framing headers that a client `Connection:` header must never strip. */
const PROTECTED_END_TO_END_HEADERS = new Set([
  'authorization',
  'cookie',
  'host',
  'origin',
  'content-type',
  'content-length',
  'if-match',
  'if-none-match',
  'x-folio-visitor',
  'x-folio-offline-account',
]);

export type HeaderBag = IncomingHttpHeaders | Record<string, string | string[] | number | undefined>;

export class InternalHeaderError extends Error {
  readonly statusCode = 400;

  constructor(message: string) {
    super(message);
    this.name = 'InternalHeaderError';
  }
}

function buildLowercaseHeaderMap(headers: HeaderBag): Map<string, string | string[] | number> {
  const map = new Map<string, string | string[] | number>();
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue;
    const lower = k.toLowerCase();
    const existing = map.get(lower);
    if (existing === undefined) {
      map.set(lower, v);
    } else {
      const merged = [
        ...(Array.isArray(existing) ? existing : [String(existing)]),
        ...(Array.isArray(v) ? v : [String(v)]),
      ];
      map.set(lower, merged);
    }
  }
  return map;
}

/**
 * Serializes the fixed canonical header list as `name:value\n` lines.
 * Missing headers serialize as `name:\n`, array values join with `, `,
 * and any CR/LF in a header value throws `InternalHeaderError` (HTTP 400).
 */
export function serializeCanonicalHeaders(headers: HeaderBag, list: readonly string[]): string {
  const map = buildLowercaseHeaderMap(headers);
  let out = '';
  for (const name of list) {
    const val = map.get(name);
    if (val === undefined) {
      out += `${name}:\n`;
      continue;
    }
    if (Array.isArray(val)) {
      for (const item of val) {
        if (CRLF_RE.test(item)) {
          throw new InternalHeaderError(`Header "${name}" contains CR/LF characters`);
        }
      }
      out += `${name}:${val.join(', ')}\n`;
    } else {
      const str = String(val);
      if (CRLF_RE.test(str)) {
        throw new InternalHeaderError(`Header "${name}" contains CR/LF characters`);
      }
      out += `${name}:${str}\n`;
    }
  }
  return out;
}

/**
 * Strictly per-sender partitioned replay cache (TTL 60 s, fail-closed cap per sender).
 * Never evicts unexpired nonces: if a sender saturates its unexpired cap, requests fail closed.
 */
export class NonceCache {
  private readonly bySender = new Map<string, Map<string, number>>();

  constructor(
    private readonly ttlMs: number = NONCE_TTL_MS,
    private readonly maxEntriesPerSender: number = NONCE_MAX_ENTRIES,
    private readonly maxSenders: number = NONCE_MAX_SENDERS,
  ) {}

  get size(): number {
    let total = 0;
    for (const m of this.bySender.values()) total += m.size;
    return total;
  }

  sizeForSender(senderPod: string): number {
    return this.bySender.get(senderPod)?.size ?? 0;
  }

  clear(): void {
    this.bySender.clear();
  }

  private pruneSender(senderMap: Map<string, number>, nowMs: number): void {
    // Uniform TTL means insertion order matches expiry order.
    for (const [k, exp] of senderMap) {
      if (exp <= nowMs) {
        senderMap.delete(k);
      } else {
        break;
      }
    }
  }

  private pruneExpiredSenders(nowMs: number): void {
    for (const [sender, senderMap] of this.bySender) {
      this.pruneSender(senderMap, nowMs);
      if (senderMap.size === 0) {
        this.bySender.delete(sender);
      }
    }
  }

  /**
   * Returns `true` if `(senderPod, nonce)` is fresh and now recorded.
   * Returns `false` on replay OR fail-closed saturation of unexpired entries.
   */
  checkAndRecord(senderPod: string, nonce: string, nowMs: number = Date.now()): boolean {
    let senderMap = this.bySender.get(senderPod);
    if (!senderMap) {
      if (this.bySender.size >= this.maxSenders) {
        this.pruneExpiredSenders(nowMs);
        if (this.bySender.size >= this.maxSenders) {
          return false;
        }
      }
      senderMap = new Map<string, number>();
      this.bySender.set(senderPod, senderMap);
    }

    const existing = senderMap.get(nonce);
    if (existing !== undefined && existing > nowMs) {
      return false;
    }
    if (existing !== undefined) {
      senderMap.delete(nonce);
    }

    this.pruneSender(senderMap, nowMs);
    if (senderMap.size >= this.maxEntriesPerSender) {
      // Fail closed rather than evicting unexpired nonces (which would re-open replay windows).
      return false;
    }

    senderMap.set(nonce, nowMs + this.ttlMs);
    return true;
  }
}

export interface SignInternalRequestOptions {
  method: string;
  pathAndQuery: string;
  headers: HeaderBag;
  headerSet: readonly string[];
  senderPod: string;
  targetPod: string;
  ts?: number;
  nonce?: string;
  secretOverride?: string;
}

export interface InternalAuthHeaders {
  'x-folio-rpc-v': '1';
  'x-folio-rpc-sender': string;
  'x-folio-rpc-target': string;
  'x-folio-rpc-ts': string;
  'x-folio-rpc-nonce': string;
  'x-folio-rpc-sig': string;
}

function buildCanonicalPayload(
  method: string,
  pathAndQuery: string,
  canonicalHeaders: string,
  ts: number,
  nonce: string,
  senderPod: string,
  targetPod: string,
): string {
  return `v1\n${method.toUpperCase()}\n${pathAndQuery}\n${canonicalHeaders}${ts}\n${nonce}\n${senderPod}\n${targetPod}`;
}

export function signInternalRequest(opts: SignInternalRequestOptions): InternalAuthHeaders {
  const { method, pathAndQuery, headerSet, senderPod, targetPod, secretOverride } = opts;
  const ts = opts.ts ?? Math.floor(Date.now() / 1000);
  const nonce = opts.nonce ?? randomBytes(16).toString('base64url');

  if (CRLF_RE.test(method) || CRLF_RE.test(pathAndQuery) || CRLF_RE.test(senderPod) || CRLF_RE.test(targetPod) || CRLF_RE.test(nonce)) {
    throw new InternalHeaderError('Internal request signing inputs must not contain CR/LF characters');
  }
  if (!senderPod || !targetPod) {
    throw new InternalHeaderError('senderPod and targetPod must be non-empty');
  }
  if (!nonce || nonce.length > NONCE_MAX_LENGTH) {
    throw new InternalHeaderError(`nonce must be 1..${NONCE_MAX_LENGTH} characters`);
  }

  // Always include x-folio-rpc-v=1 in the signed header set so sender and verifier match identically.
  const headersWithVersion: HeaderBag = { ...opts.headers, 'x-folio-rpc-v': INTERNAL_RPC_VERSION };
  const canonicalHeaders = serializeCanonicalHeaders(headersWithVersion, headerSet);
  const payload = buildCanonicalPayload(method, pathAndQuery, canonicalHeaders, ts, nonce, senderPod, targetPod);

  const key = deriveSecretKey(SECRET_KEY_LABELS.clusterRpc, 32, secretOverride);
  const sig = createHmac('sha256', key).update(payload, 'utf8').digest('base64url');

  return {
    'x-folio-rpc-v': INTERNAL_RPC_VERSION,
    'x-folio-rpc-sender': senderPod,
    'x-folio-rpc-target': targetPod,
    'x-folio-rpc-ts': String(ts),
    'x-folio-rpc-nonce': nonce,
    'x-folio-rpc-sig': sig,
  };
}

export interface VerifyInternalRequestCryptoOptions {
  method: string;
  pathAndQuery: string;
  headers: HeaderBag;
  headerSet: readonly string[];
  expectedTargetPod: string;
  nowMs?: number;
  secretOverride?: string;
}

export interface VerifyInternalRequestOptions extends VerifyInternalRequestCryptoOptions {
  nonceCache: NonceCache;
  /** Set `false` when the caller records the nonce only after verifying mTLS peer cert ownership. */
  recordNonce?: boolean;
}

export type VerifyInternalRequestResult =
  | { ok: true; senderPod: string; targetPod: string; ts: number; nonce: string }
  | { ok: false; statusCode: 400 | 401; reason: string };

function getSingleHeader(map: Map<string, string | string[] | number>, name: string): string | null {
  const v = map.get(name);
  if (v === undefined || Array.isArray(v)) return null;
  return String(v);
}

/**
 * Verifies canonical headers, timestamp skew, target pod, and HMAC signature WITHOUT touching
 * `NonceCache`. Callers verifying mTLS peer cert identity should call this first, verify the
 * sender's pinned cert fingerprint second, and record the nonce in `NonceCache` last.
 */
export function verifyInternalRequestCrypto(opts: VerifyInternalRequestCryptoOptions): VerifyInternalRequestResult {
  const { method, pathAndQuery, headers, headerSet, expectedTargetPod, secretOverride } = opts;
  const nowMs = opts.nowMs ?? Date.now();

  if (CRLF_RE.test(method) || CRLF_RE.test(pathAndQuery)) {
    return { ok: false, statusCode: 400, reason: 'invalid_header_crlf' };
  }

  let canonicalHeaders: string;
  try {
    canonicalHeaders = serializeCanonicalHeaders(headers, headerSet);
  } catch (err) {
    if (err instanceof InternalHeaderError) {
      return { ok: false, statusCode: 400, reason: 'invalid_header_crlf' };
    }
    throw err;
  }

  const map = buildLowercaseHeaderMap(headers);
  const version = getSingleHeader(map, 'x-folio-rpc-v');
  const senderPod = getSingleHeader(map, 'x-folio-rpc-sender');
  const targetPod = getSingleHeader(map, 'x-folio-rpc-target');
  const tsRaw = getSingleHeader(map, 'x-folio-rpc-ts');
  const nonce = getSingleHeader(map, 'x-folio-rpc-nonce');
  const sig = getSingleHeader(map, 'x-folio-rpc-sig');

  if (version !== INTERNAL_RPC_VERSION) {
    return { ok: false, statusCode: 401, reason: 'invalid_rpc_version' };
  }
  if (!senderPod || CRLF_RE.test(senderPod)) {
    return { ok: false, statusCode: 401, reason: 'missing_sender' };
  }
  if (!targetPod || targetPod !== expectedTargetPod) {
    return { ok: false, statusCode: 401, reason: 'target_mismatch' };
  }
  if (!tsRaw || !INT_RE.test(tsRaw)) {
    return { ok: false, statusCode: 401, reason: 'invalid_timestamp' };
  }
  const ts = Number(tsRaw);
  const nowSec = Math.floor(nowMs / 1000);
  if (!Number.isSafeInteger(ts) || Math.abs(nowSec - ts) > INTERNAL_RPC_MAX_SKEW_SEC) {
    return { ok: false, statusCode: 401, reason: 'timestamp_skew' };
  }
  if (!nonce || nonce.length > NONCE_MAX_LENGTH || CRLF_RE.test(nonce)) {
    return { ok: false, statusCode: 401, reason: 'invalid_nonce' };
  }
  if (!sig || !CANONICAL_SIG_RE.test(sig)) {
    return { ok: false, statusCode: 401, reason: 'missing_signature' };
  }

  const payload = buildCanonicalPayload(method, pathAndQuery, canonicalHeaders, ts, nonce, senderPod, targetPod);
  const key = deriveSecretKey(SECRET_KEY_LABELS.clusterRpc, 32, secretOverride);
  const expectedBuf = createHmac('sha256', key).update(payload, 'utf8').digest();
  const actualBuf = Buffer.from(sig, 'base64url');
  if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
    return { ok: false, statusCode: 401, reason: 'signature_mismatch' };
  }

  return { ok: true, senderPod, targetPod, ts, nonce };
}

export function verifyInternalRequest(opts: VerifyInternalRequestOptions): VerifyInternalRequestResult {
  const cryptoRes = verifyInternalRequestCrypto(opts);
  if (!cryptoRes.ok) return cryptoRes;

  if (opts.recordNonce !== false) {
    const nowMs = opts.nowMs ?? Date.now();
    if (!opts.nonceCache.checkAndRecord(cryptoRes.senderPod, cryptoRes.nonce, nowMs)) {
      return { ok: false, statusCode: 401, reason: 'replayed_nonce' };
    }
  }

  return cryptoRes;
}

/** Deletes all public-spoofable internal headers (`x-folio-{client,actor,rpc,relay}`) while keeping visitor/offline headers. */
export function stripPublicInternalHeaders(headers: Record<string, unknown>): void {
  for (const key of Object.keys(headers)) {
    if (PUBLIC_STRIP_HEADER_RE.test(key)) {
      delete headers[key];
    }
  }
}

/** Registers the global public header stripper hook on a public Fastify instance. */
export function registerPublicHeaderStripper(app: FastifyInstance): void {
  app.addHook('onRequest', (request, _reply, done) => {
    stripPublicInternalHeaders(request.headers);
    stripPublicInternalHeaders(request.raw.headers);
    done();
  });
}

function isProtectedEndToEndHeader(lowerKey: string): boolean {
  return PROTECTED_END_TO_END_HEADERS.has(lowerKey) || lowerKey.startsWith('sec-websocket-');
}

/**
 * Filters incoming client headers for internal relay:
 * forwards all safe client headers (including `x-folio-visitor`, `x-folio-offline-account`,
 * `cookie`, `authorization`, `origin`, `range`, etc.) while dropping RFC 9110 hop-by-hop headers,
 * non-protected `Connection`-nominated headers, `PUBLIC_STRIP_HEADER_RE`, `x-forwarded-*`, and `forwarded`.
 */
export function filterForwardHeaders(incomingHeaders: IncomingHttpHeaders): Record<string, string | string[]> {
  const dynamicHopByHop = new Set<string>();
  for (const [rawKey, rawVal] of Object.entries(incomingHeaders)) {
    if (rawVal === undefined || rawKey.toLowerCase() !== 'connection') continue;
    const rawList = Array.isArray(rawVal) ? rawVal.join(',') : rawVal;
    for (const token of rawList.split(',')) {
      const trimmed = token.trim().toLowerCase();
      if (trimmed && !isProtectedEndToEndHeader(trimmed)) {
        dynamicHopByHop.add(trimmed);
      }
    }
  }

  const out: Record<string, string | string[]> = {};
  for (const [rawKey, val] of Object.entries(incomingHeaders)) {
    if (val === undefined) continue;
    const key = rawKey.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(key) || dynamicHopByHop.has(key)) continue;
    if (PUBLIC_STRIP_HEADER_RE.test(key)) continue;
    if (key === 'forwarded' || key.startsWith('x-forwarded-')) continue;
    out[key] = val;
  }
  return out;
}
