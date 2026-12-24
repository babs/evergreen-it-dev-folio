/**
 * Mutual-TLS certificate manager, peer cert-fingerprint pinning, and safe zero-restart
 * rotation for Active/Active internal pod-to-pod traffic (issue #39, docs/HANDOFF.md).
 */
import { createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import * as https from 'node:https';
import type { PeerCertificate, Server as TlsServer } from 'node:tls';
import { poolQuery, poolQueryOne } from '../db/pool.js';
import type { ClusterMtlsConfig } from './config.js';

export const CERT_ROTATION_GRACE_MS = 5 * 60_000;
export const DEFAULT_ROTATION_CHECK_INTERVAL_MS = 60_000;
export const MAX_AGENT_DRAIN_TIMEOUT_MS = 60_000;
const MAX_PEER_CACHE_TTL_MS = 2_000;
const SHORT_POOL_MAX_SOCKETS = 64;
const SHORT_POOL_KEEPALIVE_MS = 30_000;

const SERVER_AUTH_EKU_OID = '1.3.6.1.5.5.7.3.1';
const CLIENT_AUTH_EKU_OID = '1.3.6.1.5.5.7.3.2';
const PEM_CERT_BLOCK_RE = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;
const HEX_64_RE = /^[0-9a-f]{64}$/;

export interface MtlsMaterial {
  ca: string;
  cert: string;
  key: string;
  /** Canonical lowercase hex SHA-256 leaf cert fingerprint (64 hex chars, no colons). */
  certFp: string;
  caMtimeMs: number;
  certMtimeMs: number;
  keyMtimeMs: number;
}

export interface PeerCertRecord {
  podId: string;
  addr: string | null;
  certFp: string | null;
  prevCertFp: string | null;
  certRotatedAtMs: number | null;
  live: boolean;
}

export interface MtlsPeerTarget {
  podId: string;
  addr: string;
  certFp: string;
  prevCertFp?: string | null;
  certRotatedAt?: string | number | Date | null;
}

export interface RotationResult {
  rotated: boolean;
  oldCertFp: string;
  newCertFp: string;
}

export interface MtlsManagerOptions {
  mtls: ClusterMtlsConfig;
  podId: string | (() => string);
  leaseMarginMs?: number;
  fetchPeerCert?: (podId: string) => Promise<PeerCertRecord | null>;
  publishRotation?: (podId: string, newCertFp: string) => Promise<void>;
  rotationCheckIntervalMs?: number;
  agentDrainTimeoutMs?: number;
  now?: () => number;
  log?: (msg: string) => void;
}

interface PeerTargetPin {
  certFp: string;
  prevCertFp: string | null;
  certRotatedAtMs: number | null;
}

/** Normalizes X.509 SHA-256 fingerprints (`AA:BB:...` or hex) to canonical 64-char lowercase hex. */
export function normalizeCertFingerprint(fp: string | null | undefined): string {
  if (!fp) return '';
  return fp.replace(/:/g, '').trim().toLowerCase();
}

function parseTimestampMs(ts: string | number | Date | null | undefined): number | null {
  if (ts === null || ts === undefined) return null;
  if (typeof ts === 'number') return Number.isFinite(ts) ? ts : null;
  if (ts instanceof Date) {
    const ms = ts.getTime();
    return Number.isNaN(ms) ? null : ms;
  }
  const ms = Date.parse(ts);
  return Number.isNaN(ms) ? null : ms;
}

function parsePemCertificates(label: string, pem: string): X509Certificate[] {
  const blocks = pem.match(PEM_CERT_BLOCK_RE) ?? [];
  if (blocks.length === 0) {
    throw new Error(`${label} contains no PEM certificates`);
  }
  return blocks.map((block) => {
    try {
      return new X509Certificate(block);
    } catch (err) {
      throw new Error(`${label} contains an invalid PEM certificate: ${err instanceof Error ? err.message : String(err)}`);
    }
  });
}

function isCertValidAt(cert: X509Certificate, nowMs: number): boolean {
  const validFrom = Date.parse(cert.validFrom);
  const validTo = Date.parse(cert.validTo);
  return !Number.isNaN(validFrom) && !Number.isNaN(validTo) && nowMs >= validFrom && nowMs <= validTo;
}

function isValidIssuerLink(child: X509Certificate, issuer: X509Certificate, nowMs: number): boolean {
  if (!issuer.ca || !isCertValidAt(issuer, nowMs)) return false;
  if (!child.checkIssued(issuer)) return false;
  try {
    return child.verify(issuer.publicKey);
  } catch {
    return false;
  }
}

function verifiesToTrustAnchor(
  leaf: X509Certificate,
  intermediates: readonly X509Certificate[],
  caCerts: readonly X509Certificate[],
  nowMs: number,
): boolean {
  const visited = new Set<string>([leaf.fingerprint256]);
  const maxDepth = intermediates.length + 1;

  const walk = (cur: X509Certificate, depth: number): boolean => {
    if (caCerts.some((ca) => isValidIssuerLink(cur, ca, nowMs))) return true;
    if (depth >= maxDepth) return false;
    for (const inter of intermediates) {
      if (visited.has(inter.fingerprint256)) continue;
      if (!isValidIssuerLink(cur, inter, nowMs)) continue;
      visited.add(inter.fingerprint256);
      if (walk(inter, depth + 1)) return true;
      visited.delete(inter.fingerprint256);
    }
    return false;
  };

  return walk(leaf, 0);
}

/** Loads and validates mTLS PEM material (dates, serverAuth+clientAuth EKU, key match, CA chain). */
export function loadAndValidateMtlsMaterial(mtls: ClusterMtlsConfig, nowMs: number = Date.now()): MtlsMaterial {
  const caStat = statSync(mtls.caPath);
  const certStat = statSync(mtls.certPath);
  const keyStat = statSync(mtls.keyPath);

  const ca = readFileSync(mtls.caPath, 'utf8');
  const cert = readFileSync(mtls.certPath, 'utf8');
  const key = readFileSync(mtls.keyPath, 'utf8');

  const [leaf, ...intermediates] = parsePemCertificates('FOLIO_CLUSTER_MTLS_CERT', cert);
  if (!leaf || !isCertValidAt(leaf, nowMs)) {
    throw new Error(`mTLS leaf certificate is not valid at current time (validFrom=${leaf?.validFrom}, validTo=${leaf?.validTo})`);
  }

  const eku = leaf.keyUsage ?? [];
  if (!eku.includes(SERVER_AUTH_EKU_OID) || !eku.includes(CLIENT_AUTH_EKU_OID)) {
    throw new Error('mTLS leaf certificate must include both serverAuth and clientAuth extended key usages');
  }

  const privateKey = createPrivateKey(key);
  if (!createPublicKey(privateKey).equals(leaf.publicKey)) {
    throw new Error('mTLS private key does not match leaf certificate');
  }

  const caCerts = parsePemCertificates('FOLIO_CLUSTER_MTLS_CA', ca);
  if (!verifiesToTrustAnchor(leaf, intermediates, caCerts, nowMs)) {
    throw new Error('mTLS leaf certificate could not be verified to a valid CA certificate');
  }

  return {
    ca,
    cert,
    key,
    certFp: normalizeCertFingerprint(leaf.fingerprint256),
    caMtimeMs: caStat.mtimeMs,
    certMtimeMs: certStat.mtimeMs,
    keyMtimeMs: keyStat.mtimeMs,
  };
}

/**
 * Verifies a presented leaf certificate fingerprint against a peer pod's live DB record.
 * Accepts `cert_fp`, or `prev_cert_fp` symmetrically within the 5-minute grace window after `cert_rotated_at`.
 */
export function isCertFpAllowedForPeer(peer: PeerCertRecord, presentedFp: string, nowMs: number = Date.now()): boolean {
  if (!peer.live) return false;
  const presented = normalizeCertFingerprint(presentedFp);
  if (!HEX_64_RE.test(presented)) return false;

  const current = normalizeCertFingerprint(peer.certFp);
  if (HEX_64_RE.test(current) && presented === current) {
    return true;
  }

  const prev = normalizeCertFingerprint(peer.prevCertFp);
  if (HEX_64_RE.test(prev) && presented === prev && peer.certRotatedAtMs !== null) {
    return nowMs - peer.certRotatedAtMs <= CERT_ROTATION_GRACE_MS;
  }

  return false;
}

async function defaultFetchPeerCert(podId: string): Promise<PeerCertRecord | null> {
  const row = await poolQueryOne<{
    id: string;
    addr: string | null;
    cert_fp: string | null;
    prev_cert_fp: string | null;
    cert_rotated_at: Date | string | null;
    live: boolean;
  }>(
    `SELECT id, addr, cert_fp, prev_cert_fp, cert_rotated_at,
            (lease_until > now() AND fenced_at IS NULL) AS live
       FROM cluster_pods
      WHERE id = $1`,
    [podId],
  );
  if (!row) return null;
  return {
    podId: row.id,
    addr: row.addr,
    certFp: row.cert_fp,
    prevCertFp: row.prev_cert_fp,
    certRotatedAtMs: parseTimestampMs(row.cert_rotated_at),
    live: row.live === true,
  };
}

async function defaultPublishRotation(podId: string, newCertFp: string): Promise<void> {
  const updated = await poolQuery<{ id: string }>(
    `UPDATE cluster_pods
        SET prev_cert_fp = cert_fp, cert_fp = $2, cert_rotated_at = now()
      WHERE id = $1
        AND fenced_at IS NULL
    RETURNING id`,
    [podId, newCertFp],
  );
  if (updated.length === 0) {
    throw new Error(`Cannot publish mTLS cert rotation for pod "${podId}": pod row missing or fenced`);
  }
  await poolQuery(`SELECT pg_notify('folio_bus', $1)`, [
    JSON.stringify({ type: 'invalidate', kind: 'pod-cert', key: podId }),
  ]);
}

function destroyFreeSockets(agent: https.Agent): void {
  const free = agent.freeSockets as Record<string, Array<{ destroy: () => void }> | undefined>;
  for (const list of Object.values(free)) {
    if (!list) continue;
    for (const sock of [...list]) {
      sock.destroy();
    }
  }
}

function activeSocketCount(agent: https.Agent): number {
  let count = 0;
  const active = agent.sockets as Record<string, unknown[] | undefined>;
  for (const list of Object.values(active)) {
    if (list) count += list.length;
  }
  return count;
}

function freeSocketCount(agent: https.Agent): number {
  let count = 0;
  const free = agent.freeSockets as Record<string, unknown[] | undefined>;
  for (const list of Object.values(free)) {
    if (list) count += list.length;
  }
  return count;
}

export class MtlsManager {
  private current: MtlsMaterial;
  private tlsServer: TlsServer | https.Server | null = null;
  private readonly peerCertCache = new Map<string, { record: PeerCertRecord | null; expiresAt: number }>();
  private readonly peerPins = new Map<string, PeerTargetPin>();
  private readonly shortAgents = new Map<string, https.Agent>();
  private readonly longAgents = new Map<string, https.Agent>();
  private readonly rpcAgents = new Map<string, https.Agent>();
  private readonly retiredShortAgents = new Set<https.Agent>();
  private readonly drainTimers = new Set<NodeJS.Timeout>();

  private rotationTimer: NodeJS.Timeout | undefined;
  private sighupHandler: (() => void) | undefined;
  private rotationInFlight: Promise<RotationResult> | null = null;
  private busUnsubscribe: (() => void) | undefined;

  private readonly cacheTtlMs: number;
  private readonly rotationCheckIntervalMs: number;
  private readonly agentDrainTimeoutMs: number;
  private readonly fetchPeerCertFn: (podId: string) => Promise<PeerCertRecord | null>;
  private readonly publishRotationFn: (podId: string, newCertFp: string) => Promise<void>;
  private readonly now: () => number;
  private readonly log: (msg: string) => void;

  constructor(private readonly opts: MtlsManagerOptions) {
    this.now = opts.now ?? (() => Date.now());
    this.current = loadAndValidateMtlsMaterial(opts.mtls, this.now());
    this.cacheTtlMs = Math.max(100, Math.min(opts.leaseMarginMs ?? 1_500, MAX_PEER_CACHE_TTL_MS));
    this.rotationCheckIntervalMs = opts.rotationCheckIntervalMs ?? DEFAULT_ROTATION_CHECK_INTERVAL_MS;
    this.agentDrainTimeoutMs = Math.min(opts.agentDrainTimeoutMs ?? MAX_AGENT_DRAIN_TIMEOUT_MS, MAX_AGENT_DRAIN_TIMEOUT_MS);
    this.fetchPeerCertFn = opts.fetchPeerCert ?? defaultFetchPeerCert;
    this.publishRotationFn = opts.publishRotation ?? defaultPublishRotation;
    // eslint-disable-next-line no-console
    this.log = opts.log ?? ((m) => console.log(m));
  }

  get material(): Readonly<MtlsMaterial> {
    return this.current;
  }

  get certFp(): string {
    return this.current.certFp;
  }

  private getPodId(): string {
    return typeof this.opts.podId === 'function' ? this.opts.podId() : this.opts.podId;
  }

  attachTlsServer(server: TlsServer | https.Server): void {
    this.tlsServer = server;
  }

  /** Subscribes to `folio_bus` `pod-cert` invalidation hints so peer caches flush immediately on rotation. */
  bindBus(onBusMessage: (listener: (msg: { type: string; kind?: string; key?: string }) => void) => () => void): () => void {
    this.busUnsubscribe?.();
    const unsub = onBusMessage((msg) => {
      if (msg.type === 'invalidate' && msg.kind === 'pod-cert') {
        this.invalidatePeerCert(msg.key);
      }
    });
    this.busUnsubscribe = unsub;
    return unsub;
  }

  invalidatePeerCert(podId?: string): void {
    if (podId !== undefined) {
      this.peerCertCache.delete(podId);
    } else {
      this.peerCertCache.clear();
    }
  }

  private setPeerPinIfFresh(podId: string, nextPin: PeerTargetPin): void {
    const existing = this.peerPins.get(podId);
    if (existing && existing.certRotatedAtMs !== null) {
      // Never roll back a fresher rotated pin using a stale owner-cache snapshot.
      if (nextPin.certRotatedAtMs === null || nextPin.certRotatedAtMs < existing.certRotatedAtMs) {
        return;
      }
    }
    this.peerPins.set(podId, nextPin);
  }

  async getPeerCert(podId: string, opts: { bypassCache?: boolean } = {}): Promise<PeerCertRecord | null> {
    const nowMs = this.now();
    if (!opts.bypassCache) {
      const cached = this.peerCertCache.get(podId);
      if (cached && nowMs < cached.expiresAt) return cached.record;
    }

    const record = await this.fetchPeerCertFn(podId);
    this.peerCertCache.set(podId, { record, expiresAt: this.now() + this.cacheTtlMs });
    if (record && record.certFp) {
      this.setPeerPinIfFresh(podId, {
        certFp: normalizeCertFingerprint(record.certFp),
        prevCertFp: record.prevCertFp ? normalizeCertFingerprint(record.prevCertFp) : null,
        certRotatedAtMs: record.certRotatedAtMs,
      });
    }
    return record;
  }

  /**
   * Inbound client-cert verification: verifies sender pod is live and presented leaf cert
   * matches `cert_fp` or valid 5-minute `prev_cert_fp`. Retries once past cache on mismatch
   * so a rotation arriving milliseconds ahead of the `folio_bus` invalidation never drops.
   */
  async verifyPeerClientCert(senderPodId: string, presentedFp: string): Promise<boolean> {
    const record = await this.getPeerCert(senderPodId);
    if (record && isCertFpAllowedForPeer(record, presentedFp, this.now())) {
      return true;
    }
    const fresh = await this.getPeerCert(senderPodId, { bypassCache: true });
    return fresh !== null && isCertFpAllowedForPeer(fresh, presentedFp, this.now());
  }

  private updatePeerPin(peer: MtlsPeerTarget): void {
    const certFp = normalizeCertFingerprint(peer.certFp);
    const prevCertFp = peer.prevCertFp ? normalizeCertFingerprint(peer.prevCertFp) : null;
    const certRotatedAtMs = parseTimestampMs(peer.certRotatedAt);
    this.setPeerPinIfFresh(peer.podId, { certFp, prevCertFp, certRotatedAtMs });
  }

  private createPeerAgent(podId: string, pool: 'short' | 'long'): https.Agent {
    const mat = this.current;
    const isShort = pool === 'short';
    return new https.Agent({
      ca: mat.ca,
      cert: mat.cert,
      key: mat.key,
      rejectUnauthorized: true,
      minVersion: 'TLSv1.2',
      // Disabling TLS session resumption guarantees checkServerIdentity runs on every handshake.
      maxCachedSessions: 0,
      keepAlive: isShort,
      maxSockets: isShort ? SHORT_POOL_MAX_SOCKETS : Infinity,
      ...(isShort ? { keepAliveMsecs: SHORT_POOL_KEEPALIVE_MS } : {}),
      checkServerIdentity: (_host: string, cert: PeerCertificate): Error | undefined => {
        const pin = this.peerPins.get(podId);
        if (!pin) {
          return new Error(`No pinned certificate fingerprint available for peer "${podId}"`);
        }
        const presentedFp = normalizeCertFingerprint(cert.fingerprint256);
        const ok = isCertFpAllowedForPeer(
          {
            podId,
            addr: null,
            certFp: pin.certFp,
            prevCertFp: pin.prevCertFp,
            certRotatedAtMs: pin.certRotatedAtMs,
            live: true,
          },
          presentedFp,
          this.now(),
        );
        if (!ok) {
          return new Error(`Peer "${podId}" TLS certificate fingerprint mismatch (presented ${presentedFp || 'none'})`);
        }
        return undefined;
      },
    });
  }

  /** Pooled keep-alive mTLS agent for short relayed HTTP requests (`maxSockets: 64`, `maxCachedSessions: 0`). */
  getShortAgent(peer: MtlsPeerTarget): https.Agent {
    this.updatePeerPin(peer);
    let agent = this.shortAgents.get(peer.podId);
    if (!agent) {
      agent = this.createPeerAgent(peer.podId, 'short');
      this.shortAgents.set(peer.podId, agent);
    }
    return agent;
  }

  /** Same limits as the short pool, for `/internal/rpc/*` only: relayed browser traffic can never hold back an RPC. */
  getRpcAgent(peer: MtlsPeerTarget): https.Agent {
    this.updatePeerPin(peer);
    let agent = this.rpcAgents.get(peer.podId);
    if (!agent) {
      agent = this.createPeerAgent(peer.podId, 'short');
      this.rpcAgents.set(peer.podId, agent);
    }
    return agent;
  }

  /** Dedicated unpooled mTLS agent for SSE and NDJSON streams, file downloads, `/collab` WS, and large uploads (`> 1 MiB`, `maxCachedSessions: 0`). */
  getLongAgent(peer: MtlsPeerTarget): https.Agent {
    this.updatePeerPin(peer);
    let agent = this.longAgents.get(peer.podId);
    if (!agent) {
      agent = this.createPeerAgent(peer.podId, 'long');
      this.longAgents.set(peer.podId, agent);
    }
    return agent;
  }

  /**
   * Zero-restart certificate rotation:
   *  1. Read & validate new CA/cert/key.
   *  2. Publish new `cert_fp` (+ `prev_cert_fp`, `cert_rotated_at`) in PG and `NOTIFY folio_bus` FIRST.
   *  3. Swap TLS server context (`setSecureContext` with `minVersion: 'TLSv1.2'`).
   *  4. Recycle outbound short keep-alive agents (<= 60 s drain) and detach long agents without cutting active streams.
   */
  checkAndRotate(): Promise<RotationResult> {
    if (this.rotationInFlight) return this.rotationInFlight;
    const p = this.checkAndRotateInner().finally(() => {
      if (this.rotationInFlight === p) this.rotationInFlight = null;
    });
    this.rotationInFlight = p;
    return p;
  }

  private async checkAndRotateInner(): Promise<RotationResult> {
    const oldMat = this.current;
    const nextMat = loadAndValidateMtlsMaterial(this.opts.mtls, this.now());
    const certChanged = nextMat.certFp !== oldMat.certFp;
    const caChanged = nextMat.ca !== oldMat.ca;
    const keyChanged = nextMat.key !== oldMat.key;

    if (!certChanged && !caChanged && !keyChanged) {
      this.current = nextMat;
      return { rotated: false, oldCertFp: oldMat.certFp, newCertFp: nextMat.certFp };
    }

    // Step 2: Publish FIRST in PG so peers trust the new fingerprint before we present it.
    if (certChanged) {
      await this.publishRotationFn(this.getPodId(), nextMat.certFp);
    }

    this.current = nextMat;

    // Step 3: Swap TLS server context for all new inbound handshakes.
    if (this.tlsServer) {
      this.tlsServer.setSecureContext({
        ca: nextMat.ca,
        cert: nextMat.cert,
        key: nextMat.key,
        minVersion: 'TLSv1.2',
      });
    }

    // Step 4: Recycle outbound agents.
    this.recycleOutboundAgents();

    this.log(`[cluster/mtls] rotated TLS material (fp ${oldMat.certFp.slice(0, 12)} -> ${nextMat.certFp.slice(0, 12)})`);
    return { rotated: true, oldCertFp: oldMat.certFp, newCertFp: nextMat.certFp };
  }

  private recycleOutboundAgents(): void {
    // Long-lived agents use keepAlive: false; clearing the map routes new streams to fresh agents
    // while active SSE/WS/uploads finish naturally without forced destruction.
    this.longAgents.clear();

    const toRetireShort = [...this.shortAgents.values(), ...this.rpcAgents.values()];
    this.shortAgents.clear();
    this.rpcAgents.clear();

    for (const agent of toRetireShort) {
      destroyFreeSockets(agent);
      if (activeSocketCount(agent) === 0 && freeSocketCount(agent) === 0) {
        agent.destroy();
        continue;
      }
      this.retiredShortAgents.add(agent);

      let timer: NodeJS.Timeout | undefined;
      const onFree = (socket: { destroy: () => void }) => {
        socket.destroy();
        if (activeSocketCount(agent) === 0 && freeSocketCount(agent) === 0) {
          if (timer) {
            clearTimeout(timer);
            this.drainTimers.delete(timer);
            timer = undefined;
          }
          agent.off('free', onFree);
          agent.destroy();
          this.retiredShortAgents.delete(agent);
        }
      };
      agent.on('free', onFree);

      timer = setTimeout(() => {
        if (timer) this.drainTimers.delete(timer);
        timer = undefined;
        agent.off('free', onFree);
        agent.destroy();
        this.retiredShortAgents.delete(agent);
      }, this.agentDrainTimeoutMs);
      timer.unref?.();
      this.drainTimers.add(timer);
    }
  }

  /** Starts the 60 s rotation timer and `SIGHUP` handler. */
  startRotationWatcher(): void {
    if (!this.rotationTimer) {
      this.rotationTimer = setInterval(() => {
        void this.checkAndRotate().catch((err) => {
          this.log(`[cluster/mtls] periodic cert rotation check failed: ${err instanceof Error ? err.message : String(err)}`);
        });
      }, this.rotationCheckIntervalMs);
      this.rotationTimer.unref?.();
    }
    if (!this.sighupHandler) {
      this.sighupHandler = () => {
        void this.checkAndRotate().catch((err) => {
          this.log(`[cluster/mtls] SIGHUP cert rotation failed: ${err instanceof Error ? err.message : String(err)}`);
        });
      };
      process.on('SIGHUP', this.sighupHandler);
    }
  }

  /** Stops watchers and destroys all outbound agents and timers. */
  close(): void {
    if (this.rotationTimer) {
      clearInterval(this.rotationTimer);
      this.rotationTimer = undefined;
    }
    if (this.sighupHandler) {
      process.off('SIGHUP', this.sighupHandler);
      this.sighupHandler = undefined;
    }
    this.busUnsubscribe?.();
    this.busUnsubscribe = undefined;

    for (const timer of this.drainTimers) clearTimeout(timer);
    this.drainTimers.clear();

    for (const agent of this.shortAgents.values()) agent.destroy();
    for (const agent of this.longAgents.values()) agent.destroy();
    for (const agent of this.rpcAgents.values()) agent.destroy();
    for (const agent of this.retiredShortAgents) agent.destroy();
    this.shortAgents.clear();
    this.longAgents.clear();
    this.rpcAgents.clear();
    this.retiredShortAgents.clear();
    this.peerCertCache.clear();
  }
}
