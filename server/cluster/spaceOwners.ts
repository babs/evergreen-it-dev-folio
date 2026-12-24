/**
 * Per-space ownership coordinator for Active/Active clustering (issue #39, docs/HANDOFF.md).
 *
 * Each pod maintains its own heartbeat lease in `cluster_pods` on a dedicated connection
 * outside the pool, and lazily claims individual spaces in `space_owners` using a
 * deadlock-free 8-step PostgreSQL transaction capped at MAX_CONCURRENT_CLAIMS = 8.
 */
import { randomUUID } from 'node:crypto';
import * as path from 'node:path';
import type { Client, PoolClient } from 'pg';
import { BOOT_LOCK_ID_SQL, BOOT_LOCK_KEY } from '../bootLock.js';
import * as collab from '../collab.js';
import { getPool, newClusterLeaseClient, poolQuery, poolQueryOne } from '../db/pool.js';
import { withGitSpaceLock } from '../db/redis.js';
import * as gitSync from '../gitSync.js';
import { clearSpaceAppearanceCache } from '../spaceAppearance.js';
import { withLocalSpaceMutex } from '../spaceLock.js';
import * as storage from '../storage.js';
import type { ClusterConfig } from './config.js';
import { assertNoConflictingClusterMode, readClusterSchemaCaps, type BootMigrationResult } from './coordinator.js';
import type { ClusterRuntime, HeldLease } from './index.js';
import * as lateWrite from './lateWrite.js';
import { AcquisitionAborted, acquireSingleSpace, type AcquireSingleSpaceOptions, type SpaceAcquireContext } from './recovery.js';
import { PodRegistry } from './registry.js';
import { runWithSpaceContext } from './spaceContext.js';
import * as spaceFs from './spaceFs.js';
import {
  compareClusterVersion,
  compareSchemaFloor,
  isSuperseded,
  isUndefinedTable,
  olderPodsBlockMigrations,
  podVersion,
  readAppliedFloor,
  readLivePods,
  type ClusterVersion,
  type Queryable,
} from './version.js';

export const MAX_CONCURRENT_CLAIMS = 8;
const MAX_CONCURRENT_DRAINS = 4;
const CLAIM_LOCK_TIMEOUT_SQL = "SET LOCAL lock_timeout = '2s'";
const REREGISTER_BASE_MS = 500;
const REREGISTER_MAX_MS = 15_000;

export type ActiveActivePodState = 'starting' | 'ready' | 'draining' | 'outdated' | 'fenced' | 'stopped';

export interface OwnedSpace {
  space: string;
  podId: string;
  term: bigint;
  generation: number;
  state: 'acquiring' | 'owned' | 'draining';
  inFlight: number;
}

export type LiveOwnerResult =
  | {
      status: 'live';
      podId: string;
      addr: string;
      certFp: string;
      prevCertFp: string | null;
      certRotatedAt: string | null;
      term: bigint;
    }
  | { status: 'draining'; podId: string }
  | { status: 'unowned' };

export type ClaimSpaceResult =
  | { won: true; term: bigint; generation: number }
  | {
      won: false;
      reason: 'owned' | 'busy' | 'outdated' | 'mode_conflict' | 'not_ready' | 'lock_timeout';
      ownerPodId?: string;
    };

export class SpaceClaimLostError extends Error {
  readonly space: string;
  readonly reason: Exclude<ClaimSpaceResult, { won: true }>['reason'];
  readonly ownerPodId?: string;

  constructor(space: string, reason: Exclude<ClaimSpaceResult, { won: true }>['reason'], ownerPodId?: string) {
    super(`Could not claim space "${space}": ${reason}${ownerPodId ? ` (owner ${ownerPodId})` : ''}`);
    this.name = 'SpaceClaimLostError';
    this.space = space;
    this.reason = reason;
    this.ownerPodId = ownerPodId;
  }
}

export interface DrainSpaceOptions {
  forDelete?: boolean;
  /** Keep local & PG ownership after steps 1-4 (used by deleteSpace before trash move + chunked PG delete). */
  keepOwnership?: boolean;
  /** Exclude the calling request from the inFlight === 0 wait (used by deleteSpace). */
  excludeCurrentInFlight?: boolean;
}

export interface ActiveActiveHooks {
  /** Per-space acquisition (defaults to acquireSingleSpace from recovery.ts). */
  acquireSpace?(space: string, ctx: SpaceAcquireContext): Promise<void>;
  /** Custom drain steps 3-4 override (defaults to collab.flushSpace + gitSync.commitVerified + lateWrite.flushPendingRetries). */
  drainSpaceWork?(space: string, owned: OwnedSpace, opts: { forDelete?: boolean; remainingMs: () => number }): Promise<void>;
  /** Local fence cleanup beyond registry (defaults to collab.fenceAllRooms + gitSync timers + lateWrite + caches). */
  fenceLocal?(reason: string): Promise<void> | void;
  /** Per-space cache eviction on drain step 5. */
  evictSpaceCaches?(space: string): Promise<void> | void;
  /** Optional hook to run migrations if an outdated pod recovers when a newer pod dies. */
  runMigrations?(): Promise<BootMigrationResult>;
  /** Optional hook invoked when the pod re-enters `ready` after a fence or outdated recovery. */
  onReady?(): Promise<void> | void;
  /** Optional hook invoked when graceful shutdown exceeds handoverTimeoutMs and must exit hard (exit code 1). */
  onHardExit?(): void;
  /** Optional options forwarded to default acquireSingleSpace. */
  acquireOptions?: AcquireSingleSpaceOptions;
}

export interface ActiveActiveCoordinatorOptions {
  config: ClusterConfig;
  me: ClusterVersion;
  hooks?: ActiveActiveHooks;
  newClient?: () => Client;
  /** Optional override for claim pool checkout (tests). */
  connectClaimClient?: () => Promise<PoolClient>;
  /** Optional initial advertised address (defaults to config.advertiseAddr). */
  addr?: string;
  /** Optional initial leaf cert SHA-256 fingerprint. */
  certFp?: string;
  /** Optional override for claim concurrency limit (defaults to MAX_CONCURRENT_CLAIMS = 8). */
  maxConcurrentClaims?: number;
  log?: (msg: string) => void;
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms).unref?.());

function secs(ms: number): number {
  return ms / 1000;
}

function isUndefinedColumn(err: unknown): boolean {
  return (err as { code?: string } | null)?.code === '42703';
}

function isSqlError(err: unknown): boolean {
  return typeof (err as { code?: unknown } | null)?.code === 'string' && /^[0-9A-Z]{5}$/.test((err as { code: string }).code);
}

class Semaphore {
  private active = 0;
  private readonly queue: Array<() => void> = [];

  constructor(private readonly max: number) {}

  async run<T>(fn: () => Promise<T>): Promise<T> {
    if (this.active < this.max) {
      this.active += 1;
    } else {
      await new Promise<void>((resolve) => this.queue.push(resolve));
    }
    try {
      return await fn();
    } finally {
      const next = this.queue.shift();
      if (next) {
        // Transfer the slot directly to the next queued waiter without decrementing active.
        next();
      } else {
        this.active -= 1;
      }
    }
  }
}

export class ActiveActiveCoordinator implements ClusterRuntime {
  state: ActiveActivePodState = 'starting';
  podId: string = randomUUID();
  podGeneration = 0;
  fencesCount = 0;
  readonly registry = new PodRegistry();

  private spaceGenerationSeq = 0;
  private registeredPodGen: number | null = null;
  private localDeadlineMs = 0;
  private addr: string;
  private certFp: string;

  private client: Client | null = null;
  private connecting: Promise<Client> | null = null;
  private renewTimer: NodeJS.Timeout | undefined;
  private watchdogTimer: NodeJS.Timeout | undefined;
  private renewInFlight: Promise<void> | null = null;
  private renewPaused = false;
  private kickTimer: NodeJS.Timeout | undefined;
  private fencePromise: Promise<void> | null = null;
  private outdatedDrainPromise: Promise<void> | null = null;
  private migrationPromise: Promise<void> | null = null;
  /** 'starting' again after boot: registered and renewing, but this build's migrations are not applied yet. */
  private awaitingMigrations = false;
  private shutdownPromise: Promise<{ clean: boolean }> | null = null;
  private shuttingDown = false;
  private stopped = false;

  private readonly ownedSpaces = new Map<string, OwnedSpace>();
  private readonly acquiringSpaces = new Map<string, Promise<OwnedSpace>>();
  private readonly acquiringAborts = new Map<string, AbortController>();
  private readonly claimingSpaces = new Map<string, number>();
  private readonly drainingSpaces = new Map<string, Promise<void>>();
  private readonly inFlightWaiters = new Map<string, Set<() => void>>();
  /** Requests still running in a space this pod already released: shutdown() must not report a clean stop over them. */
  private readonly releasedInFlight = new Map<string, number>();
  /** Ends the wait of shutdown() for `releasedInFlight`. */
  private wakeReleasedWait: (() => void) | null = null;

  private readonly ownerCache = new Map<string, { result: LiveOwnerResult; expiresAt: number }>();
  private readonly ownerWaiters = new Map<string, Set<() => void>>();
  private readonly busListeners = new Set<(msg: { type: string; space?: string; kind?: string; key?: string; podId?: string | null }) => void>();

  private readonly claimSem: Semaphore;
  private readonly newClient: () => Client;
  private readonly connectClaimClient: () => Promise<PoolClient>;
  private readonly hooks: ActiveActiveHooks;
  private readonly log: (msg: string) => void;

  constructor(private readonly opts: ActiveActiveCoordinatorOptions) {
    this.addr = opts.addr ?? opts.config.advertiseAddr ?? '';
    this.certFp = opts.certFp ?? '';
    this.newClient = opts.newClient ?? newClusterLeaseClient;
    this.connectClaimClient = opts.connectClaimClient ?? (() => getPool().connect());
    this.hooks = opts.hooks ?? {};
    this.claimSem = new Semaphore(opts.maxConcurrentClaims ?? MAX_CONCURRENT_CLAIMS);
    // eslint-disable-next-line no-console
    this.log = opts.log ?? ((m) => console.log(m));
  }

  private get cfg(): ClusterConfig {
    return this.opts.config;
  }

  private get ownerCacheTtlMs(): number {
    return Math.min(this.cfg.leaseMarginMs, 2_000);
  }

  // --- ClusterRuntime predicates ------------------------------------------------

  isServing(): boolean {
    return this.state === 'ready' && performance.now() < this.localDeadlineMs;
  }

  getHeldPodLease(): HeldLease | null {
    if (performance.now() >= this.localDeadlineMs) return null;
    if (this.state === 'ready' || this.state === 'draining' || (this.state === 'outdated' && this.ownedSpaces.size > 0)) {
      return { podId: this.podId, term: 0n, generation: this.podGeneration };
    }
    return null;
  }

  getHeldLease(space?: string): HeldLease | null {
    if (space !== undefined) return this.getHeldSpaceLease(space);
    return this.getHeldPodLease();
  }

  getHeldSpaceLease(space: string): HeldLease | null {
    if (this.state === 'fenced' || this.state === 'stopped' || performance.now() >= this.localDeadlineMs) return null;
    const owned = this.ownedSpaces.get(space);
    if (!owned) return null;
    return { podId: owned.podId, term: owned.term, generation: owned.generation };
  }

  isSpaceOwned(space: string): boolean {
    return this.getHeldSpaceLease(space) !== null;
  }

  getOwnedSpace(space: string): OwnedSpace | undefined {
    return this.ownedSpaces.get(space);
  }

  listOwnedSpaces(): string[] {
    return [...this.ownedSpaces.keys()];
  }

  trackGitProcess(space: string | null, pid: number): () => void {
    return this.registry.trackProcessGroup(space, pid);
  }

  deadlineRemainingMs(): number {
    return Math.max(0, this.localDeadlineMs - performance.now());
  }

  /** Tracks active HTTP/WS work for `space` so drainSpace step 2 waits for inFlight === 0. */
  enterInFlight(space: string): boolean {
    const owned = this.ownedSpaces.get(space);
    if (!owned || owned.state !== 'owned') return false;
    owned.inFlight += 1;
    return true;
  }

  leaveInFlight(space: string): void {
    const released = this.releasedInFlight.get(space);
    if (released !== undefined) {
      if (released > 1) this.releasedInFlight.set(space, released - 1);
      else this.releasedInFlight.delete(space);
      if (this.releasedInFlight.size === 0) this.wakeReleasedWait?.();
      return;
    }
    const owned = this.ownedSpaces.get(space);
    if (!owned) return;
    owned.inFlight = Math.max(0, owned.inFlight - 1);
    const waiters = this.inFlightWaiters.get(space);
    if (waiters) {
      for (const wake of waiters) wake();
    }
  }

  // --- Dedicated lease connection & folio_bus LISTEN -----------------------------

  private async getClient(): Promise<Client> {
    if (this.client) return this.client;
    if (this.connecting) return this.connecting;
    const c = this.newClient();
    this.connecting = (async () => {
      c.on('error', () => this.dropClient(c));
      c.on('notification', (msg) => {
        if (msg.channel === 'folio_cluster') {
          this.kick();
        } else if (msg.channel === 'folio_bus' && msg.payload) {
          this.handleBusNotification(msg.payload);
        }
      });
      try {
        await c.connect();
        await c.query('LISTEN folio_cluster');
        await c.query('LISTEN folio_bus');
      } catch (err) {
        this.dropClient(c);
        throw err;
      }
      this.client = c;
      return c;
    })().finally(() => {
      this.connecting = null;
    });
    return this.connecting;
  }

  private dropClient(c: Client | null = this.client): void {
    if (!c) return;
    if (this.client === c) this.client = null;
    (c as unknown as { connection?: { stream?: { destroy?: () => void } } }).connection?.stream?.destroy?.();
    c.end().catch(() => undefined);
  }

  private async q<R extends object = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<{ rows: R[]; rowCount: number }> {
    const c = await this.getClient();
    try {
      const r = await c.query<R>(sql, params);
      return { rows: r.rows, rowCount: r.rowCount ?? 0 };
    } catch (err) {
      if (!isSqlError(err)) this.dropClient(c);
      throw err;
    }
  }

  private readonly qq: Queryable = { query: (s, p) => this.q(s, p) };

  private handleBusNotification(payload: string): void {
    let parsed: unknown;
    try {
      parsed = JSON.parse(payload);
    } catch {
      return;
    }
    if (!parsed || typeof parsed !== 'object') return;
    const msg = parsed as { type?: unknown; space?: unknown; kind?: unknown; key?: unknown; podId?: unknown };
    if (msg.type === 'owner' && typeof msg.space === 'string') {
      this.ownerCache.delete(msg.space);
      this.wakeOwnerWaiters(msg.space);
    } else if (msg.type === 'invalidate' && msg.kind === 'pod-cert') {
      this.ownerCache.clear();
    }
    if (typeof msg.type === 'string') {
      for (const listener of this.busListeners) {
        try {
          listener({
            type: msg.type,
            space: typeof msg.space === 'string' ? msg.space : undefined,
            kind: typeof msg.kind === 'string' ? msg.kind : undefined,
            key: typeof msg.key === 'string' ? msg.key : undefined,
            podId: typeof msg.podId === 'string' || msg.podId === null ? msg.podId : undefined,
          });
        } catch {
          /* isolate bus listeners */
        }
      }
    }
  }

  onBusMessage(listener: (msg: { type: string; space?: string; kind?: string; key?: string; podId?: string | null }) => void): () => void {
    this.busListeners.add(listener);
    return () => this.busListeners.delete(listener);
  }

  private wakeOwnerWaiters(space: string): void {
    const set = this.ownerWaiters.get(space);
    if (!set) return;
    for (const wake of set) wake();
  }

  // --- Pod registration, lease renew & version gate ------------------------------

  /**
   * Registers this pod in `cluster_pods` after enforcing bidirectional mode-coexistence.
   * Throws BEFORE inserting any row if a conflicting mode, Stage 2 instance lease, or pre-085 pod is live.
   * Returns `false` cleanly on a fresh DB (missing `cluster_pods`) or pre-085 schema (0 live pods) so boot
   * can apply migrations first and register afterwards.
   */
  async registerPod(addr?: string, certFp?: string): Promise<boolean> {
    if (addr !== undefined) this.addr = addr;
    if (certFp !== undefined) this.certFp = certFp;
    const reqGen = this.podGeneration;
    const sentAt = performance.now();
    const caps = await readClusterSchemaCaps(this.qq);
    await assertNoConflictingClusterMode(this.qq, 'active-active', this.podId, caps);
    if (!caps.hasClusterPods || !caps.hasClusterMode) return false;
    try {
      await this.q(
        `INSERT INTO cluster_pods (
           id, code_version, migration_count, max_migration, lease_until,
           cluster_mode, outdated, draining, fenced_at, addr, cert_fp
         )
         VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5), 'active-active', false, false, NULL, $6, $7)
         ON CONFLICT (id) DO UPDATE SET
           code_version = EXCLUDED.code_version,
           migration_count = EXCLUDED.migration_count,
           max_migration = EXCLUDED.max_migration,
           lease_until = EXCLUDED.lease_until,
           cluster_mode = 'active-active',
           outdated = false,
           draining = false,
           fenced_at = NULL,
           addr = EXCLUDED.addr,
           cert_fp = EXCLUDED.cert_fp`,
        [
          this.podId,
          this.opts.me.codeVersion,
          this.opts.me.migrationCount,
          this.opts.me.maxMigration,
          secs(this.cfg.leaseTtlMs),
          this.addr || null,
          this.certFp || null,
        ],
      );
    } catch (err) {
      if (isUndefinedTable(err) || isUndefinedColumn(err)) return false;
      throw err;
    }
    if (reqGen !== this.podGeneration || this.stopped || this.state === 'stopped') {
      return false;
    }
    this.registeredPodGen = reqGen;
    this.localDeadlineMs = sentAt + this.cfg.leaseTtlMs - this.cfg.leaseMarginMs;
    await this.q(`SELECT pg_notify('folio_cluster', 'version')`).catch(() => undefined);
    return true;
  }

  /** Publishes a rotated leaf cert fingerprint in PG before swapping TLS contexts. */
  async publishCertRotation(newCertFp: string): Promise<void> {
    const rows = await poolQuery<{ id: string }>(
      `UPDATE cluster_pods
          SET prev_cert_fp = cert_fp, cert_fp = $2, cert_rotated_at = now()
        WHERE id = $1 AND fenced_at IS NULL
       RETURNING id`,
      [this.podId, newCertFp],
    );
    if (rows.length === 0) {
      throw new Error(`Cannot publish cert rotation for pod ${this.podId}: pod is missing or fenced`);
    }
    this.certFp = newCertFp;
    await poolQuery(`SELECT pg_notify('folio_bus', $1)`, [
      JSON.stringify({ type: 'invalidate', kind: 'pod-cert', key: this.podId }),
    ]);
  }

  /** Starts the pod lease renewal loop and monotonic watchdog. */
  startLoops(): void {
    if (this.renewTimer) return;
    this.renewTimer = setInterval(() => void this.tick(), this.cfg.renewIntervalMs);
    this.renewTimer.unref?.();
    this.watchdogTimer = setInterval(() => this.watchdog(), 250);
    this.watchdogTimer.unref?.();
  }

  /** Transitions to initial serving/outdated state and starts lease renewal. */
  async start(initial: 'ready' | 'outdated' = 'ready'): Promise<void> {
    if (this.registeredPodGen === null) {
      this.registeredPodGen = this.podGeneration;
    }
    this.state = initial;
    if (initial === 'outdated') {
      await this.q(`UPDATE cluster_pods SET outdated = true, draining = true WHERE id = $1`, [this.podId]).catch(() => undefined);
    }
    this.startLoops();
    await this.tick();
  }

  /**
   * Boot helper for newer active-active pods before running migrations: waits until zero live
   * older pods have `outdated = false` OR hold any row in `space_owners`.
   */
  async waitForOlderPods(budgetMs: number): Promise<'clear' | 'superseded'> {
    const deadline = performance.now() + budgetMs;
    for (;;) {
      const live = await readLivePods(this.qq, this.podId);
      if (live.some((p) => compareClusterVersion(podVersion(p), this.opts.me) > 0)) return 'superseded';
      if (!(await olderPodsBlockMigrations(this.qq, this.opts.me, this.podId))) return 'clear';
      if (performance.now() >= deadline) {
        await this.abortBoot();
        throw new Error('[cluster] older active-active pods still hold spaces or serve past wait budget');
      }
      await sleep(250);
    }
  }

  /** Cleanup sequence on a refused boot so no stale cluster_pods row blocks the active cluster. */
  async abortBoot(): Promise<void> {
    this.stopped = true;
    this.registeredPodGen = null;
    this.clearTimers();
    await this.renewInFlight;
    await this.q(`UPDATE cluster_pods SET draining = true, lease_until = now() WHERE id = $1`, [this.podId]).catch(() => undefined);
    this.state = 'stopped';
    this.localDeadlineMs = 0;
    this.dropClient();
  }

  private kick(): void {
    if (this.kickTimer || this.stopped || this.registeredPodGen !== this.podGeneration) return;
    this.kickTimer = setTimeout(() => {
      this.kickTimer = undefined;
      void this.tick();
    }, 20);
    this.kickTimer.unref?.();
  }

  tick(): Promise<void> {
    if (this.renewInFlight) return this.renewInFlight;
    if (
      this.stopped ||
      this.renewPaused ||
      this.state === 'fenced' ||
      this.state === 'stopped' ||
      this.registeredPodGen !== this.podGeneration
    ) {
      return Promise.resolve();
    }
    const p = this.renewOnce()
      .catch((err) => {
        if (!this.stopped) this.log(`[cluster] pod lease renew failed: ${err instanceof Error ? err.message : String(err)}`);
      })
      .finally(() => {
        if (this.renewInFlight === p) this.renewInFlight = null;
      });
    this.renewInFlight = p;
    return p;
  }

  private async reconcileOrphanedSpaceOwners(reqGen: number): Promise<void> {
    if (
      reqGen !== this.podGeneration ||
      this.registeredPodGen !== this.podGeneration ||
      this.state === 'starting' ||
      this.state === 'fenced' ||
      this.state === 'stopped'
    ) {
      return;
    }
    const { rows } = await this.q<{ space_slug: string; term: string }>(
      `SELECT o.space_slug, o.term
         FROM space_owners o
        WHERE o.pod_id = $1
          AND NOT EXISTS (
            SELECT 1 FROM spaces s
             WHERE s.slug = o.space_slug
               AND s.creating = true
               AND s.creating_pod_id = $1
          )`,
      [this.podId],
    );
    if (reqGen !== this.podGeneration || rows.length === 0) return;

    const orphans = rows.filter(
      (r) =>
        !this.ownedSpaces.has(r.space_slug) &&
        !this.acquiringSpaces.has(r.space_slug) &&
        !this.claimingSpaces.has(r.space_slug),
    );
    if (orphans.length === 0) return;

    const released = await this.q<{ space_slug: string }>(
      `UPDATE space_owners o
          SET pod_id = NULL, released_at = now()
         FROM unnest($2::text[], $3::bigint[]) AS t(space_slug, term)
        WHERE o.space_slug = t.space_slug
          AND o.pod_id = $1
          AND o.term = t.term
          AND NOT EXISTS (
            SELECT 1 FROM spaces s
             WHERE s.slug = o.space_slug
               AND s.creating = true
               AND s.creating_pod_id = $1
          )
       RETURNING o.space_slug`,
      [this.podId, orphans.map((o) => o.space_slug), orphans.map((o) => o.term)],
    );
    for (const row of released.rows) {
      this.ownerCache.delete(row.space_slug);
      await this.q(`SELECT pg_notify('folio_bus', $1)`, [
        JSON.stringify({ type: 'owner', space: row.space_slug, podId: null }),
      ]).catch(() => undefined);
    }
  }

  private async renewOnce(): Promise<void> {
    const reqGen = this.podGeneration;
    if (this.registeredPodGen !== reqGen) return;
    // Connect the dedicated lease client first so TCP/LISTEN setup does not eat into leaseTtlMs.
    await this.getClient();
    if (reqGen !== this.podGeneration || this.registeredPodGen !== reqGen) return;
    const sentAt = performance.now();
    const res = await this.q<{ lease_until: Date }>(
      `UPDATE cluster_pods
          SET lease_until = now() + make_interval(secs => $2)
        WHERE id = $1
          AND fenced_at IS NULL
          AND lease_until > now()
        RETURNING lease_until`,
      [this.podId, secs(this.cfg.leaseTtlMs)],
    );
    if (reqGen !== this.podGeneration) return;
    if (res.rowCount === 0) {
      this.fencePod('pod_lease_expired');
      return;
    }
    this.localDeadlineMs = sentAt + this.cfg.leaseTtlMs - this.cfg.leaseMarginMs;
    if (this.state === 'starting' && !this.awaitingMigrations) return;

    await this.reconcileOrphanedSpaceOwners(reqGen).catch((err) => {
      if (!this.stopped) {
        this.log(`[cluster] orphan space_owners reconciliation failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    });
    if (reqGen !== this.podGeneration) return;
    if (this.state === 'draining') return;

    const floor = await readAppliedFloor(this.qq);
    const live = await readLivePods(this.qq, this.podId);
    if (reqGen !== this.podGeneration) return;

    const superseded = isSuperseded(this.opts.me, floor, live);
    const floorCmp = compareSchemaFloor(this.opts.me, floor);

    if (superseded) {
      if (this.state === 'outdated') this.drainWhileOutdated();
      else if (this.state === 'ready' || this.awaitingMigrations) this.enterOutdated();
      return;
    }

    if (this.state === 'outdated') {
      // Spaces left in 'draining' cannot be served again: finish handing them over before recovering.
      if (this.drainWhileOutdated()) return;
      // Newer pod died: clear outdated + draining, then serve, or migrate first when it left the schema behind this build.
      const recovered = await this.q(
        `UPDATE cluster_pods
            SET outdated = false, draining = false, lease_until = now() + make_interval(secs => $2)
          WHERE id = $1 AND fenced_at IS NULL AND lease_until > now()`,
        [this.podId, secs(this.cfg.leaseTtlMs)],
      );
      if (recovered.rowCount === 0 || !this.isOutdated() || reqGen !== this.podGeneration) return;
      this.log(`[cluster] pod ${this.podId} recovered from outdated: newer pod is gone`);
      if (floorCmp > 0) {
        this.state = 'starting';
        this.awaitingMigrations = true;
        // Older pods that also outlived the newer one drain once they see this pod live.
        await this.q(`SELECT pg_notify('folio_cluster', 'version')`).catch(() => undefined);
      } else {
        this.enterReady();
      }
    }
    if (this.awaitingMigrations && this.state === 'starting') {
      if (floorCmp > 0) this.applyPendingMigrations();
      else this.enterReady();
    }
  }

  private isOutdated(): boolean {
    return this.state === 'outdated';
  }

  private enterReady(): void {
    this.awaitingMigrations = false;
    this.state = 'ready';
    void Promise.resolve(this.hooks.onReady?.()).catch((err) => {
      this.log(`[cluster] onReady hook failed: ${err instanceof Error ? err.message : String(err)}`);
    });
  }

  /** Runs beside the renew loop, never inside it: a long migration must not cost the pod its lease. */
  private applyPendingMigrations(): void {
    if (this.migrationPromise || !this.hooks.runMigrations) return;
    this.migrationPromise = this.hooks
      .runMigrations()
      .then(
        (result) => {
          if (result === 'applied') this.kick();
        },
        (err) => this.log(`[cluster] migration recovery failed: ${err instanceof Error ? err.message : String(err)}`),
      )
      .finally(() => {
        this.migrationPromise = null;
      });
  }

  /** One drain pass at a time, repeated by every renew tick until no space is left. Returns false when there is nothing to drain. */
  private drainWhileOutdated(): boolean {
    if (this.outdatedDrainPromise) return true;
    if (this.ownedSpaces.size === 0 && this.acquiringSpaces.size === 0) return false;
    this.outdatedDrainPromise = this.drainAllOwnedSpaces(this.cfg.handoverTimeoutMs).finally(() => {
      this.outdatedDrainPromise = null;
    });
    return true;
  }

  private enterOutdated(): void {
    if (this.state === 'outdated' || this.state === 'fenced' || this.state === 'stopped') return;
    this.state = 'outdated';
    this.awaitingMigrations = false;
    this.log(`[cluster] pod ${this.podId} marked outdated; rejecting external traffic and draining owned spaces`);
    void this.q(`UPDATE cluster_pods SET outdated = true, draining = true WHERE id = $1`, [this.podId]).catch(() => undefined);
    this.drainWhileOutdated();
  }

  private watchdog(): void {
    if (
      (this.state === 'ready' || this.state === 'draining' || this.state === 'outdated') &&
      this.localDeadlineMs > 0 &&
      performance.now() >= this.localDeadlineMs
    ) {
      this.fencePod('local lease deadline exceeded');
    }
  }

  // --- Owner resolution & TTL cache ---------------------------------------------

  invalidateOwnerCache(space?: string): void {
    if (space !== undefined) this.ownerCache.delete(space);
    else this.ownerCache.clear();
  }

  async resolveLiveOwner(space: string, opts: { bypassCache?: boolean } = {}): Promise<LiveOwnerResult> {
    if (!opts.bypassCache) {
      const cached = this.ownerCache.get(space);
      if (cached && performance.now() < cached.expiresAt) return cached.result;
    }

    const row = await poolQueryOne<{
      pod_id: string | null;
      term: string;
      addr: string | null;
      cert_fp: string | null;
      prev_cert_fp: string | null;
      cert_rotated_at: Date | string | null;
      draining: boolean | null;
      outdated: boolean | null;
      live: boolean | null;
    }>(
      `SELECT o.pod_id, o.term, p.addr, p.cert_fp, p.prev_cert_fp, p.cert_rotated_at,
              p.draining, p.outdated, (p.lease_until > now() AND p.fenced_at IS NULL) AS live
         FROM space_owners o
         LEFT JOIN cluster_pods p ON p.id = o.pod_id
        WHERE o.space_slug = $1`,
      [space],
    );

    let result: LiveOwnerResult;
    if (!row || !row.pod_id || row.live !== true) {
      result = { status: 'unowned' };
    } else if (row.draining || row.outdated) {
      result = { status: 'draining', podId: row.pod_id };
    } else {
      result = {
        status: 'live',
        podId: row.pod_id,
        addr: row.addr ?? '',
        certFp: row.cert_fp ?? '',
        prevCertFp: row.prev_cert_fp ?? null,
        certRotatedAt: row.cert_rotated_at ? new Date(row.cert_rotated_at).toISOString() : null,
        term: BigInt(row.term),
      };
    }

    this.ownerCache.set(space, { result, expiresAt: performance.now() + this.ownerCacheTtlMs });
    return result;
  }

  /**
   * Bounded wait for a draining space's owner to release or change via folio_bus hint,
   * avoiding hot claimSpace spin loops during handover.
   */
  async waitForOwnerChange(space: string, maxWaitMs = this.cfg.handoverTimeoutMs): Promise<LiveOwnerResult> {
    const deadline = performance.now() + maxWaitMs;
    const delays = [50, 150, 300];
    let step = 0;

    for (;;) {
      const owner = await this.resolveLiveOwner(space, { bypassCache: true });
      if (owner.status !== 'draining') return owner;
      const remaining = deadline - performance.now();
      if (remaining <= 0) return owner;

      const baseDelay = delays[Math.min(step, delays.length - 1)]!;
      const jitter = Math.floor(Math.random() * Math.max(10, Math.floor(baseDelay * 0.25)));
      const waitMs = Math.min(remaining, baseDelay + jitter);
      step += 1;

      await new Promise<void>((resolve) => {
        let timer: ReturnType<typeof setTimeout> | undefined;
        let set = this.ownerWaiters.get(space);
        if (!set) {
          set = new Set();
          this.ownerWaiters.set(space, set);
        }
        const done = () => {
          if (timer) clearTimeout(timer);
          set!.delete(done);
          if (set!.size === 0) this.ownerWaiters.delete(space);
          resolve();
        };
        set.add(done);
        timer = setTimeout(done, waitMs);
        timer.unref?.();
      });
    }
  }

  // --- Atomic 8-step claim protocol (issue #39, docs/HANDOFF.md) ----------------

  private markClaiming(space: string): () => void {
    this.claimingSpaces.set(space, (this.claimingSpaces.get(space) ?? 0) + 1);
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const next = (this.claimingSpaces.get(space) ?? 1) - 1;
      if (next <= 0) this.claimingSpaces.delete(space);
      else this.claimingSpaces.set(space, next);
    };
  }

  /**
   * Executes ONLY the atomic 8-step `space_owners` claim transaction (without acquisition/scan).
   * Used directly by `reconcileAbandonedCreations`, trash restores and their abandonment, and sweeper step 5.
   */
  async claimSpaceOnly(space: string, opts?: { fromAcquireSpace?: boolean }): Promise<ClaimSpaceResult> {
    if (this.state !== 'ready' || performance.now() >= this.localDeadlineMs) {
      return { won: false, reason: 'not_ready' };
    }
    const reqGen = this.podGeneration;
    const claimPodId = this.podId;
    const unmarkClaiming = this.markClaiming(space);

    try {
      return await this.claimSem.run(async () => {
        if (this.state !== 'ready' || reqGen !== this.podGeneration || performance.now() >= this.localDeadlineMs) {
          return { won: false, reason: 'not_ready' };
        }

        const client = await this.connectClaimClient();
        let lost: Error | undefined;
        const onError = (e: Error) => {
          lost ??= e;
        };
        client.on('error', onError);
        let begun = false;

        try {
          await client.query('BEGIN');
          begun = true;

          const res = await this.claimSpaceInTx(client, space, { ...opts, countedInClaiming: true });
          if (!res.won) {
            await client.query('ROLLBACK');
            begun = false;
            return res;
          }

          // Step 8: Commit and verify command === 'COMMIT'.
          const commitRes = await client.query('COMMIT');
          begun = false;
          if (commitRes.command !== 'COMMIT') {
            throw new Error('space_owners claim COMMIT did not succeed');
          }

          if (reqGen !== this.podGeneration || this.state !== 'ready' || performance.now() >= this.localDeadlineMs) {
            if (!this.isFencedState()) {
              await this.releaseSpaceOwnership(space, res.term, claimPodId).catch((err) => {
                this.log(`[cluster] failed to release post-commit claim for "${space}": ${err instanceof Error ? err.message : String(err)}`);
              });
            }
            return { won: false, reason: 'not_ready' };
          }

          this.spaceGenerationSeq += 1;
          const generation = this.spaceGenerationSeq;
          this.ownedSpaces.set(space, {
            space,
            podId: claimPodId,
            term: res.term,
            generation,
            state: 'acquiring',
            inFlight: 0,
          });
          this.ownerCache.delete(space);
          return { won: true, term: res.term, generation };
        } catch (err) {
          if (begun) {
            await client.query('ROLLBACK').catch((e: Error) => onError(e));
          }
          if ((err as { code?: string } | null)?.code === '55P03') {
            return { won: false, reason: 'lock_timeout' };
          }
          throw err;
        } finally {
          client.off('error', onError);
          client.release(lost);
        }
      });
    } finally {
      unmarkClaiming();
    }
  }

  /** Alias for `claimSpaceOnly`. */
  claimSpace(space: string): Promise<ClaimSpaceResult> {
    return this.claimSpaceOnly(space);
  }

  /**
   * Executes the atomic 8-step `space_owners` claim gates INSIDE a caller-owned transaction
   * (used by `claimSpaceOnly` and `reserveCreatingSpaceRow` so `spaces(creating=true)` + `space_owners` commit atomically).
   * Does not BEGIN/COMMIT/ROLLBACK; the caller rolls back if `won === false`.
   */
  async claimSpaceInTx(
    client: PoolClient,
    space: string,
    opts?: { fromAcquireSpace?: boolean; countedInClaiming?: boolean },
  ): Promise<
    | { won: true; term: bigint; podGeneration: number; podId: string }
    | { won: false; reason: Exclude<ClaimSpaceResult, { won: true }>['reason']; ownerPodId?: string }
  > {
    if (this.state !== 'ready' || performance.now() >= this.localDeadlineMs) {
      return { won: false, reason: 'not_ready' };
    }
    const reqGen = this.podGeneration;
    const claimPodId = this.podId;

    try {
      await client.query(CLAIM_LOCK_TIMEOUT_SQL);

      // Step 1: Shared boot lock (blocks during migrations, allows concurrent claims).
      const lockRes = await client.query<{ ok: boolean }>(
        `SELECT pg_try_advisory_xact_lock_shared(${BOOT_LOCK_ID_SQL}) AS ok`,
        [BOOT_LOCK_KEY],
      );
      if (!lockRes.rows[0]?.ok) {
        return { won: false, reason: 'busy' };
      }

      // Step 2: Ensure row exists before locking (closes concurrent-insert steal race).
      await client.query(
        `INSERT INTO space_owners (space_slug, pod_id, term)
         VALUES ($1, NULL, 0)
         ON CONFLICT (space_slug) DO NOTHING`,
        [space],
      );

      // Step 3: Lock space_owners FIRST (never before locking $me, so lock waits cannot block our heartbeat renew).
      const ownerRes = await client.query<{ pod_id: string | null; term: string }>(
        `SELECT pod_id, term FROM space_owners WHERE space_slug = $1 FOR UPDATE`,
        [space],
      );
      const current = ownerRes.rows[0];

      // Step 4: Verify prior owner (if any) is dead, or a stale self-owned row this pod no longer holds locally.
      if (current && current.pod_id !== null) {
        const otherClaimers = (this.claimingSpaces.get(space) ?? 0) > (opts?.countedInClaiming ? 1 : 0);
        const isStaleSelfRow =
          current.pod_id === claimPodId &&
          !this.ownedSpaces.has(space) &&
          !otherClaimers &&
          (opts?.fromAcquireSpace === true || !this.acquiringSpaces.has(space));
        if (!isStaleSelfRow) {
          const priorRes = await client.query<{ live: boolean }>(
            `SELECT (lease_until > now() AND fenced_at IS NULL) AS live
               FROM cluster_pods
              WHERE id = $1
              FOR SHARE`,
            [current.pod_id],
          );
          if (priorRes.rows[0]?.live === true) {
            return { won: false, reason: 'owned', ownerPodId: current.pod_id };
          }
        }
      }

      // Step 5: Transactional schema floor, Stage 2 instance lease, mode & version gate.
      const floor = await readAppliedFloor(client);
      const floorCmp = compareSchemaFloor(this.opts.me, floor);
      if (floorCmp < 0) {
        this.enterOutdated();
        return { won: false, reason: 'outdated' };
      }
      // This build's own migrations are not in yet.
      if (floorCmp > 0) return { won: false, reason: 'not_ready' };
      const stage2Lease = await client.query<{ holder_pod_id: string }>(
        `SELECT holder_pod_id FROM cluster_instance_lease
          WHERE id = 1 AND holder_pod_id IS NOT NULL AND lease_until > now()
          LIMIT 1`,
      );
      if (stage2Lease.rows.length > 0) {
        return { won: false, reason: 'mode_conflict' };
      }
      const otherPods = await client.query<{
        id: string;
        cluster_mode: string;
        code_version: string;
        migration_count: number;
        max_migration: string;
      }>(
        `SELECT id, cluster_mode, code_version, migration_count, max_migration
           FROM cluster_pods
          WHERE id <> $1 AND lease_until > now() AND fenced_at IS NULL`,
        [claimPodId],
      );
      for (const p of otherPods.rows) {
        if (p.cluster_mode !== 'active-active') {
          return { won: false, reason: 'mode_conflict' };
        }
        if (compareClusterVersion(podVersion(p), this.opts.me) > 0) {
          this.enterOutdated();
          return { won: false, reason: 'outdated' };
        }
      }

      // Step 6: Lock and verify candidate pod ($me) LAST (held only for microseconds).
      const meRes = await client.query(
        `SELECT 1 FROM cluster_pods
          WHERE id = $1
            AND lease_until > now()
            AND fenced_at IS NULL
            AND NOT draining
            AND NOT outdated
          FOR SHARE`,
        [claimPodId],
      );
      if (meRes.rows.length === 0) {
        return { won: false, reason: 'not_ready' };
      }

      // Step 7: Monotonic 5-source GREATEST(...) + 1 term update.
      const updated = await client.query<{ term: string }>(
        `UPDATE space_owners
            SET pod_id = $2,
                term = GREATEST(
                  space_owners.term,
                  COALESCE((SELECT term FROM cluster_instance_lease WHERE id = 1), 0),
                  COALESCE((SELECT MAX(lease_term) FROM page_file_generations WHERE space_slug = $1), 0),
                  COALESCE((SELECT MAX(lease_term) FROM page_inflight_writes WHERE space_slug = $1), 0),
                  COALESCE((SELECT MAX(lease_term) FROM cluster_accepted_hashes WHERE space_slug = $1), 0)
                ) + 1,
                claimed_at = now(),
                released_at = NULL
          WHERE space_slug = $1
          RETURNING term`,
        [space, claimPodId],
      );
      const term = BigInt(updated.rows[0]!.term);

      // Pre-commit fence check so a concurrent fence never commits a stale claim.
      if (reqGen !== this.podGeneration || this.podId !== claimPodId || this.state !== 'ready' || performance.now() >= this.localDeadlineMs) {
        return { won: false, reason: 'not_ready' };
      }
      return { won: true, term, podGeneration: reqGen, podId: claimPodId };
    } catch (err) {
      if ((err as { code?: string } | null)?.code === '55P03') {
        return { won: false, reason: 'lock_timeout' };
      }
      throw err;
    }
  }

  /**
   * Registers a space whose `space_owners` row was just claimed inside a creation reservation TX.
   * Returns `null` (and releases the claim if unfenced) if the pod fenced or changed generation concurrently.
   */
  registerCreatingSpace(space: string, term: bigint, expectedPodGen?: number, expectedPodId?: string): number | null {
    const valid =
      this.state === 'ready' &&
      performance.now() < this.localDeadlineMs &&
      (expectedPodGen === undefined || expectedPodGen === this.podGeneration) &&
      (expectedPodId === undefined || expectedPodId === this.podId);
    if (!valid) {
      if (!this.isFencedState()) {
        void this.releaseSpaceOwnership(space, term, expectedPodId ?? this.podId).catch((err) => {
          this.log(`[cluster] failed to release creating space "${space}": ${err instanceof Error ? err.message : String(err)}`);
        });
      }
      return null;
    }
    gitSync.setSpaceDraining(space, false);
    this.spaceGenerationSeq += 1;
    const generation = this.spaceGenerationSeq;
    this.ownedSpaces.set(space, {
      space,
      podId: this.podId,
      term,
      generation,
      state: 'acquiring',
      inFlight: 0,
    });
    this.ownerCache.delete(space);
    return generation;
  }

  /** Transitions a freshly created/restored space from `acquiring` to `owned` and broadcasts an owner hint. */
  promoteOwnedSpace(space: string, term: bigint): void {
    const owned = this.ownedSpaces.get(space);
    if (!owned || owned.term !== term || owned.podId !== this.podId) return;
    gitSync.setSpaceDraining(space, false);
    owned.state = 'owned';
    this.ownerCache.delete(space);
    const termPayload = owned.term <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(owned.term) : owned.term.toString();
    void poolQuery(`SELECT pg_notify('folio_bus', $1)`, [
      JSON.stringify({ type: 'owner', space, podId: owned.podId, term: termPayload }),
    ]).catch(() => undefined);
  }

  /**
   * Releases ownership of `space` in `space_owners` (preserving the row for monotonic `term`)
   * and broadcasts `NOTIFY folio_bus` `{"type":"owner","space":"<slug>","podId":null}`.
   */
  async releaseSpaceOwnership(space: string, term: bigint, ownerPodId: string = this.podId): Promise<void> {
    // Clear draining flag & per-space disposers here too so paths using drainSpace({ keepOwnership: true })
    // (e.g. deleteSpace) never leave gitSync.noteActivity permanently muted if the slug is later recreated.
    await this.registry.drainSpace(space, 2_000).catch(() => undefined);
    gitSync.setSpaceDraining(space, false);
    const owned = this.ownedSpaces.get(space);
    if (owned && owned.term === term && owned.podId === ownerPodId) this.forgetReleasedSpace(owned);
    this.ownerCache.delete(space);
    try {
      await poolQuery(
        `UPDATE space_owners
            SET pod_id = NULL, released_at = now()
          WHERE space_slug = $1 AND pod_id = $2 AND term = $3`,
        [space, ownerPodId, term.toString()],
      );
    } catch (err) {
      this.log(`[cluster] failed to release space ownership for "${space}" (term=${term}): ${err instanceof Error ? err.message : String(err)}`);
      throw err;
    }
    await poolQuery(`SELECT pg_notify('folio_bus', $1)`, [
      JSON.stringify({ type: 'owner', space, podId: null }),
    ]).catch(() => undefined);
  }

  /** Drops a space being released; its requests still running (that of deleteSpace included) stay counted until they end. */
  private forgetReleasedSpace(owned: OwnedSpace): void {
    if (owned.inFlight > 0) this.releasedInFlight.set(owned.space, (this.releasedInFlight.get(owned.space) ?? 0) + owned.inFlight);
    this.ownedSpaces.delete(owned.space);
  }

  // --- Per-space acquisition (single-flight, abortable) --------------------------

  async acquireSpace(space: string): Promise<OwnedSpace> {
    const existing = this.ownedSpaces.get(space);
    if (existing && existing.state === 'owned' && performance.now() < this.localDeadlineMs && this.state === 'ready') {
      return existing;
    }
    const inFlight = this.acquiringSpaces.get(space);
    if (inFlight) return inFlight;

    const p = this.acquireSpaceInner(space).finally(() => {
      if (this.acquiringSpaces.get(space) === p) this.acquiringSpaces.delete(space);
    });
    this.acquiringSpaces.set(space, p);
    return p;
  }

  private async acquireSpaceInner(space: string): Promise<OwnedSpace> {
    const claim = await this.claimSpaceOnly(space, { fromAcquireSpace: true });
    if (!claim.won) {
      throw new SpaceClaimLostError(space, claim.reason, claim.ownerPodId);
    }
    const owned = this.ownedSpaces.get(space);
    if (!owned || owned.term !== claim.term) {
      await this.releaseSpaceOwnership(space, claim.term).catch((err) => {
        this.log(`[cluster] failed to release aborted claim for "${space}": ${err instanceof Error ? err.message : String(err)}`);
      });
      throw new AcquisitionAborted();
    }

    const myPodGen = this.podGeneration;
    const abort = new AbortController();
    this.acquiringAborts.set(space, abort);

    const isStillAcquiring = () =>
      this.podGeneration === myPodGen &&
      this.state === 'ready' &&
      !abort.signal.aborted &&
      performance.now() < this.localDeadlineMs &&
      this.ownedSpaces.get(space)?.term === claim.term &&
      this.ownedSpaces.get(space)?.state === 'acquiring';

    const ctx: SpaceAcquireContext = {
      space,
      podId: owned.podId,
      term: owned.term,
      generation: owned.generation,
      signal: abort.signal,
      isStillAcquiring,
    };

    try {
      gitSync.setSpaceDraining(space, false);
      const runAcquire = this.hooks.acquireSpace
        ? () => this.hooks.acquireSpace!(space, ctx)
        : () =>
            acquireSingleSpace(space, ctx, {
              ...this.hooks.acquireOptions,
              registry: this.hooks.acquireOptions?.registry ?? this.registry,
            }).then(() => undefined);

      await runWithSpaceContext({ kind: 'space', space, term: owned.term, generation: owned.generation }, runAcquire);

      if (!isStillAcquiring()) {
        throw new AcquisitionAborted();
      }

      owned.state = 'owned';
      this.ownerCache.delete(space);
      const termPayload = owned.term <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(owned.term) : owned.term.toString();
      await poolQuery(`SELECT pg_notify('folio_bus', $1)`, [
        JSON.stringify({ type: 'owner', space, podId: owned.podId, term: termPayload }),
      ]).catch(() => undefined);

      return owned;
    } catch (err) {
      this.log(`[cluster] failed to acquire space "${space}": ${err instanceof Error ? err.message : String(err)}`);
      await this.registry.drainSpace(space).catch(() => undefined);
      if (this.podGeneration === myPodGen && this.state !== 'fenced' && this.ownedSpaces.get(space)?.term === claim.term) {
        await this.releaseSpaceOwnership(space, claim.term, owned.podId).catch((relErr) => {
          this.log(`[cluster] failed to release ownership after acquire error for "${space}": ${relErr instanceof Error ? relErr.message : String(relErr)}`);
        });
      } else if (this.ownedSpaces.get(space)?.term === claim.term) {
        this.ownedSpaces.delete(space);
      }
      throw err;
    } finally {
      if (this.acquiringAborts.get(space) === abort) this.acquiringAborts.delete(space);
    }
  }

  /**
   * Claims up to `limit` Git-connected spaces nobody owns: the periodic fetch runs only on an owner, so after a restart
   * they would be neither pulled nor pushed until somebody opened them. Random order: a space that cannot be
   * acquired does not hold back the others, and the pods spread the rest between them.
   */
  async acquireUnownedRemoteSpaces(limit: number): Promise<string[]> {
    if (!this.isServing()) return [];
    const rows = await poolQuery<{ slug: string }>(
      `SELECT s.slug
         FROM spaces s
        WHERE s.repo_url IS NOT NULL AND NOT s.creating AND NOT s.deleting
          AND NOT EXISTS (
            SELECT 1 FROM space_owners o
              JOIN cluster_pods p ON p.id = o.pod_id
             WHERE o.space_slug = s.slug AND p.lease_until > now() AND p.fenced_at IS NULL
          )
        ORDER BY random()
        LIMIT $1`,
      [limit],
    );
    const acquired: string[] = [];
    for (const { slug } of rows) {
      if (!this.isServing()) break;
      // A lost claim means another pod took it; acquireSpace logs any other failure.
      await this.acquireSpace(slug).then(
        () => acquired.push(slug),
        () => undefined,
      );
    }
    return acquired;
  }

  // --- Per-space graceful handover drain (steps 1-6) ----------------------------

  async drainSpace(space: string, opts: DrainSpaceOptions = {}): Promise<void> {
    const existingDrain = this.drainingSpaces.get(space);
    if (existingDrain) return existingDrain;

    const p = this.drainSpaceInner(space, opts).finally(() => {
      if (this.drainingSpaces.get(space) === p) this.drainingSpaces.delete(space);
    });
    this.drainingSpaces.set(space, p);
    return p;
  }

  private isFencedState(): boolean {
    return this.state === 'fenced';
  }

  private async drainSpaceInner(space: string, opts: DrainSpaceOptions): Promise<void> {
    const budgetMs = this.cfg.handoverTimeoutMs;
    const deadline = performance.now() + budgetMs;
    const remainingMs = () => Math.max(0, deadline - performance.now());

    // Abort and wait for any in-flight acquisition first.
    const acqAbort = this.acquiringAborts.get(space);
    if (acqAbort) acqAbort.abort();
    const acqPromise = this.acquiringSpaces.get(space);
    if (acqPromise) {
      await this.boundedWait(acqPromise, remainingMs());
    }

    const owned = this.ownedSpaces.get(space);
    if (!owned) return;
    const myPodGen = this.podGeneration;

    // Step 1: Mark draining, suppress new noteActivity, stop quiet & periodic fetch timers.
    owned.state = 'draining';
    this.ownerCache.delete(space);
    gitSync.setSpaceDraining(space, true);
    gitSync.stopSpaceTimers(space);

    // Step 2: Await in-flight requests/jobs (at most 20% of budget / 5 s, 40% at shutdown) and any in-flight performSync(space).
    const targetInFlight = opts.excludeCurrentInFlight ? 1 : 0;
    const step2Cap = this.shuttingDown ? Math.floor(budgetMs * 0.4) : Math.min(5_000, Math.floor(budgetMs * 0.2));
    await this.waitForInFlight(space, owned, targetInFlight, Math.min(step2Cap, remainingMs()));
    const inFlightTimedOut = owned.inFlight > targetInFlight;
    await gitSync.awaitInFlightSync(space, Math.min(5_000, Math.floor(budgetMs * 0.2), remainingMs()));
    if (this.podGeneration !== myPodGen || this.isFencedState()) return;

    // Steps 3-4: Run inside explicit space context so spaceFs, spaceTx, and lateWrite stay valid.
    // A room that could not be saved throws here: the space keeps its owner, and the next drain retries it.
    const assertReleasable = () => {
      if (this.shuttingDown && owned.inFlight > targetInFlight) {
        // Released now, the space could get a new owner while this request still writes; shutdownInner fences instead.
        throw new Error(`${owned.inFlight} request(s) still in flight`);
      }
    };
    const flushAndCommit = () => runWithSpaceContext({ kind: 'space', space, term: owned.term, generation: owned.generation }, async () => {
      if (this.hooks.drainSpaceWork) {
        await this.hooks.drainSpaceWork(space, owned, { forDelete: opts.forDelete, remainingMs });
        return;
      }

      // Step 3: Flush & close Yjs rooms for this space.
      await collab.flushSpace(space, remainingMs());
      if (this.podGeneration !== myPodGen || this.isFencedState()) return;

      // Step 4: Fixed lock order localMutex -> gitLock, verified handover commit (NO push), flush lateWrite retries.
      const dir = storage.getRepoDir(space);
      let shouldCommit = true;
      if (opts.forDelete) {
        shouldCommit = await spaceFs
          .stat(path.join(dir, '.git'))
          .then(() => true)
          .catch(() => false);
      }

      if (shouldCommit) {
        const mutexBudget = Math.max(100, remainingMs());
        await withLocalSpaceMutex(
          space,
          () =>
            withGitSpaceLock(space, async () => {
              try {
                await gitSync.recoverRepo(space, dir);
                await gitSync.commitVerified(space, dir, 'folio:update', gitSync.authorFor(space));
              } catch (err) {
                // Log and proceed to steps 5-6 so ownership is never leaked on commit error.
                // eslint-disable-next-line no-console
                console.error(`[git-sync] handover commitVerified failed for "${space}":`, err);
              }
              await lateWrite.flushPendingRetries(space, remainingMs()).catch((err) => {
                // eslint-disable-next-line no-console
                console.error(`[cluster] handover flushPendingRetries failed for "${space}":`, err);
              });
            }),
          mutexBudget,
        ).catch((err) => {
          // eslint-disable-next-line no-console
          console.error(`[cluster] handover lock/commit failed for "${space}":`, err);
        });
      } else {
        await lateWrite.flushPendingRetries(space, remainingMs()).catch(() => undefined);
      }
    });
    try {
      await flushAndCommit();
      // A request that ended during the flush may have written behind it.
      if (inFlightTimedOut && owned.inFlight <= targetInFlight) await flushAndCommit();
      if (!opts.keepOwnership) assertReleasable();
    } catch (err) {
      if (this.podGeneration === myPodGen && this.state === 'ready') await this.resumeOwnedSpace(owned);
      throw err;
    }

    if (this.podGeneration !== myPodGen || this.isFencedState()) return;
    if (opts.keepOwnership) return;

    // Step 5: Evict local space resources, per-space caches, and page_id_claims for (space, podId).
    await this.registry.drainSpace(space, Math.min(2_000, Math.max(200, remainingMs())));
    if (this.hooks.evictSpaceCaches) {
      await this.hooks.evictSpaceCaches(space);
    } else {
      storage.clearSpaceCachesForSpace(space);
      clearSpaceAppearanceCache(space);
    }
    await poolQuery(`DELETE FROM page_id_claims WHERE space_slug = $1 AND pod_id = $2`, [space, owned.podId]).catch((err) => {
      if (!isUndefinedTable(err)) {
        // eslint-disable-next-line no-console
        console.warn(`[cluster] failed to clear page_id_claims for "${space}":`, err instanceof Error ? err.message : err);
      }
    });
    // Again: shutdown may have started during the eviction.
    assertReleasable();
    gitSync.setSpaceDraining(space, false);
    this.forgetReleasedSpace(owned);

    // Step 6: Release space_owners row (preserving row & monotonic term) + NOTIFY folio_bus.
    await this.releaseSpaceOwnership(space, owned.term, owned.podId);
  }

  /** A drain that failed on a pod that keeps serving (space deletion): the space goes back to work instead of staying in 'draining'. */
  private async resumeOwnedSpace(owned: OwnedSpace): Promise<void> {
    if (this.ownedSpaces.get(owned.space) !== owned) return;
    gitSync.setSpaceDraining(owned.space, false);
    owned.state = 'owned';
    const row = await poolQueryOne<{ repo_url: string | null }>('SELECT repo_url FROM spaces WHERE slug = $1', [owned.space]).catch(() => undefined);
    if (row?.repo_url && this.ownedSpaces.get(owned.space) === owned) await gitSync.startPeriodicFetchForSpace(owned.space);
  }

  private async waitForInFlight(space: string, owned: OwnedSpace, target: number, timeoutMs: number): Promise<void> {
    if (owned.inFlight <= target || timeoutMs <= 0) return;
    await new Promise<void>((resolve) => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      let set = this.inFlightWaiters.get(space);
      if (!set) {
        set = new Set();
        this.inFlightWaiters.set(space, set);
      }
      const check = () => {
        if (owned.inFlight <= target) done();
      };
      const done = () => {
        if (timer) clearTimeout(timer);
        set!.delete(check);
        if (set!.size === 0) this.inFlightWaiters.delete(space);
        resolve();
      };
      set.add(check);
      timer = setTimeout(done, timeoutMs);
      timer.unref?.();
    });
  }

  private async boundedWait(promise: Promise<unknown>, timeoutMs: number): Promise<void> {
    if (timeoutMs <= 0) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timedOut = new Promise<void>((resolve) => {
      timer = setTimeout(resolve, timeoutMs);
      timer.unref?.();
    });
    try {
      await Promise.race([promise.catch(() => undefined), timedOut]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  private async drainAllOwnedSpaces(timeoutMs: number): Promise<void> {
    const spaces = [...this.ownedSpaces.keys(), ...this.acquiringSpaces.keys()];
    const unique = [...new Set(spaces)];
    if (unique.length === 0) return;

    const deadline = performance.now() + timeoutMs;
    const queue = [...unique];
    const workers = Array.from({ length: Math.min(MAX_CONCURRENT_DRAINS, queue.length) }, async () => {
      while (queue.length > 0 && performance.now() < deadline) {
        const space = queue.shift();
        if (!space) break;
        await this.drainSpace(space).catch((err) => {
          this.log(`[cluster] drain of "${space}" failed: ${err instanceof Error ? err.message : String(err)}`);
        });
      }
    });
    await this.boundedWait(Promise.all(workers), Math.max(0, deadline - performance.now()));
  }

  // --- Fencing ------------------------------------------------------------------

  fencePod(reason: string): void {
    if (this.state === 'fenced' || this.state === 'stopped') return;
    const oldPod = this.podId;
    this.podGeneration += 1;
    this.registeredPodGen = null;
    this.state = 'fenced';
    this.awaitingMigrations = false;
    this.localDeadlineMs = 0;
    this.fencesCount += 1;
    this.log(`[cluster] fencing active-active pod ${oldPod}: ${reason}`);

    // Synchronously abort acquisitions and drop owned spaces WITHOUT persisting rooms.
    for (const abort of this.acquiringAborts.values()) abort.abort();
    this.acquiringAborts.clear();
    this.acquiringSpaces.clear();
    this.ownedSpaces.clear();
    this.ownerCache.clear();
    this.wakeReleasedWait?.();

    const myGen = this.podGeneration;
    const oldClient = this.client;
    this.client = null;

    this.fencePromise = (async () => {
      await this.fenceLocalOnly(reason);
      if (oldClient) this.dropClient(oldClient);
      await Promise.race([
        this.q(`UPDATE cluster_pods SET fenced_at = now(), lease_until = now() WHERE id = $1`, [oldPod]).catch(() => undefined),
        sleep(2_000),
      ]);
      if (this.podGeneration === myGen) {
        await this.reregister(myGen);
      }
    })().catch((err) => {
      this.log(`[cluster] fence cleanup of ${oldPod} failed: ${err instanceof Error ? err.message : String(err)}`);
    });
  }

  private async fenceLocalOnly(reason: string, timeoutMs = 5_000): Promise<void> {
    const localHook = this.hooks.fenceLocal
      ? () => this.hooks.fenceLocal!(reason)
      : () => {
          collab.fenceAllRooms();
          gitSync.cancelAllQuietTimers();
          gitSync.stopAllPeriodicFetch();
          lateWrite.discardPendingRetries();
          storage.clearSpaceCaches();
          clearSpaceAppearanceCache();
        };

    const work = Promise.all([
      this.registry.drainAll(timeoutMs),
      Promise.resolve()
        .then(localHook)
        .catch((err) => this.log(`[cluster] local fence hook failed: ${String(err)}`)),
    ]);
    await this.boundedWait(work, timeoutMs);
  }

  async fenceSettled(): Promise<void> {
    await this.fencePromise;
  }

  private async reregister(myGen: number): Promise<void> {
    let attempt = 0;
    const isStopping = (): boolean => this.stopped || this.shuttingDown || this.shutdownPromise !== null;
    while (!isStopping() && this.state === 'fenced' && this.podGeneration === myGen) {
      const delayMs = Math.min(REREGISTER_BASE_MS * 2 ** attempt, REREGISTER_MAX_MS);
      attempt += 1;
      try {
        await this.q('SELECT 1');
        if (isStopping()) return;
        const fp = await this.q<{ secret_fingerprint: string }>('SELECT secret_fingerprint FROM cluster_meta WHERE id = 1').catch((err) => {
          if (isUndefinedTable(err)) return { rows: [], rowCount: 0 };
          throw err;
        });
        if (isStopping()) return;
        const stored = fp.rows[0]?.secret_fingerprint;
        if (stored && this.cfg.secretFingerprint && stored !== this.cfg.secretFingerprint) {
          this.log('[cluster] FOLIO_SECRET no longer matches the cluster; staying fenced');
          await sleep(delayMs);
          continue;
        }
        const floor = await readAppliedFloor(this.qq);
        if (isStopping()) return;
        this.podId = randomUUID();
        const registered = await this.registerPod();
        if (!registered) throw new Error('cluster_pods active-active schema not ready');
        const live = await readLivePods(this.qq, this.podId);
        if (isStopping() || this.state !== 'fenced' || this.podGeneration !== myGen) return;
        this.renewPaused = false;
        const superseded = isSuperseded(this.opts.me, floor, live);
        if (superseded) {
          this.state = 'outdated';
          await this.q(`UPDATE cluster_pods SET outdated = true, draining = true WHERE id = $1`, [this.podId]).catch(() => undefined);
        } else if (compareSchemaFloor(this.opts.me, floor) > 0) {
          this.state = 'starting';
          this.awaitingMigrations = true;
        } else {
          this.enterReady();
        }
        if (isStopping()) return;
        this.log(`[cluster] re-registered active-active pod ${this.podId} (${this.state})`);
        void this.tick();
        return;
      } catch {
        this.dropClient();
        if (isStopping()) return;
        await sleep(delayMs);
      }
    }
  }

  // --- Graceful pod shutdown (SIGTERM) ------------------------------------------

  shutdown(): Promise<{ clean: boolean }> {
    this.shuttingDown = true;
    if (this.shutdownPromise) return this.shutdownPromise;
    this.shutdownPromise = this.shutdownInner();
    return this.shutdownPromise;
  }

  /** Marks the pod draining locally and in PG so readiness and peers stop routing new work before teardown. */
  async beginDraining(): Promise<void> {
    this.shuttingDown = true;
    if (this.state === 'stopped' || this.state === 'fenced' || this.state === 'draining') return;
    this.state = 'draining';
    this.awaitingMigrations = false;
    await this.q(`UPDATE cluster_pods SET draining = true WHERE id = $1`, [this.podId]).catch(() => undefined);
  }

  private async shutdownInner(): Promise<{ clean: boolean }> {
    if (this.state === 'stopped') return { clean: true };
    const myPodId = this.podId;
    const startGen = this.podGeneration;
    const deadline = performance.now() + this.cfg.handoverTimeoutMs;
    // A fence empties ownedSpaces without saving anything: that is not a handover.
    const mustFence = () =>
      this.podGeneration !== startGen || this.isFencedState() || this.ownedSpaces.size > 0 || this.acquiringSpaces.size > 0;
    await this.beginDraining();

    await this.drainAllOwnedSpaces(this.cfg.handoverTimeoutMs);
    if (this.releasedInFlight.size > 0 && !mustFence()) {
      const ended = new Promise<void>((resolve) => {
        this.wakeReleasedWait = resolve;
      });
      await this.boundedWait(ended, deadline - performance.now());
    }

    let clean = !mustFence() && this.releasedInFlight.size === 0;
    if (clean) {
      await this.registry.drainAll(Math.min(5_000, this.cfg.handoverTimeoutMs));
      this.stopped = true;
      this.registeredPodGen = null;
      this.clearTimers();
      await this.renewInFlight;
      // The watchdog and the last renewal can still fence the pod during these two waits.
      clean = !mustFence();
    }

    if (!clean) {
      // Handover exceeded budget or pod fenced meanwhile — fence locally first, mark fenced in PG, exit hard.
      this.log(
        `[cluster] shutdown handover incomplete (${this.ownedSpaces.size} owned, ${this.acquiringSpaces.size} acquiring, ` +
          `${this.releasedInFlight.size} released with requests in flight); fencing locally`,
      );
      this.stopped = true;
      this.registeredPodGen = null;
      this.clearTimers();
      this.podGeneration += 1;
      this.state = 'fenced';
      this.localDeadlineMs = 0;
      for (const abort of this.acquiringAborts.values()) abort.abort();
      this.acquiringAborts.clear();
      this.acquiringSpaces.clear();
      this.ownedSpaces.clear();
      this.ownerCache.clear();
      await this.fenceLocalOnly('handover_timeout', Math.min(2_000, this.cfg.handoverTimeoutMs));
      await Promise.race([
        this.q(`UPDATE cluster_pods SET fenced_at = now(), draining = true, lease_until = now() WHERE id = $1`, [myPodId]).catch(() => undefined),
        sleep(2_000),
      ]);
      this.dropClient();
      this.hooks.onHardExit?.();
      return { clean: false };
    }

    await this.q(`UPDATE cluster_pods SET draining = true, lease_until = now() WHERE id = $1`, [myPodId]).catch(() => undefined);
    this.localDeadlineMs = 0;
    this.state = 'stopped';
    this.dropClient();
    return { clean: true };
  }

  private clearTimers(): void {
    clearInterval(this.renewTimer);
    clearInterval(this.watchdogTimer);
    clearTimeout(this.kickTimer);
    this.renewTimer = undefined;
    this.watchdogTimer = undefined;
    this.kickTimer = undefined;
  }

  // --- Test helpers -------------------------------------------------------------

  /** Simulates SIGKILL: stops timers and drops socket without releasing leases or spaces. */
  async kill(): Promise<void> {
    this.stopped = true;
    this.registeredPodGen = null;
    this.clearTimers();
    for (const abort of this.acquiringAborts.values()) abort.abort();
    await this.renewInFlight;
    if (this.fencePromise) await this.boundedWait(this.fencePromise, 2_000);
    this.dropClient();
    this.ownedSpaces.clear();
    this.ownerCache.clear();
    this.localDeadlineMs = 0;
    this.state = 'stopped';
  }

  /** Simulates a hung renew socket so the local monotonic watchdog alone must fence. */
  freezeRenew(frozen: boolean): void {
    this.renewPaused = frozen;
  }
}
