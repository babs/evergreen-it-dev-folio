// Must stay the first import: error reporting is initialised before the modules it instruments (server/instrument.ts).
import './instrument.js';
import Fastify from 'fastify';
import { SERVER_PORT } from '../shared/contracts.js';
import { loadEnv } from './env.js';
import * as storage from './storage.js';
import { clearSpaceAppearanceCache } from './spaceAppearance.js';
import * as collab from './collab.js';
import { instanceNewPageMode } from './newPageMode.js';
import { startReviewReminders, stopReviewReminders } from './verification.js';
import * as notificationSocket from './notifications/socket.js';
import { startTreeSignal, stopTreeSignal } from './treeSignal.js';
import * as assistantRuns from './assistant/runs.js';
import { cleanupCodexRunRoot, fenceCodexRuns, shutdownCodexRuns } from './assistant/codexHome.js';
import { shutdownCodexLogins } from './assistant/codexLogin.js';
import { setCodexRunMcpPort } from './assistant/codexRunMcp.js';
import { parseMcpJwtConfig } from './mcpJwt.js';
import { syncEnvProviders } from './auth/providers.js';
import { requestLogSerializers } from './logRedaction.js';
import { importJsonIfNeeded } from './auth/importJson.js';
import { settlePendingRestores } from './trash/service.js';
import { closePool, ensurePgReachable, getPool, newClusterLeaseClient } from './db/pool.js';
import { getLocalSchemaVersion, migrateOnClient } from '../db/migrate.js';
import { withBootLock } from './bootLock.js';
import { closeRedis } from './db/redis.js';
import { ensureAskpassScript, migrateLegacyGitCredentials } from './gitCredentials.js';
import * as gitSync from './gitSync.js';
import { flushAllPendingSyncs, startPeriodicFetchForAllSpaces, stopAllPeriodicFetch } from './gitSync.js';
import { stopGitTreeCache } from './gitTree.js';
import { runBootScan } from './bootScan.js';
import { isDemoMode } from './demo.js';
import { createTrustedClientIdentityExtractor, parseTrustProxy } from './trustProxy.js';
import { flushSentry } from './sentry.js';
import * as cluster from './cluster/index.js';
import { parseClusterConfig } from './cluster/config.js';
import { checkMountOptions } from './cluster/mountCheck.js';
import {
  checkSecretFingerprint,
  ClusterCoordinator,
  runClusterBootMigrations,
  type CoordinatorHooks,
  type DrainContext,
} from './cluster/coordinator.js';
import { acquireAllSpaces, reconcileAbandonedCreations, reconcileDeletingSpacesOnOffBoot } from './cluster/recovery.js';
import { closeAllRelayedCollabSockets, closeAllRelayedHttpStreams } from './cluster/relay.js';
import { activeRequestCount, registerProbesAndGate, type Readiness } from './cluster/httpGate.js';
import { discardPendingRetries, flushPendingRetries, installRepoWriteHook } from './cluster/lateWrite.js';
import { compareSchemaFloor, readAppliedFloor, type ClusterVersion } from './cluster/version.js';
import { ActiveActiveCoordinator } from './cluster/spaceOwners.js';
import { MtlsManager } from './cluster/mtls.js';
import { createInternalServer, type InternalServerHandle } from './cluster/internalServer.js';
import { registerInternalRpcRoutes, setInternalRpcTransport } from './cluster/internalRpc.js';
import { registerActiveActiveRouting, registerInternalRouteGuard } from './cluster/routeConfig.js';
import { runSweeperWithLock } from './cluster/sweeper.js';
import { REPOS_DIR } from './reposDir.js';
import { closeAllWarmSlots } from './assistant/warmSlots.js';
import { invalidatePublicSiteCache } from './publicSites.js';
import { backfillTrashFromDisk } from './trash/backfill.js';
import { configureAppBase, registerAppRoutes } from './appRoutes.js';
import { releaseStaleLocksAtBoot } from './gitLocks.js';
import { finishRunningGit } from './git.js';

loadEnv();

// FOLIO_CLUSTER_MODE and friends (server/cluster/config.ts): a bad value stops the process here, before anything starts.
const clusterConfig = parseClusterConfig();
cluster.configureCluster(clusterConfig);
let coordinator: ClusterCoordinator | null = null;
let aaCoordinator: ActiveActiveCoordinator | null = null;
let internalServer: InternalServerHandle | null = null;
let mtlsManager: MtlsManager | null = null;

// `PORT` overrides the shared SERVER_PORT contract for THIS process only — used to run a
// second, disposable instance for smoke-testing while another one (e.g. `npm run dev`) is
// already bound to the default port. The contract itself (and the web dev proxy) is untouched.
const PORT = process.env.PORT ? Number(process.env.PORT) : SERVER_PORT;

// TRUST_PROXY (server/trustProxy.ts): in active-active mode, use the strict validated CIDR list.
const trustProxy =
  clusterConfig.mode === 'active-active' ? clusterConfig.trustProxyCidrs : parseTrustProxy(process.env.TRUST_PROXY);
// Fail fast if FOLIO_MCP_JWT_* is partially or unsafely configured.
parseMcpJwtConfig();
// Same as `logger: true`, except OAuth callback query strings (one-time codes) are redacted — see logRedaction.ts.
const app = Fastify({ logger: { level: 'info', serializers: requestLogSerializers }, trustProxy });
configureAppBase(app);

let shuttingDown = false;
let schemaOutdatedMode = false;

/** PostgreSQL answers within 2 s. */
async function pgReachable(): Promise<boolean> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<boolean>((resolve) => {
    timer = setTimeout(() => resolve(false), 2_000);
  });
  const ping = getPool()
    .query('SELECT 1')
    .then(() => true, () => false);
  const ok = await Promise.race([ping, timeout]);
  clearTimeout(timer);
  return ok;
}

async function readiness(): Promise<Readiness> {
  if (!cluster.isClusterMode()) {
    if (shuttingDown) return { status: 503, body: { ok: false, mode: 'single', reason: 'shutting_down' } };
    if (!(await pgReachable())) return { status: 503, body: { ok: false, mode: 'single', reason: 'database_unreachable' } };
    return { status: 200, body: { ok: true, mode: 'single' } };
  }
  if (clusterConfig.mode === 'active-active') {
    if (shuttingDown) return { status: 503, body: { ok: false, mode: 'active-active', reason: 'shutting_down' } };
    const aa = aaCoordinator;
    if (!aa) return { status: 503, body: { ok: false, mode: 'active-active', state: 'outdated', reason: 'schema_outdated' } };
    if (!aa.isServing()) {
      return {
        status: 503,
        body: {
          ok: false,
          mode: 'active-active',
          podId: aa.podId,
          state: aa.state,
          reason: aa.state === 'ready' ? 'lease_deadline' : `state_${aa.state}`,
        },
      };
    }
    if (!(await pgReachable())) {
      return { status: 503, body: { ok: false, mode: 'active-active', podId: aa.podId, state: aa.state, reason: 'database_unreachable' } };
    }
    return { status: 200, body: { ok: true, mode: 'active-active', podId: aa.podId, state: 'ready' } };
  }
  const c = coordinator;
  if (!c) return { status: 503, body: { ok: false, mode: 'hot-standby', state: 'outdated', reason: 'schema_outdated' } };
  if (!c.isServing()) return { status: 503, body: { ok: false, mode: 'hot-standby', podId: c.podId, state: c.state, reason: c.state === 'active' ? 'lease_deadline' : `state_${c.state}` } };
  if (!(await pgReachable())) return { status: 503, body: { ok: false, mode: 'hot-standby', podId: c.podId, state: c.state, reason: 'database_unreachable' } };
  return { status: 200, body: { ok: true, mode: 'hot-standby', podId: c.podId, term: String(c.term), role: 'active' } };
}

async function listenAndAttach(): Promise<void> {
  await app.listen({ port: PORT, host: process.env.NODE_ENV === 'production' ? '0.0.0.0' : '127.0.0.1' });
  const address = app.server.address();
  if (address && typeof address === 'object') setCodexRunMcpPort(address.port);
  if (clusterConfig.mode === 'active-active' && aaCoordinator) {
    const aa = aaCoordinator;
    collab.attachToServer(app.server, {
      extractClientIdentity: createTrustedClientIdentityExtractor(clusterConfig.trustProxyCidrs),
      getOwnedSpaceLease: (space) => {
        const owned = aa.getOwnedSpace(space);
        return owned && owned.state === 'owned' ? { term: owned.term, generation: owned.generation } : null;
      },
      enterInFlight: (space) => aa.enterInFlight(space),
      leaveInFlight: (space) => aa.leaveInFlight(space),
    });
  } else {
    collab.attachToServer(app.server);
  }
  // Round 31: a second 'upgrade' listener — the /events socket. Both return
  // early for a path that is not theirs, so the order here does not matter (see notifications/socket.ts).
  notificationSocket.attachToServer(app.server);
}

async function main(): Promise<void> {
  registerProbesAndGate(app, readiness, () => (schemaOutdatedMode ? 'outdated' : cluster.clusterState()));
  if (clusterConfig.mode === 'active-active') return mainActiveActive();
  if (clusterConfig.mode === 'hot-standby') return mainCluster();
  // PostgreSQL is the core database (DEV-PLAN round 4): fail fast with a clear hint rather
  // than limping along and failing confusingly on the first request.
  await ensurePgReachable().catch((err: Error) => {
    throw new Error(`${err.message}\n(server refusing to start — Folio's storage layer requires PostgreSQL)`);
  });
  // Another process starting on the same database (rolling update, crash loop, replica) waits here for this one's
  // migrations and registry, and the other way round (server/bootLock.ts). Only PostgreSQL, local files and local git
  // run inside: no Redis, no routes, no askpass. Page indexing (runBootScan) runs after listen, outside the lock.
  const spacesToIndex = await withBootLock(getPool(), async (signal, client) => {
    await migrateOnClient(client, signal);
    signal.throwIfAborted();
    // A `running` ai_runs row with no in-memory RunState behind it (runs.ts) is
    // a run this process died mid-turn — mark it `error` so it doesn't sit
    // "running" forever after a restart (05.09.2026, continuous runs).
    await assistantRuns.recoverAfterRestart();
    signal.throwIfAborted();
    // Single sign-on providers defined in the environment (FOLIO_OIDC_<SLUG>_*, FOLIO_SAML_<SLUG>_*, GOOGLE_*) -> auth_providers rows.
    await syncEnvProviders().catch((err) => app.log.error({ err: err instanceof Error ? err.message : err }, 'sso: syncing providers from the environment failed'));
    signal.throwIfAborted();
    // Clean up any already-abandoned creating=true reservations before prepareSpacesRegistry inspects data/repos.
    await reconcileAbandonedCreations('off', { signal, db: client }).catch((err) =>
      app.log.error({ err: err instanceof Error ? err.message : err }, 'boot: reconciling abandoned space creations failed'),
    );
    signal.throwIfAborted();
    // Finish any interrupted deleting=true spaces so deleted page text never lingers in pages_index.
    await reconcileDeletingSpacesOnOffBoot({
      db: client,
      signal,
      log: (m) => app.log.error(m),
    }).catch((err) =>
      app.log.error({ err: err instanceof Error ? err.message : err }, 'boot: reconciling deleting spaces failed'),
    );
    signal.throwIfAborted();
    await migrateLegacyGitCredentials().catch((err) =>
      app.log.error({ err: err instanceof Error ? err.message : err }, 'boot: migrating legacy git credentials failed'),
    );
    signal.throwIfAborted();
    // Migrates any leftover data/spaces/<slug> into data/repos/<slug> (git-initializing it) and registers every
    // data/repos dir not yet in the `spaces` table (round 3). The one-shot JSON import inserts space_members rows
    // with a foreign key on spaces(slug), so the registry must exist by the time it runs.
    //
    // Incident 15.09: boot used to await the WHOLE scan (every space's pages) before app.listen, in one unguarded
    // loop; a single space's scan that threw killed the process before it opened its port, on every restart. Now
    // only the registry (fast, and what importJsonIfNeeded/periodic fetch/collab lookups need) runs before listen;
    // page indexing runs after, per space and isolated — see server/bootScan.ts.
    // Restores a stopped process left half done, before anything scans, commits or adopts a directory.
    await settlePendingRestores();
    signal.throwIfAborted();
    const slugs = await storage.prepareSpacesRegistry();
    signal.throwIfAborted();
    await importJsonIfNeeded();
    return slugs;
  });
  // A Codex run directory left by a crash may still hold a user's auth.json: gone before anything can start.
  await cleanupCodexRunRoot();

  await registerAppRoutes(app, { skipBootBackfill: false, includeSpa: process.env.NODE_ENV === 'production' });

  await ensureAskpassScript();
  // Before anything syncs or commits: lock files a killed git left on the volume (server/gitLocks.ts).
  await releaseStaleLocksAtBoot(spacesToIndex);
  await startPeriodicFetchForAllSpaces();

  instanceNewPageMode(); // reads FOLIO_NEW_PAGE_MODE now so a bad value is warned about at boot
  collab.initCollab();
  startReviewReminders();

  if (isDemoMode() && trustProxy === false) {
    app.log.warn('demo mode without TRUST_PROXY: behind a reverse proxy every visitor shares one IP, so the login rate limit (10/min) is shared by all. Set TRUST_PROXY=true.');
  }
  await listenAndAttach();
  // The sidebar's live "tree changed" signal rides on that same socket — see server/treeSignal.ts.
  // Not awaited past its first attempt and never fatal: without it the sidebar still refetches on focus and by the poll.
  await startTreeSignal();

  // Deliberately not awaited: the server is up and serving while this catches up.
  void runBootScan(spacesToIndex);
}

// --- active-active (issue #39, stage 3: server/cluster) -------------------------

async function mainActiveActive(): Promise<void> {
  const cfg = clusterConfig;
  app.log.warn('[cluster] active-active mode is EXPERIMENTAL');
  await checkMountOptions(REPOS_DIR, cfg.mountCheck);
  await ensurePgReachable().catch((err: Error) => {
    throw new Error(`${err.message}\n(server refusing to start: active-active requires PostgreSQL)`);
  });
  installRepoWriteHook();
  const me: ClusterVersion = { ...(await getLocalSchemaVersion()), codeVersion: cfg.codeVersion };
  const pool = getPool();
  const budgetMs = cfg.handoverTimeoutMs + cfg.leaseTtlMs + 5_000;

  // The database already carries a migration this build does not know: probes only, for good.
  if (compareSchemaFloor(me, await readAppliedFloor(pool)) < 0) return startSchemaOutdated();
  await checkSecretFingerprint(pool, cfg.secretFingerprint!, null);

  let aa: ActiveActiveCoordinator | null = null;
  const mtls = new MtlsManager({
    mtls: cfg.mtls!,
    podId: () => aa?.podId ?? '',
    leaseMarginMs: cfg.leaseMarginMs,
    publishRotation: async (_podId, newFp) => {
      if (aa) await aa.publishCertRotation(newFp);
    },
    log: (m) => app.log.info(m),
  });
  mtlsManager = mtls;

  const runMigrations = (onRefuse?: () => Promise<void>) =>
    runClusterBootMigrations({
      pool,
      me,
      secretFingerprint: cfg.secretFingerprint,
      selfPodId: () => aa?.podId ?? null,
      syncEnvProviders: () =>
        syncEnvProviders().catch((err) =>
          app.log.error({ err: err instanceof Error ? err.message : err }, 'sso: syncing providers from the environment failed'),
        ),
      budgetMs,
      mode: 'active-active',
      ...(onRefuse ? { onRefuse } : {}),
    });

  const jobIntervalMs = Math.max(cfg.leaseTtlMs, 10_000);
  const UNOWNED_GIT_SPACES_INTERVAL_MS = 60_000;
  const UNOWNED_GIT_SPACES_PER_TICK = 25;
  const startPodMaintenanceJobs = (): void => {
    if (shuttingDown || !aa) return;
    if (!aa.registry.has('sweeper')) {
      const sweeperTimer = setInterval(() => {
        if (shuttingDown || !aa || !aa.isServing()) return;
        void runSweeperWithLock(undefined, aa.podId, {
          mode: 'active-active',
          claimHooks: {
            claimSpaceOnly: (space) => aa!.claimSpaceOnly(space),
            releaseSpaceOwnership: (space, term) => aa!.releaseSpaceOwnership(space, term),
          },
        }).catch((err) => app.log.error({ err: err instanceof Error ? err.message : err }, '[cluster] sweeper tick failed'));
      }, jobIntervalMs);
      sweeperTimer.unref?.();
      aa.registry.register('sweeper', () => clearInterval(sweeperTimer));
    }
    if (!aa.registry.has('reconcile-abandoned-creations')) {
      const reconcileTimer = setInterval(() => {
        if (shuttingDown || !aa || !aa.isServing()) return;
        // reconcileAbandonedCreations('active-active') acquires runWithSingleRunnerLock internally.
        void reconcileAbandonedCreations('active-active', {
          claimSpaceOnly: (space) => aa!.claimSpaceOnly(space),
          releaseSpaceOwnership: (space, term) => aa!.releaseSpaceOwnership(space, term),
        }).catch((err) => app.log.error({ err: err instanceof Error ? err.message : err }, '[cluster] abandoned creations reconciler failed'));
      }, jobIntervalMs);
      reconcileTimer.unref?.();
      aa.registry.register('reconcile-abandoned-creations', () => clearInterval(reconcileTimer));
    }
    if (!aa.registry.has('unowned-git-spaces')) {
      let running = false;
      const unownedTimer = setInterval(() => {
        if (shuttingDown || running || !aa) return;
        running = true;
        void aa
          .acquireUnownedRemoteSpaces(UNOWNED_GIT_SPACES_PER_TICK)
          .catch((err) => app.log.error({ err: err instanceof Error ? err.message : err }, '[cluster] acquiring unowned Git spaces failed'))
          .finally(() => {
            running = false;
          });
      }, UNOWNED_GIT_SPACES_INTERVAL_MS);
      unownedTimer.unref?.();
      aa.registry.register('unowned-git-spaces', () => clearInterval(unownedTimer));
    }
  };

  aa = new ActiveActiveCoordinator({
    config: cfg,
    me,
    addr: cfg.advertiseAddr!,
    certFp: mtls.certFp,
    newClient: newClusterLeaseClient,
    log: (m) => app.log.info(m),
    hooks: {
      fenceLocal: () => fenceLocal(),
      runMigrations: () => runMigrations(),
      onReady: () => {
        if (shuttingDown || !aa || aa.state !== 'ready') return;
        collab.startBackupPruning();
        startReviewReminders();
        void startTreeSignal().catch((err) => app.log.error({ err: err instanceof Error ? err.message : err }, '[cluster] treeSignal restart failed'));
        startPodMaintenanceJobs();
      },
      onHardExit: () => process.exit(1),
    },
  });
  aaCoordinator = aa;
  cluster.setClusterRuntime(aa);
  setInternalRpcTransport({ mtls, coordinator: aa, handoverTimeoutMs: cfg.handoverTimeoutMs });

  mtls.bindBus((listener) => aa!.onBusMessage(listener));
  aa.onBusMessage((msg) => {
    if (msg.type === 'invalidate') {
      if (msg.kind === 'public-site') invalidatePublicSiteCache();
      if (msg.kind === 'appearance') clearSpaceAppearanceCache();
    }
  });

  let registered = await aa.registerPod(cfg.advertiseAddr!, mtls.certFp);
  let olderState: 'clear' | 'superseded' = 'clear';
  if (registered) {
    aa.startLoops();
    mtls.startRotationWatcher();
    olderState = await aa.waitForOlderPods(budgetMs);
  }

  let migrationsApplied = false;
  if (olderState !== 'superseded') {
    const result = await runMigrations(() => aa!.abortBoot());
    if (result === 'hard_outdated') {
      await aa.kill();
      aaCoordinator = null;
      cluster.setClusterRuntime(null);
      setInternalRpcTransport(null);
      mtls.close();
      mtlsManager = null;
      return startSchemaOutdated();
    }
    migrationsApplied = result === 'applied';
    if (migrationsApplied) {
      await withBootLock(pool, async (signal) => {
        signal.throwIfAborted();
        await migrateLegacyGitCredentials().catch((err) =>
          app.log.error({ err: err instanceof Error ? err.message : err }, 'boot: migrating legacy git credentials failed'),
        );
        signal.throwIfAborted();
        await storage.prepareSpacesRegistry();
        signal.throwIfAborted();
        await importJsonIfNeeded();
        signal.throwIfAborted();
        await backfillTrashFromDisk().catch((err) =>
          app.log.error({ err: err instanceof Error ? err.message : err }, '[trash] boot backfill failed'),
        );
      });
    }
  }

  if (!registered) {
    registered = await aa.registerPod(cfg.advertiseAddr!, mtls.certFp);
    if (!registered) {
      throw new Error('[cluster] active-active pod registration failed after migrations');
    }
    aa.startLoops();
    mtls.startRotationWatcher();
  }

  if (migrationsApplied && olderState !== 'superseded') {
    await cleanupCodexRunRoot();
  }

  const getOwnedSpaceLease = (space: string) => {
    const owned = aa!.getOwnedSpace(space);
    return owned && owned.state === 'owned' ? { term: owned.term, generation: owned.generation } : null;
  };

  // Dedicated mutual-TLS + HMAC internal listener (zero probes, zero SPA).
  const intSrv = createInternalServer({
    mtls,
    podId: () => aa!.podId,
    onCollabUpgrade: (req, socket, head, meta) =>
      collab.handleInternalCollabUpgrade(req, socket, head, meta, {
        getOwnedSpaceLease,
        enterInFlight: (space) => aa!.enterInFlight(space),
        leaveInFlight: (space) => aa!.leaveInFlight(space),
      }),
  });
  internalServer = intSrv;
  configureAppBase(intSrv.app);
  registerInternalRouteGuard(intSrv.app, aa);
  registerInternalRpcRoutes(intSrv.app, {
    getOwnedSpaceLease,
    enterInFlight: (space) => aa!.enterInFlight(space),
    leaveInFlight: (space) => aa!.leaveInFlight(space),
  });
  await registerAppRoutes(intSrv.app, { skipBootBackfill: true, isInternal: true });
  await intSrv.listen(cfg.internalPort, cfg.internalBind);

  // Public listener with pre-claim authz and streaming HTTP relay.
  registerActiveActiveRouting(app, {
    coordinator: aa,
    mtls,
    handoverTimeoutMs: cfg.handoverTimeoutMs,
  });
  await registerAppRoutes(app, { skipBootBackfill: true, includeSpa: process.env.NODE_ENV === 'production' });

  instanceNewPageMode();
  collab.initCollab({ startPruning: false });
  await listenAndAttach();

  const initialState = migrationsApplied && olderState !== 'superseded' ? 'ready' : 'outdated';
  if (initialState === 'ready') {
    collab.startBackupPruning();
    startReviewReminders();
    await startTreeSignal();
    // Periodic cluster-wide single-runner maintenance jobs (restarted on post-fence/outdated recovery via onReady).
    startPodMaintenanceJobs();
  }
  app.log.info(`[cluster] active-active pod ${aa.podId} (${me.codeVersion}, ${me.maxMigration}) joining as ${initialState}`);
  await aa.start(initialState);
}

// --- hot standby (issue #39, stage 2: server/cluster) ---------------------------

function waitUntil(cond: () => boolean, budgetMs: number): Promise<void> {
  return new Promise((resolve) => {
    const deadline = performance.now() + budgetMs;
    const poll = () => {
      if (cond() || performance.now() >= deadline) resolve();
      else setTimeout(poll, 50).unref();
    };
    poll();
  });
}

/** Handover drain steps 2-7 (spec §7): everything is bounded by the drain deadline, the lease keeps renewing meanwhile. */
async function drainForHandover(ctx: DrainContext): Promise<void> {
  const check = () => {
    if (!ctx.stillHolding()) throw new Error('lease lost during drain');
  };
  check();
  const cfg = clusterConfig;
  gitSync.setDraining(true);
  stopAllPeriodicFetch();
  stopReviewReminders();
  collab.stopBackupPruning();
  await coordinator?.registry.dispose('sweeper');
  check();
  assistantRuns.stopMaintenanceTimer();
  await waitUntil(() => activeRequestCount() === 0, Math.min(5_000, Math.floor(cfg.handoverTimeoutMs * 0.2), ctx.remainingMs()));
  check();
  await assistantRuns.markRunsInterrupted(Math.min(3_000, ctx.remainingMs())).catch(() => 0);
  check();
  assistantRuns.fenceAllRuns();
  collab.stopRoomInput();
  if (ctx.stillHolding() && ctx.remainingMs() > 0) {
    await collab.flushAll({ shutdown: true });
    check();
    await collab.settleForShutdown(Math.min(10_000, Math.floor(cfg.handoverTimeoutMs * 0.4), ctx.remainingMs()));
    check();
  }
  // Sockets close either way: their clients reconnect to whoever leads next.
  notificationSocket.closeAll(false);
  collab.clearRoomsAfterFlush();
  if (ctx.stillHolding() && ctx.remainingMs() > 0) {
    await gitSync.flushAllPendingSyncs({ commitOnly: true, deadlineMs: performance.now() + ctx.remainingMs() });
    check();
  }
  await flushPendingRetries(ctx.remainingMs());
  check();
  await closeAllWarmSlots().catch(() => undefined);
  check();
  shutdownCodexLogins();
  await fenceCodexRuns(Math.min(3_000, ctx.remainingMs())).catch(() => undefined);
  check();
  await stopTreeSignal().catch(() => undefined);
  check();
  await stopGitTreeCache().catch(() => undefined);
  check();
  // Only effective if this pod ever leads again (a failed canary rolled back).
  if (ctx.reason === 'version') gitSync.setDraining(false);
}

/** Fence steps (spec §5.3): synchronous stops first, then the async cleanups. Never a repo write, never ydoc_state. */
async function fenceLocal(): Promise<void> {
  stopAllPeriodicFetch();
  gitSync.cancelAllQuietTimers();
  stopReviewReminders();
  collab.stopBackupPruning();
  collab.fenceAllRooms();
  closeAllRelayedCollabSockets();
  notificationSocket.closeAll(true);
  assistantRuns.fenceAllRuns();
  shutdownCodexLogins();
  discardPendingRetries();
  storage.clearSpaceCaches();
  clearSpaceAppearanceCache();
  invalidatePublicSiteCache();
  await Promise.all([closeAllWarmSlots(), fenceCodexRuns(2_000), stopTreeSignal(), stopGitTreeCache()].map((p) => p.catch(() => undefined)));
}

async function mainCluster(): Promise<void> {
  const cfg = clusterConfig;
  await checkMountOptions(REPOS_DIR, cfg.mountCheck);
  await ensurePgReachable().catch((err: Error) => {
    throw new Error(`${err.message}\n(server refusing to start: hot standby requires PostgreSQL)`);
  });
  installRepoWriteHook();
  const me: ClusterVersion = { ...(await getLocalSchemaVersion()), codeVersion: cfg.codeVersion };
  const pool = getPool();
  const budgetMs = cfg.handoverTimeoutMs + cfg.leaseTtlMs + 5_000;

  // The database already carries a migration this build does not know: probes only, for good.
  if (compareSchemaFloor(me, await readAppliedFloor(pool)) < 0) return startSchemaOutdated();
  await checkSecretFingerprint(pool, cfg.secretFingerprint!, null);

  const runMigrations = (onRefuse?: () => Promise<void>) =>
    runClusterBootMigrations({
      pool,
      me,
      secretFingerprint: cfg.secretFingerprint,
      selfPodId: () => coordinator?.podId ?? null,
      syncEnvProviders: () => syncEnvProviders().catch((err) => app.log.error({ err: err instanceof Error ? err.message : err }, 'sso: syncing providers from the environment failed')),
      budgetMs,
      mode: cfg.mode,
      ...(onRefuse ? { onRefuse } : {}),
    });
  const hooks: CoordinatorHooks = {
    acquire: (ctx) => cluster.withLeaseGeneration(ctx.generation, () =>
      acquireAllSpaces(ctx, { registry: coordinator!.registry, sweepIntervalMs: Math.max(cfg.leaseTtlMs, 10_000) }).then(() => undefined)),
    drain: (ctx) => cluster.withLeaseGeneration(cluster.getHeldLease()?.generation, () => drainForHandover(ctx)),
    fenceLocal,
    afterRelease: () => {
      storage.clearSpaceCaches();
      clearSpaceAppearanceCache();
      invalidatePublicSiteCache();
    },
    // Never pass onRefuse here: recoverMigrations() must retry later rather than permanently stopping the pod.
    runMigrations: () => runMigrations(),
    exitHard: () => process.exit(1),
  };
  const c = new ClusterCoordinator({ config: cfg, me, hooks, newClient: newClusterLeaseClient, migrationsApplied: false, log: (m) => app.log.info(m) });
  coordinator = c;
  cluster.setClusterRuntime(c);

  // Never migrate under a live older leader; a newer pod already live means this one starts outdated.
  let superseded = false;
  if (await c.registerPod()) {
    c.startLoops();
    superseded = (await c.waitForOlderLeader(budgetMs)) === 'superseded';
  }
  if (!superseded) {
    const result = await runMigrations(() => c.abortBoot());
    if (result === 'hard_outdated') {
      await c.kill();
      coordinator = null;
      cluster.setClusterRuntime(null);
      return startSchemaOutdated();
    }
    c.migrationsApplied = result === 'applied';
  }

  await registerAppRoutes(app, { skipBootBackfill: true, includeSpa: process.env.NODE_ENV === 'production' });
  instanceNewPageMode();
  collab.initCollab({ startPruning: false });
  await listenAndAttach();
  // First 077 -> 078 boot: cluster_pods did not exist before the migrations.
  await c.registerPod();
  app.log.info(`[cluster] pod ${c.podId} (${me.codeVersion}, ${me.maxMigration}) joining as ${c.migrationsApplied ? 'standby' : 'outdated'}`);
  await c.start(c.migrationsApplied ? 'standby' : 'outdated');
}

/** A build older than the schema: probes only (/healthz 200, /readyz 503), every other request 503, no route, no socket. */
async function startSchemaOutdated(): Promise<void> {
  schemaOutdatedMode = true;
  app.log.warn('[cluster] the database schema is newer than this build: serving probes only');
  await app.listen({ port: PORT, host: process.env.NODE_ENV === 'production' ? '0.0.0.0' : '127.0.0.1' });
}

// A rejection nobody handled used to end the process silently from Node's side
// and invisibly from ours (no host logs reachable). Record it; don't die for it.
process.on('unhandledRejection', (reason) => {
  // eslint-disable-next-line no-console
  console.error('[process] unhandled rejection:', reason);
});
// A genuine uncaught exception leaves the process in an unknown state, so it
// still exits — but only after saying what it was.
process.on('uncaughtException', (err) => {
  // eslint-disable-next-line no-console
  console.error('[process] uncaught exception:', err);
  // Sentry has already queued it (its own handler runs first); give it a moment to leave.
  void flushSentry(2000).finally(() => process.exit(1));
});

async function shutdown(signal: string): Promise<void> {
  if (shuttingDown) return;
  shuttingDown = true;
  if (clusterConfig.mode === 'active-active') {
    app.log.info(`received ${signal}, draining active-active owned spaces before shutdown`);
    // Mark draining before tearing down runs/sockets so /readyz, httpGate, and peer relays stop admitting new traffic immediately.
    await aaCoordinator?.beginDraining();
    closeAllRelayedCollabSockets();
    collab.stopBackupPruning();
    stopReviewReminders();
    await stopTreeSignal().catch(() => undefined);
    await assistantRuns.markRunsInterrupted(3_000).catch(() => 0);
    assistantRuns.fenceAllRuns();
    shutdownCodexLogins();
    await shutdownCodexRuns(5_000).catch(() => undefined);
    await closeAllWarmSlots().catch(() => undefined);
    await stopGitTreeCache().catch(() => undefined);
    notificationSocket.closeAll(false);
    const res = aaCoordinator ? await aaCoordinator.shutdown() : { clean: true };
    setInternalRpcTransport(null);
    closeAllRelayedCollabSockets();
    // app.close() waits for every open response, and a relayed stream ends only when its reader leaves.
    closeAllRelayedHttpStreams();
    await app.close().catch(() => undefined);
    await internalServer?.close().catch(() => undefined);
    mtlsManager?.close();
    await closePool().catch(() => {});
    await closeRedis().catch(() => {});
    await flushSentry(2000);
    process.exit(res.clean ? 0 : 1);
  }
  if (clusterConfig.mode === 'hot-standby') {
    app.log.info(`received ${signal}, handing over the cluster lease before shutdown`);
    const c = coordinator;
    if (c) {
      await c.beginStepDown('sigterm');
      // A version step-down that was already running ends 'outdated': stop that pod too.
      if (c.state !== 'stopped') await c.beginStepDown('sigterm');
    }
    await app.close().catch(() => undefined);
    await finishRunningGit(2_000);
    await closePool().catch(() => {});
    await closeRedis().catch(() => {});
    await flushSentry(2000);
    process.exit(0);
  }
  app.log.info(`received ${signal}, flushing collab writes and pending git syncs before shutdown`);
  stopAllPeriodicFetch();
  // Release this process's live assistant runs first: a conversation must not stay blocked until a heartbeat goes stale.
  await assistantRuns.markRunsInterrupted(3_000).catch(() => {});
  try {
    await collab.flushAll({ shutdown: true });
    // Room states a failed save kept in memory would be lost with the process: one more try, not longer than 10 s.
    await collab.settleForShutdown(10_000);
    await flushAllPendingSyncs();
    // Round 19: removes every cached GET /api/git/tree shallow clone's temp
    // dir under os.tmpdir() rather than leaving them for the next boot.
    await stopGitTreeCache();
  } catch (err) {
    app.log.error(err);
  }
  await stopTreeSignal();
  shutdownCodexLogins();
  // Active Codex runs are stopped and given a few seconds to store the refreshed sign-in and remove their auth.json.
  await shutdownCodexRuns(5_000).catch(() => {});
  await app.close();
  // Last: a sync the flush above did not start (a periodic fetch) may still be in git.
  await finishRunningGit(2_000);
  await closePool().catch(() => {});
  await closeRedis().catch(() => {});
  await flushSentry(2000);
  process.exit(0);
}
process.on('SIGINT', () => void shutdown('SIGINT'));
process.on('SIGTERM', () => void shutdown('SIGTERM'));

main().catch((err) => {
  app.log.error(err);
  process.exit(1);
});
