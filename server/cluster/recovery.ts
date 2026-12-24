/**
 * Acquisition recovery (issue #39, docs/HANDOFF.md):
 * - Stage 2 (`acquireAllSpaces`): full-instance takeover on leader election, plus
 *   reconciling abandoned `creating = true` reservations under the instance lease.
 * - Stage 3 (`acquireSingleSpace`): lazy per-space acquisition with interrupted
 *   delete/restore reconciliation, broken-mount guard, Git recovery, and scan.
 * - `reconcileAbandonedCreations`: mode-aware cleanup of abandoned `creating = true`
 *   markers (running only non-recursive `rmdir` when `creating_dir_owned = false` so
 *   empty unregistered directories under `data/repos/<slug>` are disposable while
 *   pre-existing non-empty directories are never deleted, and always running
 *   `spaceFs.rm` outside PG transactions before `spaceTx` `DELETE FROM spaces`).
 */
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { getPool, poolQuery, poolQueryOne, query } from '../db/pool.js';
import { REPOS_DIR } from '../reposDir.js';
import * as git from '../git.js';
import * as gitRestricted from '../gitRestricted.js';
import { lockFilesUnder, quarantineLock } from '../gitLocks.js';
import * as storage from '../storage.js';
import { clearSpaceAppearanceCache } from '../spaceAppearance.js';
import * as gitSync from '../gitSync.js';
import * as collab from '../collab.js';
import * as assistantRuns from '../assistant/runs.js';
import { cleanupCodexRunRoot } from '../assistant/codexHome.js';
import { ensureAskpassScript, migrateLegacyGitCredentials, removeSpaceToken } from '../gitCredentials.js';
import { importJsonIfNeeded } from '../auth/importJson.js';
import { backfillTrashFromDisk } from '../trash/backfill.js';
import { settlePendingRestores } from '../trash/service.js';
import { pendingItems } from '../trash/restoring.js';
import { withRestoreLock } from '../trash/restoreLock.js';
import { getTrashRoot } from '../trash/paths.js';
import { runBootScan } from '../bootScan.js';
import { startReviewReminders, stopReviewReminders } from '../verification.js';
import { startTreeSignal, stopTreeSignal } from '../treeSignal.js';
import { HttpError } from '../errors.js';
import type { ClusterMode } from './config.js';
import type { AcquireContext } from './coordinator.js';
import type { PodRegistry } from './registry.js';
import { discardPendingRetries, reconcileInflightWritesOnAcquire } from './lateWrite.js';
import { runWithSingleRunnerLock } from './singleRunner.js';
import { runWithSpaceContext, SpaceOwnershipLostError } from './spaceContext.js';
import * as spaceFs from './spaceFs.js';
import { spaceTx } from './spaceTx.js';
import { deleteSpaceRowsInChunks, runSweeperOnce, runSweeperWithLock } from './sweeper.js';
import { gitOk, runGit } from './gitExec.js';
import type { Queryable } from './version.js';

export class AcquisitionAborted extends Error {
  constructor() {
    super('acquisition aborted: the pod no longer holds the lease for this term');
  }
}

export class SpaceUnavailableError extends HttpError {
  readonly space: string;
  readonly reason: 'missing' | 'creating' | 'deleting';

  constructor(space: string, reason: 'missing' | 'creating' | 'deleting') {
    super(404, `Space "${space}" is not available (${reason})`, 'space_unavailable');
    this.name = 'SpaceUnavailableError';
    this.space = space;
    this.reason = reason;
  }
}

function isPre085Error(err: unknown): boolean {
  const code = (err as { code?: string } | null)?.code;
  return code === '42P01' || code === '42703';
}

function isEnoent(err: unknown): boolean {
  return (err as NodeJS.ErrnoException | null)?.code === 'ENOENT';
}

/**
 * One space's git working tree made usable again: initialized if local and missing, stale locks moved aside (not deleted: a
 * remote kernel may still hold one), an interrupted merge aborted, parked restricted files put back.
 */
export async function recoverSpaceGit(slug: string, ctx?: AcquireContext): Promise<{ initialized: boolean; locks: number; mergeAborted: boolean; restored: number; collisions: number }> {
  const check = () => {
    if (ctx && !ctx.isStillAcquiring()) throw new AcquisitionAborted();
  };
  check();
  const dir = path.join(REPOS_DIR, slug);
  // A transient volume error is not an invitation to initialize a new repository.
  // An unfinished `.git` counts as none: git would skip it and work on an enclosing repository.
  const hasRepo = await fs.stat(path.join(dir, '.git')).then(async () => !(await git.isUnfinishedRepository(dir)), (err) => {
    if (err.code === 'ENOENT') return false;
    throw err;
  });
  if (!hasRepo) {
    check();
    const local = await storage.canInitializeSpaceRepository(slug);
    check();
    if (!local) return { initialized: false, locks: 0, mergeAborted: false, restored: 0, collisions: 0 };
    // Nothing was interrupted here, so a folder git cannot take in (an unreadable file) does not stop the acquisition:
    // the scan tries once more and the space is served without history, as in single-instance mode.
    const initialized = await git.ensureRepository(dir, 'folio: initialize repository', ctx?.signal).then(
      (r) => r.created,
      (err) => {
        check();
        // eslint-disable-next-line no-console
        console.error(`[cluster] ${slug}: could not create a git repository:`, err);
        return false;
      },
    );
    return { initialized, locks: 0, mergeAborted: false, restored: 0, collisions: 0 };
  }
  const gitDir = (await runGit(dir, ['rev-parse', '--absolute-git-dir'], ctx?.signal)).trim();
  // The lease makes this pod the only writer, so every lock goes, whatever its age.
  const locks = await lockFilesUnder(gitDir, ['objects', 'folio-stale-locks', 'folio-held', 'folio-quarantine']);
  if (locks.length > 0) {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    for (const lock of locks) {
      // .git internals: never a page file, so not a tracked repo mutation.
      check();
      await quarantineLock(gitDir, lock, stamp);
    }
    // eslint-disable-next-line no-console
    console.warn(`[cluster] ${slug}: quarantined ${locks.length} stale git lock(s) under ${path.join(gitDir, 'folio-stale-locks')}`);
  }
  let mergeAborted = false;
  if (await fs.stat(path.join(gitDir, 'MERGE_HEAD')).then(() => true, (err) => {
    if (err.code === 'ENOENT') return false;
    throw err;
  })) {
    check();
    mergeAborted = await gitOk(dir, ['merge', '--abort'], ctx?.signal);
    if (!mergeAborted) {
      check();
      mergeAborted = await gitOk(dir, ['reset', '--merge'], ctx?.signal);
    }
    if (!mergeAborted) throw new Error(`[cluster] ${slug}: could not abort interrupted merge`);
    // eslint-disable-next-line no-console
    console.warn(`[cluster] ${slug}: interrupted merge aborted`);
  }
  check();
  const { restored, trackedCollisions } = await git.recoverHeld(dir, check);
  const heldRoot = await git.heldRootFor(dir);
  check();
  // One space's stuck file must not stop the acquisition: its scan keeps the old index, its sync reports the error.
  if (trackedCollisions.length > 0) {
    await gitRestricted.settleCollisions(slug, dir, heldRoot, trackedCollisions).catch((err) => {
      if (err instanceof SpaceOwnershipLostError) throw err;
      check();
      // eslint-disable-next-line no-console
      console.error(`[cluster] ${slug}: restricted files stay set aside:`, err);
    });
  }
  await removeEmptyDirs(heldRoot, check);
  return { initialized: false, locks: locks.length, mergeAborted, restored: restored.length, collisions: trackedCollisions.length };
}

async function removeEmptyDirs(dir: string, check: () => void): Promise<void> {
  const entries = await fs.readdir(dir, { withFileTypes: true }).catch(() => null);
  if (!entries) return;
  for (const e of entries) if (e.isDirectory()) await removeEmptyDirs(path.join(dir, e.name), check);
  check();
  await fs.rmdir(dir).catch(() => undefined); // fails while not empty: exactly what we want
}

// ---------------------------------------------------------------------------
// Mode-aware abandoned-creation & interrupted-deletion reconciliation
// ---------------------------------------------------------------------------

export interface ReconcileAbandonedOptions {
  db?: Queryable;
  podId?: string | null;
  signal?: AbortSignal;
  /** Required in `active-active` mode: runs ONLY the space_owners claim TX (no acquisition/scan). */
  claimSpaceOnly?: (space: string) => Promise<{ won: boolean; term?: bigint; generation?: number }>;
  releaseSpaceOwnership?: (space: string, term: bigint) => Promise<void>;
  /** Optional custom rm hook for tests (defaults to spaceFs.rm). */
  removeDir?: (abs: string) => Promise<void>;
  log?: (msg: string) => void;
}

const ABANDONED_CREATIONS_SQL = `
  SELECT s.slug, s.creating_dir_owned
    FROM spaces s
   WHERE s.creating = true
     AND s.creating_pod_id IS NULL
     AND s.creating_abandoned_at IS NOT NULL
     AND NOT EXISTS (
       SELECT 1 FROM trash_items t WHERE t.kind = 'space' AND t.restoring->>'space' = s.slug
     )
   ORDER BY s.creating_abandoned_at ASC, s.slug ASC`;

const OFF_MODE_ABANDONED_CREATIONS_SQL = `
  SELECT s.slug, s.creating_dir_owned
    FROM spaces s
   WHERE s.creating = true
     AND NOT EXISTS (
       SELECT 1 FROM trash_items t WHERE t.kind = 'space' AND t.restoring->>'space' = s.slug
     )
   ORDER BY s.creating_abandoned_at ASC NULLS LAST, s.slug ASC`;

const DELETE_ABANDONED_SPACE_SQL = `
  DELETE FROM spaces
   WHERE slug = $1
     AND creating = true
     AND creating_pod_id IS NULL
     AND creating_abandoned_at IS NOT NULL
     AND NOT EXISTS (
       SELECT 1 FROM trash_items t WHERE t.kind = 'space' AND t.restoring->>'space' = $1
     )`;

const DELETE_OFF_MODE_ABANDONED_SPACE_SQL = `
  DELETE FROM spaces
   WHERE slug = $1
     AND creating = true
     AND NOT EXISTS (
       SELECT 1 FROM trash_items t WHERE t.kind = 'space' AND t.restoring->>'space' = $1
     )`;

/**
 * Reconciles abandoned `creating = true` space reservations:
 * - When `creating_dir_owned = false`, runs only non-recursive `rmdir` (treating empty
 *   unregistered directories under `data/repos/<slug>` as disposable while guaranteeing
 *   non-empty pre-existing directories are never deleted).
 * - When `creating_dir_owned = true`, removes `REPOS_DIR/<slug>` + git token FIRST
 *   (outside any PG transaction!) and deletes the `spaces` row ONLY if disk removal succeeds.
 * - `active-active`: single-runner job; claims `space_owners` only, enters `creating` context,
 *   re-verifies predicate, deletes disk outside TX, runs `DELETE FROM spaces` inside `spaceTx`,
 *   and always releases `space_owners` in `finally`.
 * - `hot-standby`: runs on leader inside `acquireAllSpaces()` under its already-held instance lease
 *   (no `claimSpace`, no `space_owners` write, no `spaceTx`); logs per-slug errors without aborting.
 * - `off`: runs exclusively under `withBootLock` before any listener opens or `prepareSpacesRegistry()`
 *   runs, cleaning every `creating = true` row that is not the target of an unfinished restore (`trash_items.restoring`)
 *   (regardless of `creating_pod_id` or `creating_abandoned_at`).
 */
async function removeEmptyDirIfSafe(abs: string): Promise<void> {
  try {
    await spaceFs.rmdir(abs);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'ENOTEMPTY' || code === 'EEXIST' || code === 'ENOTDIR') return;
    throw err;
  }
}

export async function reconcileAbandonedCreations(
  mode: ClusterMode,
  opts: ReconcileAbandonedOptions = {},
): Promise<{ cleaned: number; failed: number }> {
  const db: Queryable = opts.db ?? getPool();
  // eslint-disable-next-line no-console
  const log = opts.log ?? ((m: string) => console.warn(m));
  const removeDir = opts.removeDir ?? ((abs: string) => spaceFs.rm(abs, { recursive: true, force: true }));

  const run = async (): Promise<{ cleaned: number; failed: number }> => {
    let candidates: Array<{ slug: string; creating_dir_owned: boolean }>;
    try {
      const selectSql = mode === 'off' ? OFF_MODE_ABANDONED_CREATIONS_SQL : ABANDONED_CREATIONS_SQL;
      const { rows } = await db.query<{ slug: string; creating_dir_owned: boolean }>(selectSql);
      candidates = rows;
    } catch (err) {
      if (isPre085Error(err)) return { cleaned: 0, failed: 0 };
      throw err;
    }

    let cleaned = 0;
    let failed = 0;

    for (const { slug, creating_dir_owned } of candidates) {
      if (opts.signal?.aborted) break;
      const repoAbs = path.join(REPOS_DIR, slug);

      if (mode === 'active-active') {
        if (!opts.claimSpaceOnly || !opts.releaseSpaceOwnership) {
          throw new Error('reconcileAbandonedCreations in active-active mode requires claimSpaceOnly and releaseSpaceOwnership');
        }
        let claim: { won: boolean; term?: bigint; generation?: number };
        try {
          claim = await opts.claimSpaceOnly(slug);
        } catch (err) {
          failed += 1;
          log(`[cluster] reconcileAbandonedCreations(${slug}): claim failed: ${err instanceof Error ? err.message : String(err)}`);
          continue;
        }
        if (!claim.won || claim.term === undefined) continue;
        try {
          const ok = await runWithSpaceContext(
            { kind: 'creating', space: slug, term: claim.term, generation: claim.generation },
            async () => {
              // Re-verify predicate after claiming ownership, outside any PG transaction.
              const verified = await poolQueryOne<{ creating_dir_owned: boolean }>(
                `SELECT s.creating_dir_owned
                   FROM spaces s
                  WHERE s.slug = $1
                    AND s.creating = true
                    AND s.creating_pod_id IS NULL
                    AND s.creating_abandoned_at IS NOT NULL
                    AND NOT EXISTS (SELECT 1 FROM trash_items t WHERE t.kind = 'space' AND t.restoring->>'space' = $1)`,
                [slug],
              );
              if (!verified) return false;
              if (verified.creating_dir_owned) {
                await removeDir(repoAbs);
                await removeSpaceToken(slug).catch((err) => {
                  log(`[cluster] reconcileAbandonedCreations(${slug}): failed to remove git token: ${err instanceof Error ? err.message : String(err)}`);
                });
              } else {
                // Non-recursive rmdir removes an empty dir left by a crash between mkdir and creating_dir_owned=true
                // while leaving any pre-existing non-empty directory untouched (ENOTEMPTY).
                await removeEmptyDirIfSafe(repoAbs);
              }
              await spaceTx(slug, async () => {
                await query(DELETE_ABANDONED_SPACE_SQL, [slug]);
              });
              return true;
            },
          );
          if (ok) cleaned += 1;
        } catch (err) {
          failed += 1;
          log(`[cluster] reconcileAbandonedCreations(${slug}): failed: ${err instanceof Error ? err.message : String(err)}`);
        } finally {
          await opts.releaseSpaceOwnership(slug, claim.term).catch((err) => {
            log(`[cluster] reconcileAbandonedCreations(${slug}): release failed: ${err instanceof Error ? err.message : String(err)}`);
          });
        }
        continue;
      }

      // hot-standby or off: no space_owners claim, no spaceTx.
      try {
        if (creating_dir_owned) {
          await removeDir(repoAbs);
          await removeSpaceToken(slug).catch((err) => {
            log(`[cluster] reconcileAbandonedCreations(${slug}): failed to remove git token: ${err instanceof Error ? err.message : String(err)}`);
          });
        } else {
          await removeEmptyDirIfSafe(repoAbs);
        }
        if (mode === 'off') {
          await db.query(DELETE_OFF_MODE_ABANDONED_SPACE_SQL, [slug]);
        } else {
          await db.query(DELETE_ABANDONED_SPACE_SQL, [slug]);
        }
        cleaned += 1;
      } catch (err) {
        failed += 1;
        log(`[cluster] reconcileAbandonedCreations(${slug}): failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    return { cleaned, failed };
  };

  if (mode === 'active-active') {
    const locked = await runWithSingleRunnerLock('reconcile-abandoned-creations', run);
    return locked.ran && locked.result ? locked.result : { cleaned: 0, failed: 0 };
  }
  return run();
}

/**
 * Finishes any interrupted `spaces.deleting = true` deletions during single-instance (`off`) boot,
 * removing leftover derived rows (including `pages_index`) and the `spaces` row itself.
 * Best-effort per space: logs errors without aborting boot.
 */
export async function reconcileDeletingSpacesOnOffBoot(opts: {
  db?: Queryable;
  signal?: AbortSignal;
  log?: (msg: string) => void;
} = {}): Promise<{ cleaned: number; failed: number }> {
  const db: Queryable = opts.db ?? getPool();
  // eslint-disable-next-line no-console
  const log = opts.log ?? ((m: string) => console.warn(m));
  let slugs: string[];
  try {
    const { rows } = await db.query<{ slug: string }>(`SELECT slug FROM spaces WHERE deleting = true ORDER BY slug ASC`);
    slugs = rows.map((r) => r.slug);
  } catch (err) {
    if (isPre085Error(err)) return { cleaned: 0, failed: 0 };
    throw err;
  }

  let cleaned = 0;
  let failed = 0;
  for (const slug of slugs) {
    if (opts.signal?.aborted) break;
    try {
      const removed = await deleteSpaceRowsInChunks(slug, async (sql, params) => {
        const res = await db.query(sql, params);
        return res.rows.length;
      });
      if (removed) cleaned += 1;
    } catch (err) {
      failed += 1;
      log(`[cluster] boot: failed to finish deleting space "${slug}": ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return { cleaned, failed };
}

// ---------------------------------------------------------------------------
// Stage 3 per-space acquisition (steps 1-8)
// ---------------------------------------------------------------------------

export interface SpaceAcquireContext extends AcquireContext {
  space: string;
}

export interface AcquireSingleSpaceOptions {
  /**
   * Scan hook invoked in step 7. Defaults to storage.scanSpaceForBoot(space, { signal }).
   */
  scanSpace?: (space: string, opts: { signal?: AbortSignal }) => Promise<unknown>;
  /** Periodic fetch starter invoked in step 8 when the space has a remote. */
  startPeriodicFetch?: (space: string) => Promise<void>;
  /** Optional PodRegistry to register space-scoped disposers. */
  registry?: PodRegistry;
}

function resolveTrashAbs(trashPath: string): string {
  const root = getTrashRoot();
  const abs = path.resolve(root, trashPath);
  if (abs === root || (!abs.startsWith(root + path.sep) && !abs.startsWith(root + '/'))) {
    throw new Error(`invalid trash path: ${trashPath}`);
  }
  return abs;
}

async function trashPathExists(abs: string): Promise<boolean> {
  return fs.lstat(abs).then(
    () => true,
    (err) => {
      if (isEnoent(err)) return false;
      throw err;
    },
  );
}

async function isRepoDirMissingOrEmpty(repoDir: string): Promise<boolean> {
  try {
    const entries = await spaceFs.readdir(repoDir);
    return entries.length === 0;
  } catch (err) {
    if (isEnoent(err)) return true;
    throw err;
  }
}

/**
 * Per-space acquisition for Active/Active mode (steps 1-8).
 * Caller must already hold `space_owners` in `'acquiring'` state and run inside `runWithSpaceContext`.
 */
export async function acquireSingleSpace(
  space: string,
  ctx: SpaceAcquireContext,
  opts: AcquireSingleSpaceOptions = {},
): Promise<{ settledRestores: number }> {
  const check = () => {
    if (!ctx.isStillAcquiring()) throw new AcquisitionAborted();
  };
  check();

  // Step 1: Evict stale local caches for this space only (never wipe other spaces owned by this pod).
  storage.clearSpaceCachesForSpace(space);
  clearSpaceAppearanceCache(space);

  // Step 2: Load raw spaces row and abort if missing, creating, or deleting.
  const spaceRow = await poolQueryOne<{
    slug: string;
    root_path: string;
    light_footprint: boolean;
    status: string;
    repo_url: string | null;
    creating: boolean;
    deleting: boolean;
  }>(
    `SELECT slug, root_path, light_footprint, status, repo_url, creating, deleting
       FROM spaces
      WHERE slug = $1`,
    [space],
  );
  if (!spaceRow) throw new SpaceUnavailableError(space, 'missing');
  if (spaceRow.creating) throw new SpaceUnavailableError(space, 'creating');
  if (spaceRow.deleting) throw new SpaceUnavailableError(space, 'deleting');
  // Populate owner-local rootPath / lightFootprint before steps 3-7 so non-empty root_path is preserved during scan.
  await storage.setSpaceRootPathCache(space, spaceRow.root_path ?? '', Boolean(spaceRow.light_footprint));
  check();

  // Step 3: Interrupted deleteSpace check & broken-mount guard.
  const repoDir = path.join(REPOS_DIR, space);
  const missingOrEmpty = await isRepoDirMissingOrEmpty(repoDir);
  const interrupted = await poolQuery<{ id: string; trash_path: string }>(
    `SELECT t.id, t.trash_path FROM trash_items t WHERE t.space_slug = $1 AND ${storage.INTERRUPTED_SPACE_DELETION_SQL}`,
    [space],
  );
  for (const row of interrupted) {
    await withRestoreLock<void>(
      row.id,
      () => {
        throw new Error(`[cluster] refusing to acquire space "${space}": another process is still moving it to the trash`);
      },
      async (lock) => {
        const moved = await trashPathExists(resolveTrashAbs(row.trash_path));
        check();
        lock.assertHeld();
        if (missingOrEmpty && moved) {
          await spaceTx(space, () => query('UPDATE spaces SET deleting = true WHERE slug = $1', [space]));
          throw new SpaceUnavailableError(space, 'deleting');
        }
        // Stopped before the move: the space is whole, and its trash row points at nothing.
        if (!missingOrEmpty && !moved) await spaceTx(space, () => query('DELETE FROM trash_items WHERE id = $1 AND restoring IS NULL', [row.id]));
      },
    );
  }
  if (missingOrEmpty) {
    // Broken-mount guard: refuse acquisition when pages_index > 0 and repo dir is missing/empty.
    const idxCount = await poolQueryOne<{ count: number }>(
      'SELECT COUNT(*)::int AS count FROM pages_index WHERE space_slug = $1',
      [space],
    );
    if ((idxCount?.count ?? 0) > 0) {
      throw new Error(
        `[cluster] refusing to acquire space "${space}": repository directory is missing or empty while pages_index has ${idxCount!.count} row(s)`,
      );
    }
  }
  check();

  // Step 4: Reconcile prior terms' page_inflight_writes (including parked op='swap' bundles).
  await reconcileInflightWritesOnAcquire(ctx.term, space);
  check();

  // Step 5: Settle the restores a former owner left half done, before Git recovery commits or the scan indexes their content.
  const unfinished = (await pendingItems(space)).map((item) => item.id);
  if (unfinished.length > 0) await settlePendingRestores(space);
  check();

  // Step 6: Recover space Git working tree.
  await recoverSpaceGit(space, ctx);
  check();

  // Step 7: Scan. It gives the restored pages their ids and rules from the marker, and takes the finished items out of the trash.
  const scanFn = opts.scanSpace ?? ((s: string, o: { signal?: AbortSignal }) => storage.scanSpaceForBoot(s, o));
  await scanFn(space, { signal: ctx.signal });
  const left = new Set((await pendingItems(space)).map((item) => item.id));
  check();

  // Step 8: Start per-space periodic Git fetch timer & register space cleanup in PodRegistry.
  if (spaceRow.repo_url) {
    const startFetch = opts.startPeriodicFetch ?? ((s: string) => gitSync.startPeriodicFetchForSpace(s));
    await startFetch(space);
  }
  opts.registry?.registerForSpace(space, 'gitSync.timers', () => gitSync.stopSpaceTimers(space));

  return { settledRestores: unfinished.filter((id) => !left.has(id)).length };
}

// ---------------------------------------------------------------------------
// Stage 2 full-instance acquisition (hot-standby)
// ---------------------------------------------------------------------------

export interface AcquireOptions {
  registry: PodRegistry;
  sweepIntervalMs: number;
}

/** The whole acquisition, step by step, abandoned the moment the term is no longer ours (spec §6.2). */
export async function acquireAllSpaces(ctx: AcquireContext, o: AcquireOptions): Promise<{ spaces: number }> {
  const check = () => {
    if (!ctx.isStillAcquiring()) throw new AcquisitionAborted();
  };
  check();
  gitSync.setDraining(false);
  await runSweeperOnce(getPool(), ctx.podId, { mode: 'hot-standby' });
  check();
  // Reconcile abandoned creating=true reservations under the already-held instance lease.
  await reconcileAbandonedCreations('hot-standby', { db: getPool(), podId: ctx.podId, signal: ctx.signal });
  storage.clearSpaceCaches();
  clearSpaceAppearanceCache();
  // Deferred single-owner startup steps: only the lease holder may touch data/.
  check();
  await cleanupCodexRunRoot();
  check();
  await ensureAskpassScript();
  check();
  await migrateLegacyGitCredentials().catch((err) => {
    // eslint-disable-next-line no-console
    console.error('[cluster] migrating legacy git credentials failed:', err instanceof Error ? err.message : err);
  });
  check();
  const slugs = await storage.prepareSpacesRegistry();
  check();
  await importJsonIfNeeded();
  check();
  await backfillTrashFromDisk();
  check();
  // Before any write or scan of this term: settle what earlier terms left in flight.
  const rec = await reconcileInflightWritesOnAcquire(ctx.term);
  if (rec.deleted + rec.adopted + rec.kept > 0) {
    // eslint-disable-next-line no-console
    console.log(`[cluster] in-flight writes of earlier terms: ${rec.deleted} settled, ${rec.adopted} adopted, ${rec.kept} kept for late detection`);
  }
  check();
  // Restores an earlier term left half done, before git recovery commits or a scan indexes their content.
  await settlePendingRestores();
  check();
  // A broken Git recovery must stop acquisition. Only indexing errors are isolated per space.
  for (const slug of slugs) await recoverSpaceGit(slug, ctx);
  await runBootScan(slugs, async (slug) => {
    if (!ctx.isStillAcquiring()) return;
    await storage.scanSpaceForBoot(slug, { signal: ctx.signal });
  });
  check();
  // Every service registered below must be rolled back immediately if a fence lands mid-await.
  try {
    o.registry.register('lateWrite.retries', discardPendingRetries);
    await gitSync.startPeriodicFetchForAllSpaces();
    o.registry.register('gitSync.timers', () => {
      gitSync.stopAllPeriodicFetch();
      gitSync.cancelAllQuietTimers();
    });
    check();
    startReviewReminders();
    o.registry.register('verification.reminders', stopReviewReminders);
    collab.startBackupPruning();
    o.registry.register('collab.backupPruning', collab.stopBackupPruning);
    assistantRuns.startMaintenanceTimer();
    o.registry.register('assistant.maintenance', assistantRuns.stopMaintenanceTimer);
    await startTreeSignal();
    o.registry.register('treeSignal', stopTreeSignal);
    check();
    const sweeper = setInterval(() => {
      void runSweeperWithLock(getPool(), ctx.podId, { mode: 'hot-standby' }).catch((err) =>
        console.warn('[cluster] sweeper failed:', err instanceof Error ? err.message : err),
      );
    }, o.sweepIntervalMs);
    sweeper.unref();
    o.registry.register('sweeper', () => clearInterval(sweeper));
    check();
  } catch (err) {
    if (err instanceof AcquisitionAborted) await o.registry.drainAll();
    throw err;
  }
  return { spaces: slugs.length };
}
