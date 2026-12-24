/**
 * Spec 010 AC8 (010-AC8) & AC11 (010-AC11) — Real PG 17 + real fs integration suite for:
 *  - Durable crash-safe space creation (`createSpace`, `createSpaceFromRepo`, `creating_dir_owned`, `reconcileAbandonedCreations`)
 *  - `hot-standby` and `off` mode creation & reconciliation without `space_owners` self-blocking
 *  - Pre-existing unregistered dir safety (`creating_dir_owned = false`) & frozen-creator publish abort
 *  - PG-backed `page_id_claims`, exclusive `createPage` (`EEXIST -> 409`), and chunked `deleteSpace`
 *  - Durable trash purge (`rm`-before-`DELETE` + concurrent claim), mid-page-restore crashes at all 4 points,
 *    mid-space-restore crashes (`fullRepo` + legacy `rootPath`, original + `-restored` slugs),
 *    the item lock across processes, interrupted `deleteSpace`, broken-mount guard, and `POST /api/trash/:id/abandon-restore`.
 */
import { randomBytes, randomUUID } from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { DatabaseError } from 'pg';
import type { User } from '../../shared/contracts.js';
import { getLocalSchemaVersion } from '../../db/migrate.js';
import * as roles from '../access/roles.js';
import * as pageAccess from '../pageAccess.js';
import * as authStore from '../auth/store.js';
import * as pool from '../db/pool.js';
import { getActiveTxStore, getPool, newListenClient, poolQuery, poolQueryOne, query } from '../db/pool.js';
import { withSpaceLock } from '../db/redis.js';
import { allowDelete, setUpTestSchema } from '../db/testSchema.js';
import * as gitCredentials from '../gitCredentials.js';
import { getSpaceToken, setSpaceToken } from '../gitCredentials.js';
import * as publicSites from '../publicSites.js';
import { REPOS_DIR } from '../reposDir.js';
import * as storage from '../storage.js';
import { __setTrashRootForTests, getTrashRoot } from '../trash/paths.js';
import {
  abandonTrashRestore,
  emptyTrash,
  purgeTrashItem,
  restoreTrashItem,
  type TrashRow,
} from '../trash/service.js';
import type { RestoringMarker } from '../trash/restoring.js';
import { RestoreLockLostError, withRestoreLock } from '../trash/restoreLock.js';
import type { ClusterConfig } from './config.js';
import { assertNoConflictingClusterMode } from './coordinator.js';
import { runGit } from './gitExec.js';
import * as cluster from './index.js';
import {
  acquireAllSpaces,
  acquireSingleSpace,
  reconcileAbandonedCreations,
  reconcileDeletingSpacesOnOffBoot,
  SpaceUnavailableError,
} from './recovery.js';
import { PodRegistry } from './registry.js';
import { runWithSpaceContext, SpaceOwnershipLostError } from './spaceContext.js';
import * as spaceFs from './spaceFs.js';
import { ActiveActiveCoordinator } from './spaceOwners.js';
import { runSweeperOnce } from './sweeper.js';
import type { ClusterVersion } from './version.js';

let teardown: () => Promise<void>;
let me: ClusterVersion;
let trashTmpDir: string;
let bareTmpDir: string;
let admin: User;
let member: User;
let outsider: User;
const createdSlugs = new Set<string>();
const pods: ActiveActiveCoordinator[] = [];

function clusterCfg(mode: 'active-active' | 'hot-standby'): ClusterConfig {
  return {
    mode,
    leaseTtlMs: 10_000,
    renewIntervalMs: 2_000,
    leaseMarginMs: 1_500,
    handoverTimeoutMs: 10_000,
    mountCheck: 'off',
    codeVersion: '0.4.14',
    secretFingerprint: 'fp-ac8-test',
    internalPort: 4872,
    internalBind: '127.0.0.1',
    advertiseAddr: '127.0.0.1:4872',
    mtls: null,
    publicUrl: 'https://wiki.example.com',
    trustProxyCidrs: ['127.0.0.1/32'],
    internalAllowlist: [],
    allowGitSsh: false,
    trustOperatorProxyDns: false,
    pdfMaxConcurrent: 2,
  };
}

async function exists(p: string): Promise<boolean> {
  return fs.lstat(p).then(
    () => true,
    () => false,
  );
}

const gitCmd = (dir: string, ...args: string[]) =>
  runGit(dir, ['-c', 'user.name=Test', '-c', 'user.email=test@example.com', ...args]);

async function createBareSourceRepo(name: string, files: Record<string, string> = { 'index.md': '# Imported\n\nHello\n' }): Promise<string> {
  const work = path.join(bareTmpDir, `${name}-work-${randomBytes(3).toString('hex')}`);
  const bare = path.join(bareTmpDir, `${name}-${randomBytes(3).toString('hex')}.git`);
  await fs.mkdir(work, { recursive: true });
  await gitCmd(work, 'init', '-q', '-b', 'main');
  for (const [rel, body] of Object.entries(files)) {
    const abs = path.join(work, ...rel.split('/'));
    await fs.mkdir(path.dirname(abs), { recursive: true });
    await fs.writeFile(abs, body, 'utf8');
  }
  await gitCmd(work, 'add', '-A');
  await gitCmd(work, 'commit', '-q', '-m', 'init');
  await gitCmd(bareTmpDir, 'clone', '--bare', '-q', work, bare);
  await fs.rm(work, { recursive: true, force: true });
  return bare;
}

async function startActiveActivePod(addr = '127.0.0.1:4872'): Promise<ActiveActiveCoordinator> {
  const cfg = clusterCfg('active-active');
  cluster.configureCluster(cfg);
  const pod = new ActiveActiveCoordinator({ config: cfg, me, addr, certFp: `fp-${randomBytes(4).toString('hex')}` });
  pods.push(pod);
  await pod.registerPod();
  await pod.start('ready');
  cluster.setClusterRuntime(pod);
  return pod;
}

const rowOf = async (id: string): Promise<TrashRow> => (await poolQueryOne<TrashRow>('SELECT * FROM trash_items WHERE id = $1', [id]))!;
const inRepos = (rel: string) => path.join(REPOS_DIR, ...rel.split('/'));
const inTrash = (rel: string) => path.join(getTrashRoot(), ...rel.split('/'));

/**
 * A restore killed right after its marker was committed: the marker, the rules it inserted and the reserved space row are
 * there, nothing has moved. The hook throws, so the restore cleans up after itself; what a killed process would have left
 * is then put back. A reserved space row belongs to `deadPod`.
 */
async function killAfterMarker(trashId: string, deadPod: string | null = null): Promise<RestoringMarker> {
  const tables = ['page_access', 'page_access_grants', 'spaces'] as const;
  const left = new Map<string, unknown>();
  let marker!: RestoringMarker;
  await expect(
    restoreTrashItem(admin, trashId, false, {
      afterTargetPersisted: async () => {
        marker = (await rowOf(trashId)).restoring!;
        for (const table of tables) {
          const where = table === 'spaces' ? 'slug = $1 AND creating' : 'page_id = ANY($1)';
          left.set(table, (await poolQueryOne<{ rows: unknown }>(`SELECT COALESCE(jsonb_agg(t), '[]') AS rows FROM ${table} t WHERE ${where}`, [table === 'spaces' ? marker.space : marker.inserted]))!.rows);
        }
        throw new Error('killed');
      },
    }),
  ).rejects.toThrow('killed');
  expect((await rowOf(trashId)).restoring).toBeNull();
  for (const table of tables) await poolQuery(`INSERT INTO ${table} SELECT * FROM jsonb_populate_recordset(NULL::${table}, $1::jsonb)`, [JSON.stringify(left.get(table))]);
  await poolQuery('UPDATE spaces SET creating_pod_id = $2 WHERE slug = $1 AND creating', [marker.space, deadPod]);
  await poolQuery('UPDATE trash_items SET restoring = $2::jsonb WHERE id = $1', [trashId, JSON.stringify(marker)]);
  return marker;
}

/** The first rename of a restore, done by hand. */
const moveMain = async (trashId: string, marker: RestoringMarker) => fs.rename(inTrash((await rowOf(trashId)).trash_path), inRepos(marker.item));

async function insertDeadPod(podId: string, mode: 'active-active' | 'hot-standby' = 'active-active'): Promise<void> {
  await poolQuery(
    `INSERT INTO cluster_pods (id, code_version, migration_count, max_migration, lease_until, cluster_mode, outdated, draining, fenced_at)
     VALUES ($1, $2, $3, $4, now() - interval '60 seconds', $5, false, false, now() - interval '60 seconds')
     ON CONFLICT (id) DO UPDATE SET lease_until = EXCLUDED.lease_until, fenced_at = EXCLUDED.fenced_at`,
    [podId, me.codeVersion, me.migrationCount, me.maxMigration, mode],
  );
}

async function insertLivePod(podId: string, mode: 'active-active' | 'hot-standby' = 'active-active'): Promise<void> {
  await poolQuery(
    `INSERT INTO cluster_pods (id, code_version, migration_count, max_migration, lease_until, cluster_mode, outdated, draining, fenced_at)
     VALUES ($1, $2, $3, $4, now() + interval '60 seconds', $5, false, false, NULL)
     ON CONFLICT (id) DO UPDATE SET lease_until = EXCLUDED.lease_until, fenced_at = NULL`,
    [podId, me.codeVersion, me.migrationCount, me.maxMigration, mode],
  );
}

beforeAll(async () => {
  teardown = await setUpTestSchema();
  const local = await getLocalSchemaVersion();
  me = { ...local, codeVersion: '0.4.14' };
  await fs.mkdir(path.dirname(REPOS_DIR), { recursive: true });
  trashTmpDir = await fs.mkdtemp(path.join(path.dirname(REPOS_DIR), '.trash-ac8-test-'));
  bareTmpDir = await fs.mkdtemp(path.join(path.dirname(REPOS_DIR), '.bare-ac8-test-'));
  __setTrashRootForTests(trashTmpDir);

  admin = await authStore.createUser({ email: 'admin@acme.example', name: 'Admin', passwordHash: 'x', isAdmin: true });
  member = await authStore.createUser({ email: 'member@acme.example', name: 'Member', passwordHash: 'x', isAdmin: false });
  outsider = await authStore.createUser({ email: 'outsider@acme.example', name: 'Outsider', passwordHash: 'x', isAdmin: false });
});

afterEach(async () => {
  vi.restoreAllMocks();
  for (const p of pods.splice(0)) await p.kill();
  cluster.setClusterRuntime(null);
  cluster.configureCluster(null);
  storage.clearSpaceCaches();

  await poolQuery('DELETE FROM trash_items');
  await poolQuery('DELETE FROM page_id_claims');
  await poolQuery('DELETE FROM space_owners');
  await poolQuery('DELETE FROM page_access_grants');
  await poolQuery('DELETE FROM page_access');
  await poolQuery('DELETE FROM pages_index');
  await poolQuery('DELETE FROM space_members');
  await poolQuery('DELETE FROM spaces');
  await poolQuery('DELETE FROM cluster_pods');
  await poolQuery('UPDATE cluster_instance_lease SET holder_pod_id = NULL, lease_until = now() - interval \'10 seconds\' WHERE id = 1').catch(() => undefined);

  for (const slug of createdSlugs) {
    await fs.rm(path.join(REPOS_DIR, slug), { recursive: true, force: true }).catch(() => undefined);
    await fs.rm(path.join(REPOS_DIR, `${slug}-restored`), { recursive: true, force: true }).catch(() => undefined);
    await fs.rm(path.join(REPOS_DIR, `${slug}-2`), { recursive: true, force: true }).catch(() => undefined);
  }
  createdSlugs.clear();
});

afterAll(async () => {
  __setTrashRootForTests(null);
  await fs.rm(trashTmpDir, { recursive: true, force: true });
  await fs.rm(bareTmpDir, { recursive: true, force: true });
  await teardown();
});

describe('createRestoreRecovery (010-AC8)', () => {
  it('010-AC8 #1: interrupted createSpaceFromRepo after creating_dir_owned=true stays hidden on boot & publicSites, and reconcileAbandonedCreations deletes disk outside PG tx then spaces inside spaceTx (releasing space_owners even on rm failure)', async () => {
    const bare = await createBareSourceRepo('abandoned-clone');
    const podA = await startActiveActivePod('127.0.0.1:4872');
    const name = `ac8 clone ${randomBytes(3).toString('hex')}`;
    let reservedSlug = '';

    // Simulate SIGKILL after creating_dir_owned=true and the first file lands on disk.
    await expect(
      storage.createSpaceFromRepo({
        name,
        repoUrl: bare,
        branch: 'main',
        rootPath: '',
        createdBy: admin.id,
        testHooks: {
          afterDirOwned: async (slug) => {
            reservedSlug = slug;
            createdSlugs.add(slug);
            await fs.writeFile(path.join(REPOS_DIR, slug, 'partial.md'), '# Partial\n', 'utf8');
            // Simulate visibility + custom domain set prematurely to prove publicSites filters creating=true.
            await poolQuery(
              `UPDATE spaces SET visibility = 'public', public_subdomain = $2 WHERE slug = $1`,
              [slug, slug],
            );
            // Kill creator pod before live cleanup can run (simulating SIGKILL).
            await podA.kill();
            throw new Error('simulated SIGKILL mid-clone');
          },
        },
      }),
    ).rejects.toThrow('simulated SIGKILL mid-clone');

    expect(reservedSlug).not.toBe('');
    expect(await exists(path.join(REPOS_DIR, reservedSlug, 'partial.md'))).toBe(true);

    // Expire podA's lease in PG (simulating lease TTL elapsing after SIGKILL), then run PG-only sweeper on podB.
    await insertDeadPod(podA.podId, 'active-active');
    const podB = await startActiveActivePod('127.0.0.1:4873');
    const swept = await runSweeperOnce(getPool(), podB.podId, { mode: 'active-active' });
    expect(swept.abandonedCreations).toBe(1);

    const rowAfterSweep = await poolQueryOne<{ creating: boolean; creating_pod_id: string | null; creating_abandoned_at: string | null; creating_dir_owned: boolean }>(
      `SELECT creating, creating_pod_id, creating_abandoned_at, creating_dir_owned FROM spaces WHERE slug = $1`,
      [reservedSlug],
    );
    expect(rowAfterSweep?.creating).toBe(true);
    expect(rowAfterSweep?.creating_pod_id).toBeNull();
    expect(rowAfterSweep?.creating_abandoned_at).not.toBeNull();
    expect(rowAfterSweep?.creating_dir_owned).toBe(true);

    // registerReposOnBoot must hide partial dir (never pushed to registered); publicSites & acquireSingleSpace refuse it.
    const registered = await storage.registerReposOnBoot([reservedSlug]);
    expect(registered).not.toContain(reservedSlug);
    expect(await storage.spaceExists(reservedSlug)).toBe(false);
    expect(await publicSites.resolvePublicSiteByHost(`${reservedSlug}.wiki.example.com`)).toBeUndefined();
    expect((await publicSites.listPublicSpaces()).some((s) => s.slug === reservedSlug)).toBe(false);

    // Acquisition must refuse creating=true even if claimed.
    const claimCheck = await podB.claimSpaceOnly(reservedSlug);
    expect(claimCheck.won).toBe(true);
    if (claimCheck.won) {
      await expect(
        runWithSpaceContext({ kind: 'space', space: reservedSlug, term: claimCheck.term, generation: claimCheck.generation }, () =>
          acquireSingleSpace(reservedSlug, {
            space: reservedSlug,
            podId: podB.podId,
            term: claimCheck.term,
            generation: claimCheck.generation,
            signal: new AbortController().signal,
            isStillAcquiring: () => true,
          }),
        ),
      ).rejects.toBeInstanceOf(SpaceUnavailableError);
      await podB.releaseSpaceOwnership(reservedSlug, claimCheck.term);
    }

    // First reconcile attempt: force rm failure -> spaces row stays hidden AND space_owners is still released!
    const failedRec = await reconcileAbandonedCreations('active-active', {
      claimSpaceOnly: (s) => podB.claimSpaceOnly(s),
      releaseSpaceOwnership: (s, t) => podB.releaseSpaceOwnership(s, t),
      removeDir: async () => {
        expect(getActiveTxStore()).toBeUndefined();
        throw new Error('EIO: disk busy');
      },
    });
    expect(failedRec).toEqual({ cleaned: 0, failed: 1 });
    expect(await poolQueryOne('SELECT slug FROM spaces WHERE slug = $1', [reservedSlug])).toBeDefined();
    expect((await poolQueryOne<{ pod_id: string | null }>('SELECT pod_id FROM space_owners WHERE space_slug = $1', [reservedSlug]))?.pod_id).toBeNull();

    // Second reconcile attempt: succeeds, verifying removeDir runs OUTSIDE any PG tx before spaceTx DELETE FROM spaces!
    let sawTxDuringRm = true;
    const okRec = await reconcileAbandonedCreations('active-active', {
      claimSpaceOnly: (s) => podB.claimSpaceOnly(s),
      releaseSpaceOwnership: (s, t) => podB.releaseSpaceOwnership(s, t),
      removeDir: async (abs) => {
        sawTxDuringRm = getActiveTxStore() !== undefined;
        await spaceFs.rm(abs, { recursive: true, force: true });
      },
    });
    expect(sawTxDuringRm).toBe(false);
    expect(okRec).toEqual({ cleaned: 1, failed: 0 });
    expect(await exists(path.join(REPOS_DIR, reservedSlug))).toBe(false);
    expect(await poolQueryOne('SELECT slug FROM spaces WHERE slug = $1', [reservedSlug])).toBeUndefined();
    expect((await poolQueryOne<{ pod_id: string | null }>('SELECT pod_id FROM space_owners WHERE space_slug = $1', [reservedSlug]))?.pod_id).toBeNull();
  });

  it('010-AC8 #2: hot-standby creates spaces without writing space_owners (standby boots cleanly) and leader reconciles abandoned creations in acquireAllSpaces; off mode cleans interrupted creations while keeping restore-reserved rows', async () => {
    const hsCfg = clusterCfg('hot-standby');
    cluster.configureCluster(hsCfg);
    const leaderPodId = randomUUID();
    await insertLivePod(leaderPodId, 'hot-standby');
    await poolQuery(
      `INSERT INTO cluster_instance_lease (id, holder_pod_id, term, lease_until)
       VALUES (1, $1, 1, now() + interval '60 seconds')
       ON CONFLICT (id) DO UPDATE SET holder_pod_id = EXCLUDED.holder_pod_id, term = EXCLUDED.term, lease_until = EXCLUDED.lease_until`,
      [leaderPodId],
    );
    cluster.setClusterRuntime({
      state: 'active',
      podId: leaderPodId,
      isServing: () => true,
      getHeldLease: () => ({ podId: leaderPodId, term: 1n, generation: 1 }),
      getHeldPodLease: () => ({ podId: leaderPodId, term: 1n, generation: 1 }),
      fencePod: () => undefined,
    });

    // Creating a space in hot-standby MUST NOT write space_owners (would self-block standbys under §3.1).
    const created = await storage.createSpace(`ac8 hs ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(created.slug);
    expect(await poolQuery('SELECT * FROM space_owners WHERE pod_id IS NOT NULL')).toEqual([]);
    // Standby mode-coexistence check succeeds with zero self-block!
    const standbyPodId = randomUUID();
    await expect(assertNoConflictingClusterMode(getPool(), 'hot-standby', standbyPodId)).resolves.toBeUndefined();

    // Seed an abandoned creating=true row from a dead pod and run acquireAllSpaces as hot-standby leader.
    const deadPod = randomUUID();
    await insertDeadPod(deadPod, 'hot-standby');
    const abSlug = `ac8-hs-ab-${randomBytes(3).toString('hex')}`;
    createdSlugs.add(abSlug);
    await fs.mkdir(path.join(REPOS_DIR, abSlug), { recursive: true });
    await fs.writeFile(path.join(REPOS_DIR, abSlug, 'partial.md'), '# Partial\n', 'utf8');
    await poolQuery(
      `INSERT INTO spaces (slug, name, repo_url, branch, root_path, status, creating, creating_dir_owned, origin, creating_pod_id)
       VALUES ($1, 'Abandoned HS', NULL, 'main', '', 'local', true, true, 'create', $2)`,
      [abSlug, deadPod],
    );

    const registry = new PodRegistry();
    try {
      await acquireAllSpaces(
        {
          podId: leaderPodId,
          term: 1n,
          generation: 1,
          signal: new AbortController().signal,
          isStillAcquiring: () => true,
        },
        { registry, sweepIntervalMs: 60_000 },
      );
    } finally {
      await registry.drainAll(2_000);
    }
    expect(await exists(path.join(REPOS_DIR, abSlug))).toBe(false);
    expect(await poolQueryOne('SELECT slug FROM spaces WHERE slug = $1', [abSlug])).toBeUndefined();
    expect(await poolQuery('SELECT * FROM space_owners WHERE pod_id IS NOT NULL')).toEqual([]);

    // In 'off' mode (under boot lock before any listener opens): EVERY creating=true row not referenced
    // as the target of an unfinished restore is cleaned — including rows with a dead previous-process
    // creating_pod_id and NULL creating_abandoned_at — while restore-reserved rows stay untouched!
    cluster.setClusterRuntime(null);
    cluster.configureCluster(null);
    const interruptedSlug = `ac8-off-int-${randomBytes(3).toString('hex')}`;
    const abandonedSlug = `ac8-off-ab-${randomBytes(3).toString('hex')}`;
    const restoreReservedSlug = `ac8-off-res-${randomBytes(3).toString('hex')}`;
    createdSlugs.add(interruptedSlug);
    createdSlugs.add(abandonedSlug);
    createdSlugs.add(restoreReservedSlug);
    await fs.mkdir(path.join(REPOS_DIR, interruptedSlug), { recursive: true });
    await fs.writeFile(path.join(REPOS_DIR, interruptedSlug, 'partial.md'), '# Partial\n', 'utf8');
    await setSpaceToken(interruptedSlug, 'tok-off-interrupted');
    await fs.mkdir(path.join(REPOS_DIR, abandonedSlug), { recursive: true });
    await fs.writeFile(path.join(REPOS_DIR, abandonedSlug, 'drop.md'), '# Drop\n', 'utf8');
    await fs.mkdir(path.join(REPOS_DIR, restoreReservedSlug), { recursive: true });
    await fs.writeFile(path.join(REPOS_DIR, restoreReservedSlug, 'restoring.md'), '# Restoring\n', 'utf8');
    await poolQuery(
      `INSERT INTO spaces (slug, name, repo_url, branch, root_path, status, creating, creating_dir_owned, origin, creating_pod_id, creating_abandoned_at)
       VALUES ($1, 'Off Interrupted', NULL, 'main', '', 'local', true, true, 'create', $2, NULL),
              ($3, 'Off Abandoned', NULL, 'main', '', 'local', true, true, 'create', NULL, now()),
              ($4, 'Off Restore', NULL, 'main', '', 'local', true, true, 'restore', $5, NULL)`,
      [interruptedSlug, randomUUID(), abandonedSlug, restoreReservedSlug, randomUUID()],
    );
    await poolQuery(
      `INSERT INTO trash_items (space_slug, page_id, kind, orig_path, title, deleted_by, trash_path, children_count, restoring)
       VALUES ($1, $1, 'space', '', 'Off Restore', $2, $3, 0, jsonb_build_object('version', 1, 'space', $1::text))`,
      [restoreReservedSlug, admin.id, `off-res/${restoreReservedSlug}`],
    );

    const offRes = await reconcileAbandonedCreations('off');
    expect(offRes).toEqual({ cleaned: 2, failed: 0 });
    expect(await exists(path.join(REPOS_DIR, interruptedSlug))).toBe(false);
    expect(await exists(path.join(REPOS_DIR, abandonedSlug))).toBe(false);
    expect(await getSpaceToken(interruptedSlug)).toBeNull();
    expect(await poolQueryOne('SELECT slug FROM spaces WHERE slug = $1', [interruptedSlug])).toBeUndefined();
    expect(await poolQueryOne('SELECT slug FROM spaces WHERE slug = $1', [abandonedSlug])).toBeUndefined();
    // Slug is immediately reusable after off-mode boot cleanup!
    const reusedOff = await storage.createSpace(interruptedSlug, admin.id);
    expect(reusedOff.slug).toBe(interruptedSlug);
    // Restore-reserved row and its files remain untouched!
    expect(await exists(path.join(REPOS_DIR, restoreReservedSlug, 'restoring.md'))).toBe(true);
    expect(await poolQueryOne('SELECT slug FROM spaces WHERE slug = $1', [restoreReservedSlug])).toBeDefined();
  });

  it('010-AC8 #3: pre-existing unregistered dir (creating_dir_owned=false) is NEVER deleted on EEXIST, live crash, or reconcileAbandonedCreations', async () => {
    const pod = await startActiveActivePod();
    const baseName = `ac8 preexisting ${randomBytes(3).toString('hex')}`;
    const baseSlug = baseName.toLowerCase().replace(/\s+/g, '-');
    createdSlugs.add(baseSlug);
    const existingDir = path.join(REPOS_DIR, baseSlug);
    await fs.mkdir(existingDir, { recursive: true });
    await fs.writeFile(path.join(existingDir, 'precious.md'), '# Do not delete\n', 'utf8');

    // Case A: EEXIST during createSpace skips baseSlug without touching precious.md and creates baseSlug-2!
    const created = await storage.createSpace(baseName, admin.id);
    createdSlugs.add(created.slug);
    expect(created.slug).toBe(`${baseSlug}-2`);
    expect(await fs.readFile(path.join(existingDir, 'precious.md'), 'utf8')).toBe('# Do not delete\n');

    // Case B: Crash after Step 1 reservation (before mkdir, creating_dir_owned=false) -> live cleanup deletes ONLY PG row, never touches disk!
    const baseNameB = `ac8 preb ${randomBytes(3).toString('hex')}`;
    const baseSlugB = baseNameB.toLowerCase().replace(/\s+/g, '-');
    createdSlugs.add(baseSlugB);
    const existingDirB = path.join(REPOS_DIR, baseSlugB);
    await fs.mkdir(existingDirB, { recursive: true });
    await fs.writeFile(path.join(existingDirB, 'precious-b.md'), '# Precious B\n', 'utf8');

    await expect(
      storage.createSpace(baseNameB, admin.id, {
        testHooks: {
          afterReserve: () => {
            throw new Error('crash before mkdir');
          },
        },
      }),
    ).rejects.toThrow('crash before mkdir');
    expect(await fs.readFile(path.join(existingDirB, 'precious-b.md'), 'utf8')).toBe('# Precious B\n');
    expect(await poolQueryOne('SELECT slug FROM spaces WHERE slug = $1', [baseSlugB])).toBeUndefined();

    // Case C: Abandoned row with creating_dir_owned=false -> reconcileAbandonedCreations deletes PG row ONLY, never touches disk!
    await poolQuery(
      `INSERT INTO spaces (slug, name, repo_url, branch, root_path, status, creating, creating_dir_owned, origin, creating_pod_id, creating_abandoned_at)
       VALUES ($1, 'Unowned Dir', NULL, 'main', '', 'local', true, false, 'create', NULL, now())`,
      [baseSlugB],
    );
    const rec = await reconcileAbandonedCreations('active-active', {
      claimSpaceOnly: (s) => pod.claimSpaceOnly(s),
      releaseSpaceOwnership: (s, t) => pod.releaseSpaceOwnership(s, t),
    });
    expect(rec).toEqual({ cleaned: 1, failed: 0 });
    expect(await fs.readFile(path.join(existingDirB, 'precious-b.md'), 'utf8')).toBe('# Precious B\n');
    expect(await poolQueryOne('SELECT slug FROM spaces WHERE slug = $1', [baseSlugB])).toBeUndefined();

    // Case D: Crash AFTER mkdir succeeds (empty dir on disk) but BEFORE creating_dir_owned=true is persisted:
    // reconcileAbandonedCreations runs non-recursive rmdir -> removes empty dir, deletes PG row, and releases exact slug for reuse!
    const baseNameD = `ac8 mkdirwin ${randomBytes(3).toString('hex')}`;
    const baseSlugD = baseNameD.toLowerCase().replace(/\s+/g, '-');
    createdSlugs.add(baseSlugD);
    const emptyCreatedDir = path.join(REPOS_DIR, baseSlugD);
    await fs.mkdir(emptyCreatedDir, { recursive: false });
    await poolQuery(
      `INSERT INTO spaces (slug, name, repo_url, branch, root_path, status, creating, creating_dir_owned, origin, creating_pod_id, creating_abandoned_at)
       VALUES ($1, $2, NULL, 'main', '', 'local', true, false, 'create', NULL, now())`,
      [baseSlugD, baseNameD],
    );
    const recD = await reconcileAbandonedCreations('active-active', {
      claimSpaceOnly: (s) => pod.claimSpaceOnly(s),
      releaseSpaceOwnership: (s, t) => pod.releaseSpaceOwnership(s, t),
    });
    expect(recD).toEqual({ cleaned: 1, failed: 0 });
    await expect(fs.stat(emptyCreatedDir)).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await poolQueryOne('SELECT slug FROM spaces WHERE slug = $1', [baseSlugD])).toBeUndefined();
    const reused = await storage.createSpace(baseNameD, admin.id);
    expect(reused.slug).toBe(baseSlugD);
  });

  it('010-AC8 #4: frozen creator losing reservation aborts creating=false publish (0 rows) and exclusive createPage rejects EEXIST with 409', async () => {
    const pod = await startActiveActivePod();
    const name = `ac8 frozen ${randomBytes(3).toString('hex')}`;
    let frozenSlug = '';

    await expect(
      storage.createSpace(name, admin.id, {
        testHooks: {
          beforePublish: async (slug) => {
            frozenSlug = slug;
            createdSlugs.add(slug);
            // Simulate sweeper detaching the frozen creator before publish runs!
            await poolQuery(
              `UPDATE spaces SET creating_pod_id = NULL, creating_abandoned_at = now() WHERE slug = $1`,
              [slug],
            );
          },
        },
      }),
    ).rejects.toBeInstanceOf(SpaceOwnershipLostError);

    // Space remains hidden (creating = true), never published!
    expect(await storage.spaceExists(frozenSlug)).toBe(false);
    const row = await poolQueryOne<{ creating: boolean; creating_abandoned_at: string | null }>(
      'SELECT creating, creating_abandoned_at FROM spaces WHERE slug = $1',
      [frozenSlug],
    );
    expect(row?.creating).toBe(true);
    expect(row?.creating_abandoned_at).not.toBeNull();
    // Ownership released in finally so reconciler can claim it.
    expect((await poolQueryOne<{ pod_id: string | null }>('SELECT pod_id FROM space_owners WHERE space_slug = $1', [frozenSlug]))?.pod_id).toBeNull();

    // Verify exclusive createPage (Spec §7 #13): creating a file whose target already exists throws 409.
    const live = await storage.createSpace(`ac8 excl ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(live.slug);
    const owned = pod.getOwnedSpace(live.slug)!;
    await runWithSpaceContext({ kind: 'space', space: live.slug, term: owned.term, generation: owned.generation }, async () => {
      const p1 = await storage.createPage({ space: live.slug, parentPath: '', title: 'Unique Note', kind: 'doc', fileStem: 'unique-note' }, { exactName: true });
      expect(p1.path).toBe('unique-note.md');
      await expect(
        storage.createPage({ space: live.slug, parentPath: '', title: 'Unique Note', kind: 'doc', fileStem: 'unique-note' }, { exactName: true }),
      ).rejects.toMatchObject({ status: 409 });

      // Also verify PG-backed page_id_claims in cluster mode!
      const claimAbs = path.join(storage.getSpaceDir(live.slug), 'claimed.pdf');
      await storage.claimPageId(claimAbs, 'pdf-claim-ac8');
      const pgClaim = await poolQueryOne<{ page_id: string; pod_id: string }>(
        'SELECT page_id, pod_id FROM page_id_claims WHERE space_slug = $1 AND rel_path = $2',
        [live.slug, 'claimed.pdf'],
      );
      expect(pgClaim).toEqual({ page_id: 'pdf-claim-ac8', pod_id: pod.podId });
    });
  });

  it('010-AC8 #5: interrupted space restore detaches dead creating_pod_id WITHOUT creating_abandoned_at so cluster_pods is purged while restore stays resumable', async () => {
    const deadPod = randomUUID();
    await insertDeadPod(deadPod, 'active-active');
    const podB = await startActiveActivePod();
    const slug = `ac8-res-detach-${randomBytes(3).toString('hex')}`;
    createdSlugs.add(slug);

    await poolQuery(
      `INSERT INTO spaces (slug, name, repo_url, branch, root_path, status, creating, creating_dir_owned, origin, creating_pod_id)
       VALUES ($1, 'Restoring Space', NULL, 'main', '', 'local', true, true, 'restore', $2)`,
      [slug, deadPod],
    );
    await poolQuery(
      `INSERT INTO trash_items (space_slug, page_id, kind, orig_path, title, deleted_by, trash_path, children_count, restoring)
       VALUES ($1, $1, 'space', '', 'Restoring Space', $2, $3, 0, jsonb_build_object('version', 1, 'space', $1::text))`,
      [slug, admin.id, `stamp/${slug}`],
    );

    const swept = await runSweeperOnce(getPool(), podB.podId, { mode: 'active-active' });
    expect(swept.restoreCreationsDetached).toBe(1);
    expect(swept.abandonedCreations).toBe(0);
    expect(swept.pods).toBe(1);

    // Dead pod row purged, creating_abandoned_at stays NULL, the marker stays!
    expect(await poolQueryOne('SELECT id FROM cluster_pods WHERE id = $1', [deadPod])).toBeUndefined();
    const spRow = await poolQueryOne<{ creating: boolean; creating_pod_id: string | null; creating_abandoned_at: string | null }>(
      'SELECT creating, creating_pod_id, creating_abandoned_at FROM spaces WHERE slug = $1',
      [slug],
    );
    expect(spRow).toEqual({ creating: true, creating_pod_id: null, creating_abandoned_at: null });

    // reconcileAbandonedCreations MUST ignore restore reservations!
    const rec = await reconcileAbandonedCreations('active-active', {
      claimSpaceOnly: (s) => podB.claimSpaceOnly(s),
      releaseSpaceOwnership: (s, t) => podB.releaseSpaceOwnership(s, t),
    });
    expect(rec).toEqual({ cleaned: 0, failed: 0 });
    expect(await poolQueryOne('SELECT slug FROM spaces WHERE slug = $1', [slug])).toBeDefined();
  });

  it('010-AC8 #6: failed rm during purge preserves the trash_items row; a purge or restore meets 409 while another process holds the item, and the lock dies with its holder', async () => {
    const pod = await startActiveActivePod();
    const space = await storage.createSpace(`ac8 purge ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(space.slug);
    const owned = pod.getOwnedSpace(space.slug)!;

    let trashId = '';
    await runWithSpaceContext({ kind: 'space', space: space.slug, term: owned.term, generation: owned.generation }, async () => {
      const page = await storage.createPage({ space: space.slug, parentPath: '', title: 'Trash Target', kind: 'doc' });
      trashId = await storage.deletePage(page.id, admin.id, allowDelete);
    });

    // Simulate failed rm during purgeTrashItem via real read-only parent directory (EACCES) -> row kept!
    const trashRowBefore = (await poolQueryOne<TrashRow>('SELECT * FROM trash_items WHERE id = $1', [trashId]))!;
    const trashParent = path.dirname(path.join(getTrashRoot(), trashRowBefore.trash_path));
    await fs.chmod(trashParent, 0o500);
    try {
      await expect(purgeTrashItem(admin, trashId, false)).rejects.toMatchObject({ code: 'EACCES' });
    } finally {
      await fs.chmod(trashParent, 0o700);
    }

    expect(await rowOf(trashId)).toBeDefined();

    // Another process works on the item (its lock is a PostgreSQL session of its own) -> purge, restore and abandon get 409.
    const inSpace = <T>(fn: () => Promise<T>) => runWithSpaceContext({ kind: 'space', space: space.slug, term: owned.term, generation: owned.generation }, fn);
    const refused = async () => {
      await expect(purgeTrashItem(admin, trashId, false)).rejects.toMatchObject({ status: 409 });
      await inSpace(() => expect(restoreTrashItem(admin, trashId, false)).rejects.toMatchObject({ status: 409 }));
      await inSpace(() => expect(abandonTrashRestore(admin, trashId, false)).rejects.toMatchObject({ status: 409 }));
      expect(await emptyTrash(admin, false, space.slug)).toEqual({ removed: 0 });
    };
    await withRestoreLock(trashId, () => Promise.reject(new Error('lock not taken')), refused);

    // The holder dies without a word: its session goes, and the lock with it. No sweeper step is needed.
    const holder = newListenClient();
    holder.on('error', () => undefined);
    await holder.connect();
    const pid = (await holder.query<{ pid: number }>('SELECT pg_backend_pid() AS pid')).rows[0]!.pid;
    await holder.query(`SELECT pg_advisory_lock(hashtextextended('folio:restore:' || $1::text || ':' || COALESCE(current_schema(), ''), 0))`, [trashId]);
    await refused();
    await poolQuery('SELECT pg_terminate_backend($1)', [pid]);
    await vi.waitFor(async () => expect(await poolQueryOne('SELECT 1 FROM pg_stat_activity WHERE pid = $1', [pid])).toBeUndefined());

    await expect(purgeTrashItem(admin, trashId, false)).resolves.toEqual({ ok: true });
    expect(await poolQueryOne('SELECT id FROM trash_items WHERE id = $1', [trashId])).toBeUndefined();
  });

  /** The item lock of trash row $1 in pg_locks. */
  const ITEM_LOCK_SQL = `locktype = 'advisory'
    AND (classid::bigint << 32 | objid::bigint) = hashtextextended('folio:restore:' || $1::text || ':' || COALESCE(current_schema(), ''), 0)`;

  /** From here on the item's lock connection of whatever runs is caught, to be lost on demand. */
  const catchLockClient = () => {
    const real = pool.newListenClient;
    const caught: Array<ReturnType<typeof real>> = [];
    vi.spyOn(pool, 'newListenClient').mockImplementation(() => {
      const client = real();
      caught.push(client);
      return client;
    });
    return { lose: (event: 'error' | 'end' = 'end') => void caught.at(-1)!.emit(event, new Error('terminated')) };
  };

  it.each(['error', 'end'] as const)('the holder of an item lock learns from "%s" that it is lost, and its result is refused', async (event) => {
    const link = catchLockClient();
    const steps: string[] = [];
    await expect(
      withRestoreLock(randomUUID(), () => Promise.reject(new Error('lock not taken')), async (lock) => {
        lock.assertHeld();
        expect(lock.isHeld()).toBe(true);
        link.lose(event);
        expect(lock.isHeld()).toBe(false);
        expect(lock.signal.aborted).toBe(true);
        expect(() => lock.assertHeld()).toThrow(RestoreLockLostError);
        steps.push('swallowed');
      }),
    ).rejects.toMatchObject({ status: 503, name: 'RestoreLockLostError' });
    expect(steps).toEqual(['swallowed']);
  });

  it('a killed lock session is noticed by its holder', async () => {
    const id = randomUUID();
    await withRestoreLock(id, () => Promise.reject(new Error('lock not taken')), async (lock) => {
      await poolQuery(
        `SELECT pg_terminate_backend(pid) FROM pg_locks WHERE granted AND ${ITEM_LOCK_SQL}`,
        [id],
      );
      await vi.waitFor(() => expect(lock.isHeld()).toBe(false));
    }).then(
      () => expect.unreachable('the lost lock was not reported'),
      (err) => expect(err).toBeInstanceOf(RestoreLockLostError),
    );
  });

  it('a purge or a restore that loses the item lock stops before it moves or deletes anything', async () => {
    const pod = await startActiveActivePod();
    const space = await storage.createSpace(`ac8 lost ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(space.slug);
    const owned = pod.getOwnedSpace(space.slug)!;
    const inSpace = <T>(fn: () => Promise<T>) => runWithSpaceContext({ kind: 'space', space: space.slug, term: owned.term, generation: owned.generation }, fn);
    const page = await inSpace(() => storage.createPage({ space: space.slug, parentPath: '', title: 'Contended', kind: 'doc' }));
    const trashId = await inSpace(() => storage.deletePage(page.id, admin.id, allowDelete));
    const inTrashStill = async () => {
      const row = await rowOf(trashId);
      expect(row).toBeDefined();
      expect(await exists(inTrash(row.trash_path))).toBe(true);
      return row;
    };
    const lost = { status: 503, name: 'RestoreLockLostError' };
    const link = catchLockClient();

    // The row is read once for the permission and again under the lock.
    const realQueryOne = pool.queryOne;
    let reads = 0;
    const spy = vi.spyOn(pool, 'queryOne').mockImplementation(async (sql: string, params?: unknown[]) => {
      const row = await realQueryOne(sql, params);
      if (sql === 'SELECT * FROM trash_items WHERE id = $1' && ++reads === 2) link.lose();
      return row as never;
    });
    await expect(purgeTrashItem(admin, trashId, false)).rejects.toMatchObject(lost);
    spy.mockRestore();
    expect(reads).toBe(2);
    await inTrashStill();

    // A restore keeps its marker: without the lock it may not take anything back either.
    await inSpace(() => expect(restoreTrashItem(admin, trashId, false, { afterTargetPersisted: () => link.lose() })).rejects.toMatchObject(lost));
    expect((await inTrashStill()).restoring).not.toBeNull();
    // Its next attempt works, and an abandon under another spelling of the id cannot get in between.
    await inSpace(() =>
      restoreTrashItem(admin, trashId, false, {
        afterTargetPersisted: () =>
          expect(abandonTrashRestore(admin, trashId.toUpperCase(), false)).rejects.toMatchObject({ status: 409, message: expect.stringContaining('right now') }),
      }),
    );
    expect(await exists(path.join(storage.getSpaceDir(space.slug), 'contended.md'))).toBe(true);

    // The same for a whole space.
    await inSpace(() => storage.deleteSpace(space.slug, admin.id));
    const spaceTrash = (await poolQueryOne<TrashRow>(`SELECT * FROM trash_items WHERE space_slug = $1 AND kind = 'space'`, [space.slug]))!;
    await expect(restoreTrashItem(admin, spaceTrash.id, false, { afterTargetPersisted: () => link.lose() })).rejects.toMatchObject(lost);
    expect(await exists(path.join(inTrash(spaceTrash.trash_path), 'contended.md'))).toBe(true);
    expect((await rowOf(spaceTrash.id)).restoring).toMatchObject({ space: space.slug, committed: false });
    expect(await exists(storage.getSpaceDir(space.slug))).toBe(false);

    // The slug is taken on the disk, so the restore goes to a suffixed one. Its stale token is nobody's to remove without the lock.
    const suffixed = `${space.slug}-restored`;
    await fs.mkdir(inRepos(space.slug));
    await fs.writeFile(inRepos(`${space.slug}/theirs.md`), '# Theirs\n');
    await setSpaceToken(suffixed, 'tok-stale');
    const loseAtSuffixed = { afterTargetPersisted: ({ target }: { target: string }) => (target === suffixed ? link.lose() : undefined) };
    await expect(restoreTrashItem(admin, spaceTrash.id, false, loseAtSuffixed)).rejects.toMatchObject(lost);
    expect(await exists(inRepos(suffixed))).toBe(false);
    expect(await getSpaceToken(suffixed)).toBe('tok-stale');
    // Lost one step later, while the directory is made.
    const realMkdir = spaceFs.mkdir;
    const mkdir = vi.spyOn(spaceFs, 'mkdir').mockImplementation(async (...args) => {
      const made = await realMkdir(...args);
      if (args[0] === inRepos(suffixed)) link.lose();
      return made;
    });
    await expect(restoreTrashItem(admin, spaceTrash.id, false)).rejects.toMatchObject(lost);
    mkdir.mockRestore();
    expect(await getSpaceToken(suffixed)).toBe('tok-stale');
    expect((await rowOf(spaceTrash.id)).restoring).toMatchObject({ space: suffixed, committed: false });

    // A restore taken back that loses the lock once the files are in the trash gives no directory back either.
    await moveMain(spaceTrash.id, (await rowOf(spaceTrash.id)).restoring!);
    const realRename = spaceFs.rename;
    const rename = vi.spyOn(spaceFs, 'rename').mockImplementationOnce(async (...args) => {
      await realRename(...args);
      link.lose();
    });
    const rmdir = vi.spyOn(spaceFs, 'rmdir');
    await expect(restoreTrashItem(admin, spaceTrash.id, false)).rejects.toMatchObject(lost);
    expect(rmdir).not.toHaveBeenCalled();
    rename.mockRestore();
    rmdir.mockRestore();
    expect((await rowOf(spaceTrash.id)).restoring).not.toBeNull();

    await fs.rm(inRepos(space.slug), { recursive: true });
    expect(await restoreTrashItem(admin, spaceTrash.id, false)).toMatchObject({ space: space.slug, renamed: false });
  });

  it('a space restore that loses the item lock while it drops a stale token makes no folder for a nested content root', async () => {
    await startActiveActivePod();
    const { slug } = await storage.createSpace(`ac8 nested ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(slug);
    const owned = pods.at(-1)!.getOwnedSpace(slug)!;
    await runWithSpaceContext({ kind: 'space', space: slug, term: owned.term, generation: owned.generation }, () => storage.deleteSpace(slug, admin.id));
    const row = (await poolQueryOne<TrashRow>(`SELECT * FROM trash_items WHERE space_slug = $1 AND kind = 'space'`, [slug]))!;
    await fs.rm(path.join(inTrash(row.trash_path), '.git'), { recursive: true });
    await poolQuery(`UPDATE trash_items SET payload = (payload - 'fullRepo') || '{"rootPath":"nested/docs"}' WHERE id = $1`, [row.id]);
    await fs.mkdir(inRepos(`${slug}/nested/docs`), { recursive: true }); // taken: the restore goes to a suffixed slug

    const link = catchLockClient();
    const realRemove = gitCredentials.removeSpaceToken;
    const remove = vi.spyOn(gitCredentials, 'removeSpaceToken').mockImplementationOnce(async (...args) => {
      await realRemove(...args);
      link.lose();
    });
    await expect(restoreTrashItem(admin, row.id, false)).rejects.toMatchObject({ status: 503, name: 'RestoreLockLostError' });
    expect(remove).toHaveBeenCalledWith(`${slug}-restored`);
    expect(await exists(inRepos(`${slug}-restored/nested`))).toBe(false);
    expect(await exists(path.join(inTrash(row.trash_path), 'index.md'))).toBe(true);
  });

  it('an item lock lost while the in-flight rows of a move are written stops that move, for a page and a space, both ways', async () => {
    const pod = await startActiveActivePod();
    const { slug } = await storage.createSpace(`ac8 inflight ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(slug);
    const owned = pod.getOwnedSpace(slug)!;
    const inSpace = <T>(fn: () => Promise<T>) => runWithSpaceContext({ kind: 'space', space: slug, term: owned.term, generation: owned.generation }, fn);
    const page = await inSpace(() => storage.createPage({ space: slug, parentPath: '', title: 'Moved', kind: 'doc' }));
    const abs = path.join(storage.getSpaceDir(slug), 'moved.md');
    const link = catchLockClient();
    /** Runs `fn` with the lock lost right after the first INSERT INTO page_inflight_writes: it must fail, and leave no row behind. */
    const losing = async (fn: () => Promise<unknown>) => {
      const real = pool.poolQuery;
      let inserts = 0;
      const spy = vi.spyOn(pool, 'poolQuery').mockImplementation(async (sql: string, params?: unknown[]) => {
        const rows = await real(sql, params);
        if (sql.includes('INSERT INTO page_inflight_writes') && ++inserts === 1) link.lose();
        return rows as never;
      });
      await expect(fn()).rejects.toMatchObject({ status: 503, name: 'RestoreLockLostError' });
      spy.mockRestore();
      expect(inserts).toBe(1);
      expect(await poolQuery('SELECT rel_path FROM page_inflight_writes WHERE space_slug = $1', [slug])).toEqual([]);
    };

    await losing(() => inSpace(() => storage.deletePage(page.id, admin.id, allowDelete)));
    expect(await exists(abs)).toBe(true);
    expect(await poolQuery('SELECT id FROM trash_items', [])).toEqual([]);

    const pageTrash = await inSpace(() => storage.deletePage(page.id, admin.id, allowDelete));
    await losing(() => inSpace(() => restoreTrashItem(admin, pageTrash, false)));
    expect(await exists(abs)).toBe(false);
    expect(await exists(inTrash((await rowOf(pageTrash)).trash_path))).toBe(true);
    await inSpace(() => restoreTrashItem(admin, pageTrash, false));
    expect(await exists(abs)).toBe(true);

    await losing(() => inSpace(() => storage.deleteSpace(slug, admin.id)));
    expect(await exists(abs)).toBe(true);
    expect(await storage.spaceExists(slug)).toBe(true);
    expect(await poolQuery('SELECT id FROM trash_items', [])).toEqual([]);

    // The refused deletion gave the space up: it is taken again first.
    const again = await pod.claimSpaceOnly(slug);
    if (!again.won) throw new Error('space not taken again');
    await runWithSpaceContext({ kind: 'space', space: slug, term: again.term, generation: again.generation }, () => storage.deleteSpace(slug, admin.id));
    const spaceTrash = (await poolQueryOne<TrashRow>('SELECT * FROM trash_items', []))!;
    await losing(() => restoreTrashItem(admin, spaceTrash.id, false));
    expect(await exists(path.join(inTrash(spaceTrash.trash_path), 'moved.md'))).toBe(true);
    expect(await restoreTrashItem(admin, spaceTrash.id, false)).toMatchObject({ space: slug, renamed: false });
  });

  it.each(['the lock is free again', 'a purge took the page', 'the lock cannot be had'] as const)(
    'a deletion that loses the item lock between a page and its children folder leaves no indexed page without its file: %s',
    async (after) => {
      const pod = await startActiveActivePod();
      const { slug } = await storage.createSpace(`ac8 between ${randomBytes(3).toString('hex')}`, admin.id);
      createdSlugs.add(slug);
      const owned = pod.getOwnedSpace(slug)!;
      await runWithSpaceContext({ kind: 'space', space: slug, term: owned.term, generation: owned.generation }, async () => {
        const page = await storage.createPage({ space: slug, parentPath: '', title: 'Parent', kind: 'doc' });
        const child = await storage.createPage({ space: slug, parentPath: 'parent', title: 'Child', kind: 'doc' });
        await pageAccess.setAccess(admin, await storage.requireEntry(page.id), 'restricted', []);
        const root = storage.getSpaceDir(slug);
        const onDisk = async () => [await exists(path.join(root, 'parent.md')), await exists(path.join(root, 'parent', 'child.md'))];
        const link = catchLockClient();
        const realRename = spaceFs.rename;
        const rename = vi.spyOn(spaceFs, 'rename').mockImplementationOnce(async (...args) => {
          await realRename(...args);
          if (after === 'a purge took the page') {
            await fs.rm(args[1]);
            await poolQuery('DELETE FROM trash_items', []);
          }
          link.lose();
          if (after === 'the lock cannot be had') {
            vi.spyOn(pool, 'newListenClient').mockImplementation(() => {
              throw new Error('no connection');
            });
          }
        });
        const deletion = storage.deletePage(page.id, admin.id, allowDelete);
        if (after === 'a purge took the page') await deletion;
        else await expect(deletion).rejects.toMatchObject({ status: 503, name: 'RestoreLockLostError' });
        rename.mockRestore();

        const rows = await poolQuery<TrashRow>('SELECT * FROM trash_items', []);
        const indexed = [!!(await storage.getEntry(page.id)), !!(await storage.getEntry(child.id))];
        if (after === 'the lock is free again') {
          expect([await onDisk(), indexed, rows]).toEqual([[true, true], [true, true], []]);
        } else if (after === 'a purge took the page') {
          expect([await onDisk(), indexed, rows.length]).toEqual([[false, false], [false, false], 1]);
          expect(await exists(path.join(path.dirname(inTrash(rows[0]!.trash_path)), 'parent', 'child.md'))).toBe(true);
        } else {
          expect([await onDisk(), indexed, rows.length]).toEqual([[false, true], [false, true], 1]);
          expect(await exists(inTrash(rows[0]!.trash_path))).toBe(true);
          // The page closed its children: without it they stay closed.
          expect(await poolQueryOne('SELECT owner_id FROM page_access WHERE page_id = $1', [child.id])).toEqual({ owner_id: admin.id });
        }
      });
    },
  );

  /** The role of `who` on a page they are a space editor for. */
  const roleOn = async (who: User, pageId: string) => roles.resolvePageRole(who.id, 'editor', await roles.loadPageRoleSources(who.id, pageId));

  /**
   * `parent.md`, for the admin only, over children: one without a rule, one that lets the member edit, one the member owns,
   * one the member owns and shares with the admin. The deletion of the parent stops after its first move: `meanwhile` runs, then the lock is lost.
   */
  async function deletionStoppedBetween(
    name: string,
    meanwhile: (moved: string) => Promise<void> | void,
    grantOnParent: Parameters<typeof pageAccess.setAccess>[3] = [],
    grantOnTheirs: Parameters<typeof pageAccess.setAccess>[3] = [],
  ) {
    const pod = await startActiveActivePod();
    const { slug } = await storage.createSpace(`ac8 ${name} ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(slug);
    await authStore.setMembership(slug, admin.id, 'admin');
    await authStore.setMembership(slug, member.id, 'editor');
    await authStore.setMembership(slug, outsider.id, 'editor');
    const owned = pod.getOwnedSpace(slug)!;
    const inSpace = <T>(fn: () => Promise<T>) => runWithSpaceContext({ kind: 'space', space: slug, term: owned.term, generation: owned.generation }, fn);
    return inSpace(async () => {
      const make = (parentPath: string, title: string) => storage.createPage({ space: slug, parentPath, title, kind: 'doc' });
      const parent = await make('', 'Parent');
      const [open, shared, theirs, both] = [await make('parent', 'Open'), await make('parent', 'Shared'), await make('parent', 'Theirs'), await make('parent', 'Both')];
      const restrict = async (actor: User, id: string, grants: Parameters<typeof pageAccess.setAccess>[3]) => pageAccess.setAccess(actor, await storage.requireEntry(id), 'restricted', grants);
      await restrict(admin, parent.id, grantOnParent);
      await restrict(admin, shared.id, [{ userId: member.id, role: 'editor' }]);
      await restrict(member, theirs.id, grantOnTheirs);
      await restrict(member, both.id, [{ userId: admin.id, role: 'editor' }, { userId: outsider.id, role: 'viewer' }]);
      const children = [open, shared, theirs, both];
      const link = catchLockClient();
      const realRename = spaceFs.rename;
      vi.spyOn(spaceFs, 'rename').mockImplementationOnce(async (...args) => {
        await realRename(...args);
        await meanwhile(args[1]);
        link.lose();
      });
      const result = await storage.deletePage(parent.id, admin.id, allowDelete).then(
        (trashId) => ({ trashId }),
        (err: unknown) => ({ err }),
      );
      const rolesOf = async (who: User) => Promise.all(children.map((child) => roleOn(who, child.id)));
      return { slug, inSpace, parent, children, result, rolesOf };
    });
  }

  it.each([
    { on: 'kept out', grants: undefined, member: undefined, owner: 'admin' },
    // A reader of the parent does not become an editor by owning the child.
    { on: 'a reader', grants: 'viewer', member: 'viewer', owner: 'admin' },
    { on: 'an editor', grants: 'editor', member: 'editor', owner: 'member' },
  ] as const)('children left without their restricted parent let in nobody the parent kept out, whatever their own rule: a member who was $on there', async ({ grants, member: role, owner }) => {
    const noLock = () => {
      vi.spyOn(pool, 'newListenClient').mockImplementation(() => {
        throw new Error('no connection');
      });
    };
    const left = await deletionStoppedBetween('narrowed', noLock, grants ? [{ userId: member.id, role: grants }] : []);
    expect(left.result).toMatchObject({ err: { name: 'RestoreLockLostError' } });
    expect(await storage.getEntry(left.parent.id)).toBeUndefined();
    expect(await Promise.all(left.children.map(async (child) => !!(await storage.getEntry(child.id))))).toEqual([true, true, true, true]);
    expect(await left.rolesOf(member)).toEqual([role, role, role, role]);
    expect(await left.rolesOf(outsider)).toEqual([undefined, undefined, undefined, undefined]);
    // A rule needs an owner who can edit: where the child's own may not edit the parent, it is the parent's, who may edit both.
    expect(await poolQueryOne('SELECT owner_id FROM page_access WHERE page_id = $1', [left.children[3]!.id])).toEqual({ owner_id: owner === 'admin' ? admin.id : member.id });
    expect((await left.rolesOf(admin))[3]).toBe('editor');
  });

  it.each([
    { parentOwner: 'kept out', grant: [], parentOwnerThen: undefined },
    { parentOwner: 'a reader', grant: ['viewer'], parentOwnerThen: 'viewer' },
  ] as const)('a child whose own owner may not edit the removed parent goes to somebody who edits both, not to the owner of the parent, who was $parentOwner there', async ({ grant, parentOwnerThen }) => {
    for (const after of ['the page leaves the index', 'a purge took the page'] as const) {
      const left = await deletionStoppedBetween(
        'common editor',
        async (moved) => {
          if (after === 'a purge took the page') return fs.rm(moved);
          vi.spyOn(pool, 'newListenClient').mockImplementation(() => {
            throw new Error('no connection');
          });
        },
        [{ userId: outsider.id, role: 'editor' }, { userId: member.id, role: 'viewer' }],
        [{ userId: outsider.id, role: 'editor' }, ...grant.map((role) => ({ userId: admin.id, role }))],
      );
      vi.restoreAllMocks();
      if (after === 'a purge took the page') await left.inSpace(() => restoreTrashItem(admin, (left.result as { trashId: string }).trashId, false));
      else expect(left.result).toMatchObject({ err: { name: 'RestoreLockLostError' } });
      const theirs = left.children[2]!.id;
      expect([after, await poolQueryOne('SELECT owner_id FROM page_access WHERE page_id = $1', [theirs])]).toEqual([after, { owner_id: outsider.id }]);
      expect([await roleOn(admin, theirs), await roleOn(outsider, theirs), await roleOn(member, theirs)]).toEqual([parentOwnerThen, 'editor', 'viewer']);
    }
  });

  it.each(['nobody else', 'somebody'] as const)('a page whose owner only read the page above does not come back theirs to edit once that page is open: %s edits both', async (common) => {
    const pod = await startActiveActivePod();
    const { slug } = await storage.createSpace(`ac8 reader ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(slug);
    for (const [who, role] of [[admin, 'admin'], [member, 'editor'], [outsider, 'editor']] as const) await authStore.setMembership(slug, who.id, role);
    const owned = pod.getOwnedSpace(slug)!;
    await runWithSpaceContext({ kind: 'space', space: slug, term: owned.term, generation: owned.generation }, async () => {
      const top = await storage.createPage({ space: slug, parentPath: '', title: 'Top', kind: 'doc' });
      const page = await storage.createPage({ space: slug, parentPath: 'top', title: 'Page', kind: 'doc' });
      const editors = common === 'somebody' ? [{ userId: outsider.id, role: 'editor' as const }] : [];
      await pageAccess.setAccess(admin, await storage.requireEntry(top.id), 'restricted', [{ userId: member.id, role: 'viewer' }, ...editors]);
      await pageAccess.setAccess(member, await storage.requireEntry(page.id), 'restricted', editors);
      const rolesThen = [await roleOn(member, page.id), await roleOn(outsider, page.id)];
      expect(rolesThen).toEqual(['viewer', common === 'somebody' ? 'editor' : undefined]);
      const trashId = await storage.deletePage(page.id, admin.id, allowDelete);
      await pageAccess.setAccess(admin, await storage.requireEntry(top.id), 'space', []);
      await restoreTrashItem(admin, trashId, false);
      expect([await roleOn(member, page.id), await roleOn(outsider, page.id)]).toEqual(rolesThen);
      // Where nobody edits both, a rule still needs an owner: the one of the page above.
      expect(await poolQueryOne('SELECT owner_id FROM page_access WHERE page_id = $1', [page.id])).toEqual({ owner_id: common === 'somebody' ? outsider.id : admin.id });
      expect(await roleOn(admin, page.id)).toBe(common === 'somebody' ? undefined : 'editor');
    });
  });

  it('a PDF whose parent a purge took meanwhile keeps its id when its folder is restored under another name', async () => {
    const pod = await startActiveActivePod();
    const { slug } = await storage.createSpace(`ac8 pdf ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(slug);
    const owned = pod.getOwnedSpace(slug)!;
    await runWithSpaceContext({ kind: 'space', space: slug, term: owned.term, generation: owned.generation }, async () => {
      const parent = await storage.createPage({ space: slug, parentPath: '', title: 'Parent', kind: 'doc' });
      const other = await storage.createPage({ space: slug, parentPath: '', title: 'Other', kind: 'doc' });
      const root = storage.getSpaceDir(slug);
      await fs.mkdir(path.join(root, 'parent'));
      await fs.writeFile(path.join(root, 'parent', 'paper.pdf'), '%PDF-1.4\n');
      // Another tool's `id:`, held by another page: this one has its id in the index only, like the PDF.
      await fs.writeFile(path.join(root, 'parent', 'second-page.md'), `---\nid: ${other.id}\n---\n# Second\n`);
      await storage.scanSpace(slug);
      const children = await poolQuery<{ id: string; path: string }>(`SELECT id, path FROM pages_index WHERE space_slug = $1 AND path LIKE 'parent/%' ORDER BY path`, [slug]);
      expect(children.map((row) => row.path)).toEqual(['parent/paper.pdf', 'parent/second-page.md']);
      const link = catchLockClient();
      const realRename = spaceFs.rename;
      vi.spyOn(spaceFs, 'rename').mockImplementationOnce(async (...args) => {
        await realRename(...args);
        await fs.rm(args[1]);
        link.lose();
      });
      const trashId = await storage.deletePage(parent.id, admin.id, allowDelete);
      await fs.mkdir(path.join(root, 'parent'));
      const restored = await restoreTrashItem(admin, trashId, false);
      expect(restored).toMatchObject({ restoredPath: 'parent-restored', renamed: true, pageId: children[0]!.id });
      expect((await storage.getEntry(restored.pageId))?.relPath).toBe('parent-restored/paper.pdf');
      expect((await storage.getEntry(children[1]!.id))?.relPath).toBe('parent-restored/second-page.md');
    });
  });

  it('children left without an open parent stay closed by the page above it', async () => {
    const pod = await startActiveActivePod();
    const { slug } = await storage.createSpace(`ac8 above ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(slug);
    const owned = pod.getOwnedSpace(slug)!;
    await runWithSpaceContext({ kind: 'space', space: slug, term: owned.term, generation: owned.generation }, async () => {
      const top = await storage.createPage({ space: slug, parentPath: '', title: 'Top', kind: 'doc' });
      const parent = await storage.createPage({ space: slug, parentPath: 'top', title: 'Parent', kind: 'doc' });
      const child = await storage.createPage({ space: slug, parentPath: 'top/parent', title: 'Child', kind: 'doc' });
      await pageAccess.setAccess(admin, await storage.requireEntry(top.id), 'restricted', []);
      const link = catchLockClient();
      const realRename = spaceFs.rename;
      vi.spyOn(spaceFs, 'rename').mockImplementationOnce(async (...args) => {
        await realRename(...args);
        link.lose();
        vi.spyOn(pool, 'newListenClient').mockImplementation(() => {
          throw new Error('no connection');
        });
      });
      await expect(storage.deletePage(parent.id, admin.id, allowDelete)).rejects.toMatchObject({ name: 'RestoreLockLostError' });
      expect(await storage.getEntry(parent.id)).toBeUndefined();
      expect(await storage.getEntry(child.id)).toBeDefined();
      expect([await roleOn(member, child.id), await roleOn(admin, child.id)]).toEqual([undefined, 'editor']);
    });
  });

  it.each(['removed the page and its row', 'removed the page and died before its row'] as const)('children whose parent a purge took meanwhile restore from the trash, as closed as they were: the purge %s', async (purge) => {
    const left = await deletionStoppedBetween('orphans', async (moved) => {
      await fs.rm(moved);
      if (purge === 'removed the page and its row') await poolQuery('DELETE FROM trash_items', []);
    });
    const trashId = (left.result as { trashId: string }).trashId;
    expect(await poolQuery<TrashRow>('SELECT * FROM trash_items', [])).toMatchObject([{ id: trashId, kind: 'folder', orig_path: 'parent' }]);
    expect(await Promise.all(left.children.map((child) => storage.getEntry(child.id)))).toEqual([undefined, undefined, undefined, undefined]);
    expect(await poolQuery('SELECT page_id FROM page_access', [])).toEqual([]);

    const restored = await left.inSpace(() => restoreTrashItem(admin, trashId, false));
    expect(restored).toMatchObject({ restoredPath: 'parent', renamed: false });
    expect(left.children.map((child) => child.id)).toContain(restored.pageId);
    expect(await Promise.all(left.children.map(async (child) => (await storage.getEntry(child.id))?.relPath))).toEqual(['parent/open.md', 'parent/shared.md', 'parent/theirs.md', 'parent/both.md']);
    expect(await left.rolesOf(member)).toEqual([undefined, undefined, undefined, undefined]);
    expect(await left.rolesOf(outsider)).toEqual([undefined, undefined, undefined, undefined]);
    expect(await left.rolesOf(admin)).toEqual(['editor', 'editor', 'editor', 'editor']);
    expect(await poolQuery('SELECT id FROM trash_items', [])).toEqual([]);
  });

  it('children whose parent a purge took meanwhile stay closed when the page above was opened before their restore', async () => {
    const pod = await startActiveActivePod();
    const { slug } = await storage.createSpace(`ac8 opened ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(slug);
    const owned = pod.getOwnedSpace(slug)!;
    await runWithSpaceContext({ kind: 'space', space: slug, term: owned.term, generation: owned.generation }, async () => {
      const top = await storage.createPage({ space: slug, parentPath: '', title: 'Top', kind: 'doc' });
      const parent = await storage.createPage({ space: slug, parentPath: 'top', title: 'Parent', kind: 'doc' });
      const child = await storage.createPage({ space: slug, parentPath: 'top/parent', title: 'Child', kind: 'doc' });
      const access = async (visibility: 'space' | 'restricted') => pageAccess.setAccess(admin, await storage.requireEntry(top.id), visibility, []);
      await access('restricted');
      const link = catchLockClient();
      const realRename = spaceFs.rename;
      vi.spyOn(spaceFs, 'rename').mockImplementationOnce(async (...args) => {
        await realRename(...args);
        await fs.rm(args[1]);
        await poolQuery('DELETE FROM trash_items', []);
        link.lose();
      });
      const trashId = await storage.deletePage(parent.id, admin.id, allowDelete);
      await access('space');
      await restoreTrashItem(admin, trashId, false);
      expect(await storage.getEntry(child.id)).toBeDefined();
      expect([await roleOn(member, top.id), await roleOn(member, child.id), await roleOn(admin, child.id)]).toEqual(['editor', undefined, 'editor']);
    });
  });

  it.each(['off', 'active-active'] as const)('a space restore whose trash item vanishes before its marker is saved reserves nothing (%s)', async (mode) => {
    const pod = mode === 'active-active' ? await startActiveActivePod() : undefined;
    const { slug } = await storage.createSpace(`ac8 vanished ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(slug);
    const owned = pod?.getOwnedSpace(slug);
    if (owned) await runWithSpaceContext({ kind: 'space', space: slug, term: owned.term, generation: owned.generation }, () => storage.deleteSpace(slug, admin.id));
    else await storage.deleteSpace(slug, admin.id);
    const trashId = (await poolQueryOne<{ id: string }>(`SELECT id FROM trash_items WHERE space_slug = $1 AND kind = 'space'`, [slug]))!.id;

    const realReserve = storage.reserveCreatingSpaceRow;
    vi.spyOn(storage, 'reserveCreatingSpaceRow').mockImplementationOnce(async (...args) => {
      await poolQuery('DELETE FROM trash_items WHERE id = $1', [trashId]);
      return realReserve(...args);
    });
    await expect(restoreTrashItem(admin, trashId, false)).rejects.toMatchObject({ status: 404 });
    expect(await poolQuery('SELECT slug FROM spaces', [])).toEqual([]);
    expect(await poolQuery('SELECT space_slug FROM space_owners WHERE space_slug = $1 AND pod_id IS NOT NULL', [slug])).toEqual([]);
    expect(await exists(inRepos(slug))).toBe(false);
  });

  it('an abandon that waited for the space while a scan finished the restore takes nothing back', async () => {
    const { slug } = await storage.createSpace(`ac8 reread ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(slug);
    const page = await storage.createPage({ space: slug, parentPath: '', title: 'Finished', kind: 'doc' });
    const trashId = await storage.deletePage(page.id, admin.id, allowDelete);
    const marker = await killAfterMarker(trashId);
    await moveMain(trashId, marker);

    let abandon!: Promise<unknown>;
    await withSpaceLock(slug, async () => {
      abandon = abandonTrashRestore(admin, trashId, false);
      abandon.catch(() => undefined);
      await vi.waitFor(async () => expect(await poolQuery(`SELECT 1 FROM pg_locks WHERE granted AND ${ITEM_LOCK_SQL}`, [trashId])).toHaveLength(1));
      // What the scan does last (completeRestore).
      await poolQuery('DELETE FROM trash_items WHERE id = $1', [trashId]);
    });
    await expect(abandon).rejects.toMatchObject({ status: 409 });
    expect(await exists(inRepos(marker.item))).toBe(true);
  });

  it('a deletion that loses the item lock moves nothing more; lost after the last move, it still leaves the index', async () => {
    const pod = await startActiveActivePod();
    const space = await storage.createSpace(`ac8 lostdel ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(space.slug);
    const owned = pod.getOwnedSpace(space.slug)!;
    await runWithSpaceContext({ kind: 'space', space: space.slug, term: owned.term, generation: owned.generation }, async () => {
      const page = await storage.createPage({ space: space.slug, parentPath: '', title: 'Leaving', kind: 'doc' });
      const abs = path.join(storage.getSpaceDir(space.slug), 'leaving.md');
      const link = catchLockClient();
      const realMkdir = spaceFs.mkdir;
      const mkdir = vi.spyOn(spaceFs, 'mkdir').mockImplementationOnce(async (...args) => {
        link.lose();
        return realMkdir(...args);
      });
      await expect(storage.deletePage(page.id, admin.id, allowDelete)).rejects.toMatchObject({ status: 503, name: 'RestoreLockLostError' });
      mkdir.mockRestore();
      expect(await exists(abs)).toBe(true);
      expect(await storage.getEntry(page.id)).toBeDefined();

      const realRename = spaceFs.rename;
      const rename = vi.spyOn(spaceFs, 'rename').mockImplementationOnce(async (...args) => {
        await realRename(...args);
        link.lose();
      });
      const trashId = await storage.deletePage(page.id, admin.id, allowDelete);
      rename.mockRestore();
      expect(await exists(abs)).toBe(false);
      expect(await exists(inTrash((await rowOf(trashId)).trash_path))).toBe(true);
      expect(await storage.getEntry(page.id)).toBeUndefined();
    });
  });

  it.each(['off', 'active-active'] as const)('a space restore whose marker cannot be saved reserves nothing: the retry gets the original slug (%s)', async (mode) => {
    const pod = mode === 'active-active' ? await startActiveActivePod() : undefined;
    const { slug } = await storage.createSpace(`ac8 nomarker ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(slug);
    const owned = pod?.getOwnedSpace(slug);
    if (owned) await runWithSpaceContext({ kind: 'space', space: slug, term: owned.term, generation: owned.generation }, () => storage.deleteSpace(slug, admin.id));
    else await storage.deleteSpace(slug, admin.id);
    const trashId = (await poolQueryOne<{ id: string }>(`SELECT id FROM trash_items WHERE space_slug = $1 AND kind = 'space'`, [slug]))!.id;

    await poolQuery(`CREATE FUNCTION refuse_marker() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'marker refused'; END $$`);
    await poolQuery('CREATE TRIGGER refuse_marker BEFORE UPDATE OF restoring ON trash_items FOR EACH ROW EXECUTE FUNCTION refuse_marker()');
    try {
      await expect(restoreTrashItem(admin, trashId, false)).rejects.toThrow('marker refused');
    } finally {
      await poolQuery('DROP FUNCTION refuse_marker CASCADE');
    }
    expect(await poolQuery('SELECT slug FROM spaces WHERE creating', [])).toEqual([]);
    expect(await poolQuery('SELECT space_slug FROM space_owners WHERE space_slug = $1 AND pod_id IS NOT NULL', [slug])).toEqual([]);
    expect(await restoreTrashItem(admin, trashId, false)).toMatchObject({ space: slug, renamed: false });
  });

  it('010-AC8 #7: mid-page-restore crashes at every step (before the first move, between the two, before the scan, during the scan of the next owner, and with a child-dir conflict) are settled by acquireSingleSpace without a sweeper', async () => {
    const podA = await startActiveActivePod('127.0.0.1:4872');
    const space = await storage.createSpace(`ac8 page-res ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(space.slug);
    await authStore.setMembership(space.slug, admin.id, 'admin');
    await authStore.setMembership(space.slug, member.id, 'editor');
    await authStore.setMembership(space.slug, outsider.id, 'viewer');

    const ownedA = podA.getOwnedSpace(space.slug)!;
    const spaceRoot = storage.getSpaceDir(space.slug);

    // Prepare 4 distinct trashed items in the same space:
    // (a) leaf 'doc' WITHOUT child dir -> crash BEFORE 1st rename (after the marker) -> taken back
    // (b) leaf 'doc' WITH child dir -> crash BETWEEN 1st and 2nd rename
    // (c) 'folder' with restricted PDF (forced onto '-restored' name) -> crash AFTER rename (before scan) AND 2nd crash DURING step 7 scan!
    // (d) leaf 'doc' WITH child dir -> somebody else's directory at the child dir's destination -> the whole item goes back to the trash
    let leafTrashId = '';
    let leafWithChildTrashId = '';
    let folderTrashId = '';
    let standalonePdfId = '';
    let standalonePdfTrashId = '';
    let conflictTrashId = '';
    let conflictDocId = '';

    await runWithSpaceContext({ kind: 'space', space: space.slug, term: ownedA.term, generation: ownedA.generation }, async () => {
      // (a) leaf doc without child dir
      const leaf = await storage.createPage({ space: space.slug, parentPath: '', title: 'Leaf Only', kind: 'doc' });
      leafTrashId = await storage.deletePage(leaf.id, admin.id, allowDelete);

      // (b) leaf doc with child dir
      const parentDoc = await storage.createPage({ space: space.slug, parentPath: '', title: 'With Kids', kind: 'doc' });
      await storage.createPage({ space: space.slug, parentPath: 'with-kids', title: 'Child One', kind: 'doc' });
      leafWithChildTrashId = await storage.deletePage(parentDoc.id, admin.id, allowDelete);

      // (c) folder containing index.md + restricted PDF; recreate 'secret-folder' afterwards so restore lands at 'secret-folder-restored'
      const folderIdx = await storage.createPage({ space: space.slug, parentPath: 'secret-folder', title: 'Index', kind: 'doc', fileStem: 'index' });
      const pdf = await storage.uploadFilePage(space.slug, 'secret-folder', 'plan.pdf', '.pdf', Buffer.from('%PDF-1.4\n%test\n'));
      await pageAccess.setAccess(admin, await storage.requireEntry(pdf.id), 'restricted', [{ userId: member.id, role: 'viewer' }]);
      folderTrashId = await storage.deletePage(folderIdx.id, admin.id, allowDelete);
      // Occupy original folder name so restore chooses 'secret-folder-restored'
      await storage.createPage({ space: space.slug, parentPath: 'secret-folder', title: 'Index', kind: 'doc', fileStem: 'index' });

      // (c2) standalone restricted PDF to verify claimPageId replay preserves exact page_id
      const standalonePdf = await storage.uploadFilePage(space.slug, '', 'spec.pdf', '.pdf', Buffer.from('%PDF-1.4\n%standalone\n'));
      standalonePdfId = standalonePdf.id;
      await pageAccess.setAccess(admin, await storage.requireEntry(standalonePdf.id), 'restricted', [{ userId: member.id, role: 'viewer' }]);
      standalonePdfTrashId = await storage.deletePage(standalonePdf.id, admin.id, allowDelete);

      // (d) restricted leaf doc with child dir for partial-destination conflict
      const cDoc = await storage.createPage({ space: space.slug, parentPath: '', title: 'Conflict Doc', kind: 'doc' });
      conflictDocId = cDoc.id;
      await storage.createPage({ space: space.slug, parentPath: 'conflict-doc', title: 'Nested', kind: 'doc' });
      await pageAccess.setAccess(admin, await storage.requireEntry(cDoc.id), 'restricted', [{ userId: member.id, role: 'viewer' }]);
      conflictTrashId = await storage.deletePage(cDoc.id, admin.id, allowDelete);
    });

    // Simulate crashes WITHOUT any rollback (SIGKILL at exact crash points, sweeper deliberately NOT run!):
    await runWithSpaceContext({ kind: 'space', space: space.slug, term: ownedA.term, generation: ownedA.generation }, async () => {
      // Crash point 1: leaf doc before 1st rename
      await killAfterMarker(leafTrashId);
      // Crash point 2: leaf doc with child dir between 1st and 2nd rename (main moved to repo, child dir still in trash!)
      await moveMain(leafWithChildTrashId, await killAfterMarker(leafWithChildTrashId));
      // Crash point 3: folder with restricted PDF and standalone PDF moved, crashed before scanSpace!
      const folderMarker = await killAfterMarker(folderTrashId);
      expect(folderMarker.destRel).toBe('secret-folder-restored');
      await moveMain(folderTrashId, folderMarker);
      await moveMain(standalonePdfTrashId, await killAfterMarker(standalonePdfTrashId));
      // (d): main file ALREADY at destination, AND child dir exists BOTH in trash AND at destination!
      await moveMain(conflictTrashId, await killAfterMarker(conflictTrashId));
      await fs.mkdir(path.join(spaceRoot, 'conflict-doc'), { recursive: true });
      await fs.writeFile(path.join(spaceRoot, 'conflict-doc', 'existing.md'), '# Do not overwrite\n', 'utf8');
    });

    // Kill podA and expire its lease — deliberately DO NOT run sweeper!
    await podA.kill();
    await insertDeadPod(podA.podId, 'active-active');

    // Pod B acquires the space, hitting a SECOND CRASH during step 7 scan first!
    const podB = await startActiveActivePod('127.0.0.1:4873');
    const claim1 = await podB.claimSpaceOnly(space.slug);
    expect(claim1.won).toBe(true);
    if (!claim1.won) throw new Error('expected claim1');
    await expect(
      runWithSpaceContext({ kind: 'space', space: space.slug, term: claim1.term, generation: claim1.generation }, () =>
        acquireSingleSpace(
          space.slug,
          {
            space: space.slug,
            podId: podB.podId,
            term: claim1.term,
            generation: claim1.generation,
            signal: new AbortController().signal,
            isStillAcquiring: () => true,
          },
          {
            scanSpace: async () => {
              throw new Error('simulated second crash during step 7 scan');
            },
          },
        ),
      ),
    ).rejects.toThrow('simulated second crash during step 7 scan');
    await podB.releaseSpaceOwnership(space.slug, claim1.term);

    // What had arrived keeps its marker for the next scan; what could not go on is back in the trash, unmarked.
    for (const tid of [leafWithChildTrashId, folderTrashId, standalonePdfTrashId]) expect((await rowOf(tid)).restoring).not.toBeNull();
    for (const tid of [leafTrashId, conflictTrashId]) {
      expect((await rowOf(tid)).restoring).toBeNull();
      expect(await exists(inTrash((await rowOf(tid)).trash_path))).toBe(true);
    }

    // Now pod B acquires cleanly (real storage.scanSpaceForBoot):
    const ownedB = await podB.acquireSpace(space.slug);
    expect(ownedB.state).toBe('owned');

    for (const tid of [leafWithChildTrashId, folderTrashId, standalonePdfTrashId]) {
      expect(await poolQueryOne('SELECT id FROM trash_items WHERE id = $1', [tid])).toBeUndefined();
    }

    expect(await exists(path.join(spaceRoot, 'leaf-only.md'))).toBe(false);
    expect(await exists(path.join(spaceRoot, 'with-kids.md'))).toBe(true);
    expect(await exists(path.join(spaceRoot, 'with-kids', 'child-one.md'))).toBe(true);
    // The directory in the way was NOT overwritten, and no half of the restricted page stayed next to it.
    expect(await exists(path.join(spaceRoot, 'conflict-doc', 'existing.md'))).toBe(true);
    expect(await exists(path.join(spaceRoot, 'conflict-doc.md'))).toBe(false);
    expect(await poolQueryOne('SELECT 1 FROM page_access WHERE page_id = $1', [conflictDocId])).toBeUndefined();

    // Verify restricted PDF inside 'secret-folder-restored' received its page_access rule via restoredPathMapper (byPath)!
    const restoredFolderPdf = await poolQueryOne<{ id: string }>(
      'SELECT id FROM pages_index WHERE space_slug = $1 AND path = $2',
      [space.slug, 'secret-folder-restored/plan.pdf'],
    );
    expect(restoredFolderPdf).toBeDefined();
    const folderPdfRule = await poolQueryOne<{ owner_id: string }>('SELECT owner_id FROM page_access WHERE page_id = $1', [restoredFolderPdf!.id]);
    expect(folderPdfRule?.owner_id).toBe(admin.id);

    // Verify standalone PDF replayed claimPageId and preserved its exact page_id + page_access rule!
    const restoredStandalonePdf = await storage.getEntry(standalonePdfId);
    expect(restoredStandalonePdf?.relPath).toBe('spec.pdf');
    const standaloneRule = await poolQueryOne<{ owner_id: string }>('SELECT owner_id FROM page_access WHERE page_id = $1', [standalonePdfId]);
    expect(standaloneRule?.owner_id).toBe(admin.id);

    // Both items that went back restore again: the conflicting one under a free name, as restricted as before.
    await runWithSpaceContext({ kind: 'space', space: space.slug, term: ownedB.term, generation: ownedB.generation }, async () => {
      expect(await restoreTrashItem(admin, leafTrashId, false)).toMatchObject({ restoredPath: 'leaf-only.md' });
      expect(await restoreTrashItem(admin, conflictTrashId, false)).toMatchObject({ restoredPath: 'conflict-doc-restored.md' });
    });
    expect(await poolQueryOne('SELECT owner_id FROM page_access WHERE page_id = $1', [conflictDocId])).toEqual({ owner_id: admin.id });
  });

  it('010-AC8 #8: mid-space-restore crashes (between mkdir & rename AND after rename, both fullRepo and legacy rootPath, both original and -restored slug) preserve files, skip registerReposOnBoot, and succeed on retry', async () => {
    const podA = await startActiveActivePod('127.0.0.1:4872');

    // Subcase 1: fullRepo space, crash BETWEEN mkdir & rename on original slug!
    const sp1 = await storage.createSpace(`ac8 spres1 ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(sp1.slug);
    await authStore.setMembership(sp1.slug, admin.id, 'admin');
    await authStore.setMembership(sp1.slug, member.id, 'editor');
    const owned1 = podA.getOwnedSpace(sp1.slug)!;
    await runWithSpaceContext({ kind: 'space', space: sp1.slug, term: owned1.term, generation: owned1.generation }, async () => {
      await storage.deleteSpace(sp1.slug, admin.id);
    });
    const trashRow1 = (await poolQueryOne<TrashRow>(`SELECT * FROM trash_items WHERE space_slug = $1 AND kind = 'space'`, [sp1.slug]))!;

    // Simulate SIGKILL right after mkdir (leaving the marker + creating=true in PG).
    const deadPod1 = randomUUID();
    await insertDeadPod(deadPod1, 'active-active');
    expect((await killAfterMarker(trashRow1.id, deadPod1)).space).toBe(sp1.slug);
    await fs.mkdir(path.join(REPOS_DIR, sp1.slug));

    // registerReposOnBoot skips the target of an unfinished restore; the sweeper detaches the dead pod's reservation.
    expect(await storage.registerReposOnBoot([sp1.slug])).not.toContain(sp1.slug);
    const sw1 = await runSweeperOnce(getPool(), podA.podId, { mode: 'active-active' });
    expect(sw1.restoreCreationsDetached).toBe(1);

    // Retry succeeds and restores members & pages!
    const res1 = await restoreTrashItem(admin, trashRow1.id, false);
    expect(res1).toMatchObject({ space: sp1.slug, renamed: false });
    expect(await storage.spaceExists(sp1.slug)).toBe(true);
    expect(await poolQueryOne('SELECT role FROM space_members WHERE space_slug = $1 AND user_id = $2', [sp1.slug, member.id])).toEqual({ role: 'editor' });
    expect(await poolQueryOne('SELECT id FROM trash_items WHERE id = $1', [trashRow1.id])).toBeUndefined();

    // Subcase 2: legacy non-empty rootPath (fullRepo = false), crash AFTER rename onto '-restored' slug (live space occupies orig slug)!
    const origSlug = `ac8-leg-${randomBytes(3).toString('hex')}`;
    const targetSlug = `${origSlug}-restored`;
    createdSlugs.add(origSlug);
    createdSlugs.add(targetSlug);
    // Live space occupies origSlug
    const liveOrig = await storage.createSpace(origSlug, admin.id);
    expect(liveOrig.slug).toBe(origSlug);

    // Place moved legacy content folder directly at REPOS_DIR/<targetSlug>/docs (simulating crash AFTER rename onto -restored!)
    const targetDocsAbs = path.join(REPOS_DIR, targetSlug, 'docs');
    await fs.mkdir(targetDocsAbs, { recursive: true });
    await fs.writeFile(path.join(targetDocsAbs, 'index.md'), '# Legacy Restored\n', 'utf8');

    const deadPod2 = randomUUID();
    await insertDeadPod(deadPod2, 'active-active');
    await poolQuery(
      `INSERT INTO spaces (slug, name, repo_url, branch, root_path, status, creating, creating_dir_owned, origin, creating_pod_id)
       VALUES ($1, 'Legacy Space', NULL, 'main', 'docs', 'local', true, true, 'restore', $2)`,
      [targetSlug, deadPod2],
    );
    const trashRows2 = await poolQuery<TrashRow>(
      `INSERT INTO trash_items (space_slug, page_id, kind, orig_path, title, deleted_by, trash_path, children_count, payload, restoring, deleted_at)
       VALUES ($1, $1, 'space', '', 'Legacy Space', $2, $3, 1, $4::jsonb, $5::jsonb, now() - interval '1 day')
       RETURNING *`,
      [
        origSlug,
        admin.id,
        `legacy-stamp/${origSlug}`,
        JSON.stringify({
          v: 1,
          name: 'Legacy Space',
          rootPath: 'docs',
          visibility: 'private',
          assetMode: 'store',
          members: [{ userId: admin.id, role: 'admin' }, { userId: member.id, role: 'viewer' }],
        }),
        JSON.stringify({
          version: 1, space: targetSlug, item: `${targetSlug}/docs`, destRel: '', rootPath: 'docs', lightFootprint: false, rules: [], claims: [], inserted: [], committed: false,
        } satisfies RestoringMarker),
      ],
    );
    const trashId2 = trashRows2[0]!.id;

    // registerReposOnBoot skips the target even though REPOS_DIR/<targetSlug>/docs is non-empty!
    expect(await storage.registerReposOnBoot([targetSlug])).not.toContain(targetSlug);

    // Retry takes the content back to the trash (its path there is empty) and restores it from the start!
    const res2 = await restoreTrashItem(admin, trashId2, false);
    expect(res2).toMatchObject({ space: targetSlug, renamed: true });
    expect(await storage.spaceExists(targetSlug)).toBe(true);
    expect(storage.getRootPath(targetSlug)).toBe('docs');
    expect(await poolQueryOne('SELECT role FROM space_members WHERE space_slug = $1 AND user_id = $2', [targetSlug, member.id])).toEqual({ role: 'viewer' });
    expect(await poolQueryOne('SELECT id FROM trash_items WHERE id = $1', [trashId2])).toBeUndefined();
  });

  it('010-AC8 #9: abandon-restore takes an unfinished restore back, refuses a running or committed one, and never touches a file that is not its own', async () => {
    const pod = await startActiveActivePod();
    const liveSpace = await storage.createSpace(`ac8 live ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(liveSpace.slug);
    await authStore.setMembership(liveSpace.slug, admin.id, 'admin');
    await authStore.setMembership(liveSpace.slug, member.id, 'viewer');
    const owned = pod.getOwnedSpace(liveSpace.slug)!;
    const spaceRoot = storage.getSpaceDir(liveSpace.slug);

    await runWithSpaceContext({ kind: 'space', space: liveSpace.slug, term: owned.term, generation: owned.generation }, async () => {
      const secret = await storage.createPage({ space: liveSpace.slug, parentPath: '', title: 'Top Secret', kind: 'doc' });
      await pageAccess.setAccess(admin, await storage.requireEntry(secret.id), 'restricted', [{ userId: member.id, role: 'viewer' }]);
      const trashId = await storage.deletePage(secret.id, admin.id, allowDelete);

      // Nothing to abandon.
      await expect(abandonTrashRestore(admin, trashId, false)).rejects.toMatchObject({ status: 409 });

      // Not for a token, not for a plain member, not while a live process works on it.
      const marker = await killAfterMarker(trashId);
      await expect(abandonTrashRestore(admin, trashId, true)).rejects.toMatchObject({ status: 403 });
      await expect(abandonTrashRestore(member, trashId, false)).rejects.toMatchObject({ status: 403 });
      await withRestoreLock(trashId, () => Promise.reject(new Error('lock not taken')), () =>
        expect(abandonTrashRestore(admin, trashId, false)).rejects.toMatchObject({ status: 409 }),
      );
      // PostgreSQL finds the row in any case: the lock must be the same one.
      await withRestoreLock(trashId, () => Promise.reject(new Error('lock not taken')), () =>
        expect(abandonTrashRestore(admin, trashId.toUpperCase(), false)).rejects.toMatchObject({ status: 409, message: expect.stringContaining('right now') }),
      );
      // A purge would take the content of an unfinished restore away.
      await expect(purgeTrashItem(admin, trashId, false)).rejects.toMatchObject({ status: 409 });

      // Nothing moved yet, and somebody put a file of that name into the space: the marker and its rule go, the file stays.
      await fs.writeFile(inRepos(marker.item), '# Somebody else\n');
      expect(await abandonTrashRestore(admin, trashId, false)).toEqual({ ok: true, action: 'cleared' });
      expect(await fs.readFile(inRepos(marker.item), 'utf8')).toContain('Somebody else');
      expect((await rowOf(trashId)).restoring).toBeNull();
      expect(await poolQueryOne('SELECT 1 FROM page_access WHERE page_id = $1', [secret.id])).toBeUndefined();
      await fs.rm(inRepos(marker.item));

      // The file had arrived: it goes back, out of the index, and restores again as restricted as it was.
      await moveMain(trashId, await killAfterMarker(trashId));
      expect(await abandonTrashRestore(admin, trashId, false)).toEqual({ ok: true, action: 'reverted' });
      expect(await exists(path.join(spaceRoot, 'top-secret.md'))).toBe(false);
      expect(await storage.getEntry(secret.id)).toBeUndefined();
      expect((await rowOf(trashId)).restoring).toBeNull();
      await restoreTrashItem(admin, trashId, false);
      expect(await poolQueryOne('SELECT owner_id FROM page_access WHERE page_id = $1', [secret.id])).toEqual({ owner_id: admin.id });
    });

    // Space abandon-restore: moves the target back to trash_path, deletes the creating=true space row, and clears the marker!
    const sp = await storage.createSpace(`ac8 absp ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(sp.slug);
    const ownedSp = pod.getOwnedSpace(sp.slug)!;
    await runWithSpaceContext({ kind: 'space', space: sp.slug, term: ownedSp.term, generation: ownedSp.generation }, () => storage.deleteSpace(sp.slug, admin.id));
    const spTrash = (await poolQueryOne<TrashRow>(`SELECT * FROM trash_items WHERE space_slug = $1 AND kind = 'space'`, [sp.slug]))!;
    const spMarker = await killAfterMarker(spTrash.id);
    await moveMain(spTrash.id, spMarker);
    expect(await abandonTrashRestore(admin, spTrash.id, false)).toEqual({ ok: true, action: 'reverted' });
    expect(await exists(path.join(REPOS_DIR, sp.slug))).toBe(false);
    expect(await exists(path.join(inTrash(spTrash.trash_path), 'index.md'))).toBe(true);
    expect(await poolQueryOne('SELECT slug FROM spaces WHERE slug = $1', [sp.slug])).toBeUndefined();
    expect((await rowOf(spTrash.id)).restoring).toBeNull();

    // Once the space is live again there is nothing to abandon: its next scan completes the restore.
    await poolQuery('UPDATE trash_items SET restoring = $2::jsonb WHERE id = $1', [spTrash.id, JSON.stringify({ ...spMarker, committed: true })]);
    await expect(abandonTrashRestore(admin, spTrash.id, false)).rejects.toMatchObject({ status: 409 });
    await poolQuery('UPDATE trash_items SET restoring = NULL WHERE id = $1', [spTrash.id]);
  });

  it('010-AC8: a space restore that dies after the space went live is completed by the next owner, restricted pages included', async () => {
    const podA = await startActiveActivePod('127.0.0.1:4872');
    const sp = await storage.createSpace(`ac8 live-late ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(sp.slug);
    await authStore.setMembership(sp.slug, admin.id, 'admin');
    await authStore.setMembership(sp.slug, member.id, 'editor');
    const owned = podA.getOwnedSpace(sp.slug)!;
    let pageId = '';
    await runWithSpaceContext({ kind: 'space', space: sp.slug, term: owned.term, generation: owned.generation }, async () => {
      const page = await storage.createPage({ space: sp.slug, parentPath: '', title: 'Inside', kind: 'doc' });
      pageId = page.id;
      await pageAccess.setAccess(admin, await storage.requireEntry(page.id), 'restricted', []);
      await storage.deleteSpace(sp.slug, admin.id);
    });
    const item = (await poolQueryOne<TrashRow>(`SELECT * FROM trash_items WHERE space_slug = $1 AND kind = 'space'`, [sp.slug]))!;

    const scan = vi.spyOn(storage, 'scanSpace').mockRejectedValueOnce(new Error('killed during the scan'));
    try {
      await expect(restoreTrashItem(admin, item.id, false)).rejects.toThrow('killed during the scan');
    } finally {
      scan.mockRestore();
    }
    // Live, with its members and the rule already there, and the ownership given back.
    expect(await storage.spaceExists(sp.slug)).toBe(true);
    expect((await rowOf(item.id)).restoring).toMatchObject({ committed: true });
    expect(await poolQueryOne('SELECT owner_id FROM page_access WHERE page_id = $1', [pageId])).toEqual({ owner_id: admin.id });
    expect((await poolQueryOne<{ pod_id: string | null }>('SELECT pod_id FROM space_owners WHERE space_slug = $1', [sp.slug]))?.pod_id).toBeNull();
    await expect(purgeTrashItem(admin, item.id, false)).rejects.toMatchObject({ status: 409 });

    await podA.kill();
    const podB = await startActiveActivePod('127.0.0.1:4873');
    await podB.acquireSpace(sp.slug);
    expect(await poolQueryOne('SELECT id FROM trash_items WHERE id = $1', [item.id])).toBeUndefined();
    expect((await storage.getEntry(pageId))?.space).toBe(sp.slug);
    expect(await poolQueryOne('SELECT owner_id FROM page_access WHERE page_id = $1', [pageId])).toEqual({ owner_id: admin.id });
  });

  it('010-AC8 #10: interrupted deleteSpace on empty space transitions to spaces.deleting=true and finishes in PG-only sweeper preserving space_owners.term; empty repo dir with non-empty pages_index refuses acquisition, also when the trash holds an earlier space of the slug', async () => {
    const podA = await startActiveActivePod('127.0.0.1:4872');
    const emptySlug = `ac8-del-empty-${randomBytes(3).toString('hex')}`;
    createdSlugs.add(emptySlug);

    // Space with 0 indexed pages whose repo dir was already moved to data/.trash by a pod that died before it marked the space.
    await poolQuery(
      `INSERT INTO spaces (slug, name, repo_url, branch, root_path, status, creating, deleting)
       VALUES ($1, 'Empty Deleting', NULL, 'main', '', 'local', false, false)`,
      [emptySlug],
    );
    await poolQuery(`INSERT INTO space_owners (space_slug, pod_id, term) VALUES ($1, NULL, 7)`, [emptySlug]);
    const trashRel = `del-empty/${emptySlug}`;
    await fs.mkdir(path.join(getTrashRoot(), trashRel), { recursive: true });
    await fs.writeFile(path.join(getTrashRoot(), trashRel, 'marker.txt'), 'moved', 'utf8');
    const [delRow] = await poolQuery<{ id: string }>(
      `INSERT INTO trash_items (space_slug, page_id, kind, orig_path, title, deleted_by, trash_path, children_count)
       VALUES ($1, $1, 'space', '', 'Empty Deleting', $2, $3, 0) RETURNING id`,
      [emptySlug, admin.id, trashRel],
    );

    // The only copy of a live space: nothing may purge, empty or restore it from under the acquisition.
    await expect(purgeTrashItem(admin, delRow!.id, false)).rejects.toMatchObject({ status: 409 });
    await expect(restoreTrashItem(admin, delRow!.id, false)).rejects.toMatchObject({ status: 409 });
    expect(await emptyTrash(admin, false, emptySlug)).toEqual({ removed: 0 });

    // Acquisition step 3 finds the moved repository and transitions spaces.deleting=true!
    await expect(podA.acquireSpace(emptySlug)).rejects.toBeInstanceOf(SpaceUnavailableError);
    expect((await poolQueryOne<{ deleting: boolean }>('SELECT deleting FROM spaces WHERE slug = $1', [emptySlug]))?.deleting).toBe(true);
    expect(await exists(path.join(getTrashRoot(), trashRel, 'marker.txt'))).toBe(true);

    // PG-only sweeper step 5 finishes deleting the space row and preserves space_owners with incremented monotonic term!
    const sw = await runSweeperOnce(getPool(), podA.podId, {
      mode: 'active-active',
      claimHooks: {
        claimSpaceOnly: (s) => podA.claimSpaceOnly(s),
        releaseSpaceOwnership: (s, t) => podA.releaseSpaceOwnership(s, t),
      },
    });
    expect(sw.spacesDeleted).toBe(1);
    expect(await poolQueryOne('SELECT slug FROM spaces WHERE slug = $1', [emptySlug])).toBeUndefined();
    const ownerRow = await poolQueryOne<{ pod_id: string | null; term: string }>('SELECT pod_id, term FROM space_owners WHERE space_slug = $1', [emptySlug]);
    expect(ownerRow?.pod_id).toBeNull();
    expect(Number(ownerRow?.term)).toBeGreaterThan(7);

    // Broken-mount guard: empty repo dir with non-empty pages_index (and no interrupted deletion) REFUSES acquisition!
    const brokenSlug = `ac8-broken-${randomBytes(3).toString('hex')}`;
    createdSlugs.add(brokenSlug);
    await poolQuery(
      `INSERT INTO spaces (slug, name, repo_url, branch, root_path, status, creating, deleting)
       VALUES ($1, 'Broken Mount', NULL, 'main', '', 'local', false, false)`,
      [brokenSlug],
    );
    await poolQuery(
      `INSERT INTO pages_index (id, space_slug, path, kind, title, updated_at, is_index)
       VALUES ('broken-p1', $1, 'index.md', 'doc', 'Index', now(), true)`,
      [brokenSlug],
    );
    await expect(podA.acquireSpace(brokenSlug)).rejects.toThrow(/refusing to acquire space/);
    // An EARLIER space of the same slug in the trash is no interrupted deletion of this one: taking it for one would delete a live space on a lost mount.
    const earlierRel = `earlier/${brokenSlug}`;
    await fs.mkdir(path.join(getTrashRoot(), earlierRel), { recursive: true });
    await poolQuery(
      `INSERT INTO trash_items (space_slug, page_id, kind, orig_path, title, deleted_by, deleted_at, trash_path, children_count)
       VALUES ($1, $1, 'space', '', 'Earlier', $2, now() - interval '1 day', $3, 0)`,
      [brokenSlug, admin.id, earlierRel],
    );
    await expect(podA.acquireSpace(brokenSlug)).rejects.toThrow(/refusing to acquire space/);
    expect(await poolQueryOne('SELECT deleting FROM spaces WHERE slug = $1', [brokenSlug])).toEqual({ deleting: false });
    // pages_index was NEVER wiped!
    expect(await poolQueryOne('SELECT id FROM pages_index WHERE id = $1', ['broken-p1'])).toBeDefined();
  });

  it('010-AC8 #11: a restore that finds its destination taken since it stopped starts over under a free name; one whose content is gone keeps its row', async () => {
    const pod = await startActiveActivePod();
    const space = await storage.createSpace(`ac8 page-conflict ${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(space.slug);
    await authStore.setMembership(space.slug, admin.id, 'admin');
    const owned = pod.getOwnedSpace(space.slug)!;
    const spaceRoot = storage.getSpaceDir(space.slug);

    await runWithSpaceContext({ kind: 'space', space: space.slug, term: owned.term, generation: owned.generation }, async () => {
      // Case A: a directory appeared where the item's children go.
      const parentDoc = await storage.createPage({ space: space.slug, parentPath: '', title: 'Parent Conflict', kind: 'doc' });
      await storage.createPage({ space: space.slug, parentPath: 'parent-conflict', title: 'Child A', kind: 'doc' });
      const childConflict = await storage.deletePage(parentDoc.id, admin.id, allowDelete);
      await killAfterMarker(childConflict);
      await fs.mkdir(path.join(spaceRoot, 'parent-conflict'), { recursive: true });
      await fs.writeFile(path.join(spaceRoot, 'parent-conflict', 'blocker.md'), '# Blocker\n');
      expect(await restoreTrashItem(admin, childConflict, false)).toMatchObject({ restoredPath: 'parent-conflict-restored.md', renamed: true });
      expect(await exists(path.join(spaceRoot, 'parent-conflict-restored', 'child-a.md'))).toBe(true);
      expect(await fs.readdir(path.join(spaceRoot, 'parent-conflict'))).toEqual(['blocker.md']);

      // Case B: a file appeared where the item itself goes.
      const primaryDoc = await storage.createPage({ space: space.slug, parentPath: '', title: 'Primary Conflict', kind: 'doc' });
      const primaryConflict = await storage.deletePage(primaryDoc.id, admin.id, allowDelete);
      await killAfterMarker(primaryConflict);
      await fs.writeFile(path.join(spaceRoot, 'primary-conflict.md'), '# Existing\n');
      expect(await restoreTrashItem(admin, primaryConflict, false)).toMatchObject({ restoredPath: 'primary-conflict-restored.md' });
      expect(await fs.readFile(path.join(spaceRoot, 'primary-conflict.md'), 'utf8')).toContain('# Existing');

      // Case C: the content is at neither place: 404, and the row and its marker stay until somebody abandons the restore.
      const ghostDoc = await storage.createPage({ space: space.slug, parentPath: '', title: 'Ghost Missing', kind: 'doc' });
      const ghost = await storage.deletePage(ghostDoc.id, admin.id, allowDelete);
      await killAfterMarker(ghost);
      await fs.rm(inTrash((await rowOf(ghost)).trash_path));
      await expect(restoreTrashItem(admin, ghost, false)).rejects.toMatchObject({ status: 404 });
      expect((await rowOf(ghost)).restoring).toMatchObject({ destRel: 'ghost-missing.md' });
      expect(await abandonTrashRestore(admin, ghost, false)).toEqual({ ok: true, action: 'cleared' });
      expect((await rowOf(ghost)).restoring).toBeNull();
    });
  });

  it('010-AC8: in off mode, concurrent abandon-restore during doc and space restores returns 409 and never moves restored files back to trash', async () => {
    cluster.configureCluster(null);
    cluster.setClusterRuntime(null);

    // 1. kind = 'doc' concurrent abandon-restore in off mode
    const docSpace = await storage.createSpace(`off-abandon-doc-${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(docSpace.slug);
    await authStore.setMembership(docSpace.slug, admin.id, 'admin');

    const page = await storage.createPage({ space: docSpace.slug, parentPath: '', title: 'Concurrent Doc', kind: 'doc' });
    const docTrashId = await storage.deletePage(page.id, admin.id, allowDelete);

    let abandonDocResult!: Promise<{ ok: true } | { err: unknown }>;
    const docRestoreRes = await restoreTrashItem(admin, docTrashId, false, {
      afterTargetPersisted: async () => {
        // Fire concurrent abandon-restore while restorePageItem holds withSpaceLock(space).
        abandonDocResult = abandonTrashRestore(admin, docTrashId, false).then(
          () => ({ ok: true as const }),
          (err) => ({ err }),
        );
        await new Promise((r) => setTimeout(r, 30));
      },
    });
    expect(docRestoreRes.space).toBe(docSpace.slug);
    expect(await abandonDocResult).toMatchObject({ err: { status: 409 } });
    expect(await exists(path.join(storage.getSpaceDir(docSpace.slug), docRestoreRes.restoredPath))).toBe(true);
    expect(await poolQueryOne('SELECT id FROM trash_items WHERE id = $1', [docTrashId])).toBeUndefined();

    // 2. kind = 'space' concurrent abandon-restore in off mode
    const sp = await storage.createSpace(`off-abandon-sp-${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(sp.slug);
    await authStore.setMembership(sp.slug, admin.id, 'admin');
    await storage.createPage({ space: sp.slug, parentPath: '', title: 'Keep Me', kind: 'doc' });
    await storage.deleteSpace(sp.slug, admin.id);
    const spTrash = (await poolQueryOne<TrashRow>(`SELECT * FROM trash_items WHERE space_slug = $1 AND kind = 'space'`, [sp.slug]))!;

    let abandonSpaceResult!: Promise<{ ok: true } | { err: unknown }>;
    const spRestoreRes = await restoreTrashItem(admin, spTrash.id, false, {
      afterTargetPersisted: async () => {
        // Fire concurrent abandon-restore while restoreSpaceItem holds withSpaceLock(space).
        abandonSpaceResult = abandonTrashRestore(admin, spTrash.id, false).then(
          () => ({ ok: true as const }),
          (err) => ({ err }),
        );
        await new Promise((r) => setTimeout(r, 30));
      },
    });
    expect(spRestoreRes.space).toBe(sp.slug);
    expect(await abandonSpaceResult).toMatchObject({ err: { status: 409 } });
    expect(await storage.spaceExists(sp.slug)).toBe(true);
    expect(await exists(path.join(REPOS_DIR, sp.slug, 'keep-me.md'))).toBe(true);
    expect(await poolQueryOne('SELECT id FROM trash_items WHERE id = $1', [spTrash.id])).toBeUndefined();
  });

  it('010-AC8: off-mode boot finishes interrupted deleting=true spaces and removes leftover pages_index rows', async () => {
    cluster.configureCluster(null);
    cluster.setClusterRuntime(null);

    const sp = await storage.createSpace(`off-del-boot-${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(sp.slug);
    await authStore.setMembership(sp.slug, admin.id, 'admin');
    const p = await storage.createPage({ space: sp.slug, parentPath: '', title: 'Secret Deleted Page', kind: 'doc' });

    // Simulate a crash right after spaces.deleting = true was persisted, leaving pages_index behind.
    await poolQuery('UPDATE spaces SET deleting = true WHERE slug = $1', [sp.slug]);
    expect(await poolQueryOne('SELECT id FROM pages_index WHERE id = $1', [p.id])).toBeDefined();

    const res = await reconcileDeletingSpacesOnOffBoot({ db: getPool() });
    expect(res.cleaned).toBeGreaterThanOrEqual(1);
    expect(res.failed).toBe(0);

    expect(await poolQueryOne('SELECT id FROM pages_index WHERE space_slug = $1', [sp.slug])).toBeUndefined();
    expect(await poolQueryOne('SELECT slug FROM spaces WHERE slug = $1', [sp.slug])).toBeUndefined();
  });

  it.each(['off', 'active-active'] as const)(
    'Case #6 (%s): deleting and restoring a space preserves artifact_state, page_text_backups, and page_change_history',
    async (mode) => {
      let pod: ActiveActiveCoordinator | null = null;
      if (mode === 'active-active') {
        pod = await startActiveActivePod('127.0.0.1:4872');
      } else {
        cluster.configureCluster(null);
        cluster.setClusterRuntime(null);
      }

      const sp = await storage.createSpace(`case6-${mode}-${randomBytes(3).toString('hex')}`, admin.id);
      createdSlugs.add(sp.slug);
      await authStore.setMembership(sp.slug, admin.id, 'admin');

      let pageId = '';
      const runInSpace = async (fn: () => Promise<void>) => {
        if (pod) {
          const owned = pod.getOwnedSpace(sp.slug)!;
          await runWithSpaceContext({ kind: 'space', space: sp.slug, term: owned.term, generation: owned.generation }, fn);
        } else {
          await fn();
        }
      };

      await runInSpace(async () => {
        const p = await storage.createPage({ space: sp.slug, parentPath: '', title: 'Artifact Host', kind: 'doc' });
        pageId = p.id;
      });

      await poolQuery(
        `INSERT INTO artifact_state (page_id, user_id, key, value) VALUES ($1, $2, 'counter', '42')`,
        [pageId, admin.id],
      );
      await poolQuery(
        `INSERT INTO page_text_backups (page_id, reason, body) VALUES ($1, 'pre-replace', '# Saved body')`,
        [pageId],
      );
      await poolQuery(
        `INSERT INTO page_change_history (actor_id, space_slug, page_id, action, after_state)
         VALUES ($1, $2, $3, 'page.create', '{"path":"artifact-host.md"}'::jsonb)`,
        [admin.id, sp.slug, pageId],
      );

      await runInSpace(async () => {
        await storage.deleteSpace(sp.slug, admin.id);
      });
      const trashRow = (await poolQueryOne<TrashRow>(`SELECT * FROM trash_items WHERE space_slug = $1 AND kind = 'space'`, [sp.slug]))!;
      expect(trashRow).toBeDefined();

      const restored = await restoreTrashItem(admin, trashRow.id, false);
      expect(restored.space).toBe(sp.slug);

      expect(await poolQueryOne<{ value: string }>(`SELECT value FROM artifact_state WHERE page_id = $1 AND key = 'counter'`, [pageId])).toEqual({
        value: '42',
      });
      expect(await poolQueryOne<{ body: string }>(`SELECT body FROM page_text_backups WHERE page_id = $1`, [pageId])).toEqual({
        body: '# Saved body',
      });
      expect(await poolQueryOne<{ action: string }>(`SELECT action FROM page_change_history WHERE space_slug = $1 AND page_id = $2`, [sp.slug, pageId])).toEqual({
        action: 'page.create',
      });
    },
  );

  it('Case #2: abandon-restore only touches a sibling child dir the item brought along (doc alone + unrelated dir, doc with child dir, and whole folder)', async () => {
    const pod = await startActiveActivePod('127.0.0.1:4872');
    const sp = await storage.createSpace(`case2-abandon-${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(sp.slug);
    await authStore.setMembership(sp.slug, admin.id, 'admin');
    const owned = pod.getOwnedSpace(sp.slug)!;
    const spaceRoot = storage.getSpaceDir(sp.slug);

    await runWithSpaceContext({ kind: 'space', space: sp.slug, term: owned.term, generation: owned.generation }, async () => {
      // Shape 1: doc alone (no children) + unrelated same-stem directory with sentinel file.
      const solo = await storage.createPage({ space: sp.slug, parentPath: '', title: 'Solo Note', kind: 'doc' });
      const soloTrashId = await storage.deletePage(solo.id, admin.id, allowDelete);

      const soloRow = await rowOf(soloTrashId);
      await moveMain(soloTrashId, await killAfterMarker(soloTrashId));

      // Create an UNRELATED same-stem directory with a sentinel file!
      const unrelatedDir = path.join(spaceRoot, 'solo-note');
      const sentinelFile = path.join(unrelatedDir, 'sentinel.md');
      await fs.mkdir(unrelatedDir, { recursive: true });
      await fs.writeFile(sentinelFile, '# Precious unrelated content\n', 'utf8');

      const ab1 = await abandonTrashRestore(admin, soloTrashId, false);
      expect(ab1).toEqual({ ok: true, action: 'reverted' });
      expect(await exists(path.join(spaceRoot, 'solo-note.md'))).toBe(false);
      expect(await exists(path.join(getTrashRoot(), soloRow.trash_path))).toBe(true);
      // Purging the abandoned trash item must leave the unrelated sentinel directory 100% intact!
      await purgeTrashItem(admin, soloTrashId, false);
      expect(await fs.readFile(sentinelFile, 'utf8')).toContain('# Precious unrelated content');

      // Shape 2: doc WITH sibling child dir -> both main file and child dir revert cleanly on abandon-restore!
      const parentDoc = await storage.createPage({ space: sp.slug, parentPath: '', title: 'Owned Parent', kind: 'doc' });
      await storage.createPage({ space: sp.slug, parentPath: 'owned-parent', title: 'Owned Child', kind: 'doc' });
      const parentTrashId = await storage.deletePage(parentDoc.id, admin.id, allowDelete);

      const parentTrashMain = inTrash((await rowOf(parentTrashId)).trash_path);
      const parentTrashSibling = path.join(path.dirname(parentTrashMain), 'owned-parent');
      const parentMarker = await killAfterMarker(parentTrashId);
      await moveMain(parentTrashId, parentMarker);
      await fs.rename(inTrash(parentMarker.childDir!.from), inRepos(parentMarker.childDir!.to));

      const ab2 = await abandonTrashRestore(admin, parentTrashId, false);
      expect(ab2).toEqual({ ok: true, action: 'reverted' });
      expect(await exists(path.join(spaceRoot, 'owned-parent.md'))).toBe(false);
      expect(await exists(path.join(spaceRoot, 'owned-parent'))).toBe(false);
      expect(await exists(parentTrashMain)).toBe(true);
      expect(await exists(path.join(parentTrashSibling, 'owned-child.md'))).toBe(true);
      expect((await rowOf(parentTrashId)).restoring).toBeNull();

      // Shape 3: whole folder (kind = 'folder') -> single rename reverts cleanly!
      const folderIdx = await storage.createPage({ space: sp.slug, parentPath: 'whole-folder', title: 'Index', kind: 'doc', fileStem: 'index' });
      await storage.createPage({ space: sp.slug, parentPath: 'whole-folder', title: 'Inside', kind: 'doc' });
      const folderTrashId = await storage.deletePage(folderIdx.id, admin.id, allowDelete);

      const folderTrashAbs = inTrash((await rowOf(folderTrashId)).trash_path);
      await moveMain(folderTrashId, await killAfterMarker(folderTrashId));

      const ab3 = await abandonTrashRestore(admin, folderTrashId, false);
      expect(ab3).toEqual({ ok: true, action: 'reverted' });
      expect(await exists(path.join(spaceRoot, 'whole-folder'))).toBe(false);
      expect(await exists(path.join(folderTrashAbs, 'inside.md'))).toBe(true);
    });
  });

  it('Case #4: rename throwing AFTER physical move retains the marker on restore (both main and child dir) and retains trash_items on deletePage', async () => {
    const podA = await startActiveActivePod('127.0.0.1:4872');
    const sp = await storage.createSpace(`case4-postmove-${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(sp.slug);
    await authStore.setMembership(sp.slug, admin.id, 'admin');
    await authStore.setMembership(sp.slug, member.id, 'viewer');
    const ownedA = podA.getOwnedSpace(sp.slug)!;
    const spaceRoot = storage.getSpaceDir(sp.slug);

    // Prepare (a1) restricted doc for main-rename post-move throw, (a2) restricted doc with child dir for 2nd-rename post-move throw, (b) doc for deletePage post-move throw.
    let restoreMainTrashId = '';
    let restoreMainPageId = '';
    let restoreChildTrashId = '';
    let restoreChildPageId = '';
    let deletePostMovePageId = '';

    await runWithSpaceContext({ kind: 'space', space: sp.slug, term: ownedA.term, generation: ownedA.generation }, async () => {
      const p1 = await storage.createPage({ space: sp.slug, parentPath: '', title: 'Post Move Main', kind: 'doc' });
      restoreMainPageId = p1.id;
      await pageAccess.setAccess(admin, await storage.requireEntry(p1.id), 'restricted', [{ userId: member.id, role: 'viewer' }]);
      restoreMainTrashId = await storage.deletePage(p1.id, admin.id, allowDelete);

      const p2 = await storage.createPage({ space: sp.slug, parentPath: '', title: 'Post Move Child', kind: 'doc' });
      restoreChildPageId = p2.id;
      await storage.createPage({ space: sp.slug, parentPath: 'post-move-child', title: 'Sub Note', kind: 'doc' });
      await pageAccess.setAccess(admin, await storage.requireEntry(p2.id), 'restricted', [{ userId: member.id, role: 'viewer' }]);
      restoreChildTrashId = await storage.deletePage(p2.id, admin.id, allowDelete);

      const p3 = await storage.createPage({ space: sp.slug, parentPath: '', title: 'Delete Post Move', kind: 'doc' });
      deletePostMovePageId = p3.id;
    });

    // (a1) restoreTrashItem: physical rename succeeds for main file, THEN throws SpaceOwnershipLostError (rollback rename also fails with SpaceOwnershipLostError).
    const origRename = spaceFs.rename;
    let spy = vi.spyOn(spaceFs, 'rename').mockImplementation(async (from, to) => {
      if (to === path.join(spaceRoot, 'post-move-main.md')) {
        await fs.rename(from, to);
        throw new SpaceOwnershipLostError(sp.slug, 'lease lost right after physical main rename');
      }
      if (from === path.join(spaceRoot, 'post-move-main.md')) {
        throw new SpaceOwnershipLostError(sp.slug, 'lease still lost on rollback');
      }
      return origRename(from, to);
    });
    try {
      await runWithSpaceContext({ kind: 'space', space: sp.slug, term: ownedA.term, generation: ownedA.generation }, async () => {
        await expect(restoreTrashItem(admin, restoreMainTrashId, false)).rejects.toBeInstanceOf(SpaceOwnershipLostError);
      });
    } finally {
      spy.mockRestore();
    }

    // File is on disk at dest -> the marker MUST be retained, so that the next owner's scan completes the restore!
    const mainMarker = (await rowOf(restoreMainTrashId)).restoring!;
    expect(mainMarker).toMatchObject({ destRel: 'post-move-main.md', rules: [{ pageId: restoreMainPageId }] });
    expect(mainMarker.childDir).toBeUndefined();
    expect(await exists(path.join(spaceRoot, 'post-move-main.md'))).toBe(true);

    // (a2) restoreTrashItem: main rename succeeds, child-dir physical rename succeeds AND THEN throws SpaceOwnershipLostError!
    spy = vi.spyOn(spaceFs, 'rename').mockImplementation(async (from, to) => {
      if (to === path.join(spaceRoot, 'post-move-child')) {
        await fs.rename(from, to);
        throw new SpaceOwnershipLostError(sp.slug, 'lease lost right after physical child-dir rename');
      }
      // Moving the page file back would work, and would leave its children behind without a marker: it must not be tried.
      return origRename(from, to);
    });
    try {
      await runWithSpaceContext({ kind: 'space', space: sp.slug, term: ownedA.term, generation: ownedA.generation }, async () => {
        await expect(restoreTrashItem(admin, restoreChildTrashId, false)).rejects.toBeInstanceOf(SpaceOwnershipLostError);
      });
    } finally {
      spy.mockRestore();
    }

    expect((await rowOf(restoreChildTrashId)).restoring).toMatchObject({ destRel: 'post-move-child.md', childDir: { to: `${sp.slug}/post-move-child` } });

    // (b) deletePage: physical rename to data/.trash succeeds AND THEN throws SpaceOwnershipLostError -> trash_items row MUST NOT be deleted!
    const deleteSrcAbs = path.join(spaceRoot, 'delete-post-move.md');
    spy = vi.spyOn(spaceFs, 'rename').mockImplementation(async (from, to) => {
      if (from === deleteSrcAbs) {
        await fs.rename(from, to);
        throw new SpaceOwnershipLostError(sp.slug, 'lease lost right after physical delete move');
      }
      if (to === deleteSrcAbs) {
        throw new SpaceOwnershipLostError(sp.slug, 'lease still lost on delete rollback');
      }
      return origRename(from, to);
    });
    try {
      await runWithSpaceContext({ kind: 'space', space: sp.slug, term: ownedA.term, generation: ownedA.generation }, async () => {
        await expect(storage.deletePage(deletePostMovePageId, admin.id, allowDelete)).rejects.toBeInstanceOf(SpaceOwnershipLostError);
      });
    } finally {
      spy.mockRestore();
    }

    const delTrashRow = (await poolQueryOne<TrashRow>('SELECT * FROM trash_items WHERE page_id = $1', [deletePostMovePageId]))!;
    expect(delTrashRow).toBeDefined();
    expect(await exists(path.join(getTrashRoot(), delTrashRow.trash_path))).toBe(true);
    expect(await exists(deleteSrcAbs)).toBe(false);

    // Next owner acquisition reconciles both interrupted restores cleanly AND applies their access rules!
    await podA.releaseSpaceOwnership(sp.slug, ownedA.term);
    await podA.kill();
    const podB = await startActiveActivePod('127.0.0.1:4873');
    const ownedB = await podB.acquireSpace(sp.slug);
    expect(ownedB.state).toBe('owned');

    expect(await poolQueryOne('SELECT id FROM trash_items WHERE id = $1', [restoreMainTrashId])).toBeUndefined();
    expect(await poolQueryOne('SELECT id FROM trash_items WHERE id = $1', [restoreChildTrashId])).toBeUndefined();
    expect(await poolQueryOne('SELECT owner_id FROM page_access WHERE page_id = $1', [restoreMainPageId])).toEqual({ owner_id: admin.id });
    expect(await poolQueryOne('SELECT owner_id FROM page_access WHERE page_id = $1', [restoreChildPageId])).toEqual({ owner_id: admin.id });
    expect(await exists(path.join(spaceRoot, 'post-move-child', 'sub-note.md'))).toBe(true);
  });

  it('Case #7 (active-active): server-reported error on deleteSpace rolls back repo + drops trash row + releases space_owners; an unrecoverable rollback keeps the only copy in the trash until the next acquisition', async () => {
    const pod = await startActiveActivePod('127.0.0.1:4872');
    const sp = await storage.createSpace(`case7-aa-${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.add(sp.slug);
    await authStore.setMembership(sp.slug, admin.id, 'admin');
    const owned = pod.getOwnedSpace(sp.slug)!;

    // Intercept promise-form pool.connect() (passing callback-form pool.query() calls through untouched)
    // so UPDATE spaces SET deleting = true throws a server-reported deadlock (40P01).
    const realPool = getPool();
    const origConnect = realPool.connect.bind(realPool);
    let injected = false;
    const connectSpy = vi.spyOn(realPool, 'connect').mockImplementation(((cb?: unknown) => {
      if (typeof cb === 'function') {
        return (origConnect as (fn: unknown) => unknown)(cb);
      }
      return (origConnect as () => Promise<import('pg').PoolClient>)().then((c) => {
        const origQ = c.query;
        const origRel = c.release;
        c.query = ((sql: unknown, ...rest: unknown[]) => {
          if (!injected && typeof sql === 'string' && sql.startsWith('UPDATE spaces SET deleting = true')) {
            injected = true;
            return Promise.reject(Object.assign(new DatabaseError('forced deadlock', 0, 'error'), { code: '40P01' }));
          }
          return (origQ as (...a: unknown[]) => unknown).call(c, sql, ...rest);
        }) as typeof c.query;
        c.release = ((err?: Error | boolean) => {
          c.query = origQ;
          c.release = origRel;
          return origRel.call(c, err);
        }) as typeof c.release;
        return c;
      });
    }) as typeof realPool.connect);

    try {
      await runWithSpaceContext({ kind: 'space', space: sp.slug, term: owned.term, generation: owned.generation }, async () => {
        await expect(storage.deleteSpace(sp.slug, admin.id)).rejects.toThrow(/forced deadlock/);
      });
    } finally {
      connectSpy.mockRestore();
    }

    expect(injected).toBe(true);
    // Space stayed live, repo was moved back, trash row was dropped, and space_owners was released!
    expect(await storage.spaceExists(sp.slug)).toBe(true);
    expect(await exists(path.join(REPOS_DIR, sp.slug, '.git'))).toBe(true);
    expect(await poolQuery('SELECT id FROM trash_items WHERE space_slug = $1', [sp.slug])).toEqual([]);
    expect((await poolQueryOne<{ pod_id: string | null }>('SELECT pod_id FROM space_owners WHERE space_slug = $1', [sp.slug]))?.pod_id).toBeNull();

    // Subcase 2: if rollback rename back ALSO fails (e.g. lease lost), trash_items keeps the row
    // until the next acquisition finishes the deletion.
    const owned2 = await pod.acquireSpace(sp.slug);
    expect(owned2.state).toBe('owned');
    let injected2 = false;
    const origRename = spaceFs.rename;
    const renameSpy = vi.spyOn(spaceFs, 'rename').mockImplementation(async (from, to) => {
      if (to === path.join(REPOS_DIR, sp.slug)) {
        throw new SpaceOwnershipLostError(sp.slug, 'lease lost during deleteSpace rollback');
      }
      return origRename(from, to);
    });
    const connectSpy2 = vi.spyOn(realPool, 'connect').mockImplementation(((cb?: unknown) => {
      if (typeof cb === 'function') {
        return (origConnect as (fn: unknown) => unknown)(cb);
      }
      return (origConnect as () => Promise<import('pg').PoolClient>)().then((c) => {
        const origQ = c.query;
        const origRel = c.release;
        c.query = ((sql: unknown, ...rest: unknown[]) => {
          if (!injected2 && typeof sql === 'string' && sql.startsWith('UPDATE spaces SET deleting = true')) {
            injected2 = true;
            return Promise.reject(Object.assign(new DatabaseError('forced deadlock 2', 0, 'error'), { code: '40P01' }));
          }
          return (origQ as (...a: unknown[]) => unknown).call(c, sql, ...rest);
        }) as typeof c.query;
        c.release = ((err?: Error | boolean) => {
          c.query = origQ;
          c.release = origRel;
          return origRel.call(c, err);
        }) as typeof c.release;
        return c;
      });
    }) as typeof realPool.connect);
    try {
      await runWithSpaceContext({ kind: 'space', space: sp.slug, term: owned2.term, generation: owned2.generation }, async () => {
        await expect(storage.deleteSpace(sp.slug, admin.id)).rejects.toThrow(/forced deadlock 2/);
      });
    } finally {
      connectSpy2.mockRestore();
      renameSpy.mockRestore();
    }
    const keptRow = (await poolQueryOne<TrashRow>(`SELECT * FROM trash_items WHERE space_slug = $1 AND kind = 'space'`, [sp.slug]))!;
    expect(keptRow).toBeDefined();
    // The space is still live and this is its only copy: no purge until the acquisition marked the space.
    await expect(purgeTrashItem(admin, keptRow.id, false)).rejects.toMatchObject({ status: 409 });
    expect(await exists(path.join(getTrashRoot(), keptRow.trash_path, '.git'))).toBe(true);

    // Next acquisition reconciles the detached pending delete cleanly into spaces.deleting=true; the item is then an ordinary one.
    await expect(pod.acquireSpace(sp.slug)).rejects.toThrow();
    const afterReconcile = (await poolQueryOne<{ deleting: boolean }>('SELECT deleting FROM spaces WHERE slug = $1', [sp.slug]))!;
    expect(afterReconcile.deleting).toBe(true);
    await expect(purgeTrashItem(admin, keptRow.id, false)).resolves.toEqual({ ok: true });
  });
});
