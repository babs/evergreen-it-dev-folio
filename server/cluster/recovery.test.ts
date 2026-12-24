import { randomBytes, randomUUID } from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { getLocalSchemaVersion } from '../../db/migrate.js';
import { setUpTestSchema } from '../db/testSchema.js';
import { getPool, newListenClient, poolQuery, poolQueryOne, query } from '../db/pool.js';
import { REPOS_DIR } from '../reposDir.js';
import * as authStore from '../auth/store.js';
import * as assistantStore from '../assistant/store.js';
import * as gitSync from '../gitSync.js';
import { __setCredentialsFileForTests } from '../gitCredentials.js';
import * as storage from '../storage.js';
import type { RestoringMarker } from '../trash/restoring.js';
import { __setTrashRootForTests } from '../trash/paths.js';
import type { ClusterConfig } from './config.js';
import * as cluster from './index.js';
import { PodRegistry } from './registry.js';
import {
  AcquisitionAborted,
  SpaceUnavailableError,
  acquireAllSpaces,
  acquireSingleSpace,
  reconcileAbandonedCreations,
  recoverSpaceGit,
} from './recovery.js';
import { runWithSpaceContext } from './spaceContext.js';
import { ActiveActiveCoordinator } from './spaceOwners.js';
import { runSweeperOnce } from './sweeper.js';
import { runGit } from './gitExec.js';
import type { ClusterVersion } from './version.js';

// A temporary REPOS_DIR: no real data/repos is touched.
vi.mock('../reposDir.js', async () => {
  const { mkdtemp, realpath } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  return { REPOS_DIR: await realpath(await mkdtemp(join(tmpdir(), 'folio-recovery-'))) };
});

/** Stage 2 AC7 + Stage 3 010-AC8 / 010-AC11: Git recovery, 7-step PG-only sweeper, reconcileAbandonedCreations, and acquireSingleSpace. */
let teardown: () => Promise<void>;
let me: ClusterVersion;
let trashTmpDir: string;
const slugs: string[] = [];
const pods: ActiveActiveCoordinator[] = [];

/** The marker of an unfinished restore into `space`, at the content-relative `destRel` ('' for a space item). */
function markerFor(space: string, destRel = '', more: Partial<RestoringMarker> = {}): RestoringMarker {
  const rootPath = more.rootPath ?? '';
  return { version: 1, space, item: [space, rootPath, destRel].filter(Boolean).join('/'), destRel, rootPath, lightFootprint: false, rules: [], claims: [], inserted: [], ...more };
}

function aaConfig(): ClusterConfig {
  return {
    mode: 'active-active',
    leaseTtlMs: 10_000,
    renewIntervalMs: 2_000,
    leaseMarginMs: 1_500,
    handoverTimeoutMs: 10_000,
    mountCheck: 'off',
    codeVersion: '0.4.14',
    secretFingerprint: 'fp-rec-test',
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

beforeAll(async () => {
  teardown = await setUpTestSchema();
  const local = await getLocalSchemaVersion();
  me = { ...local, codeVersion: '0.4.14' };
  // Keep test trash root on the same filesystem as REPOS_DIR (like real data/.trash) to avoid EXDEV on rename.
  await fs.mkdir(path.dirname(REPOS_DIR), { recursive: true });
  trashTmpDir = await fs.mkdtemp(path.join(path.dirname(REPOS_DIR), '.trash-rec-test-'));
  __setTrashRootForTests(trashTmpDir);
});

afterEach(async () => {
  vi.restoreAllMocks();
  for (const p of pods.splice(0)) await p.kill();
  cluster.setClusterRuntime(null);
  cluster.configureCluster(null);
  await poolQuery('DELETE FROM trash_items');
  await poolQuery('DELETE FROM page_id_claims');
  await poolQuery('DELETE FROM space_owners');
  await poolQuery('DELETE FROM pages_index');
  await poolQuery('DELETE FROM spaces');
  await poolQuery('DELETE FROM ai_runs');
  await poolQuery('DELETE FROM cluster_rate_limits');
  await poolQuery('DELETE FROM cluster_print_tickets');
  await poolQuery('DELETE FROM cluster_import_jobs');
  await poolQuery('DELETE FROM cluster_space_import_progress');
  await poolQuery('DELETE FROM cluster_pods');
});

afterAll(async () => {
  __setTrashRootForTests(null);
  await fs.rm(trashTmpDir, { recursive: true, force: true });
  for (const s of slugs) await fs.rm(path.join(REPOS_DIR, s), { recursive: true, force: true });
  await teardown();
  await fs.rm(REPOS_DIR, { recursive: true, force: true });
});

async function space(): Promise<string> {
  const slug = `rec-${randomBytes(4).toString('hex')}`;
  slugs.push(slug);
  await fs.mkdir(path.join(REPOS_DIR, slug, 'docs'), { recursive: true });
  return path.join(REPOS_DIR, slug);
}

const git = (dir: string, ...args: string[]) => runGit(dir, ['-c', 'user.name=Test', '-c', 'user.email=test@example.com', ...args]);

describe('recoverSpaceGit (AC7)', () => {
  it('quarantines stale locks, aborts the interrupted merge and puts parked restricted files back', async () => {
    const dir = await space();
    await git(dir, 'init', '-q', '-b', 'main');
    await fs.writeFile(path.join(dir, 'docs', 'a.md'), 'base\n');
    await git(dir, 'add', '-A');
    await git(dir, 'commit', '-q', '-m', 'base');
    await git(dir, 'checkout', '-q', '-b', 'other');
    await fs.writeFile(path.join(dir, 'docs', 'a.md'), 'theirs\n');
    await git(dir, 'commit', '-q', '-am', 'theirs');
    await git(dir, 'checkout', '-q', 'main');
    await fs.writeFile(path.join(dir, 'docs', 'a.md'), 'ours\n');
    await git(dir, 'commit', '-q', '-am', 'ours');
    await git(dir, 'merge', 'other').catch(() => undefined); // conflicts: MERGE_HEAD stays, as after a SIGKILL mid-merge
    const gitDir = path.join(dir, '.git');
    await expect(fs.stat(path.join(gitDir, 'MERGE_HEAD'))).resolves.toBeTruthy();
    // Locks a killed git left behind, and a restricted page parked for the merge.
    await fs.writeFile(path.join(gitDir, 'index.lock'), '');
    await fs.writeFile(path.join(gitDir, 'refs', 'heads', 'main.lock'), '');
    await fs.mkdir(path.join(gitDir, 'folio-held', 'docs'), { recursive: true });
    await fs.writeFile(path.join(gitDir, 'folio-held', 'docs', 'secret.md'), '# Restricted\n');

    const r = await recoverSpaceGit(path.basename(dir));
    expect(r).toMatchObject({ initialized: false, locks: 2, mergeAborted: true, restored: 1, collisions: 0 });
    await expect(fs.stat(path.join(gitDir, 'index.lock'))).rejects.toMatchObject({ code: 'ENOENT' });
    const quarantined = await fs.readdir(path.join(gitDir, 'folio-stale-locks'));
    expect(quarantined.some((n) => n.startsWith('index.lock.'))).toBe(true);
    expect(quarantined.some((n) => n.startsWith('refs__heads__main.lock.'))).toBe(true);
    await expect(fs.stat(path.join(gitDir, 'MERGE_HEAD'))).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await fs.readFile(path.join(dir, 'docs', 'secret.md'), 'utf8')).toBe('# Restricted\n');
    await expect(fs.stat(path.join(gitDir, 'folio-held'))).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await fs.readFile(path.join(dir, 'docs', 'a.md'), 'utf8')).toBe('ours\n');
    // git works again: the next commit goes through.
    await git(dir, 'add', '-A');
    await git(dir, 'commit', '-q', '-m', 'after recovery');
  });

  it('leaves the new owner’s lock untouched if fenced during discovery', async () => {
    const dir = await space();
    await git(dir, 'init', '-q');
    const lock = path.join(dir, '.git/index.lock');
    await fs.writeFile(lock, 'new owner');
    let checks = 0;
    await expect(
      recoverSpaceGit(path.basename(dir), {
        podId: 'old',
        term: 1n,
        generation: 1,
        signal: new AbortController().signal,
        isStillAcquiring: () => ++checks === 1,
      }),
    ).rejects.toBeInstanceOf(AcquisitionAborted);
    expect(await fs.readFile(lock, 'utf8')).toBe('new owner');
  });

  it('leaves a missing checkout of a remote space for sync to report', async () => {
    const dir = await space();
    const slug = path.basename(dir);
    await query("INSERT INTO spaces (slug, name, repo_url, branch, status) VALUES ($1, 'Remote', 'https://git.example.com/acme/docs.git', 'main', 'clean')", [slug]);
    expect((await recoverSpaceGit(slug)).initialized).toBe(false);
    await expect(fs.stat(path.join(dir, '.git'))).rejects.toMatchObject({ code: 'ENOENT' });
  });

  it('initializes a space directory that has no repository', async () => {
    const dir = await space();
    await query("INSERT INTO spaces (slug, name, branch, status) VALUES ($1, 'Local', 'main', 'local')", [path.basename(dir)]);
    await fs.writeFile(path.join(dir, 'docs', 'x.md'), 'x\n');
    const r = await recoverSpaceGit(path.basename(dir));
    expect(r.initialized).toBe(true);
    expect((await runGit(dir, ['log', '--format=%s'])).trim()).toBe('folio: initialize repository');
  });

  it('finishes a repository an earlier start left without HEAD', async () => {
    const dir = await space();
    await query("INSERT INTO spaces (slug, name, branch, status) VALUES ($1, 'Local', 'main', 'local')", [path.basename(dir)]);
    await fs.writeFile(path.join(dir, 'docs', 'x.md'), 'x\n');
    await fs.mkdir(path.join(dir, '.git'));
    await fs.writeFile(path.join(dir, '.git', 'folio-first-commit'), '');
    expect((await recoverSpaceGit(path.basename(dir))).initialized).toBe(true);
    expect((await runGit(dir, ['log', '--format=%s'])).trim()).toBe('folio: initialize repository');
  });

  it('does not stop on a folder without a repository that git cannot take in', async () => {
    const dir = await space();
    await query("INSERT INTO spaces (slug, name, branch, status) VALUES ($1, 'Local', 'main', 'local')", [path.basename(dir)]);
    await fs.writeFile(path.join(dir, 'docs', 'x.md'), 'x\n', { mode: 0o000 });
    const error = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      expect((await recoverSpaceGit(path.basename(dir))).initialized).toBe(false);
      expect(String(error.mock.calls[0]![0])).toContain('could not create a git repository');
    } finally {
      error.mockRestore();
    }
  });
});

describe('sweeper (AC7, 010-AC8, 010-AC11)', () => {
  it("errors a dead pod's running runs (and pre-cluster ones), removes its row, keeps a live pod's, and never touches data/repos", async () => {
    const run = async (podId: string | null) => {
      const user = await authStore.createUser({ email: `sweep-${randomUUID()}@example.com`, name: 'Sweep', passwordHash: 'x', isAdmin: false });
      const conversation = await assistantStore.insertConversation({ userId: user.id, title: 't', cursorAgentId: `agent-${randomUUID()}`, model: 'auto' });
      const [row] = await query<{ id: string }>(
        `INSERT INTO ai_runs (conversation_id, user_id, run_mode, status, pod_id) VALUES ($1, $2, 'ask', 'running', $3) RETURNING id`,
        [conversation.id, user.id, podId],
      );
      return row!.id;
    };
    await query(
      `INSERT INTO cluster_pods (id, code_version, migration_count, max_migration, lease_until) VALUES ('dead', '0.4.14', 84, '085', now() - interval '1 minute'), ('live', '0.4.14', 84, '085', now() + interval '1 minute'), ('me', '0.4.14', 84, '085', now() + interval '1 minute')`,
    );
    await query(
      `INSERT INTO cluster_pods (id, code_version, migration_count, max_migration, lease_until, draining)
       VALUES ('outdated', '0.4.13', 84, '085', now() + interval '1 minute', true)`,
    );
    const outdatedRun = await run('outdated');
    const deadRun = await run('dead');
    const liveRun = await run('live');
    const legacyRun = await run(null);
    const dir = await space();
    await fs.writeFile(path.join(dir, 'docs', 'keep.md'), 'keep');

    const r = await runSweeperOnce(getPool(), 'me');
    expect(r).toMatchObject({ pods: 1, runs: 3 });
    const status = async (id: string) => (await query<{ status: string; error: string | null }>('SELECT status, error FROM ai_runs WHERE id = $1', [id]))[0];
    expect((await status(outdatedRun))?.status).toBe('error');
    expect(await status(deadRun)).toEqual({ status: 'error', error: 'pod lease expired' });
    expect(await status(legacyRun)).toEqual({ status: 'error', error: 'pod lease expired' });
    expect((await status(liveRun))?.status).toBe('running');
    expect((await query<{ id: string }>('SELECT id FROM cluster_pods ORDER BY id')).map((p) => p.id)).toEqual(['live', 'me', 'outdated']);
    expect(await fs.readFile(path.join(dir, 'docs', 'keep.md'), 'utf8')).toBe('keep');
  });

  it('010-AC8: 7-step PG-only sweeper covers space_owners NOTIFY, page_id_claims, creating detach, trash claim rules, deleting spaces, ephemeral purge, and step-8 ref check', async () => {
    const listener = newListenClient();
    const notifications: Array<{ type: string; space: string; podId: string | null }> = [];
    await listener.connect();
    await listener.query('LISTEN folio_bus');
    listener.on('notification', (msg) => {
      if (msg.channel === 'folio_bus' && msg.payload) {
        try {
          notifications.push(JSON.parse(msg.payload));
        } catch {
          /* ignore */
        }
      }
    });

    try {
      await query(
        `INSERT INTO cluster_pods (id, code_version, migration_count, max_migration, lease_until, cluster_mode)
         VALUES
           ('dead-clean', '0.4.14', 84, '085', now() - interval '1 minute', 'active-active'),
           ('dead-del',   '0.4.14', 84, '085', now() - interval '1 minute', 'active-active'),
           ('me',         '0.4.14', 84, '085', now() + interval '1 minute', 'active-active')`,
      );

      // Step 2: dead space_owners
      await query(`INSERT INTO space_owners (space_slug, pod_id, term) VALUES ('sw-owned', 'dead-clean', 4)`);
      // Step 3: dead page_id_claims
      await query(`INSERT INTO page_id_claims (space_slug, rel_path, page_id, pod_id) VALUES ('sw-owned', 'a.md', 'pg-1', 'dead-clean')`);

      // Step 4a (restore-referenced creating=true) & 4b (abandoned creating=true)
      await query(
        `INSERT INTO spaces (slug, name, visibility, root_path, status, creating, creating_pod_id, creating_dir_owned)
         VALUES
           ('sw-restore-target', 'Restore', 'private', '', 'local', true, 'dead-clean', true),
           ('sw-abandoned',      'Aband',   'private', '', 'local', true, 'dead-clean', true),
           ('sw-deleting',       'Del',     'private', '', 'local', false, NULL, false)`,
      );
      await query(`UPDATE spaces SET deleting = true WHERE slug = 'sw-deleting'`);
      await query(
        `INSERT INTO pages_index (id, space_slug, path, kind, title) VALUES ('pg-del-1', 'sw-deleting', 'a.md', 'doc', 'A')`,
      );

      // Step 4 looks at the marker of an unfinished space restore.
      const tRestoreId = randomUUID();
      await query(
        `INSERT INTO trash_items (id, space_slug, page_id, kind, orig_path, title, trash_path, restoring)
         VALUES ($1, 'old-space', 'old-space', 'space', '', 'Old', 'old-1', $2::jsonb)`,
        [tRestoreId, JSON.stringify(markerFor('sw-restore-target'))],
      );

      // Step 6: expired ephemeral rows
      await query(
        `INSERT INTO cluster_rate_limits (bucket, key, window_end, hits) VALUES ('b', 'k', now() - interval '5 minutes', 1)`,
      );
      await query(
        `INSERT INTO cluster_print_tickets (ticket, payload, expires_at) VALUES ('t1', '{}'::jsonb, now() - interval '1 minute')`,
      );
      await query(
        `INSERT INTO cluster_import_jobs (id, user_id, status, expires_at) VALUES ('j1', 'u1', '{}'::jsonb, now() - interval '1 minute')`,
      );
      await query(
        `INSERT INTO cluster_space_import_progress (id, user_id, progress, expires_at) VALUES ('p1', 'u1', '{}'::jsonb, now() - interval '1 minute')`,
      );

      const res = await runSweeperOnce(getPool(), 'me', { mode: 'hot-standby' });
      expect(res.spacesReleased).toBe(1);
      expect(res.pageIdClaims).toBe(1);
      expect(res.restoreCreationsDetached).toBe(1);
      expect(res.abandonedCreations).toBe(1);
      expect(res.spacesDeleted).toBe(1);
      expect(res.ephemeralPurged).toBe(4);
      // Nothing refers to the dead pods any more: an unfinished restore or deletion names no pod.
      expect(res.pods).toBe(2);

      // Verify step 2 NOTIFY arrived
      await new Promise((r) => setTimeout(r, 100));
      expect(notifications).toContainEqual({ type: 'owner', space: 'sw-owned', podId: null });

      // Verify step 4a vs 4b
      const restoreSpace = await poolQueryOne<{ creating_pod_id: string | null; creating_abandoned_at: Date | null }>(
        `SELECT creating_pod_id, creating_abandoned_at FROM spaces WHERE slug = 'sw-restore-target'`,
      );
      expect(restoreSpace?.creating_pod_id).toBeNull();
      expect(restoreSpace?.creating_abandoned_at).toBeNull();

      const abandSpace = await poolQueryOne<{ creating_pod_id: string | null; creating_abandoned_at: Date | null }>(
        `SELECT creating_pod_id, creating_abandoned_at FROM spaces WHERE slug = 'sw-abandoned'`,
      );
      expect(abandSpace?.creating_pod_id).toBeNull();
      expect(abandSpace?.creating_abandoned_at).not.toBeNull();

      // The marker stays for whoever restores or abandons the item.
      expect(await poolQueryOne(`SELECT restoring->>'space' AS space FROM trash_items WHERE id = $1`, [tRestoreId])).toEqual({ space: 'sw-restore-target' });

      // Verify step 5 deleted sw-deleting and its pages_index
      expect(await poolQueryOne(`SELECT 1 FROM spaces WHERE slug = 'sw-deleting'`)).toBeUndefined();
      expect(await poolQueryOne(`SELECT 1 FROM pages_index WHERE space_slug = 'sw-deleting'`)).toBeUndefined();

      expect((await poolQuery<{ id: string }>('SELECT id FROM cluster_pods ORDER BY id')).map((r) => r.id)).toEqual(['me']);
    } finally {
      await listener.end().catch(() => undefined);
    }
  });

  it('rolls back registered services and leaves PodRegistry empty if fenced during periodic fetch startup', async () => {
    const registry = new PodRegistry();
    let acquiring = true;
    const stopSpy = vi.spyOn(gitSync, 'stopAllPeriodicFetch');
    const prepSpy = vi.spyOn(storage, 'prepareSpacesRegistry').mockResolvedValue([]);
    const startSpy = vi.spyOn(gitSync, 'startPeriodicFetchForAllSpaces').mockImplementation(async () => {
      // Simulate fence hitting mid-await (registry drained while startPeriodicFetchForAllSpaces is suspended).
      acquiring = false;
      await registry.drainAll();
    });
    try {
      await expect(
        acquireAllSpaces(
          { podId: 'p-fence', term: 1n, generation: 1, signal: new AbortController().signal, isStillAcquiring: () => acquiring },
          { registry, sweepIntervalMs: 10_000 },
        ),
      ).rejects.toBeInstanceOf(AcquisitionAborted);
      expect(registry.size).toBe(0);
      expect(stopSpy).toHaveBeenCalled();
    } finally {
      startSpy.mockRestore();
      prepSpy.mockRestore();
      stopSpy.mockRestore();
    }
  });
});

describe('reconcileAbandonedCreations & acquireSingleSpace (010-AC8)', () => {
  it('010-AC8: reconcileAbandonedCreations never deletes disk when creating_dir_owned=false, deletes disk outside TX when true, and releases space_owners on rm failure', async () => {
    const cfg = aaConfig();
    cluster.configureCluster(cfg);
    const podA = new ActiveActiveCoordinator({
      config: cfg,
      me,
      addr: '10.0.3.10:4872',
      certFp: 'fp-rec-a',
      hooks: { acquireSpace: async () => undefined },
      log: () => undefined,
    });
    pods.push(podA);
    cluster.setClusterRuntime(podA);
    await podA.registerPod();
    await podA.start('ready');

    // Case 1: pre-existing dir with creating_dir_owned = false -> MUST keep disk dir intact!
    const preDir = await space();
    const preSlug = path.basename(preDir);
    await fs.writeFile(path.join(preDir, 'docs', 'precious.md'), 'do not touch\n');
    await poolQuery(
      `INSERT INTO spaces (slug, name, visibility, root_path, status, creating, creating_pod_id, creating_dir_owned, creating_abandoned_at)
       VALUES ($1, $1, 'private', '', 'local', true, NULL, false, now() - interval '1 minute')`,
      [preSlug],
    );

    // Case 2: owned dir with creating_dir_owned = true -> removes disk dir OUTSIDE tx, then deletes spaces row!
    const ownedDir = await space();
    const ownedSlug = path.basename(ownedDir);
    await fs.writeFile(path.join(ownedDir, 'docs', 'half.md'), 'partial\n');
    await poolQuery(
      `INSERT INTO spaces (slug, name, visibility, root_path, status, creating, creating_pod_id, creating_dir_owned, creating_abandoned_at)
       VALUES ($1, $1, 'private', '', 'local', true, NULL, true, now() - interval '1 minute')`,
      [ownedSlug],
    );

    const res = await reconcileAbandonedCreations('active-active', {
      claimSpaceOnly: (s) => podA.claimSpaceOnly(s),
      releaseSpaceOwnership: (s, t) => podA.releaseSpaceOwnership(s, t),
    });
    expect(res).toEqual({ cleaned: 2, failed: 0 });
    expect(await fs.readFile(path.join(preDir, 'docs', 'precious.md'), 'utf8')).toBe('do not touch\n');
    await expect(fs.stat(ownedDir)).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await poolQueryOne('SELECT 1 FROM spaces WHERE slug = ANY($1::text[])', [[preSlug, ownedSlug]])).toBeUndefined();
    // Ownership released after cleanup
    expect(podA.isSpaceOwned(preSlug)).toBe(false);
    expect(podA.isSpaceOwned(ownedSlug)).toBe(false);

    // Case 3: rm failure keeps spaces row hidden AND still releases space_owners!
    const failDir = await space();
    const failSlug = path.basename(failDir);
    await poolQuery(
      `INSERT INTO spaces (slug, name, visibility, root_path, status, creating, creating_pod_id, creating_dir_owned, creating_abandoned_at)
       VALUES ($1, $1, 'private', '', 'local', true, NULL, true, now() - interval '1 minute')`,
      [failSlug],
    );
    const failRes = await reconcileAbandonedCreations('active-active', {
      claimSpaceOnly: (s) => podA.claimSpaceOnly(s),
      releaseSpaceOwnership: (s, t) => podA.releaseSpaceOwnership(s, t),
      removeDir: async () => {
        throw new Error('simulated EIO on rm');
      },
      log: () => undefined,
    });
    expect(failRes).toEqual({ cleaned: 0, failed: 1 });
    expect(await poolQueryOne('SELECT creating FROM spaces WHERE slug = $1', [failSlug])).toEqual({ creating: true });
    expect(podA.isSpaceOwned(failSlug)).toBe(false);
    const ownerAfterFail = await poolQueryOne<{ pod_id: string | null }>('SELECT pod_id FROM space_owners WHERE space_slug = $1', [failSlug]);
    expect(ownerAfterFail?.pod_id).toBeNull();
  });

  it('010-AC8: acquireSingleSpace enforces broken-mount guard, interrupted deleteSpace transition, and interrupted page restore with its marker', async () => {
    const cfg = aaConfig();
    cluster.configureCluster(cfg);
    const podA = new ActiveActiveCoordinator({
      config: cfg,
      me,
      addr: '10.0.3.11:4872',
      certFp: 'fp-rec-b',
      hooks: { acquireSpace: async () => undefined },
      log: () => undefined,
    });
    pods.push(podA);
    cluster.setClusterRuntime(podA);
    await podA.registerPod();
    await podA.start('ready');

    // 1. Broken-mount guard: pages_index > 0 + missing repo dir -> refuses acquisition
    const brokenSlug = `rec-broken-${randomBytes(4).toString('hex')}`;
    await poolQuery(`INSERT INTO spaces (slug, name, visibility, root_path, status) VALUES ($1, $1, 'private', '', 'local')`, [brokenSlug]);
    await poolQuery(`INSERT INTO pages_index (id, space_slug, path, kind, title) VALUES ('pg-broken', $1, 'index.md', 'doc', 'Home')`, [brokenSlug]);
    const c1 = await podA.claimSpaceOnly(brokenSlug);
    expect(c1.won).toBe(true);
    if (c1.won) {
      await expect(
        runWithSpaceContext({ kind: 'space', space: brokenSlug, term: c1.term, generation: c1.generation }, () =>
          acquireSingleSpace(brokenSlug, {
            space: brokenSlug,
            podId: podA.podId,
            term: c1.term,
            generation: c1.generation,
            signal: new AbortController().signal,
            isStillAcquiring: () => true,
          }),
        ),
      ).rejects.toThrow(/missing or empty/i);
      await podA.releaseSpaceOwnership(brokenSlug, c1.term);
    }

    // 2. Interrupted deleteSpace (0 indexed pages + missing repo dir + files in trash) -> marks deleting=true
    const delSlug = `rec-del-${randomBytes(4).toString('hex')}`;
    await poolQuery(`INSERT INTO spaces (slug, name, visibility, root_path, status) VALUES ($1, $1, 'private', '', 'local')`, [delSlug]);
    const movedTrashRel = `${delSlug}-moved`;
    await fs.mkdir(path.join(trashTmpDir, movedTrashRel), { recursive: true });
    const delTrashId = randomUUID();
    await poolQuery(
      `INSERT INTO trash_items (id, space_slug, page_id, kind, orig_path, title, trash_path)
       VALUES ($1, $2, $2, 'space', '', $2, $3)`,
      [delTrashId, delSlug, movedTrashRel],
    );
    const c2 = await podA.claimSpaceOnly(delSlug);
    expect(c2.won).toBe(true);
    if (c2.won) {
      await expect(
        runWithSpaceContext({ kind: 'space', space: delSlug, term: c2.term, generation: c2.generation }, () =>
          acquireSingleSpace(delSlug, {
            space: delSlug,
            podId: podA.podId,
            term: c2.term,
            generation: c2.generation,
            signal: new AbortController().signal,
            isStillAcquiring: () => true,
          }),
        ),
      ).rejects.toBeInstanceOf(SpaceUnavailableError);
      await podA.releaseSpaceOwnership(delSlug, c2.term);
    }
    expect(await poolQueryOne<{ deleting: boolean }>('SELECT deleting FROM spaces WHERE slug = $1', [delSlug])).toEqual({ deleting: true });
    expect(await poolQueryOne('SELECT 1 AS kept FROM trash_items WHERE id = $1', [delTrashId])).toEqual({ kept: 1 });

    // 3. Interrupted page restore whose file has arrived: the marker survives a crash during the scan, and the next scan applies its rules and drops the row
    const restDir = await space();
    const restSlug = path.basename(restDir);
    await poolQuery(`INSERT INTO spaces (slug, name, visibility, root_path, status) VALUES ($1, $1, 'private', '', 'local')`, [restSlug]);
    const c3 = await podA.claimSpaceOnly(restSlug);
    expect(c3.won).toBe(true);
    if (c3.won) {
      await runWithSpaceContext({ kind: 'space', space: restSlug, term: c3.term, generation: c3.generation }, async () => {
        await git(restDir, 'init', '-q', '-b', 'main');
        await fs.writeFile(path.join(restDir, 'docs', 'home.md'), '# Home\n');
        await git(restDir, 'add', '-A');
        await git(restDir, 'commit', '-q', '-m', 'init');
      });
    }
    const adminUser = await authStore.createUser({
      email: `adm-${randomUUID()}@example.com`,
      name: 'Admin',
      passwordHash: 'x',
      isAdmin: true,
    });
    const trashedRel = `${restSlug}-leaf/secret.md`;
    await fs.writeFile(path.join(restDir, 'docs', 'secret-restored.md'), '# Secret\n');
    const restoreRowId = randomUUID();
    await poolQuery(
      `INSERT INTO trash_items (id, space_slug, page_id, kind, orig_path, title, trash_path, restoring)
       VALUES ($1, $2, 'pg-secret', 'doc', 'docs/secret.md', 'Secret', $3, $4::jsonb)`,
      [
        restoreRowId,
        restSlug,
        trashedRel,
        JSON.stringify(markerFor(restSlug, 'docs/secret-restored.md', { rules: [{ pageId: 'pg-secret', ownerId: adminUser.id, grants: [], path: 'docs/secret-restored.md' }] })),
      ],
    );

    if (c3.won) {
      // First simulate a crash during the step 7 scan: the marker MUST survive it.
      await expect(
        runWithSpaceContext({ kind: 'space', space: restSlug, term: c3.term, generation: c3.generation }, () =>
          acquireSingleSpace(
            restSlug,
            {
              space: restSlug,
              podId: podA.podId,
              term: c3.term,
              generation: c3.generation,
              signal: new AbortController().signal,
              isStillAcquiring: () => true,
            },
            {
              scanSpace: async () => {
                throw new Error('simulated crash during step 7 scan');
              },
            },
          ),
        ),
      ).rejects.toThrow(/simulated crash/);

      expect(await poolQueryOne(`SELECT restoring->>'destRel' AS dest FROM trash_items WHERE id = $1`, [restoreRowId])).toEqual({ dest: 'docs/secret-restored.md' });
      expect(await fs.readFile(path.join(restDir, 'docs', 'secret-restored.md'), 'utf8')).toBe('# Secret\n');

      // The second acquisition finds the file at its destination, scans for real and drops the row.
      const acqRes = await runWithSpaceContext({ kind: 'space', space: restSlug, term: c3.term, generation: c3.generation }, () =>
        acquireSingleSpace(restSlug, {
          space: restSlug,
          podId: podA.podId,
          term: c3.term,
          generation: c3.generation,
          signal: new AbortController().signal,
          isStillAcquiring: () => true,
        }),
      );
      expect(acqRes.settledRestores).toBe(1);
      expect(
        await poolQueryOne('SELECT a.owner_id FROM pages_index p JOIN page_access a ON a.page_id = p.id WHERE p.space_slug = $1 AND p.path = $2', [restSlug, 'docs/secret-restored.md']),
      ).toEqual({ owner_id: adminUser.id });
      expect(await poolQueryOne('SELECT 1 FROM trash_items WHERE id = $1', [restoreRowId])).toBeUndefined();
      await podA.releaseSpaceOwnership(restSlug, c3.term);
    }
  });

  it('010-AC8: unmocked acquireSingleSpace preserves non-empty root_path, isolates per-space caches, and persists page_access via real storage.scanSpaceForBoot', async () => {
    const cfg = aaConfig();
    cluster.configureCluster(cfg);
    const podA = new ActiveActiveCoordinator({
      config: cfg,
      me,
      addr: '10.0.3.12:4872',
      certFp: 'fp-rec-real',
      hooks: { acquireSpace: async () => undefined },
      log: () => undefined,
    });
    pods.push(podA);
    cluster.setClusterRuntime(podA);
    await podA.registerPod();
    await podA.start('ready');

    // Seed another space's cache to verify acquiring `targetSlug` does NOT clobber sibling space caches.
    const siblingSlug = `rec-sib-${randomBytes(4).toString('hex')}`;
    await storage.setSpaceRootPathCache(siblingSlug, 'sub-sibling', false);

    const targetDir = await space();
    const targetSlug = path.basename(targetDir);
    await poolQuery(`INSERT INTO spaces (slug, name, visibility, root_path, status) VALUES ($1, $1, 'private', 'docs', 'local')`, [targetSlug]);
    const c = await podA.claimSpaceOnly(targetSlug);
    expect(c.won).toBe(true);
    if (!c.won) return;

    await runWithSpaceContext({ kind: 'space', space: targetSlug, term: c.term, generation: c.generation }, async () => {
      await git(targetDir, 'init', '-q', '-b', 'main');
      await fs.writeFile(path.join(targetDir, 'docs', 'index.md'), '# Home\n');
      await git(targetDir, 'add', '-A');
      await git(targetDir, 'commit', '-q', '-m', 'init');
    });

    const fallbackAdmin = await authStore.createUser({
      email: `real-adm-${randomUUID()}@example.com`,
      name: 'RealAdmin',
      passwordHash: 'x',
      isAdmin: false,
    });
    await poolQuery(`INSERT INTO space_members (space_slug, user_id, role) VALUES ($1, $2, 'admin')`, [targetSlug, fallbackAdmin.id]);
    const trashedRel = `${targetSlug}-real/private-note.md`;
    await fs.writeFile(path.join(targetDir, 'docs', 'private-note-restored.md'), '---\nid: pg-real-restricted\n---\n# Restricted Note\n');
    const restoreRowId = randomUUID();
    await poolQuery(
      `INSERT INTO trash_items (id, space_slug, page_id, kind, orig_path, title, trash_path, restoring)
       VALUES ($1, $2, 'pg-real-restricted', 'doc', 'private-note.md', 'Restricted Note', $3, $4::jsonb)`,
      [
        restoreRowId,
        targetSlug,
        trashedRel,
        JSON.stringify(
          markerFor(targetSlug, 'private-note-restored.md', {
            rootPath: 'docs',
            rules: [{ pageId: 'pg-real-restricted', ownerId: fallbackAdmin.id, grants: [], path: 'private-note-restored.md' }],
          }),
        ),
      ],
    );

    // Call acquireSingleSpace WITHOUT opts.scanSpace override -> exercises real storage.scanSpaceForBoot!
    const acq = await runWithSpaceContext({ kind: 'space', space: targetSlug, term: c.term, generation: c.generation }, () =>
      acquireSingleSpace(targetSlug, {
        space: targetSlug,
        podId: podA.podId,
        term: c.term,
        generation: c.generation,
        signal: new AbortController().signal,
        isStillAcquiring: () => true,
      }),
    );

    expect(acq.settledRestores).toBe(1);
    // Sibling space cache stayed intact, and target space root_path='docs' was populated cleanly.
    expect(storage.getRootPath(siblingSlug)).toBe('sub-sibling');
    expect(storage.getRootPath(targetSlug)).toBe('docs');

    const indexed = await poolQueryOne<{ id: string; path: string }>('SELECT id, path FROM pages_index WHERE id = $1', ['pg-real-restricted']);
    expect(indexed).toEqual({ id: 'pg-real-restricted', path: 'private-note-restored.md' });
    const accessRow = await poolQueryOne<{ page_id: string; owner_id: string }>(
      'SELECT page_id, owner_id FROM page_access WHERE page_id = $1',
      ['pg-real-restricted'],
    );
    expect(accessRow).toEqual({ page_id: 'pg-real-restricted', owner_id: fallbackAdmin.id });
    expect(await poolQueryOne('SELECT 1 FROM trash_items WHERE id = $1', [restoreRowId])).toBeUndefined();
    await podA.releaseSpaceOwnership(targetSlug, c.term);
  });

  it('010-AC8: sweeper step 5 isolates per-space errors so steps 6 and 7 always complete', async () => {
    await query(
      `INSERT INTO cluster_pods (id, code_version, migration_count, max_migration, lease_until, cluster_mode)
       VALUES
         ('dead-iso', '0.4.14', 84, '085', now() - interval '1 minute', 'active-active'),
         ('me',       '0.4.14', 84, '085', now() + interval '1 minute', 'active-active')`,
    );
    await query(
      `INSERT INTO spaces (slug, name, visibility, root_path, status, deleting)
       VALUES ('sw-fail-del', 'Fail', 'private', '', 'local', true)`,
    );
    await query(
      `INSERT INTO cluster_print_tickets (ticket, payload, expires_at) VALUES ('t-iso', '{}'::jsonb, now() - interval '1 minute')`,
    );

    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const res = await runSweeperOnce(getPool(), 'me', {
      mode: 'active-active',
      claimHooks: {
        claimSpaceOnly: async () => {
          throw new Error('simulated transient claim error');
        },
        releaseSpaceOwnership: async () => undefined,
      },
    });
    expect(warnSpy).toHaveBeenCalled();
    expect(res.spacesDeleted).toBe(0);
    // Steps 6 & 7 still executed despite the per-space error in step 5.
    expect(res.ephemeralPurged).toBe(1);
    expect(res.pods).toBe(1);
  });

  it('hot-standby acquireAllSpaces logs and continues when legacy git-credentials.json is corrupt or empty', async () => {
    const tmpCredDir = await fs.mkdtemp(path.join(REPOS_DIR, '.tmp-corrupt-creds-'));
    const corruptLegacy = path.join(tmpCredDir, 'git-credentials.json');
    await fs.writeFile(corruptLegacy, '', 'utf8');
    __setCredentialsFileForTests(corruptLegacy);
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const reg = new PodRegistry();
    try {
      const ac = new AbortController();
      const res = await acquireAllSpaces(
        { podId: 'hs-corrupt-test', term: 1n, generation: 1, signal: ac.signal, isStillAcquiring: () => true },
        { registry: reg, sweepIntervalMs: 60_000 },
      );
      expect(typeof res.spaces).toBe('number');
      expect(errSpy).toHaveBeenCalledWith(
        '[cluster] migrating legacy git credentials failed:',
        expect.stringContaining('JSON'),
      );
    } finally {
      await reg.drainAll(2_000);
      errSpy.mockRestore();
      __setCredentialsFileForTests(null);
      await fs.rm(tmpCredDir, { recursive: true, force: true });
    }
  });
});
