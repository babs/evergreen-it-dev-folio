import { randomBytes, randomUUID } from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { getLocalSchemaVersion } from '../../db/migrate.js';
import { poolQuery, poolQueryOne } from '../db/pool.js';
import { setUpTestSchema } from '../db/testSchema.js';
import * as git from '../git.js';
import * as gitSync from '../gitSync.js';
import { REPOS_DIR } from '../reposDir.js';
import type { ClusterConfig } from './config.js';
import { runGit } from './gitExec.js';
import * as cluster from './index.js';
import * as lateWrite from './lateWrite.js';
import { runWithSpaceContext } from './spaceContext.js';
import * as spaceFs from './spaceFs.js';
import { ActiveActiveCoordinator } from './spaceOwners.js';
import type { ClusterVersion } from './version.js';

/**
 * 010-AC2: Handover verified commit (Spec 010 §3.3 step 4) —
 * - A late stale write landing during handover staging is caught, repaired, and rebuilt so
 *   the next owner never pushes stale bytes.
 * - A failing `commitVerified` logs the error and still releases `space_owners` cleanly
 *   (zero ownership leak).
 */
let teardown: () => Promise<void>;
let me: ClusterVersion;
const createdSlugs: string[] = [];
const pods: ActiveActiveCoordinator[] = [];

function aaConfig(): ClusterConfig {
  return {
    mode: 'active-active',
    leaseTtlMs: 10_000,
    renewIntervalMs: 2_000,
    leaseMarginMs: 1_500,
    handoverTimeoutMs: 10_000,
    mountCheck: 'off',
    codeVersion: '0.4.14',
    secretFingerprint: 'fp-handover-test',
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

async function initSpaceRepo(slug: string, relFile: string, initialContent: string): Promise<string> {
  createdSlugs.push(slug);
  const dir = path.join(REPOS_DIR, slug);
  await fs.mkdir(path.dirname(path.join(dir, relFile)), { recursive: true });
  await runGit(dir, ['init', '-q', '-b', 'main']);
  await fs.writeFile(path.join(dir, relFile), initialContent, 'utf8');
  await runGit(dir, ['-c', 'user.name=Test', '-c', 'user.email=test@example.com', 'add', '-A']);
  await runGit(dir, ['-c', 'user.name=Test', '-c', 'user.email=test@example.com', 'commit', '-q', '-m', 'init']);
  await poolQuery(
    `INSERT INTO spaces (slug, name, visibility, root_path, status, creating, deleting)
     VALUES ($1, $1, 'private', '', 'local', false, false)
     ON CONFLICT (slug) DO NOTHING`,
    [slug],
  );
  return dir;
}

beforeAll(async () => {
  teardown = await setUpTestSchema();
  const local = await getLocalSchemaVersion();
  me = { ...local, codeVersion: '0.4.14' };
});

afterEach(async () => {
  vi.restoreAllMocks();
  for (const p of pods.splice(0)) await p.kill();
  cluster.setClusterRuntime(null);
  cluster.configureCluster(null);
  await poolQuery('DELETE FROM space_owners');
  await poolQuery('DELETE FROM page_file_generations');
  await poolQuery('DELETE FROM page_inflight_writes');
  await poolQuery('DELETE FROM cluster_accepted_hashes');
  await poolQuery('DELETE FROM cluster_verified_commits');
  await poolQuery('DELETE FROM page_id_claims');
  await poolQuery('DELETE FROM spaces');
  await poolQuery('DELETE FROM cluster_pods');
});

afterAll(async () => {
  for (const s of createdSlugs) {
    await fs.rm(path.join(REPOS_DIR, s), { recursive: true, force: true });
  }
  await teardown();
});

describe('handover commitVerified (010-AC2)', () => {
  it('010-AC2: catches and repairs a stale late write landing during handover staging and never pushes', async () => {
    const slug = `hnd-${randomBytes(4).toString('hex')}`;
    const rel = 'guide.md';
    const dir = await initSpaceRepo(slug, rel, '# Initial\n');
    const fileAbs = path.join(dir, rel);

    // Seed an older-term inflight write for stale bytes so lateWrite detects contamination during commitVerified.
    const staleBytes = Buffer.from('# Stale content from dead pod\n', 'utf8');
    const authoritativeBytes = Buffer.from('# Authoritative content\n', 'utf8');

    const cfg = aaConfig();
    cluster.configureCluster(cfg);
    const podA = new ActiveActiveCoordinator({
      config: cfg,
      me,
      addr: '10.0.2.10:4872',
      certFp: 'fp-handover-a',
      hooks: {
        acquireSpace: async () => undefined,
        evictSpaceCaches: () => undefined,
      },
      log: () => undefined,
    });
    pods.push(podA);
    cluster.setClusterRuntime(podA);
    await podA.registerPod();
    await podA.start('ready');

    const owned = await podA.acquireSpace(slug);
    expect(owned.term).toBeGreaterThanOrEqual(1n);

    // Record older term inflight row (term = owned.term - 1) and current authoritative generation (term = owned.term).
    const olderTerm = owned.term - 1n;
    await poolQuery(
      `INSERT INTO page_inflight_writes (space_slug, rel_path, op, file_sha256, pod_id, lease_term)
       VALUES ($1, $2, 'write', $3, 'dead-pod-1', $4)`,
      [slug, rel, lateWrite.sha256Hex(staleBytes), olderTerm.toString()],
    );
    await poolQuery(
      `INSERT INTO page_file_generations (space_slug, rel_path, file_sha256, content, is_tombstone, lease_term)
       VALUES ($1, $2, $3, $4, false, $5)
       ON CONFLICT (space_slug, rel_path) DO UPDATE SET
         file_sha256 = EXCLUDED.file_sha256,
         content = EXCLUDED.content,
         is_tombstone = false,
         lease_term = EXCLUDED.lease_term`,
      [slug, rel, lateWrite.sha256Hex(authoritativeBytes), authoritativeBytes, owned.term.toString()],
    );

    // Write authoritative bytes on disk (uncommitted local edit waiting for handover commit).
    await runWithSpaceContext({ kind: 'space', space: slug, term: owned.term, generation: owned.generation }, async () => {
      await spaceFs.writeFileAtomic(fileAbs, authoritativeBytes);
    });

    // Inject a stale late rename right as git.commitAll starts staging on the first attempt!
    const pushSpy = vi.spyOn(git, 'push');
    const realCommitAll = git.commitAll;
    let injected = false;
    const commitSpy = vi.spyOn(git, 'commitAll').mockImplementation(async (d, msg, author) => {
      if (!injected) {
        injected = true;
        await fs.writeFile(fileAbs, staleBytes);
      }
      return realCommitAll(d, msg, author);
    });

    await podA.drainSpace(slug);

    // commitAll was called twice: first captured stale bytes -> commitVerified undid, repaired, and rebuilt cleanly.
    expect(commitSpy).toHaveBeenCalledTimes(2);
    expect(pushSpy).not.toHaveBeenCalled();

    // Ownership must be released while preserving space_owners.term.
    expect(podA.isSpaceOwned(slug)).toBe(false);
    const ownerRow = await poolQueryOne<{ pod_id: string | null; term: string }>(
      'SELECT pod_id, term FROM space_owners WHERE space_slug = $1',
      [slug],
    );
    expect(ownerRow?.pod_id).toBeNull();
    expect(BigInt(ownerRow!.term)).toBe(owned.term);

    // Next owner (podB) claims the space and sees ONLY authoritative bytes in HEAD and working tree.
    const podB = new ActiveActiveCoordinator({
      config: cfg,
      me,
      addr: '10.0.2.12:4872',
      certFp: 'fp-handover-b2',
      hooks: { acquireSpace: async () => undefined, evictSpaceCaches: () => undefined },
      log: () => undefined,
    });
    pods.push(podB);
    cluster.setClusterRuntime(podB);
    await podB.registerPod();
    await podB.start('ready');
    const ownedB = await podB.acquireSpace(slug);
    expect(ownedB.term).toBeGreaterThan(owned.term);

    const committed = await runWithSpaceContext(
      { kind: 'space', space: slug, term: ownedB.term, generation: ownedB.generation },
      () => runGit(dir, ['show', `HEAD:${rel}`]),
    );
    expect(committed).toBe('# Authoritative content\n');
    expect(await fs.readFile(fileAbs, 'utf8')).toBe('# Authoritative content\n');
  }, 20_000);

  it('010-AC2: failing commitVerified still releases space_owners and cleans page_id_claims cleanly (zero ownership leak)', async () => {
    const slug = `hnd-err-${randomBytes(4).toString('hex')}`;
    await initSpaceRepo(slug, 'note.md', '# Hello\n');

    const cfg = aaConfig();
    cluster.configureCluster(cfg);
    const podA = new ActiveActiveCoordinator({
      config: cfg,
      me,
      addr: '10.0.2.11:4872',
      certFp: 'fp-handover-b',
      hooks: {
        acquireSpace: async () => undefined,
        evictSpaceCaches: () => undefined,
      },
      log: () => undefined,
    });
    pods.push(podA);
    cluster.setClusterRuntime(podA);
    await podA.registerPod();
    await podA.start('ready');

    const owned = await podA.acquireSpace(slug);
    await poolQuery(
      `INSERT INTO page_id_claims (space_slug, rel_path, page_id, pod_id) VALUES ($1, 'note.md', $2, $3)`,
      [slug, `pg-${randomBytes(4).toString('hex')}`, podA.podId],
    );

    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    vi.spyOn(gitSync, 'commitVerified').mockRejectedValue(new Error('simulated handover git failure'));

    await expect(podA.drainSpace(slug)).resolves.toBeUndefined();
    expect(errSpy).toHaveBeenCalled();

    // Ownership released in memory and in PostgreSQL, and page_id_claims purged.
    expect(podA.isSpaceOwned(slug)).toBe(false);
    const ownerRow = await poolQueryOne<{ pod_id: string | null; term: string }>(
      'SELECT pod_id, term FROM space_owners WHERE space_slug = $1',
      [slug],
    );
    expect(ownerRow?.pod_id).toBeNull();
    expect(BigInt(ownerRow!.term)).toBe(owned.term);

    const remainingClaims = await poolQuery('SELECT 1 FROM page_id_claims WHERE space_slug = $1', [slug]);
    expect(remainingClaims).toHaveLength(0);
  }, 20_000);

  it('v0.4.16: drainSpace runs recoverRepo before commitVerified so an exclusive attachment of a held restricted page is never committed', async () => {
    const slug = `hnd-held-${randomBytes(4).toString('hex')}`;
    const dir = await initSpaceRepo(slug, 'index.md', '# Home\n');
    // Restricted exclusion only activates for remote-connected spaces (where folio-held is created by sync).
    await runGit(dir, ['remote', 'add', 'origin', 'https://example.invalid/repo.git']);

    // Seed a restricted page (indexed) whose file is still parked in .git/folio-held, and an exclusive attachment on disk.
    const pageId = `pg-${randomBytes(4).toString('hex')}`;
    const ownerId = randomUUID();
    await poolQuery(`INSERT INTO users (id, email, name, password_hash) VALUES ($1, $2, 'Owner', 'x')`, [ownerId, `owner-${slug}@example.com`]);
    try {
      await poolQuery(
        `INSERT INTO pages_index (id, space_slug, path, title, kind, is_index)
         VALUES ($1, $2, 'secret.md', 'Secret', 'doc', false)`,
        [pageId, slug],
      );
      await poolQuery(
        `INSERT INTO page_access (page_id, space_slug, owner_id, last_path) VALUES ($1, $2, $3, 'secret.md')`,
        [pageId, slug, ownerId],
      );

      const heldFile = path.join(dir, '.git', 'folio-held', 'secret.md');
      await fs.mkdir(path.dirname(heldFile), { recursive: true });
      // Reference via HTML <video poster=...> which only disk-read referencedFiles sees (not page_links).
      await fs.writeFile(heldFile, '# Secret\n\n<video poster="assets/private.png"></video>\n', 'utf8');
      await fs.mkdir(path.join(dir, 'assets'), { recursive: true });
      await fs.writeFile(path.join(dir, 'assets', 'private.png'), 'PRIVATE-PNG-BYTES', 'utf8');

      const cfg = aaConfig();
      cluster.configureCluster(cfg);
      const podA = new ActiveActiveCoordinator({
        config: cfg,
        me,
        addr: '10.0.2.12:4872',
        certFp: 'fp-handover-held',
        hooks: {
          acquireSpace: async () => undefined,
          evictSpaceCaches: () => undefined,
        },
        log: () => undefined,
      });
      pods.push(podA);
      cluster.setClusterRuntime(podA);
      await podA.registerPod();
      await podA.start('ready');

      await podA.acquireSpace(slug);
      await podA.drainSpace(slug);

      // The held restricted page was restored back to disk, and its exclusive attachment was NOT committed to git.
      expect(await fs.readFile(path.join(dir, 'secret.md'), 'utf8')).toContain('assets/private.png');
      cluster.configureCluster(null);
      cluster.setClusterRuntime(null);
      const tracked = (await runGit(dir, ['ls-files'])).split('\n').filter(Boolean);
      expect(tracked).not.toContain('assets/private.png');
      expect(tracked).not.toContain('secret.md');
    } finally {
      await poolQuery('DELETE FROM page_access WHERE space_slug = $1', [slug]);
      await poolQuery('DELETE FROM pages_index WHERE space_slug = $1', [slug]);
      await poolQuery('DELETE FROM users WHERE id = $1', [ownerId]);
    }
  }, 20_000);
});
