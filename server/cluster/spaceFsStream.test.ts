import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import type { Readable } from 'node:stream';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { registerRepoWriteHook } from '../atomicWrite.js';
import { poolQuery } from '../db/pool.js';
import { setUpTestSchema } from '../db/testSchema.js';
import { HttpError } from '../errors.js';
import { REPOS_DIR } from '../reposDir.js';
import type { ClusterConfig } from './config.js';
import * as cluster from './index.js';
import type { HeldLease } from './index.js';
import * as lw from './lateWrite.js';
import { runWithSpaceContext, SpaceOwnershipLostError } from './spaceContext.js';
import * as spaceFs from './spaceFs.js';
import { spaceTx } from './spaceTx.js';

vi.mock('node:fs/promises', async (original) => ({ ...(await original<typeof import('node:fs/promises')>()) }));

let teardown: () => Promise<void>;
let trashRoot: string;
const slugs: string[] = [];
const heldLeases = new Map<string, HeldLease>();
const ownedStates = new Map<string, 'owned' | 'acquiring' | 'draining'>();

function activeActiveConfig(): ClusterConfig {
  return {
    mode: 'active-active',
    leaseTtlMs: 10_000,
    renewIntervalMs: 3_000,
    leaseMarginMs: 1_500,
    handoverTimeoutMs: 25_000,
    mountCheck: 'off',
    codeVersion: '0.0.0-test',
    secretFingerprint: 'fp-test',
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

async function readStreamAll(stream: Readable): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of stream) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

async function seedOwnedSpace(
  podId = 'pod-sfs',
  term = 2n,
  state: 'owned' | 'acquiring' | 'draining' = 'owned',
): Promise<{ slug: string; dir: string; abs: (rel: string) => string; lease: HeldLease }> {
  const slug = `sfs-${randomBytes(4).toString('hex')}`;
  slugs.push(slug);
  const dir = path.join(REPOS_DIR, slug);
  await fs.mkdir(path.join(dir, 'docs'), { recursive: true });
  await poolQuery(
    `INSERT INTO cluster_pods (id, code_version, migration_count, max_migration, lease_until, draining, cluster_mode)
     VALUES ($1, '0.0.0-test', 84, '085_cluster_active_active.sql', now() + interval '1 hour', $2, 'active-active')
     ON CONFLICT (id) DO UPDATE SET lease_until = now() + interval '1 hour', draining = EXCLUDED.draining, fenced_at = NULL`,
    [podId, state === 'draining'],
  );
  await poolQuery(
    `INSERT INTO space_owners (space_slug, pod_id, term, claimed_at)
     VALUES ($1, $2, $3, now())
     ON CONFLICT (space_slug) DO UPDATE SET pod_id = EXCLUDED.pod_id, term = EXCLUDED.term, claimed_at = now()`,
    [slug, podId, term.toString()],
  );
  const lease: HeldLease = { podId, term, generation: Number(term) };
  heldLeases.set(slug, lease);
  ownedStates.set(slug, state);
  return { slug, dir, abs: (rel) => path.join(dir, ...rel.split('/')), lease };
}

async function insertStaleInflight(
  space: string,
  rel: string,
  op: 'write' | 'unlink',
  bytes: Buffer | null,
  staleTerm = 1n,
): Promise<void> {
  await poolQuery(
    `INSERT INTO page_inflight_writes (space_slug, rel_path, op, file_sha256, pod_id, lease_term)
     VALUES ($1, $2, $3, $4, 'pod-old', $5)`,
    [space, rel, op, bytes ? lw.sha256Hex(bytes) : '', staleTerm.toString()],
  );
}

beforeAll(async () => {
  teardown = await setUpTestSchema();
  trashRoot = await fs.mkdtemp(path.join(path.resolve(REPOS_DIR, '..'), '.trash-spacefs-test-'));
  cluster.configureCluster(activeActiveConfig());
  cluster.setClusterRuntime({
    state: 'ready',
    podId: 'pod-sfs',
    isServing: () => true,
    getHeldLease: () => ({ podId: 'pod-sfs', term: 1n, generation: 1 }),
    getHeldPodLease: () => ({ podId: 'pod-sfs', term: 1n, generation: 1 }),
    getHeldSpaceLease: (space) => heldLeases.get(space) ?? null,
    isSpaceOwned: (space) => ownedStates.has(space),
    fencePod: () => {},
  });
  lw.installRepoWriteHook();
});

beforeEach(() => {
  heldLeases.clear();
  ownedStates.clear();
});

afterAll(async () => {
  registerRepoWriteHook(null);
  cluster.setClusterRuntime(null);
  cluster.configureCluster(null);
  for (const s of slugs) await fs.rm(path.join(REPOS_DIR, s), { recursive: true, force: true });
  await fs.rm(trashRoot, { recursive: true, force: true });
  await teardown();
});

describe('spaceFs & TOCTOU-proof streams (010-AC2, 010-AC11)', () => {
  it('010-AC2: forbids repo disk I/O inside an open spaceTx', async () => {
    const s = await seedOwnedSpace();
    await runWithSpaceContext({ kind: 'space', space: s.slug, term: s.lease.term, generation: s.lease.generation }, async () => {
      await spaceFs.writeFileAtomic(s.abs('docs/a.md'), 'hello');
      await spaceTx(s.slug, async () => {
        await expect(spaceFs.readFile(s.abs('docs/a.md'))).rejects.toThrow(/Cannot perform repo disk I\/O inside an open spaceTx/);
        await expect(spaceFs.openRead(s.abs('docs/a.md'))).rejects.toThrow(/Cannot perform repo disk I\/O inside an open spaceTx/);
      });
    });
  });

  it('010-AC2: enforces spaceContextAls (none, undefined, wrong space, creating)', async () => {
    const s = await seedOwnedSpace();
    const other = await seedOwnedSpace();
    await runWithSpaceContext({ kind: 'space', space: s.slug, term: s.lease.term, generation: s.lease.generation }, async () => {
      await spaceFs.writeFileAtomic(s.abs('docs/a.md'), 'data');
    });

    // Outside any context -> fail closed
    await expect(spaceFs.readFile(s.abs('docs/a.md'))).rejects.toBeInstanceOf(SpaceOwnershipLostError);

    // Explicit 'none' context -> denied
    await expect(
      runWithSpaceContext({ kind: 'none' }, () => spaceFs.readFile(s.abs('docs/a.md'))),
    ).rejects.toBeInstanceOf(SpaceOwnershipLostError);

    // Wrong space context -> denied
    await expect(
      runWithSpaceContext({ kind: 'space', space: other.slug, term: other.lease.term, generation: other.lease.generation }, () =>
        spaceFs.readFile(s.abs('docs/a.md')),
      ),
    ).rejects.toBeInstanceOf(SpaceOwnershipLostError);

    // 'creating' context allows only the reserved slug
    const creatingText = await runWithSpaceContext(
      { kind: 'creating', space: s.slug, term: s.lease.term, generation: s.lease.generation },
      () => spaceFs.readTextFile(s.abs('docs/a.md')),
    );
    expect(creatingText).toBe('data');
  });

  it('010-AC2: TOCTOU stream test — replacing the file after openRead/createReadStream yields only validated open-fd bytes', async () => {
    const s = await seedOwnedSpace();
    const target = s.abs('docs/toctou.md');

    await runWithSpaceContext({ kind: 'space', space: s.slug, term: s.lease.term, generation: s.lease.generation }, async () => {
      await spaceFs.writeFileAtomic(target, 'validated-v1');

      const { stream, stat } = await spaceFs.createReadStream(target);
      expect(stat.size).toBe(Buffer.byteLength('validated-v1'));

      // Simulate a concurrent writer atomically replacing the path AFTER openRead/createReadStream returned.
      const tmpReplace = path.join(path.dirname(target), `.replace-${randomBytes(4).toString('hex')}`);
      await fs.writeFile(tmpReplace, 'tampered-v2');
      await fs.rename(tmpReplace, target);

      const streamed = (await readStreamAll(stream)).toString('utf8');
      expect(streamed).toBe('validated-v1');
      // On disk the new inode holds the replacement bytes, proving the stream read the original validated fd.
      expect(await fs.readFile(target, 'utf8')).toBe('tampered-v2');
    });
  });

  it('010-AC2: stale unlink is restored before returning 404', async () => {
    const s = await seedOwnedSpace();
    const target = s.abs('docs/restored.md');

    await runWithSpaceContext({ kind: 'space', space: s.slug, term: s.lease.term, generation: s.lease.generation }, async () => {
      await spaceFs.writeFileAtomic(target, 'authoritative-body');
      await insertStaleInflight(s.slug, 'docs/restored.md', 'unlink', null, 1n);
      // Stalled unlink from term 1 removes the file on disk.
      await fs.rm(target, { force: true });

      const { stream } = await spaceFs.createReadStream(target);
      const body = (await readStreamAll(stream)).toString('utf8');
      expect(body).toBe('authoritative-body');
      expect(await fs.readFile(target, 'utf8')).toBe('authoritative-body');
    });
  });

  it('010-AC2: resurrected tombstone returns ENOENT (404), never 503', async () => {
    const s = await seedOwnedSpace();
    const target = s.abs('docs/deleted.md');

    await runWithSpaceContext({ kind: 'space', space: s.slug, term: s.lease.term, generation: s.lease.generation }, async () => {
      await spaceFs.writeFileAtomic(target, 'v1');
      await spaceFs.rm(target);

      const staleBytes = Buffer.from('stale-resurrection');
      await insertStaleInflight(s.slug, 'docs/deleted.md', 'write', staleBytes, 1n);
      await fs.writeFile(target, staleBytes);

      let caught: unknown;
      try {
        await spaceFs.openRead(target);
      } catch (err) {
        caught = err;
      }
      expect((caught as NodeJS.ErrnoException)?.code).toBe('ENOENT');
      expect(caught).not.toBeInstanceOf(HttpError);
      await expect(fs.stat(target)).rejects.toMatchObject({ code: 'ENOENT' });
    });
  });

  it('010-AC2: legitimate external edit (repaired=false) is served cleanly without 503', async () => {
    const s = await seedOwnedSpace();
    const target = s.abs('docs/external.md');

    await runWithSpaceContext({ kind: 'space', space: s.slug, term: s.lease.term, generation: s.lease.generation }, async () => {
      await spaceFs.writeFileAtomic(target, 'gen-v1');
      // Unrelated stale term-1 inflight write exists for the same path.
      await insertStaleInflight(s.slug, 'docs/external.md', 'write', Buffer.from('old-stale-payload'), 1n);
      // Legitimate external edit changes disk to bytes that match neither gen-v1 nor the stale inflight row.
      await fs.writeFile(target, 'legitimate-external-edit');

      const { stream } = await spaceFs.createReadStream(target);
      const body = (await readStreamAll(stream)).toString('utf8');
      expect(body).toBe('legitimate-external-edit');
    });
  });

  it('010-AC2: unrecoverable file > 4 MiB fails closed with 503 pageSaving()', async () => {
    const s = await seedOwnedSpace();
    const target = s.abs('docs/large.bin');
    const largeAuthoritative = Buffer.alloc(lw.MAX_LOSSLESS_GENERATION_BYTES + 1024, 0x41);
    const largeStale = Buffer.alloc(lw.MAX_LOSSLESS_GENERATION_BYTES + 1024, 0x42);

    await runWithSpaceContext({ kind: 'space', space: s.slug, term: s.lease.term, generation: s.lease.generation }, async () => {
      await spaceFs.writeFileAtomic(target, largeAuthoritative);
      await insertStaleInflight(s.slug, 'docs/large.bin', 'write', largeStale, 1n);
      // Stale term-1 write lands on disk; no Git HEAD exists to recover the > 4 MiB file.
      await fs.writeFile(target, largeStale);

      let caught: unknown;
      try {
        await spaceFs.openRead(target);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(HttpError);
      expect((caught as HttpError).status).toBe(503);
      expect((caught as HttpError).code).toBe('page_saving');
    });
  });

  it('010-AC2: empty file (stat.size === 0) returns empty stream without ERR_OUT_OF_RANGE and closes fd immediately', async () => {
    const s = await seedOwnedSpace();
    const target = s.abs('docs/empty.md');

    await runWithSpaceContext({ kind: 'space', space: s.slug, term: s.lease.term, generation: s.lease.generation }, async () => {
      await spaceFs.writeFileAtomic(target, '');
      const { stream, stat, fh } = await spaceFs.createReadStream(target);
      expect(stat.size).toBe(0);
      expect(fh).toBeNull();
      const bytes = await readStreamAll(stream);
      expect(bytes.byteLength).toBe(0);
    });
  });

  it('010-AC2: writeFileAtomicExclusive creates fresh path and throws EEXIST on existing path', async () => {
    const s = await seedOwnedSpace();
    const target = s.abs('docs/exclusive.md');

    await runWithSpaceContext({ kind: 'space', space: s.slug, term: s.lease.term, generation: s.lease.generation }, async () => {
      await spaceFs.writeFileAtomicExclusive(target, 'first-create');
      expect(await spaceFs.readTextFile(target)).toBe('first-create');

      await expect(spaceFs.writeFileAtomicExclusive(target, 'second-overwrite')).rejects.toMatchObject({ code: 'EEXIST' });
      expect(await spaceFs.readTextFile(target)).toBe('first-create');
    });
  });

  it('010-AC2: moveSpaceToTrash allows draining ownership, moves repo outside REPOS_DIR, and rejects invalid slugs', async () => {
    const s = await seedOwnedSpace('pod-sfs', 2n, 'draining');
    const trashAbs = path.join(trashRoot, `trash-${s.slug}`);

    await runWithSpaceContext({ kind: 'space', space: s.slug, term: s.lease.term, generation: s.lease.generation }, async () => {
      await expect(spaceFs.moveSpaceToTrash('', trashAbs)).rejects.toThrow(/Invalid space slug/);
      await expect(spaceFs.moveSpaceToTrash('..', trashAbs)).rejects.toThrow(/Invalid space slug/);
      await expect(spaceFs.moveSpaceToTrash('a/b', trashAbs)).rejects.toThrow(/Invalid space slug/);

      await spaceFs.writeFileAtomic(s.abs('docs/bye.md'), 'farewell');
      await spaceFs.moveSpaceToTrash(s.slug, trashAbs);
    });

    expect(await fs.readFile(path.join(trashAbs, 'docs', 'bye.md'), 'utf8')).toBe('farewell');
    await expect(fs.stat(s.dir)).rejects.toMatchObject({ code: 'ENOENT' });
  });

  it('010-AC2: spaceFs.rm honors { force: false } and { recursive: false } options', async () => {
    const s = await seedOwnedSpace();
    await runWithSpaceContext({ kind: 'space', space: s.slug, term: s.lease.term, generation: s.lease.generation }, async () => {
      await expect(spaceFs.rm(s.abs('docs/missing.md'), { force: false })).rejects.toMatchObject({ code: 'ENOENT' });
      await spaceFs.writeFileAtomic(s.abs('docs/keep.md'), 'stay');
      await expect(spaceFs.rm(s.abs('docs'), { recursive: false })).rejects.toThrow();
      expect(await spaceFs.readTextFile(s.abs('docs/keep.md'))).toBe('stay');
    });
  });

  it('010-AC2: openRead streams >4 MiB external edit without calling fs.readFile on disk', async () => {
    const s = await seedOwnedSpace();
    const target = s.abs('docs/huge-external.bin');
    const largeInitial = Buffer.alloc(lw.MAX_LOSSLESS_GENERATION_BYTES + 2048, 0x31);
    const largeExternal = Buffer.alloc(lw.MAX_LOSSLESS_GENERATION_BYTES + 2048, 0x32);

    await runWithSpaceContext({ kind: 'space', space: s.slug, term: s.lease.term, generation: s.lease.generation }, async () => {
      await spaceFs.writeFileAtomic(target, largeInitial);
      await insertStaleInflight(s.slug, 'docs/huge-external.bin', 'write', Buffer.from('stale-small'), 1n);
      await fs.writeFile(target, largeExternal);

      const readFileSpy = vi.spyOn(fs, 'readFile');
      try {
        const { stream } = await spaceFs.createReadStream(target);
        const bytes = await readStreamAll(stream);
        expect(bytes.byteLength).toBe(largeExternal.byteLength);
        expect(bytes[0]).toBe(0x32);
        expect(readFileSpy).not.toHaveBeenCalled();
      } finally {
        readFileSpy.mockRestore();
      }
    });
  });
});
