import { randomBytes } from 'node:crypto';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { getPool, poolQuery, poolQueryOne, query, SpaceTxClosedError } from '../db/pool.js';
import { setUpTestSchema } from '../db/testSchema.js';
import type { ClusterConfig } from './config.js';
import * as cluster from './index.js';
import type { HeldLease } from './index.js';
import { runWithSpaceContext, SpaceOwnershipLostError } from './spaceContext.js';
import { spaceTx } from './spaceTx.js';

let teardown: () => Promise<void>;

function activeActiveConfig(overrides: Partial<ClusterConfig> = {}): ClusterConfig {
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
    ...overrides,
  };
}

function makeSlug(prefix = 'stx'): string {
  return `${prefix}-${randomBytes(4).toString('hex')}`;
}

async function seedSpaceOwner(space: string, podId: string, term: bigint): Promise<void> {
  await poolQuery(
    `INSERT INTO cluster_pods (id, code_version, migration_count, max_migration, lease_until, cluster_mode)
     VALUES ($1, '0.0.0-test', 84, '085_cluster_active_active.sql', now() + interval '1 hour', 'active-active')
     ON CONFLICT (id) DO UPDATE SET lease_until = now() + interval '1 hour', fenced_at = NULL`,
    [podId],
  );
  await poolQuery(
    `INSERT INTO space_owners (space_slug, pod_id, term, claimed_at)
     VALUES ($1, $2, $3, now())
     ON CONFLICT (space_slug) DO UPDATE SET pod_id = EXCLUDED.pod_id, term = EXCLUDED.term, claimed_at = now()`,
    [space, podId, term.toString()],
  );
}

function installRuntime(leases: Map<string, HeldLease>, podId = 'pod-a'): void {
  cluster.setClusterRuntime({
    state: 'ready',
    podId,
    isServing: () => true,
    getHeldLease: () => ({ podId, term: 1n, generation: 1 }),
    getHeldPodLease: () => ({ podId, term: 1n, generation: 1 }),
    getHeldSpaceLease: (space) => leases.get(space) ?? null,
    isSpaceOwned: (space) => leases.has(space),
    fencePod: () => {},
  });
}

beforeAll(async () => {
  teardown = await setUpTestSchema();
});

afterEach(() => {
  cluster.setClusterRuntime(null);
  cluster.configureCluster(null);
});

afterAll(async () => {
  await teardown();
});

describe('spaceTx (010-AC2, 010-AC11)', () => {
  it('010-AC2: throws SpaceTxClosedError after commit and rollback in both test and NODE_ENV=production', async () => {
    const space = makeSlug('closed');
    const podId = 'pod-a';
    const lease: HeldLease = { podId, term: 3n, generation: 7 };
    await seedSpaceOwner(space, podId, lease.term);
    cluster.configureCluster(activeActiveConfig());
    installRuntime(new Map([[space, lease]]), podId);

    // Fire-and-forget async continuation spawned inside spaceTx inherits txClientAls and executes after commit.
    let releaseAfterCommit!: () => void;
    const afterCommitGate = new Promise<void>((r) => (releaseAfterCommit = r));
    let leakedAfterCommit!: Promise<unknown>;
    await runWithSpaceContext({ kind: 'space', space, term: lease.term, generation: lease.generation }, async () => {
      await spaceTx(space, async () => {
        leakedAfterCommit = (async () => {
          await afterCommitGate;
          return query('SELECT 1');
        })();
      });
    });
    releaseAfterCommit();
    await expect(leakedAfterCommit).rejects.toBeInstanceOf(SpaceTxClosedError);

    const prevEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      let releaseProdCommit!: () => void;
      const prodCommitGate = new Promise<void>((r) => (releaseProdCommit = r));
      let leakedProdCommit!: Promise<unknown>;
      await runWithSpaceContext({ kind: 'space', space, term: lease.term, generation: lease.generation }, async () => {
        await spaceTx(space, async () => {
          leakedProdCommit = (async () => {
            await prodCommitGate;
            return query('SELECT 1');
          })();
        });
      });
      releaseProdCommit();
      await expect(leakedProdCommit).rejects.toBeInstanceOf(SpaceTxClosedError);

      let releaseAfterRollback!: () => void;
      const rollbackGate = new Promise<void>((r) => (releaseAfterRollback = r));
      let leakedAfterRollback!: Promise<unknown>;
      await expect(
        runWithSpaceContext({ kind: 'space', space, term: lease.term, generation: lease.generation }, () =>
          spaceTx(space, async () => {
            leakedAfterRollback = (async () => {
              await rollbackGate;
              return query('SELECT 1');
            })();
            throw new Error('force rollback');
          }),
        ),
      ).rejects.toThrow('force rollback');
      releaseAfterRollback();
      await expect(leakedAfterRollback).rejects.toBeInstanceOf(SpaceTxClosedError);
    } finally {
      process.env.NODE_ENV = prevEnv;
    }
  });

  it('010-AC2: poolQuery bypasses txClientAls even inside a rolled-back spaceTx', async () => {
    const space = makeSlug('poolbypass');
    const podId = 'pod-a';
    const lease: HeldLease = { podId, term: 4n, generation: 2 };
    await seedSpaceOwner(space, podId, lease.term);
    cluster.configureCluster(activeActiveConfig());
    installRuntime(new Map([[space, lease]]), podId);

    const txCommitSha = `tx-${randomBytes(4).toString('hex')}`;
    const poolCommitSha = `pool-${randomBytes(4).toString('hex')}`;

    await expect(
      runWithSpaceContext({ kind: 'space', space, term: lease.term, generation: lease.generation }, () =>
        spaceTx(space, async () => {
          await query('INSERT INTO cluster_verified_commits (space_slug, commit_sha) VALUES ($1, $2)', [space, txCommitSha]);
          await poolQuery('INSERT INTO cluster_verified_commits (space_slug, commit_sha) VALUES ($1, $2)', [space, poolCommitSha]);
          throw new Error('rollback outer tx');
        }),
      ),
    ).rejects.toThrow('rollback outer tx');

    const txRow = await poolQueryOne<{ commit_sha: string }>(
      'SELECT commit_sha FROM cluster_verified_commits WHERE space_slug = $1 AND commit_sha = $2',
      [space, txCommitSha],
    );
    const poolRow = await poolQueryOne<{ commit_sha: string }>(
      'SELECT commit_sha FROM cluster_verified_commits WHERE space_slug = $1 AND commit_sha = $2',
      [space, poolCommitSha],
    );
    expect(txRow).toBeUndefined();
    expect(poolRow?.commit_sha).toBe(poolCommitSha);
  });

  it('010-AC2: supports nested same-space SAVEPOINT and rejects cross-space nesting', async () => {
    const spaceA = makeSlug('nest-a');
    const spaceB = makeSlug('nest-b');
    const podId = 'pod-a';
    const leaseA: HeldLease = { podId, term: 2n, generation: 1 };
    const leaseB: HeldLease = { podId, term: 2n, generation: 1 };
    await seedSpaceOwner(spaceA, podId, leaseA.term);
    await seedSpaceOwner(spaceB, podId, leaseB.term);
    cluster.configureCluster(activeActiveConfig());
    installRuntime(
      new Map([
        [spaceA, leaseA],
        [spaceB, leaseB],
      ]),
      podId,
    );

    const outerSha = `outer-${randomBytes(4).toString('hex')}`;
    const innerSha = `inner-${randomBytes(4).toString('hex')}`;

    await runWithSpaceContext({ kind: 'space', space: spaceA, term: leaseA.term, generation: leaseA.generation }, async () => {
      await spaceTx(spaceA, async () => {
        await query('INSERT INTO cluster_verified_commits (space_slug, commit_sha) VALUES ($1, $2)', [spaceA, outerSha]);

        await expect(
          spaceTx(spaceA, async () => {
            await query('INSERT INTO cluster_verified_commits (space_slug, commit_sha) VALUES ($1, $2)', [spaceA, innerSha]);
            throw new Error('inner savepoint fail');
          }),
        ).rejects.toThrow('inner savepoint fail');

        await expect(spaceTx(spaceB, async () => {})).rejects.toThrow(/Cannot nest spaceTx/);
      });
    });

    const outerRow = await poolQueryOne('SELECT 1 FROM cluster_verified_commits WHERE space_slug = $1 AND commit_sha = $2', [spaceA, outerSha]);
    const innerRow = await poolQueryOne('SELECT 1 FROM cluster_verified_commits WHERE space_slug = $1 AND commit_sha = $2', [spaceA, innerSha]);
    expect(outerRow).toBeDefined();
    expect(innerRow).toBeUndefined();
  });

  it('010-AC2: throws SpaceOwnershipLostError on wrong pod_id, wrong term, or mismatched spaceContextAls generation', async () => {
    const space = makeSlug('owner');
    await seedSpaceOwner(space, 'pod-real', 10n);
    cluster.configureCluster(activeActiveConfig());

    // Wrong pod_id in space_owners
    installRuntime(new Map([[space, { podId: 'pod-stale', term: 10n, generation: 1 }]]), 'pod-stale');
    await expect(
      runWithSpaceContext({ kind: 'space', space, term: 10n, generation: 1 }, () => spaceTx(space, async () => 'nope')),
    ).rejects.toBeInstanceOf(SpaceOwnershipLostError);

    // Wrong term in space_owners
    installRuntime(new Map([[space, { podId: 'pod-real', term: 9n, generation: 1 }]]), 'pod-real');
    await expect(
      runWithSpaceContext({ kind: 'space', space, term: 9n, generation: 1 }, () => spaceTx(space, async () => 'nope')),
    ).rejects.toBeInstanceOf(SpaceOwnershipLostError);

    // Mismatched spaceContextAls generation
    installRuntime(new Map([[space, { podId: 'pod-real', term: 10n, generation: 2 }]]), 'pod-real');
    await expect(
      runWithSpaceContext({ kind: 'space', space, term: 10n, generation: 1 }, () => spaceTx(space, async () => 'nope')),
    ).rejects.toBeInstanceOf(SpaceOwnershipLostError);

    // Missing spaceContextAls (undefined), 'none' context, and wrong space context must all fail closed.
    installRuntime(new Map([[space, { podId: 'pod-real', term: 10n, generation: 2 }]]), 'pod-real');
    await expect(spaceTx(space, async () => 'nope')).rejects.toBeInstanceOf(SpaceOwnershipLostError);
    await expect(runWithSpaceContext({ kind: 'none' }, () => spaceTx(space, async () => 'nope'))).rejects.toBeInstanceOf(
      SpaceOwnershipLostError,
    );
    await expect(
      runWithSpaceContext({ kind: 'space', space: 'other-space', term: 10n, generation: 2 }, () => spaceTx(space, async () => 'nope')),
    ).rejects.toBeInstanceOf(SpaceOwnershipLostError);

    // active-active runtime without getHeldSpaceLease must NEVER fall back to getHeldPodLease().
    cluster.setClusterRuntime({
      state: 'ready',
      podId: 'pod-real',
      isServing: () => true,
      getHeldLease: () => ({ podId: 'pod-real', term: 10n, generation: 2 }),
      getHeldPodLease: () => ({ podId: 'pod-real', term: 10n, generation: 2 }),
      fencePod: () => {},
    });
    expect(cluster.getHeldLease(space)).toBeNull();
    await expect(
      runWithSpaceContext({ kind: 'space', space, term: 10n, generation: 2 }, () => spaceTx(space, async () => 'nope')),
    ).rejects.toBeInstanceOf(SpaceOwnershipLostError);
  });

  it('010-AC2: 2-connection PG partition test — FOR SHARE blocks FOR UPDATE until commit or idle_in_transaction_session_timeout', async () => {
    const space = makeSlug('partition');
    const podId = 'pod-a';
    const lease: HeldLease = { podId, term: 5n, generation: 1 };
    await seedSpaceOwner(space, podId, lease.term);
    // 3000 - 1500 - 500 = 1000ms idle_in_transaction_session_timeout
    cluster.configureCluster(activeActiveConfig({ leaseTtlMs: 3_000, renewIntervalMs: 500, leaseMarginMs: 1_500 }));
    installRuntime(new Map([[space, lease]]), podId);

    // Part 1: FOR UPDATE blocks while connection A holds spaceTx, then succeeds right after commit.
    let releaseA!: () => void;
    let enteredA!: () => void;
    const aEntered = new Promise<void>((r) => (enteredA = r));
    const aDone = runWithSpaceContext({ kind: 'space', space, term: lease.term, generation: lease.generation }, () =>
      spaceTx(space, async () => {
        enteredA();
        await new Promise<void>((r) => (releaseA = r));
      }),
    );
    await aEntered;

    const connB1 = await getPool().connect();
    try {
      await connB1.query('BEGIN');
      let b1Acquired = false;
      const b1Promise = connB1
        .query('SELECT 1 FROM space_owners WHERE space_slug = $1 FOR UPDATE', [space])
        .then(() => {
          b1Acquired = true;
        });

      await new Promise((r) => setTimeout(r, 200));
      expect(b1Acquired).toBe(false);

      releaseA();
      await aDone;
      await b1Promise;
      expect(b1Acquired).toBe(true);
      await connB1.query('COMMIT');
    } finally {
      connB1.release();
    }

    // Part 2: Partitioned connection A stalls idle in transaction -> idle_in_transaction_session_timeout (1s) kills A and unblocks B.
    let stallEntered!: () => void;
    const stalledReady = new Promise<void>((r) => (stallEntered = r));
    const stalledTx = runWithSpaceContext({ kind: 'space', space, term: lease.term, generation: lease.generation }, () =>
      spaceTx(space, async () => {
        stallEntered();
        // Hold transaction idle beyond the 1000ms idle_in_transaction_session_timeout.
        await new Promise((r) => setTimeout(r, 2_200));
        await query('SELECT 1');
      }),
    );
    await stalledReady;

    const connB2 = await getPool().connect();
    try {
      const t0 = performance.now();
      await connB2.query('BEGIN');
      let b2Acquired = false;
      const b2Promise = connB2
        .query('SELECT 1 FROM space_owners WHERE space_slug = $1 FOR UPDATE', [space])
        .then(() => {
          b2Acquired = true;
        });

      await new Promise((r) => setTimeout(r, 250));
      expect(b2Acquired).toBe(false);

      await b2Promise;
      const elapsedMs = performance.now() - t0;
      expect(b2Acquired).toBe(true);
      expect(elapsedMs).toBeGreaterThanOrEqual(700);
      expect(elapsedMs).toBeLessThan(3_000);
      await connB2.query('COMMIT');
    } finally {
      connB2.release();
    }

    await expect(stalledTx).rejects.toThrow();
  }, 15_000);

  it('Case #1: post-lock lease recheck throws SpaceOwnershipLostError without running fn or committing when lease expires during FOR SHARE wait', async () => {
    const space = makeSlug('postlock');
    const podId = 'pod-postlock';
    const lease: HeldLease = { podId, term: 5n, generation: 11 };
    await seedSpaceOwner(space, podId, lease.term);
    cluster.configureCluster(activeActiveConfig());
    const leases = new Map<string, HeldLease>([[space, lease]]);
    installRuntime(leases, podId);

    const holder = await getPool().connect();
    let fnCalled = false;
    try {
      await holder.query('BEGIN');
      await holder.query('SELECT 1 FROM space_owners WHERE space_slug = $1 FOR UPDATE', [space]);

      // Start spaceTx while FOR UPDATE is held — it passes pre-lock checks and blocks on FOR SHARE.
      const txPromise = runWithSpaceContext({ kind: 'space', space, term: lease.term, generation: lease.generation }, () =>
        spaceTx(space, async () => {
          fnCalled = true;
          await query('INSERT INTO cluster_verified_commits (space_slug, commit_sha) VALUES ($1, $2)', [
            space,
            'must-never-commit',
          ]);
          return 'committed';
        }),
      );
      txPromise.catch(() => undefined);

      // Give spaceTx time to reach FOR SHARE and block behind holder's FOR UPDATE lock.
      await new Promise((r) => setTimeout(r, 150));

      // Expire/clear the local lease while FOR SHARE is waiting, then release holder's lock without modifying space_owners.
      leases.delete(space);
      await holder.query('COMMIT');

      await expect(txPromise).rejects.toBeInstanceOf(SpaceOwnershipLostError);
      expect(fnCalled).toBe(false);
      const committed = await poolQueryOne(
        'SELECT 1 FROM cluster_verified_commits WHERE space_slug = $1 AND commit_sha = $2',
        [space, 'must-never-commit'],
      );
      expect(committed).toBeUndefined();
    } finally {
      await holder.query('ROLLBACK').catch(() => undefined);
      holder.release();
    }
  });

  it('010-AC11: off mode preserves plain transaction behavior without space_owners row', async () => {
    const space = makeSlug('offmode');
    cluster.configureCluster(null);
    const sha = `off-${randomBytes(4).toString('hex')}`;
    const result = await spaceTx(space, async () => {
      await query('INSERT INTO cluster_verified_commits (space_slug, commit_sha) VALUES ($1, $2)', [space, sha]);
      return 'ok';
    });
    expect(result).toBe('ok');
    const row = await poolQueryOne('SELECT 1 FROM cluster_verified_commits WHERE space_slug = $1 AND commit_sha = $2', [space, sha]);
    expect(row).toBeDefined();
  });
});
