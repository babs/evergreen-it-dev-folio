import { randomBytes, randomUUID } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { Client, Pool } from 'pg';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { getLocalSchemaVersion } from '../../db/migrate.js';
import { withBootLock } from '../bootLock.js';
import { getPool, newClusterLeaseClient, poolQuery, poolQueryOne } from '../db/pool.js';
import { setUpTestSchema } from '../db/testSchema.js';
import type { ClusterConfig } from './config.js';
import { ClusterCoordinator, assertNoConflictingClusterMode, type CoordinatorHooks } from './coordinator.js';
import * as cluster from './index.js';
import { runWithSingleRunnerLock } from './singleRunner.js';
import { ActiveActiveCoordinator, SpaceClaimLostError } from './spaceOwners.js';
import type { ClusterVersion } from './version.js';

/**
 * 010-AC1: Per-space ownership, concurrent claim safety, bidirectional mode lock,
 * Stage 2 <-> Stage 3 monotonic term continuity, version gate, and drain bounded wait.
 */
let teardown: () => Promise<void>;
let me: ClusterVersion;

const aaPods: ActiveActiveCoordinator[] = [];
const hsPods: ClusterCoordinator[] = [];

function aaConfig(overrides: Partial<ClusterConfig> = {}): ClusterConfig {
  return {
    mode: 'active-active',
    leaseTtlMs: 3_000,
    renewIntervalMs: 500,
    leaseMarginMs: 1_000,
    handoverTimeoutMs: 4_000,
    mountCheck: 'off',
    codeVersion: '0.4.14',
    secretFingerprint: 'fp-ownership-test',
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

function hsConfig(overrides: Partial<ClusterConfig> = {}): ClusterConfig {
  return {
    ...aaConfig(),
    mode: 'hot-standby',
    advertiseAddr: null,
    publicUrl: null,
    trustProxyCidrs: [],
    ...overrides,
  };
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

async function waitFor(cond: () => boolean | Promise<boolean>, timeoutMs = 10_000, label = 'condition'): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!(await cond())) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`);
    await sleep(25);
  }
}

function slug(prefix = 'own'): string {
  return `${prefix}-${randomBytes(4).toString('hex')}`;
}

function makeAaPod(opts: {
  addr?: string;
  certFp?: string;
  version?: Partial<ClusterVersion>;
  config?: Partial<ClusterConfig>;
  acquireSpace?: (space: string) => Promise<void>;
} = {}): ActiveActiveCoordinator {
  const coord = new ActiveActiveCoordinator({
    config: aaConfig(opts.config),
    me: { ...me, ...opts.version },
    addr: opts.addr ?? `10.0.0.${(aaPods.length % 200) + 10}:4872`,
    certFp: opts.certFp ?? `fp-${randomBytes(8).toString('hex')}`,
    hooks: {
      acquireSpace: opts.acquireSpace ?? (async () => undefined),
      drainSpaceWork: async () => undefined,
      fenceLocal: () => undefined,
      evictSpaceCaches: () => undefined,
    },
    log: () => undefined,
  });
  aaPods.push(coord);
  return coord;
}

function makeHsPod(opts: { version?: Partial<ClusterVersion> } = {}): ClusterCoordinator {
  const hooks: CoordinatorHooks = {
    acquire: async () => undefined,
    drain: async () => undefined,
    fenceLocal: async () => undefined,
    afterRelease: () => undefined,
    runMigrations: async () => 'applied',
    exitHard: () => {
      throw new Error('exitHard called');
    },
  };
  const coord = new ClusterCoordinator({
    config: hsConfig(),
    me: { ...me, ...opts.version },
    hooks,
    newClient: newClusterLeaseClient,
    migrationsApplied: true,
    log: () => undefined,
  });
  hsPods.push(coord);
  return coord;
}

beforeAll(async () => {
  teardown = await setUpTestSchema();
  const local = await getLocalSchemaVersion();
  me = { ...local, codeVersion: '0.4.14' };
});

afterEach(async () => {
  for (const p of aaPods.splice(0)) await p.kill();
  for (const p of hsPods.splice(0)) await p.kill();
  cluster.setClusterRuntime(null);
  cluster.configureCluster(null);
  await poolQuery(`UPDATE cluster_instance_lease SET holder_pod_id = NULL, lease_until = to_timestamp(0) WHERE id = 1`);
  await poolQuery('DELETE FROM space_owners');
  await poolQuery('DELETE FROM page_file_generations');
  await poolQuery('DELETE FROM page_inflight_writes');
  await poolQuery('DELETE FROM cluster_accepted_hashes');
  await poolQuery('DELETE FROM page_id_claims');
  await poolQuery('DELETE FROM spaces');
  await poolQuery('DELETE FROM cluster_pods');
  await poolQuery('DELETE FROM cluster_meta');
});

afterAll(async () => {
  await teardown();
});

describe('ActiveActiveCoordinator ownership & mode lock (010-AC1)', () => {
  it('010-AC1: two pods serve different spaces simultaneously and resolve each other via live owner lookup', async () => {
    const podA = makeAaPod({ addr: '10.0.1.11:4872', certFp: 'fp-pod-a' });
    const podB = makeAaPod({ addr: '10.0.1.12:4872', certFp: 'fp-pod-b' });
    await podA.registerPod();
    await podB.registerPod();
    await podA.start('ready');
    await podB.start('ready');

    const spaceA = slug('alpha');
    const spaceB = slug('beta');

    const [ownedA, ownedB] = await Promise.all([podA.acquireSpace(spaceA), podB.acquireSpace(spaceB)]);
    expect(ownedA.state).toBe('owned');
    expect(ownedB.state).toBe('owned');
    expect(podA.isServing()).toBe(true);
    expect(podB.isServing()).toBe(true);
    expect(podA.isSpaceOwned(spaceA)).toBe(true);
    expect(podA.isSpaceOwned(spaceB)).toBe(false);
    expect(podB.isSpaceOwned(spaceB)).toBe(true);
    expect(podB.isSpaceOwned(spaceA)).toBe(false);

    const ownerOfA = await podB.resolveLiveOwner(spaceA);
    expect(ownerOfA).toMatchObject({
      status: 'live',
      podId: podA.podId,
      addr: '10.0.1.11:4872',
      certFp: 'fp-pod-a',
      term: ownedA.term,
    });
    const ownerOfB = await podA.resolveLiveOwner(spaceB);
    expect(ownerOfB).toMatchObject({
      status: 'live',
      podId: podB.podId,
      addr: '10.0.1.12:4872',
      certFp: 'fp-pod-b',
      term: ownedB.term,
    });
  });

  it('010-AC1: two pods racing to claim a space with NO row yet in space_owners elect exactly 1 owner (zero steal)', async () => {
    const podA = makeAaPod();
    const podB = makeAaPod();
    await podA.registerPod();
    await podB.registerPod();
    await podA.start('ready');
    await podB.start('ready');

    for (let i = 0; i < 6; i++) {
      const target = slug(`race-${i}`);
      const existing = await poolQueryOne('SELECT 1 FROM space_owners WHERE space_slug = $1', [target]);
      expect(existing).toBeUndefined();

      const [resA, resB] = await Promise.all([podA.claimSpace(target), podB.claimSpace(target)]);
      const winners = [resA.won ? podA : null, resB.won ? podB : null].filter(Boolean);
      expect(winners).toHaveLength(1);
      const winner = winners[0]!;
      const loserRes = resA.won ? resB : resA;
      expect(loserRes).toMatchObject({ won: false, reason: 'owned', ownerPodId: winner.podId });

      const dbRow = await poolQueryOne<{ pod_id: string; term: string }>(
        'SELECT pod_id, term FROM space_owners WHERE space_slug = $1',
        [target],
      );
      expect(dbRow?.pod_id).toBe(winner.podId);
      expect(BigInt(dbRow!.term)).toBeGreaterThanOrEqual(1n);
    }
  });

  it('010-AC1: burst of 20 claims against a dead owner open spaceTx never blocks or self-fences surviving pod renew', async () => {
    const podA = makeAaPod({
      config: { leaseTtlMs: 3_000, renewIntervalMs: 500, leaseMarginMs: 1_000 },
    });
    await podA.registerPod();
    await podA.start('ready');

    const deadPodId = `dead-${randomUUID()}`;
    const target = slug('burst');
    await poolQuery(
      `INSERT INTO cluster_pods (id, code_version, migration_count, max_migration, lease_until, cluster_mode)
       VALUES ($1, '0.4.14', $2, $3, now() - interval '30 seconds', 'active-active')`,
      [deadPodId, me.migrationCount, me.maxMigration],
    );
    await poolQuery(
      `INSERT INTO space_owners (space_slug, pod_id, term, claimed_at) VALUES ($1, $2, 5, now())`,
      [target, deadPodId],
    );

    const beforeRenew = await poolQueryOne<{ lease_until: Date }>('SELECT lease_until FROM cluster_pods WHERE id = $1', [podA.podId]);

    // Simulate a dead owner's partitioned spaceTx holding FOR SHARE on space_owners.
    const holder = await getPool().connect();
    try {
      await holder.query('BEGIN');
      await holder.query('SELECT 1 FROM space_owners WHERE space_slug = $1 FOR SHARE', [target]);

      // Fire 20 concurrent claims while the lock is held.
      const burst = Promise.all(Array.from({ length: 20 }, () => podA.claimSpace(target)));

      await sleep(1_500);
      // Surviving pod must keep renewing on its dedicated lease client with zero self-fence.
      expect(podA.state).toBe('ready');
      expect(podA.isServing()).toBe(true);
      expect(podA.fencesCount).toBe(0);
      const midRenew = await poolQueryOne<{ lease_until: Date }>('SELECT lease_until FROM cluster_pods WHERE id = $1', [podA.podId]);
      expect(midRenew!.lease_until.getTime()).toBeGreaterThan(beforeRenew!.lease_until.getTime());

      // Release holder: remaining claims unblock and exactly one wins.
      await holder.query('ROLLBACK');
      const results = await burst;
      const wonCount = results.filter((r) => r.won).length;
      expect(wonCount).toBeLessThanOrEqual(1);
      expect(podA.state).toBe('ready');
      expect(podA.fencesCount).toBe(0);

      if (wonCount === 0) {
        const finalClaim = await podA.claimSpace(target);
        expect(finalClaim.won).toBe(true);
      }
      expect(podA.isSpaceOwned(target)).toBe(true);
    } finally {
      await holder.query('ROLLBACK').catch(() => undefined);
      holder.release();
    }
  }, 20_000);

  it('010-AC1: bidirectional mode lock refuses mixing hot-standby and active-active (incl. draining, space_owners, pre-085, and expired heartbeat with live instance lease)', async () => {
    // 1. Live active-active pod (even draining=true) blocks hot-standby registerPod & leaves no stale row.
    const aa = makeAaPod();
    await aa.registerPod();
    await aa.start('ready');
    await poolQuery(`UPDATE cluster_pods SET draining = true WHERE id = $1`, [aa.podId]);

    const hs = makeHsPod();
    await expect(hs.registerPod()).rejects.toThrow(/cannot run hot-standby/i);
    const hsRow = await poolQueryOne('SELECT id FROM cluster_pods WHERE id = $1', [hs.podId]);
    expect(hsRow).toBeUndefined();
    await hs.kill();

    // 2. Live space_owners row held by a live pod blocks hot-standby even if cluster_mode were hot-standby.
    const s = slug('owned-block');
    await poolQuery(`UPDATE cluster_pods SET draining = false WHERE id = $1`, [aa.podId]);
    const c = await aa.claimSpace(s);
    expect(c.won).toBe(true);
    await poolQuery(`UPDATE cluster_pods SET cluster_mode = 'hot-standby' WHERE id = $1`, [aa.podId]);
    await expect(assertNoConflictingClusterMode(getPool(), 'hot-standby', 'hs-new')).rejects.toThrow(/space_owners/i);
    await aa.kill();
    await poolQuery('DELETE FROM space_owners');
    await poolQuery('DELETE FROM cluster_pods');

    // 3. Pre-085 live pod blocks active-active startup.
    await poolQuery(
      `INSERT INTO cluster_pods (id, code_version, migration_count, max_migration, lease_until, cluster_mode)
       VALUES ('pre085-pod', '0.4.13', 79, '079_cluster_mutation_sources.sql', now() + interval '1 minute', 'hot-standby')`,
    );
    await expect(
      assertNoConflictingClusterMode(getPool(), 'active-active', 'aa-new', {
        hasClusterPods: true,
        hasClusterMode: false,
        hasInstanceLease: true,
        hasSpaceOwners: false,
      }),
    ).rejects.toThrow(/pre-085/i);
    await poolQuery('DELETE FROM cluster_pods');

    // 4. Mode-switch regression (coordinator.test.ts:214-228 shape):
    // Expiring a Stage 2 leader's cluster_pods heartbeat while cluster_instance_lease stays live
    // must STILL refuse active-active registerPod() AND block claimSpace().
    const leader = makeHsPod();
    await leader.registerPod();
    await leader.start('standby');
    await waitFor(() => leader.isServing(), 5_000, 'Stage 2 leader active');
    await leader.kill(); // stops renew loop without releasing cluster_instance_lease
    await poolQuery(`UPDATE cluster_pods SET lease_until = now() - interval '10 seconds', fenced_at = now() WHERE id = $1`, [leader.podId]);
    await poolQuery(`UPDATE cluster_instance_lease SET lease_until = now() + interval '1 minute' WHERE id = 1`);

    const aaBlocked = makeAaPod();
    await expect(aaBlocked.registerPod()).rejects.toThrow(/Stage 2 instance lease/i);
    expect(await poolQueryOne('SELECT id FROM cluster_pods WHERE id = $1', [aaBlocked.podId])).toBeUndefined();
    await aaBlocked.kill();

    // Even if an active-active pod already existed in cluster_pods, claimSpace must return mode_conflict.
    const aaExisting = makeAaPod({
      config: { leaseTtlMs: 10_000, renewIntervalMs: 2_000, leaseMarginMs: 1_500 },
    });
    await poolQuery(
      `INSERT INTO cluster_pods (id, code_version, migration_count, max_migration, lease_until, cluster_mode)
       VALUES ($1, $2, $3, $4, now() + interval '1 minute', 'active-active')`,
      [aaExisting.podId, me.codeVersion, me.migrationCount, me.maxMigration],
    );
    await aaExisting.start('ready');
    expect(aaExisting.isServing()).toBe(true);
    const claimBlocked = await aaExisting.claimSpace(slug('blocked-by-s2'));
    expect(claimBlocked).toEqual({ won: false, reason: 'mode_conflict' });

    // Once Stage 2 instance lease expires, active-active claim succeeds.
    await poolQuery(`UPDATE cluster_instance_lease SET holder_pod_id = NULL, lease_until = to_timestamp(0) WHERE id = 1`);
    const claimOk = await aaExisting.claimSpace(slug('after-s2-expired'));
    expect(claimOk).toMatchObject({ won: true });
  }, 20_000);

  it('010-AC1: Stage 2 <-> Stage 3 round-trip strictly increases term and deleteSpace preserves space_owners.term', async () => {
    const target = slug('roundtrip');

    // Stage 2 claim #1
    const hs1 = makeHsPod();
    await hs1.registerPod();
    await hs1.start('standby');
    await waitFor(() => hs1.isServing(), 5_000, 'hs1 active');
    const t1 = hs1.term;
    await hs1.beginStepDown('sigterm');

    // Stage 3 claim #2
    const aa1 = makeAaPod();
    await aa1.registerPod();
    await aa1.start('ready');
    const c2 = await aa1.claimSpace(target);
    expect(c2.won).toBe(true);
    const t2 = c2.won ? c2.term : 0n;
    expect(t2).toBeGreaterThan(t1);
    await aa1.shutdown();

    // Stage 2 claim #3
    const hs2 = makeHsPod();
    await hs2.registerPod();
    await hs2.start('standby');
    await waitFor(() => hs2.isServing(), 5_000, 'hs2 active');
    const t3 = hs2.term;
    expect(t3).toBeGreaterThan(t2);
    await hs2.beginStepDown('sigterm');

    // Stage 3 claim #4
    const aa2 = makeAaPod();
    await aa2.registerPod();
    await aa2.start('ready');
    const c4 = await aa2.claimSpace(target);
    expect(c4.won).toBe(true);
    const t4 = c4.won ? c4.term : 0n;
    expect(t4).toBeGreaterThan(t3);

    // deleteSpace releases space_owners (pod_id = NULL) while keeping the row so term stays monotonic on recreate.
    await aa2.releaseSpaceOwnership(target, t4);
    const keptRow = await poolQueryOne<{ pod_id: string | null; term: string }>(
      'SELECT pod_id, term FROM space_owners WHERE space_slug = $1',
      [target],
    );
    expect(keptRow?.pod_id).toBeNull();
    expect(BigInt(keptRow!.term)).toBe(t4);

    // Reclaim after recreate -> strictly higher term.
    const c5 = await aa2.claimSpace(target);
    expect(c5.won).toBe(true);
    expect(c5.won ? c5.term : 0n).toBeGreaterThan(t4);
  }, 20_000);

  it('010-AC1: drain bounded wait via folio_bus, version gate outdated recovery, boot lock blocking claims, and single-runner lock', async () => {
    const podA = makeAaPod();
    const podB = makeAaPod();
    await podA.registerPod();
    await podB.registerPod();
    await podA.start('ready');
    await podB.start('ready');

    const target = slug('drain-wait');
    await podA.acquireSpace(target);
    expect(podA.enterInFlight(target)).toBe(true);

    // Mark podA draining in PG and begin drain (waiting on inFlight === 0).
    await poolQuery('UPDATE cluster_pods SET draining = true WHERE id = $1', [podA.podId]);
    const drainPromise = podA.drainSpace(target);
    const ownerDuringDrain = await podB.resolveLiveOwner(target, { bypassCache: true });
    expect(ownerDuringDrain).toEqual({ status: 'draining', podId: podA.podId });

    const waitPromise = podB.waitForOwnerChange(target, 5_000);
    await sleep(100);
    podA.leaveInFlight(target);
    await drainPromise;

    const afterDrain = await waitPromise;
    expect(afterDrain).toEqual({ status: 'unowned' });
    const claimB = await podB.acquireSpace(target);
    expect(claimB.podId).toBe(podB.podId);

    // Claims fail with 'busy' while an exclusive boot lock is held (migrations in progress).
    let releaseBoot!: () => void;
    let bootLocked!: () => void;
    const lockedReady = new Promise<void>((r) => (bootLocked = r));
    const bootHold = withBootLock(getPool(), async () => {
      bootLocked();
      await new Promise<void>((r) => (releaseBoot = r));
    });
    await lockedReady;
    await expect(podB.acquireSpace(slug('during-boot'))).rejects.toBeInstanceOf(SpaceClaimLostError);
    releaseBoot();
    await bootHold;

    // Version gate: newer pod marks older pod outdated (isServing() === false, drains spaces), then older recovers if newer dies.
    await poolQuery('UPDATE cluster_pods SET draining = false WHERE id = $1', [podA.podId]);
    const podNewer = makeAaPod({ version: { codeVersion: '0.5.0' } });
    await podNewer.registerPod();
    await podNewer.start('ready');
    await waitFor(() => podB.state === 'outdated', 5_000, 'podB outdated');
    expect(podB.isServing()).toBe(false);
    await waitFor(() => !podB.isSpaceOwned(target), 5_000, 'podB drained target');

    // Kill newer pod before migrations -> podB auto-recovers once newer pod lease expires.
    await podNewer.kill();
    await poolQuery(`UPDATE cluster_pods SET lease_until = now() - interval '1 second' WHERE id = $1`, [podNewer.podId]);
    await waitFor(() => podB.state === 'ready', 5_000, 'podB recovered');
    expect(podB.isServing()).toBe(true);

    // Single-runner advisory lock prevents overlapping runs in cluster mode.
    cluster.configureCluster(aaConfig());
    let releaseJob!: () => void;
    let jobEntered!: () => void;
    const entered = new Promise<void>((r) => (jobEntered = r));
    const first = runWithSingleRunnerLock('test-job', async () => {
      jobEntered();
      await new Promise<void>((r) => (releaseJob = r));
      return 'first';
    });
    await entered;
    const second = await runWithSingleRunnerLock('test-job', async () => 'second');
    expect(second).toEqual({ ran: false });
    releaseJob();
    expect(await first).toEqual({ ran: true, result: 'first' });
  }, 25_000);

  it('010-AC1: frozen pod renew is fenced by monotonic watchdog and re-registers with a fresh UUID pod_id', async () => {
    const podA = makeAaPod({
      config: { leaseTtlMs: 3_000, renewIntervalMs: 500, leaseMarginMs: 1_000 },
    });
    await podA.registerPod();
    await podA.start('ready');
    const oldPodId = podA.podId;
    const s = slug('fence-drop');
    await podA.acquireSpace(s);
    expect(podA.isSpaceOwned(s)).toBe(true);

    podA.freezeRenew(true);
    await waitFor(() => podA.fencesCount === 1, 5_000, 'podA fenced');
    expect(podA.isSpaceOwned(s)).toBe(false);
    podA.freezeRenew(false);
    await podA.fenceSettled();

    expect(podA.state).toBe('ready');
    expect(podA.podId).not.toBe(oldPodId);
    const oldRow = await poolQueryOne<{ fenced: boolean }>('SELECT fenced_at IS NOT NULL AS fenced FROM cluster_pods WHERE id = $1', [oldPodId]);
    expect(oldRow?.fenced).toBe(true);
  }, 20_000);

  it('010-AC1: Semaphore strictly caps concurrent claim transactions and shutdown timeout fences locally and returns clean=false', async () => {
    // 1. Verify Semaphore slot transfer never exceeds maxConcurrentClaims under burst.
    let activeClaims = 0;
    let peakClaims = 0;
    const coord = new ActiveActiveCoordinator({
      config: aaConfig({ leaseTtlMs: 10_000, renewIntervalMs: 2_000, leaseMarginMs: 1_500 }),
      me,
      addr: '10.0.1.90:4872',
      certFp: 'fp-sem',
      maxConcurrentClaims: 2,
      connectClaimClient: async () => {
        activeClaims += 1;
        peakClaims = Math.max(peakClaims, activeClaims);
        const client = await getPool().connect();
        await sleep(30);
        const origRelease = client.release.bind(client);
        client.release = ((err?: Error | boolean) => {
          activeClaims -= 1;
          return origRelease(err);
        }) as typeof client.release;
        return client;
      },
      hooks: { acquireSpace: async () => undefined, drainSpaceWork: async () => undefined },
      log: () => undefined,
    });
    aaPods.push(coord);
    await coord.registerPod();
    await coord.start('ready');

    const burstSpaces = Array.from({ length: 10 }, (_, i) => slug(`sem-${i}`));
    const outcomes = await Promise.all(burstSpaces.map((s) => coord.claimSpace(s)));
    expect(outcomes.every((o) => o.won)).toBe(true);
    expect(peakClaims).toBeLessThanOrEqual(2);

    // 2. Verify shutdown handover timeout fences locally, marks fenced_at in PG, calls onHardExit, and returns { clean: false }.
    let hardExitCalled = false;
    let releaseStuckDrain!: () => void;
    const stuckPod = new ActiveActiveCoordinator({
      config: aaConfig({ handoverTimeoutMs: 2_000, leaseTtlMs: 10_000, renewIntervalMs: 2_000, leaseMarginMs: 1_500 }),
      me,
      addr: '10.0.1.91:4872',
      certFp: 'fp-stuck',
      hooks: {
        acquireSpace: async () => undefined,
        drainSpaceWork: async () => {
          await new Promise<void>((r) => {
            releaseStuckDrain = r;
          });
        },
        fenceLocal: () => undefined,
        onHardExit: () => {
          hardExitCalled = true;
        },
      },
      log: () => undefined,
    });
    aaPods.push(stuckPod);
    await stuckPod.registerPod();
    await stuckPod.start('ready');
    const stuckSpace = slug('stuck-drain');
    await stuckPod.acquireSpace(stuckSpace);

    const res = await stuckPod.shutdown();
    releaseStuckDrain?.();
    expect(res).toEqual({ clean: false });
    expect(hardExitCalled).toBe(true);
    expect(stuckPod.state).toBe('fenced');
    expect(stuckPod.isSpaceOwned(stuckSpace)).toBe(false);
    const fencedRow = await poolQueryOne<{ fenced: boolean }>('SELECT fenced_at IS NOT NULL AS fenced FROM cluster_pods WHERE id = $1', [stuckPod.podId]);
    expect(fencedRow?.fenced).toBe(true);
  }, 20_000);

  it('010-AC1: registerPod returns false on fresh/pre-085 DB (0 live pods), throws on live pre-085 pod, and succeeds after migration 085', async () => {
    const connectionString = process.env.DATABASE_URL!;
    const tmpSchema = `test_reg_${randomBytes(5).toString('hex')}`;
    const admin = new Pool({ connectionString });
    await admin.query(`CREATE SCHEMA "${tmpSchema}"`);
    const newSchemaClient = () => new Client({ connectionString, options: `-c search_path=${tmpSchema}` });

    const makeFreshPod = () => {
      const p = new ActiveActiveCoordinator({
        config: aaConfig(),
        me,
        addr: '10.0.1.99:4872',
        certFp: 'fp-fresh',
        newClient: newSchemaClient,
        hooks: { acquireSpace: async () => undefined, drainSpaceWork: async () => undefined, fenceLocal: () => undefined },
        log: () => undefined,
      });
      aaPods.push(p);
      return p;
    };

    try {
      // 1. Fresh empty DB (no cluster_pods table at all) -> returns false cleanly.
      const podEmpty = makeFreshPod();
      expect(await podEmpty.registerPod()).toBe(false);
      await podEmpty.kill();

      // 2. Pre-085 schema (cluster_pods exists without cluster_mode; 0 live pods) -> returns false cleanly.
      const schemaPool = new Pool({ connectionString, options: `-c search_path=${tmpSchema}` });
      try {
        await schemaPool.query(`
          CREATE TABLE spaces (slug text PRIMARY KEY);
          CREATE TABLE pages_index (id text PRIMARY KEY, space_slug text NOT NULL);
          CREATE TABLE trash_items (id uuid PRIMARY KEY, space_slug text NOT NULL, kind text NOT NULL);
          CREATE TABLE audit_log (id bigserial PRIMARY KEY);
          CREATE TABLE page_file_generations (space_slug text NOT NULL, lease_term bigint NOT NULL);
          CREATE TABLE page_inflight_writes (space_slug text NOT NULL, lease_term bigint NOT NULL);
          CREATE TABLE cluster_accepted_hashes (space_slug text NOT NULL, lease_term bigint NOT NULL);
          CREATE TABLE cluster_pods (
            id text PRIMARY KEY,
            code_version text NOT NULL,
            migration_count integer NOT NULL,
            max_migration text NOT NULL,
            started_at timestamptz NOT NULL DEFAULT now(),
            lease_until timestamptz NOT NULL,
            draining boolean NOT NULL DEFAULT false,
            fenced_at timestamptz
          );
          CREATE TABLE cluster_instance_lease (
            id integer PRIMARY KEY CHECK (id = 1),
            holder_pod_id text,
            term bigint NOT NULL DEFAULT 0,
            acquired_at timestamptz,
            lease_until timestamptz NOT NULL DEFAULT to_timestamp(0),
            released_at timestamptz
          );
          INSERT INTO cluster_instance_lease (id, holder_pod_id, term, lease_until)
          VALUES (1, NULL, 0, to_timestamp(0));
        `);

        const podPre085Empty = makeFreshPod();
        expect(await podPre085Empty.registerPod()).toBe(false);
        await podPre085Empty.kill();

        // 3. Live pre-085 hot-standby pod in cluster_pods -> MUST still throw (never silently skip a conflict!).
        await schemaPool.query(
          `INSERT INTO cluster_pods (id, code_version, migration_count, max_migration, lease_until)
           VALUES ('pre085-live', '0.4.13', 79, '079_cluster_mutation_sources.sql', now() + interval '1 minute')`,
        );
        const podPre085Conflict = makeFreshPod();
        await expect(podPre085Conflict.registerPod()).rejects.toThrow(/pre-085/i);
        await podPre085Conflict.kill();

        // 4. Remove live pre-085 pod and apply real migration 085, then registerPod() returns true.
        await schemaPool.query(`DELETE FROM cluster_pods`);
        const migration085Path = path.resolve(import.meta.dirname, '../../db/migrations/085_cluster_active_active.sql');
        await schemaPool.query(fs.readFileSync(migration085Path, 'utf8'));

        const podPost085 = makeFreshPod();
        expect(await podPost085.registerPod('10.0.1.99:4872', 'fp-post-085')).toBe(true);
        const { rows } = await schemaPool.query<{ cluster_mode: string; addr: string; cert_fp: string }>(
          'SELECT cluster_mode, addr, cert_fp FROM cluster_pods WHERE id = $1',
          [podPost085.podId],
        );
        expect(rows).toEqual([{ cluster_mode: 'active-active', addr: '10.0.1.99:4872', cert_fp: 'fp-post-085' }]);
        await podPost085.kill();
      } finally {
        await schemaPool.end();
      }
    } finally {
      await admin.query(`DROP SCHEMA IF EXISTS "${tmpSchema}" CASCADE`);
      await admin.end();
    }
  }, 20_000);

  it('reclaims a stale self-owned space_owners row when the pod holds no local ownership (failed release recovery)', async () => {
    const podA = makeAaPod();
    await podA.registerPod();
    await podA.start('ready');
    const target = slug('stale-self');

    // Simulate a failed releaseSpaceOwnership leaving space_owners.pod_id = podA.podId
    // while podA has no entry in ownedSpaces or acquiringSpaces.
    await poolQuery(
      `INSERT INTO space_owners (space_slug, pod_id, term, claimed_at)
       VALUES ($1, $2, 7, now())
       ON CONFLICT (space_slug) DO UPDATE SET pod_id = $2, term = 7`,
      [target, podA.podId],
    );
    expect(podA.getOwnedSpace(target)).toBeUndefined();

    // acquireSpace cleanly reclaims with bumped term instead of deadlocking with reason='owned'.
    const owned = await podA.acquireSpace(target);
    expect(owned.podId).toBe(podA.podId);
    expect(owned.term).toBeGreaterThan(7n);
    expect(owned.state).toBe('owned');

    // While actively owned locally, a duplicate claimSpaceOnly still reports reason='owned'.
    const dup = await podA.claimSpaceOnly(target);
    expect(dup).toEqual({ won: false, reason: 'owned', ownerPodId: podA.podId });

    await podA.drainSpace(target);
  });

  it('a request stuck in flight at shutdown leaves most of the handover budget to flush/commit, and the stop is not clean', async () => {
    const handoverTimeoutMs = 2_000;
    let drainWorkRemainingMs = -1;
    let drainWorkRan = false;

    const pod = new ActiveActiveCoordinator({
      config: aaConfig({ handoverTimeoutMs }),
      me,
      addr: `10.0.0.${(aaPods.length % 200) + 10}:4872`,
      certFp: `fp-${randomBytes(8).toString('hex')}`,
      hooks: {
        acquireSpace: async () => undefined,
        drainSpaceWork: async (_space, _owned, opts) => {
          drainWorkRan = true;
          drainWorkRemainingMs = opts.remainingMs();
        },
        fenceLocal: () => undefined,
        evictSpaceCaches: () => undefined,
      },
      log: () => undefined,
    });
    aaPods.push(pod);
    await pod.registerPod();
    await pod.start('ready');

    const target = slug('stuck-inflight');
    await pod.acquireSpace(target);

    // Simulate a stuck HTTP/WS request that never calls leaveInFlight().
    expect(pod.enterInFlight(target)).toBe(true);

    const startedAt = performance.now();
    const res = await pod.shutdown();
    const elapsedMs = performance.now() - startedAt;

    // The request never ended: its space must not be reported as handed over.
    expect(res.clean).toBe(false);
    const row = await poolQuery<{ pod_id: string | null }>('SELECT pod_id FROM space_owners WHERE space_slug = $1', [target]);
    expect(row).toEqual([{ pod_id: pod.podId }]);
    expect(drainWorkRan).toBe(true);
    // Step 2 wait is capped at floor(2000 * 0.4) = 800 ms, leaving ~60% of budget for step 3-4 work.
    expect(drainWorkRemainingMs).toBeGreaterThan(handoverTimeoutMs * 0.5);
    expect(elapsedMs).toBeLessThan(handoverTimeoutMs * 0.8);
  });

  it.each([
    ['still running', false, 0],
    ['one of two ended', false, 1],
    ['both ended', true, 2],
  ] as const)('a space released outside shutdown over two running requests, %s: shutdown clean = %s', async (_label, clean, ended) => {
    const pod = makeAaPod({ config: { handoverTimeoutMs: 2_000 } });
    await pod.registerPod();
    await pod.start('ready');
    const target = slug('released-inflight');
    await pod.acquireSpace(target);
    expect(pod.enterInFlight(target)).toBe(true);
    expect(pod.enterInFlight(target)).toBe(true);

    // On a pod that keeps running, a stuck request does not block the handover.
    const startedAt = performance.now();
    await pod.drainSpace(target);
    expect(performance.now() - startedAt).toBeLessThan(1_000);
    expect(pod.getOwnedSpace(target)).toBeUndefined();

    for (let i = 0; i < ended; i += 1) pod.leaveInFlight(target);
    const stoppedAt = performance.now();
    expect(await pod.shutdown()).toEqual({ clean });
    // A request still running gets the whole budget to end.
    if (!clean) expect(performance.now() - stoppedAt).toBeGreaterThan(1_800);
  });

  it('shutdown waits for a request in a space released earlier, and stops as soon as it ends', async () => {
    const pod = makeAaPod({ config: { handoverTimeoutMs: 2_000 } });
    await pod.registerPod();
    await pod.start('ready');
    const target = slug('released-ending');
    await pod.acquireSpace(target);
    expect(pod.enterInFlight(target)).toBe(true);
    await pod.drainSpace(target);

    const startedAt = performance.now();
    setTimeout(() => pod.leaveInFlight(target), 200);
    expect(await pod.shutdown()).toEqual({ clean: true });
    const elapsedMs = performance.now() - startedAt;
    expect(elapsedMs).toBeGreaterThan(180);
    expect(elapsedMs).toBeLessThan(1_000);
  });

  it.each([
    ['only its own request', true, 1],
    ['another request still running', false, 2],
  ] as const)('releaseSpaceOwnership called by a request (space deletion), %s: shutdown clean = %s', async (_label, clean, requests) => {
    const pod = makeAaPod({ config: { handoverTimeoutMs: 1_000 } });
    await pod.registerPod();
    await pod.start('ready');
    const target = slug('direct-release');
    const { term } = await pod.acquireSpace(target);
    for (let i = 0; i < requests; i += 1) expect(pod.enterInFlight(target)).toBe(true);

    await pod.releaseSpaceOwnership(target, term);
    pod.leaveInFlight(target);
    expect(await pod.shutdown()).toEqual({ clean });
  });

  it('a shutdown that starts while a drain already evicts the space keeps the row of a space with a running request', async () => {
    const target = slug('evicting');
    let evicting!: () => void;
    const evictionStarted = new Promise<void>((r) => (evicting = r));
    let finishEviction!: () => void;
    const evictionGate = new Promise<void>((r) => (finishEviction = r));
    const pod = new ActiveActiveCoordinator({
      config: aaConfig({ handoverTimeoutMs: 2_000 }),
      me,
      addr: `10.0.0.${(aaPods.length % 200) + 10}:4872`,
      certFp: `fp-${randomBytes(8).toString('hex')}`,
      hooks: {
        acquireSpace: async () => undefined,
        drainSpaceWork: async () => undefined,
        fenceLocal: () => undefined,
        evictSpaceCaches: async () => {
          evicting();
          await evictionGate;
        },
      },
      log: () => undefined,
    });
    aaPods.push(pod);
    await pod.registerPod();
    await pod.start('ready');
    await pod.acquireSpace(target);
    expect(pod.enterInFlight(target)).toBe(true);

    const drain = pod.drainSpace(target).catch((err: Error) => err.message);
    await evictionStarted;
    const stopping = pod.shutdown();
    finishEviction();
    expect(await drain).toMatch(/still in flight/);
    expect(await stopping).toEqual({ clean: false });
    const row = await poolQuery<{ pod_id: string | null }>('SELECT pod_id FROM space_owners WHERE space_slug = $1', [target]);
    expect(row).toEqual([{ pod_id: pod.podId }]);
  });

  it.each([
    ['while it waits for a request in an owned space', false],
    ['while it waits for a request in a released space', true],
  ] as const)('a lease watchdog fence during shutdown, %s, is never a clean stop', async (_label, released) => {
    const pod = makeAaPod({ config: { handoverTimeoutMs: 5_000, leaseTtlMs: 2_000, leaseMarginMs: 1_000 } });
    await pod.registerPod();
    await pod.start('ready');
    const target = slug('fenced-stop');
    await pod.acquireSpace(target);
    expect(pod.enterInFlight(target)).toBe(true);
    if (released) await pod.drainSpace(target);

    pod.freezeRenew(true);
    const startedAt = performance.now();
    const stopping = pod.shutdown();
    await waitFor(() => pod.state === 'fenced', 4_000, 'the watchdog fence');
    // The released case never leaves: the fence alone must end the wait.
    if (!released) pod.leaveInFlight(target);
    expect(await stopping).toEqual({ clean: false });
    expect(performance.now() - startedAt).toBeLessThan(4_000);
  });

  it('a pod already fenced when shutdown starts does not report a clean stop', async () => {
    const pod = makeAaPod();
    await pod.registerPod();
    await pod.start('ready');
    await pod.acquireSpace(slug('fenced-before'));
    await pod.beginDraining();
    pod.fencePod('test');
    expect(await pod.shutdown()).toEqual({ clean: false });
  });

  it.each(['the registry drain', 'the last renewal'] as const)('a fence during %s, after every space is handed over, is not a clean stop', async (stage) => {
    const pod = makeAaPod();
    await pod.registerPod();
    await pod.start('ready');
    await pod.acquireSpace(slug('late-fence'));
    const locker = newClusterLeaseClient();
    await locker.connect();
    let committed: Promise<unknown> | undefined;
    pod.registry.register('late-fence', async () => {
      expect(pod.state).toBe('draining');
      if (stage === 'the registry drain') {
        pod.fencePod('test');
        return;
      }
      await pod.tick();
      await locker.query('BEGIN');
      await locker.query('UPDATE cluster_pods SET fenced_at = now() WHERE id = $1', [pod.podId]);
      const { rows } = await locker.query<{ pid: number }>('SELECT pg_backend_pid() AS pid');
      void pod.tick();
      await waitFor(
        async () => (await poolQuery('SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))', [rows[0]!.pid])).length > 0,
        2_000,
        'the renewal to block',
      );
      // shutdown() sets `stopped` right before it waits for the renewal, which then finds no row to renew.
      committed = waitFor(() => (pod as unknown as { stopped: boolean }).stopped, 3_000, 'the last wait').then(() => locker.query('COMMIT'));
    });
    try {
      expect(await pod.shutdown()).toEqual({ clean: false });
      expect(pod.state).toBe('fenced');
      expect(pod.fencesCount).toBe(1);
      await committed;
      expect(committed !== undefined).toBe(stage === 'the last renewal');
    } finally {
      await locker.end();
    }
  });

  it('a request that ends while its space is being flushed gets a second flush/commit before the release', async () => {
    const target = slug('late-inflight');
    let drainWorkRuns = 0;
    const pod = new ActiveActiveCoordinator({
      config: aaConfig({ handoverTimeoutMs: 2_000 }),
      me,
      addr: `10.0.0.${(aaPods.length % 200) + 10}:4872`,
      certFp: `fp-${randomBytes(8).toString('hex')}`,
      hooks: {
        acquireSpace: async () => undefined,
        drainSpaceWork: async () => {
          drainWorkRuns += 1;
          if (drainWorkRuns === 1) pod.leaveInFlight(target);
        },
        fenceLocal: () => undefined,
        evictSpaceCaches: () => undefined,
      },
      log: () => undefined,
    });
    aaPods.push(pod);
    await pod.registerPod();
    await pod.start('ready');
    await pod.acquireSpace(target);
    expect(pod.enterInFlight(target)).toBe(true);

    expect(await pod.shutdown()).toEqual({ clean: true });
    expect(drainWorkRuns).toBe(2);
  });
});
