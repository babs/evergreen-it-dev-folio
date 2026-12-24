import { randomBytes } from 'node:crypto';
import { Client, Pool } from 'pg';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { getLocalSchemaVersion, runMigrations } from '../../db/migrate.js';
import * as dbPool from '../db/pool.js';
import { newClusterLeaseClient, poolQuery, poolQueryOne } from '../db/pool.js';
import { setUpTestSchema } from '../db/testSchema.js';
import type { ClusterConfig } from './config.js';
import * as cluster from './index.js';
import { runClusterBootMigrations } from './coordinator.js';
import { ActiveActiveCoordinator, type ActiveActiveHooks } from './spaceOwners.js';
import type { ClusterVersion } from './version.js';

/**
 * Case #5 (pre-registration NOTIFY fence guard) and Case #15 (orphan space_owners
 * reconciliation on renewOnce after a failed releaseSpaceOwnership).
 */
let teardown: () => Promise<void>;
let me: ClusterVersion;

const aaPods: ActiveActiveCoordinator[] = [];

function aaConfig(overrides: Partial<ClusterConfig> = {}): ClusterConfig {
  return {
    mode: 'active-active',
    leaseTtlMs: 3_000,
    renewIntervalMs: 500,
    leaseMarginMs: 1_000,
    handoverTimeoutMs: 4_000,
    mountCheck: 'off',
    codeVersion: '0.4.14',
    secretFingerprint: 'fp-space-owners-test',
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

/** Migrations only a newer build has: "applied" by a row in schema_migrations. */
const V2_MIGRATION = '998_v2.sql';
const V3_MIGRATION = '999_v3.sql';
const applyMigration = (name: string) => poolQuery('INSERT INTO schema_migrations (name) VALUES ($1)', [name]);
const v2 = (): Partial<ClusterVersion> => ({ codeVersion: '0.5.0', migrationCount: me.migrationCount + 1, maxMigration: V2_MIGRATION });
const v3 = (): Partial<ClusterVersion> => ({ codeVersion: '0.6.0', migrationCount: me.migrationCount + 2, maxMigration: V3_MIGRATION });

async function waitFor(cond: () => boolean, label: string, timeoutMs = 8_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`);
    await sleep(20);
  }
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

function slug(prefix = 'so'): string {
  return `${prefix}-${randomBytes(4).toString('hex')}`;
}

function makeAaPod(opts: {
  addr?: string;
  certFp?: string;
  version?: Partial<ClusterVersion>;
  config?: Partial<ClusterConfig>;
  newClient?: () => Client;
  hooks?: ActiveActiveHooks;
} = {}): ActiveActiveCoordinator {
  const coord = new ActiveActiveCoordinator({
    config: aaConfig(opts.config),
    me: { ...me, ...opts.version },
    addr: opts.addr ?? `10.0.1.${(aaPods.length % 200) + 10}:4872`,
    certFp: opts.certFp ?? `fp-${randomBytes(8).toString('hex')}`,
    newClient: opts.newClient,
    hooks: {
      acquireSpace: async () => undefined,
      drainSpaceWork: async () => undefined,
      fenceLocal: () => undefined,
      evictSpaceCaches: () => undefined,
      ...opts.hooks,
    },
    log: () => undefined,
  });
  aaPods.push(coord);
  return coord;
}

function clientForSchema(schema: string): Client {
  return new Client({
    connectionString: process.env.DATABASE_URL,
    options: `-c search_path=${schema},public`,
  });
}

beforeAll(async () => {
  teardown = await setUpTestSchema();
  const local = await getLocalSchemaVersion();
  me = { ...local, codeVersion: '0.4.14' };
});

afterEach(async () => {
  vi.restoreAllMocks();
  for (const p of aaPods.splice(0)) await p.kill();
  cluster.setClusterRuntime(null);
  cluster.configureCluster(null);
  await poolQuery('DELETE FROM space_owners');
  await poolQuery('DELETE FROM spaces');
  await poolQuery('DELETE FROM cluster_pods');
  await poolQuery('DELETE FROM cluster_meta');
  await poolQuery('DELETE FROM schema_migrations WHERE name = ANY($1)', [[V2_MIGRATION, V3_MIGRATION]]);
});

afterAll(async () => {
  await teardown();
});

describe('ActiveActiveCoordinator pre-registration & orphan release reconciliation', () => {
  it('Case #5a: version NOTIFY before registration on missing schema does not fence pod; registers cleanly after migrations', async () => {
    const emptySchema = `test_case5_${randomBytes(4).toString('hex')}`;
    const admin = new Client({ connectionString: process.env.DATABASE_URL });
    await admin.connect();
    try {
      await admin.query(`CREATE SCHEMA "${emptySchema}"`);

      // Simulate a pre-085 schema (cluster_pods exists without cluster_mode column) AND empty schema.
      const pod = makeAaPod({
        newClient: () => clientForSchema(emptySchema),
      });

      // First registerPod on empty schema connects dedicated LISTEN client and returns false cleanly.
      const firstReg = await pod.registerPod();
      expect(firstReg).toBe(false);
      expect(pod.state).toBe('starting');
      expect(pod.fencesCount).toBe(0);

      // Fire NOTIFY folio_cluster while unregistered — kick() must NOT trigger renewOnce -> fencePod.
      await admin.query(`SELECT pg_notify('folio_cluster', 'version')`);
      await sleep(120);
      expect(pod.state).toBe('starting');
      expect(pod.fencesCount).toBe(0);

      // Even an explicit tick() before registration must be a no-op (never fence).
      await pod.tick();
      expect(pod.state).toBe('starting');
      expect(pod.fencesCount).toBe(0);

      // Apply migrations into the isolated schema, then registerPod succeeds cleanly.
      const migPool = new Pool({
        connectionString: process.env.DATABASE_URL,
        options: `-c search_path=${emptySchema},public`,
      });
      try {
        await runMigrations(migPool);
      } finally {
        await migPool.end();
      }

      const secondReg = await pod.registerPod();
      expect(secondReg).toBe(true);
      await pod.start('ready');
      expect(pod.state).toBe('ready');
      expect(pod.fencesCount).toBe(0);

      // Once registered, a genuinely expired/missing cluster_pods row MUST still fence the pod.
      await admin.query(`DELETE FROM "${emptySchema}".cluster_pods WHERE id = $1`, [pod.podId]);
      await pod.tick();
      expect(pod.state).toBe('fenced');
      expect(pod.fencesCount).toBe(1);
    } finally {
      await admin.query(`DROP SCHEMA IF EXISTS "${emptySchema}" CASCADE`);
      await admin.end();
    }
  });

  it('Case #5b: simultaneous cold start of multiple pods with concurrent NOTIFY storm causes zero self-fences', async () => {
    const delayedClient = (delayMs: number) => () => {
      const c = newClusterLeaseClient();
      const origQuery = c.query.bind(c) as (...args: unknown[]) => Promise<unknown>;
      let delayedOnce = false;
      (c as unknown as { query: (...args: unknown[]) => Promise<unknown> }).query = async (...args: unknown[]) => {
        const sql = typeof args[0] === 'string' ? args[0] : '';
        // Pause after LISTEN is established but before INSERT INTO cluster_pods so concurrent NOTIFYs arrive mid-registration.
        if (!delayedOnce && sql.includes('INSERT INTO cluster_pods')) {
          delayedOnce = true;
          await sleep(delayMs);
        }
        return origQuery(...args);
      };
      return c;
    };

    const pods = [
      makeAaPod({ newClient: delayedClient(0) }),
      makeAaPod({ newClient: delayedClient(60) }),
      makeAaPod({ newClient: delayedClient(90) }),
      makeAaPod({ newClient: delayedClient(120) }),
      makeAaPod({ newClient: delayedClient(150) }),
    ];

    // Emit concurrent NOTIFYs while pods are registering.
    const notifyStorm = (async () => {
      for (let i = 0; i < 6; i += 1) {
        await sleep(20);
        await poolQuery(`SELECT pg_notify('folio_cluster', 'version')`);
      }
    })();

    const results = await Promise.all(pods.map((p) => p.registerPod()));
    await notifyStorm;

    expect(results).toEqual([true, true, true, true, true]);
    for (const p of pods) {
      expect(p.fencesCount).toBe(0);
      expect(p.state).toBe('starting');
    }

    await Promise.all(pods.map((p) => p.start('ready')));
    for (const p of pods) {
      expect(p.state).toBe('ready');
      expect(p.fencesCount).toBe(0);
    }
  });

  it('Case #15: renewOnce reconciles orphaned space_owners row after failed releaseSpaceOwnership, emits folio_bus, allows reclaim, and unblocks upgrade barrier', async () => {
    const podA = makeAaPod({ version: { codeVersion: '0.4.14' } });
    const podB = makeAaPod({ version: { codeVersion: '0.4.14' } });
    await podA.registerPod();
    await podB.registerPod();
    await podA.start('ready');
    await podB.start('ready');

    const spaceOrphan = slug('orphan');
    const spaceHeld = slug('held');
    const spaceCreating = slug('creating');

    const ownedOrphan = await podA.acquireSpace(spaceOrphan);
    const ownedHeld = await podA.acquireSpace(spaceHeld);
    expect(ownedOrphan.state).toBe('owned');
    expect(ownedHeld.state).toBe('owned');

    // Also seed an active spaces.creating = true row owned by podA in PG (not yet in ownedSpaces) to verify it is NOT cleared.
    await poolQuery(
      `INSERT INTO spaces (slug, name, repo_url, branch, root_path, status, creating, creating_dir_owned, origin, creating_pod_id)
       VALUES ($1, 'Creating Space', NULL, 'main', '', 'local', true, false, 'create', $2)`,
      [spaceCreating, podA.podId],
    );
    await poolQuery(
      `INSERT INTO space_owners (space_slug, pod_id, term, claimed_at) VALUES ($1, $2, 1, now())`,
      [spaceCreating, podA.podId],
    );

    // Inject a transient PG failure on the UPDATE space_owners inside releaseSpaceOwnership.
    const realPool = dbPool.getPool();
    const origPoolQuery = realPool.query.bind(realPool);
    let failOnce = true;
    vi.spyOn(realPool, 'query').mockImplementation(((sql: unknown, params?: unknown) => {
      if (failOnce && typeof sql === 'string' && sql.includes('UPDATE space_owners') && sql.includes('SET pod_id = NULL')) {
        failOnce = false;
        return Promise.reject(new Error('injected transient PG failure during release'));
      }
      return origPoolQuery(sql as never, params as never);
    }) as typeof realPool.query);

    await expect(podA.releaseSpaceOwnership(spaceOrphan, ownedOrphan.term)).rejects.toThrow(/injected transient PG failure/);

    // Local ownership is gone, but PG space_owners still points to live podA — blocking podB from claiming it.
    expect(podA.isSpaceOwned(spaceOrphan)).toBe(false);
    const stuckRow = await poolQueryOne<{ pod_id: string | null }>(
      'SELECT pod_id FROM space_owners WHERE space_slug = $1',
      [spaceOrphan],
    );
    expect(stuckRow?.pod_id).toBe(podA.podId);
    const blockedClaim = await podB.claimSpace(spaceOrphan);
    expect(blockedClaim).toMatchObject({ won: false, reason: 'owned', ownerPodId: podA.podId });

    // Listen for folio_bus owner release notification on podB.
    const busEvents: Array<{ type: string; space?: string; podId?: string | null }> = [];
    const unsub = podB.onBusMessage((m) => busEvents.push(m));

    // Next renewOnce tick reconciles the orphaned row without touching spaceHeld or spaceCreating.
    await podA.tick();
    await sleep(80);
    unsub();

    const clearedRow = await poolQueryOne<{ pod_id: string | null; released_at: Date | null; term: string }>(
      'SELECT pod_id, released_at, term FROM space_owners WHERE space_slug = $1',
      [spaceOrphan],
    );
    expect(clearedRow?.pod_id).toBeNull();
    expect(clearedRow?.released_at).not.toBeNull();
    expect(BigInt(clearedRow!.term)).toBe(ownedOrphan.term);

    expect(busEvents).toContainEqual({ type: 'owner', space: spaceOrphan, podId: null });

    // Held space and actively creating space MUST remain untouched.
    const heldRow = await poolQueryOne<{ pod_id: string | null }>(
      'SELECT pod_id FROM space_owners WHERE space_slug = $1',
      [spaceHeld],
    );
    expect(heldRow?.pod_id).toBe(podA.podId);
    const creatingRow = await poolQueryOne<{ pod_id: string | null }>(
      'SELECT pod_id FROM space_owners WHERE space_slug = $1',
      [spaceCreating],
    );
    expect(creatingRow?.pod_id).toBe(podA.podId);

    // Pod B can now claim the reconciled space cleanly with strictly higher term.
    const claimedByB = await podB.acquireSpace(spaceOrphan);
    expect(claimedByB.state).toBe('owned');
    expect(claimedByB.term).toBeGreaterThan(ownedOrphan.term);

    // Verify upgrade barrier unblocks when an outdated older pod reconciles an orphaned space_owners row.
    await podA.releaseSpaceOwnership(spaceHeld, ownedHeld.term);
    await poolQuery('DELETE FROM space_owners WHERE space_slug = $1', [spaceCreating]);
    await poolQuery('DELETE FROM spaces WHERE slug = $1', [spaceCreating]);
    await podB.kill();

    // Re-create an orphaned row on podA, mark podA outdated, and pause renew so waitForOlderPods starts blocked.
    const spaceUpgrade = slug('upg');
    const ownedUpg = await podA.acquireSpace(spaceUpgrade);
    failOnce = true;
    vi.spyOn(realPool, 'query').mockImplementation(((sql: unknown, params?: unknown) => {
      if (failOnce && typeof sql === 'string' && sql.includes('UPDATE space_owners') && sql.includes('SET pod_id = NULL')) {
        failOnce = false;
        return Promise.reject(new Error('injected PG blip during outdated release'));
      }
      return origPoolQuery(sql as never, params as never);
    }) as typeof realPool.query);
    await expect(podA.releaseSpaceOwnership(spaceUpgrade, ownedUpg.term)).rejects.toThrow(/injected PG blip/);
    vi.restoreAllMocks();

    const newerPod = makeAaPod({ version: { codeVersion: '0.5.0' } });
    await newerPod.registerPod();
    // Wait for podA to enter outdated and reconcile its orphaned row on tick.
    const waitResult = await newerPod.waitForOlderPods(5_000);
    expect(waitResult).toBe('clear');
    const finalRow = await poolQueryOne<{ pod_id: string | null }>(
      'SELECT pod_id FROM space_owners WHERE space_slug = $1',
      [spaceUpgrade],
    );
    expect(finalRow?.pod_id).toBeNull();
  });
});

describe('ActiveActiveCoordinator upgrades and recovery', () => {
  it('v2 does not migrate after v3 dies while v1 still drains a space', async () => {
    let finishDrain!: () => void;
    const drainGate = new Promise<void>((r) => (finishDrain = r));
    const podV1 = makeAaPod({ config: { handoverTimeoutMs: 20_000 }, hooks: { drainSpaceWork: () => drainGate } });
    await podV1.registerPod();
    await podV1.start('ready');
    await podV1.acquireSpace(slug());

    const migrated: Array<{ v1Holds: boolean }> = [];
    const podV2: ActiveActiveCoordinator = makeAaPod({
      version: v2(),
      hooks: {
        runMigrations: async () => {
          const result = await runClusterBootMigrations({
            pool: dbPool.getPool(),
            me: { ...me, ...v2() },
            secretFingerprint: null,
            selfPodId: () => podV2.podId,
            syncEnvProviders: async () => undefined,
            budgetMs: 10_000,
            retryDelayMs: 50,
            mode: 'active-active',
          });
          if (result === 'applied') {
            migrated.push({ v1Holds: podV1.listOwnedSpaces().length > 0 });
            await applyMigration(V2_MIGRATION);
          }
          return result;
        },
      },
    });
    const podV3 = makeAaPod({ version: v3() });
    await podV2.registerPod();
    await podV3.registerPod();
    await podV3.start('ready');
    await podV2.start('outdated');
    await waitFor(() => podV1.state === 'outdated', 'v1 outdated');

    await podV3.kill();
    await poolQuery(`UPDATE cluster_pods SET lease_until = now() - interval '1 second' WHERE id = $1`, [podV3.podId]);
    await waitFor(() => podV2.state === 'starting', 'v2 waiting for its migrations');
    await sleep(1_200);
    expect(migrated).toEqual([]);
    expect(podV2.state).toBe('starting');
    expect(podV1.state).toBe('outdated');

    finishDrain();
    await waitFor(() => podV2.state === 'ready', 'v2 ready');
    expect(migrated).toEqual([{ v1Holds: false }]);
    expect(podV2.fencesCount).toBe(0);
  }, 25_000);

  it('an older pod that recovered when v3 died drains again before v2 migrates', async () => {
    const podV1 = makeAaPod();
    await podV1.registerPod();
    await podV1.start('ready');
    const held = slug();
    await podV1.acquireSpace(held);

    const migrate = () =>
      runClusterBootMigrations({
        pool: dbPool.getPool(),
        me: { ...me, ...v2() },
        secretFingerprint: null,
        selfPodId: () => null,
        syncEnvProviders: async () => undefined,
        budgetMs: 400,
        retryDelayMs: 50,
        mode: 'active-active',
      });
    // Serving with a space, then serving without one: both block.
    await expect(migrate()).rejects.toThrow(/older pod kept/);
    await podV1.drainSpace(held);
    await expect(migrate()).rejects.toThrow(/older pod kept/);
    const podV2 = makeAaPod({ version: v2() });
    await podV2.registerPod();
    await waitFor(() => podV1.state === 'outdated', 'v1 outdated');
    await sleep(100);
    await expect(migrate()).resolves.toBe('applied');
  });

  it('an outdated pod keeps draining on later ticks until none of its 30 spaces is left', async () => {
    let running = 0;
    let peak = 0;
    const podOld = makeAaPod({
      config: { handoverTimeoutMs: 300, renewIntervalMs: 200 },
      hooks: {
        drainSpaceWork: async () => {
          running += 1;
          peak = Math.max(peak, running);
          await sleep(100);
          running -= 1;
        },
      },
    });
    await podOld.registerPod();
    await podOld.start('ready');
    await Promise.all(Array.from({ length: 30 }, () => podOld.acquireSpace(slug())));

    const podNew = makeAaPod({ version: { codeVersion: '0.5.0' } });
    await podNew.registerPod();
    // Without renewals its lease would end first, and podOld would drain as a recovering pod instead.
    podNew.startLoops();
    await waitFor(() => podOld.state === 'outdated', 'outdated');
    await sleep(350);
    // One pass (300 ms, 4 at a time, 100 ms each) cannot do it.
    expect(podOld.listOwnedSpaces().length).toBeGreaterThan(0);
    await waitFor(() => podOld.listOwnedSpaces().length === 0, 'all spaces drained');
    expect(podOld.state).toBe('outdated');
    expect(peak).toBeLessThanOrEqual(8);
    const held = await poolQuery('SELECT 1 FROM space_owners WHERE pod_id = $1', [podOld.podId]);
    expect(held).toHaveLength(0);
    expect(podOld.fencesCount).toBe(0);
  }, 15_000);

  it('a fenced pod with unapplied migrations claims nothing until they are in, and a slow migration costs it no lease', async () => {
    let finishMigration!: () => void;
    const migrationGate = new Promise<void>((r) => (finishMigration = r));
    let runs = 0;
    const pod = makeAaPod({
      version: v2(),
      config: { leaseTtlMs: 1_200, leaseMarginMs: 300, renewIntervalMs: 200 },
      hooks: {
        runMigrations: async () => {
          runs += 1;
          await migrationGate;
          await applyMigration(V2_MIGRATION);
          return 'applied';
        },
      },
    });
    await pod.registerPod();
    await pod.start('ready');
    pod.fencePod('test');
    await pod.fenceSettled();
    await waitFor(() => runs === 1, 'migrations started');

    // Twice the lease: renewing inside the migration would have lost it.
    await sleep(2_400);
    expect(pod.state).toBe('starting');
    expect(pod.isServing()).toBe(false);
    expect(await pod.claimSpace(slug())).toEqual({ won: false, reason: 'not_ready' });
    expect(pod.fencesCount).toBe(1);
    expect(runs).toBe(1);
    const lease = await poolQueryOne<{ live: boolean }>('SELECT lease_until > now() AS live FROM cluster_pods WHERE id = $1', [pod.podId]);
    expect(lease?.live).toBe(true);

    finishMigration();
    await waitFor(() => pod.state === 'ready', 'ready');
    expect((await pod.acquireSpace(slug())).state).toBe('owned');
  });

  it('a ready pod whose own migrations are not applied claims nothing until they are', async () => {
    const pod = makeAaPod({ version: v2() });
    await pod.registerPod();
    await pod.start('ready');
    expect(pod.state).toBe('ready');
    const space = slug();
    expect(await pod.claimSpaceOnly(space)).toEqual({ won: false, reason: 'not_ready' });
    expect(await poolQuery('SELECT 1 FROM space_owners WHERE space_slug = $1 AND pod_id IS NOT NULL', [space])).toEqual([]);

    await applyMigration(V2_MIGRATION);
    expect(await pod.claimSpaceOnly(space)).toMatchObject({ won: true });
  });

  it('acquires Git-connected spaces nobody owns, and nothing else', async () => {
    const pod = makeAaPod();
    const other = makeAaPod();
    for (const p of [pod, other]) {
      await p.registerPod();
      await p.start('ready');
    }
    const [idle, dead, owned, local, creating, broken] = ['idle', 'dead', 'owned', 'local', 'creating', 'broken'].map((k) => slug(k));
    for (const s of [idle, dead, owned, local, creating, broken]) {
      await poolQuery(
        `INSERT INTO spaces (slug, name, repo_url, branch, root_path, status, creating) VALUES ($1, $1, $2, 'main', '', 'clean', $3)`,
        [s, s === local ? null : 'https://git.example.com/acme/docs.git', s === creating],
      );
    }
    await poolQuery(`INSERT INTO space_owners (space_slug, pod_id, term) VALUES ($1, 'gone-pod', 4)`, [dead]);
    await other.acquireSpace(owned!);
    vi.spyOn(pod, 'acquireSpace').mockImplementationOnce(async () => {
      throw new Error('cannot acquire');
    });

    // One of the three candidates fails; it does not stop the other two, and the next tick takes it.
    expect(await pod.acquireUnownedRemoteSpaces(10)).toHaveLength(2);
    expect(await pod.acquireUnownedRemoteSpaces(10)).toHaveLength(1);
    expect(pod.listOwnedSpaces().sort()).toEqual([idle, dead, broken].sort());
    expect(await pod.acquireUnownedRemoteSpaces(10)).toEqual([]);

    await pod.beginDraining();
    await pod.drainSpace(idle!);
    expect(await pod.acquireUnownedRemoteSpaces(10)).toEqual([]);
  });
});
