import { Client } from 'pg';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { setUpTestSchema } from '../db/testSchema.js';
import { getPool, newClusterLeaseClient } from '../db/pool.js';
import { getLocalSchemaVersion } from '../../db/migrate.js';
import { withBootLock } from '../bootLock.js';
import { parseClusterConfig, secretFingerprint } from './config.js';
import { ClusterCoordinator, assertNoConflictingClusterMode, runClusterBootMigrations, type CoordinatorHooks, type DrainContext } from './coordinator.js';
import type { ClusterVersion } from './version.js';

/**
 * The lease protocol against a real PostgreSQL: every coordinator is a "pod" with its own dedicated connection on one
 * shared schema, so claims, renewals, fences and the version gate contend exactly as between processes.
 */
let teardown: () => Promise<void>;
let me: ClusterVersion;
const SECRET = 'a-cluster-secret-of-at-least-32-bytes!';
const cfg = parseClusterConfig({
  FOLIO_CLUSTER_MODE: 'hot-standby',
  FOLIO_SECRET: SECRET,
  FOLIO_CLUSTER_LEASE_TTL_MS: '3000',
  FOLIO_CLUSTER_RENEW_INTERVAL_MS: '500',
  FOLIO_CLUSTER_LEASE_MARGIN_MS: '1000',
  FOLIO_CLUSTER_HANDOVER_TIMEOUT_MS: '4000',
});
const pods: ClusterCoordinator[] = [];

beforeAll(async () => {
  teardown = await setUpTestSchema();
  const local = await getLocalSchemaVersion();
  me = { ...local, codeVersion: '0.4.14' };
});

afterEach(async () => {
  for (const p of pods.splice(0)) await p.kill();
  await getPool().query(`UPDATE cluster_instance_lease SET holder_pod_id = NULL, lease_until = to_timestamp(0) WHERE id = 1`);
  await getPool().query('DELETE FROM space_owners');
  await getPool().query('DELETE FROM page_file_generations');
  await getPool().query('DELETE FROM page_inflight_writes');
  await getPool().query('DELETE FROM cluster_accepted_hashes');
  await getPool().query('DELETE FROM cluster_pods');
  await getPool().query('DELETE FROM cluster_meta');
  await getPool().query(`DELETE FROM schema_migrations WHERE name LIKE '999_%'`);
});

afterAll(async () => {
  await teardown();
});

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function waitFor(cond: () => boolean | Promise<boolean>, timeoutMs = 10_000, label = 'condition'): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!(await cond())) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`);
    await sleep(25);
  }
}

interface Trace {
  acquired: number;
  drained: DrainContext['reason'][];
  fenced: string[];
  migrations: number;
}

function pod(opts: { version?: Partial<ClusterVersion>; acquireMs?: number; drainMs?: number; migrationsApplied?: boolean; newClient?: () => Client } = {}): { c: ClusterCoordinator; t: Trace } {
  const t: Trace = { acquired: 0, drained: [], fenced: [], migrations: 0 };
  const hooks: CoordinatorHooks = {
    async acquire(ctx) {
      t.acquired++;
      const end = Date.now() + (opts.acquireMs ?? 0);
      while (Date.now() < end) {
        if (!ctx.isStillAcquiring()) return;
        await sleep(50);
      }
    },
    async drain(ctx) {
      t.drained.push(ctx.reason);
      if (opts.drainMs) await sleep(Math.min(opts.drainMs, ctx.remainingMs()));
    },
    async fenceLocal(reason) {
      t.fenced.push(reason);
    },
    afterRelease() {},
    async runMigrations() {
      t.migrations++;
      return 'applied';
    },
    exitHard() {
      throw new Error('exitHard called');
    },
  };
  const c = new ClusterCoordinator({
    config: cfg,
    me: { ...me, ...opts.version },
    hooks,
    newClient: opts.newClient ?? newClusterLeaseClient,
    migrationsApplied: opts.migrationsApplied ?? true,
    log: () => undefined,
  });
  pods.push(c);
  return { c, t };
}

async function leaseRow(): Promise<{ holder_pod_id: string | null; term: string }> {
  const { rows } = await getPool().query<{ holder_pod_id: string | null; term: string }>('SELECT holder_pod_id, term FROM cluster_instance_lease WHERE id = 1');
  return rows[0]!;
}

describe('cluster lease (AC3, AC4)', () => {
  it('AC3: one pod claims and serves, the other waits; the standby takes over once the leader dies, even through an acquisition longer than the TTL', async () => {
    const { c: p1 } = pod();
    await p1.registerPod();
    await p1.start('standby');
    await waitFor(() => p1.state === 'active', 5_000, 'P1 active');
    const term1 = p1.term;
    expect((await leaseRow()).holder_pod_id).toBe(p1.podId);
    expect(p1.isServing()).toBe(true);

    const { c: p2, t: t2 } = pod({ acquireMs: 4_500 }); // longer than the 3 s TTL: renewals must carry it
    await p2.registerPod();
    await p2.start('standby');
    await sleep(800);
    expect(p2.state).toBe('standby');
    expect(p2.getHeldLease()).toBeNull();
    expect(p2.isServing()).toBe(false);

    await p1.kill(); // kill -9: no release
    await waitFor(() => p2.state === 'acquiring', 8_000, 'P2 acquiring');
    expect(p2.term).toBe(term1 + 1n);
    await waitFor(() => p2.state === 'active', 10_000, 'P2 active after a long acquisition');
    expect(t2.acquired).toBe(1);
    expect(t2.drained).toEqual([]);
    expect(p2.getHeldLease()?.term).toBe(term1 + 1n);
    expect((await leaseRow()).holder_pod_id).toBe(p2.podId);
  }, 30_000);

  it('AC4: a frozen renew is fenced by the monotonic deadline; the pod comes back under a new pod id', async () => {
    const { c: p1, t } = pod();
    await p1.registerPod();
    await p1.start('standby');
    await waitFor(() => p1.state === 'active', 5_000, 'P1 active');
    const oldPod = p1.podId;
    // Saturating the pool changes nothing: the lease connection is not in it.
    const held = await Promise.all(Array.from({ length: 10 }, () => getPool().connect()));
    try {
      await sleep(1_200);
      expect(p1.state).toBe('active');
    } finally {
      for (const h of held) h.release();
    }
    p1.freezeRenew(true);
    const frozenAt = performance.now();
    await waitFor(() => p1.state === 'fenced' || p1.state === 'standby', 5_000, 'fence');
    expect(performance.now() - frozenAt).toBeLessThan(cfg.leaseTtlMs);
    expect(t.fenced[0]).toMatch(/local lease deadline exceeded/);
    expect(p1.getHeldLease()).toBeNull();
    expect(p1.registry.size).toBe(0);
    p1.freezeRenew(false);
    await p1.fenceSettled();
    expect(p1.state).toBe('standby');
    expect(p1.podId).not.toBe(oldPod);
    const { rows } = await getPool().query<{ fenced: boolean }>('SELECT fenced_at IS NOT NULL AS fenced FROM cluster_pods WHERE id = $1', [oldPod]);
    expect(rows[0]?.fenced).toBe(true);
    // Its old lease expires, then it may lead again (a new term).
    await waitFor(() => p1.state === 'active', 8_000, 'P1 active again');
    expect(p1.fencesCount).toBe(1);
  }, 30_000);

  it('AC4: a late renew answer that arrives after a fence never re-arms the pod', async () => {
    let delayRenew = false;
    let released!: () => void;
    const gate = new Promise<void>((r) => (released = r));
    const newClient = () => {
      const client = newClusterLeaseClient();
      const original = client.query.bind(client) as (...a: unknown[]) => Promise<unknown>;
      (client as unknown as { query: (...a: unknown[]) => Promise<unknown> }).query = async (...args: unknown[]) => {
        if (delayRenew && typeof args[0] === 'string' && (args[0] as string).includes('UPDATE cluster_instance_lease SET lease_until')) await gate;
        return original(...args);
      };
      return client;
    };
    const { c: p1 } = pod({ newClient });
    await p1.registerPod();
    await p1.start('standby');
    await waitFor(() => p1.state === 'active', 5_000, 'P1 active');
    delayRenew = true;
    const inflight = p1.tick();
    await sleep(100);
    p1.fencePod('test fence');
    expect(p1.getHeldLease()).toBeNull();
    released();
    await inflight;
    expect(p1.getHeldLease()).toBeNull();
    expect(p1.isServing()).toBe(false);
    expect(['fenced', 'standby']).toContain(p1.state);
  }, 20_000);

  it('never serves if the claim connection dies between UPDATE and COMMIT', async () => {
    const { c, t } = pod({ newClient: () => {
      const client = newClusterLeaseClient();
      const query = client.query.bind(client) as (...args: unknown[]) => Promise<unknown>;
      (client as unknown as { query: typeof query }).query = async (...args) => {
        const result = await query(...args);
        if (String(args[0]).includes('UPDATE cluster_instance_lease') && String(args[0]).includes('SET holder_pod_id = $1')) {
          client.emit('error', new Error('connection lost'));
        }
        return result;
      };
      return client;
    } });
    await c.registerPod();
    await c.start('standby');
    expect((await leaseRow()).holder_pod_id).toBeNull();
    expect(t.acquired).toBe(0);
    expect(c.isServing()).toBe(false);
  });

  it('never steals a live instance lease when the separate pod heartbeat expires', async () => {
    const { c: leader } = pod();
    await leader.registerPod();
    await leader.start('standby');
    await waitFor(() => leader.isServing());
    leader.freezeRenew(true);
    await getPool().query('UPDATE cluster_pods SET lease_until = now() WHERE id = $1', [leader.podId]);
    const { c: standby } = pod();
    await standby.registerPod();
    await standby.start('standby');
    expect(leader.isServing()).toBe(true);
    expect(standby.state).toBe('standby');
    expect((await leaseRow()).holder_pod_id).toBe(leader.podId);
  });

  it('a claim never runs while another pod holds the boot lock (migrations)', async () => {
    const { c: p1 } = pod();
    await p1.registerPod();
    let release!: () => void;
    const holding = new Promise<void>((r) => (release = r));
    let locked!: () => void;
    const isLocked = new Promise<void>((r) => (locked = r));
    const lock = withBootLock(getPool(), async () => {
      locked();
      await holding;
    });
    await isLocked;
    await p1.start('standby');
    await sleep(1_000);
    expect(p1.state).toBe('standby');
    release();
    await lock;
    await waitFor(() => p1.state === 'active', 5_000, 'claim after the boot lock');
  }, 20_000);
});

describe('version gate (AC5)', () => {
  it('a newer pod makes the leader step down (renewing through the drain) and the older standby go outdated; the newer pod claims', async () => {
    const { c: old, t: tOld } = pod();
    await old.registerPod();
    await old.start('standby');
    await waitFor(() => old.state === 'active', 5_000, 'old active');
    const { c: old2 } = pod();
    await old2.registerPod();
    await old2.start('standby');
    await sleep(500);
    expect(old2.state).toBe('standby');

    const { c: neo } = pod({ version: { codeVersion: '0.4.15' } });
    await neo.registerPod();
    await waitFor(() => old.state === 'outdated', 8_000, 'old outdated');
    expect(tOld.drained).toEqual(['version']);
    await waitFor(() => old2.state === 'outdated', 5_000, 'old2 outdated');
    expect((await leaseRow()).holder_pod_id).toBeNull();
    await neo.start('standby');
    await waitFor(() => neo.state === 'active', 5_000, 'new active');
    expect(old.getHeldLease()).toBeNull();
    expect(old2.getHeldLease()).toBeNull();
  }, 30_000);

  it('failed canary: the newer pod dies before migrating, the old ones recover (and one that skipped migrations runs them first)', async () => {
    const { c: old } = pod();
    await old.registerPod();
    await old.start('standby');
    await waitFor(() => old.state === 'active', 5_000, 'old active');
    const { c: bad } = pod({ version: { codeVersion: '0.4.15' } });
    await bad.registerPod();
    bad.startLoops();
    await waitFor(() => old.state === 'outdated', 8_000, 'old outdated');
    const { c: mid, t: tMid } = pod({ migrationsApplied: false });
    await mid.registerPod();
    await mid.start('outdated');
    await bad.kill(); // crashed before its first migration: schema_migrations unchanged
    await waitFor(() => old.state === 'active' || mid.state === 'active', 12_000, 'a recovered pod leads again');
    await waitFor(() => mid.state === 'standby' || mid.state === 'active', 5_000, 'mid recovered');
    expect(tMid.migrations).toBeGreaterThanOrEqual(1);
    expect(mid.migrationsApplied).toBe(true);
  }, 30_000);

  it('a migration this build does not know keeps it outdated for good (partial canary migration)', async () => {
    const { c: old } = pod();
    await old.registerPod();
    await old.start('standby');
    await waitFor(() => old.state === 'active', 5_000, 'old active');
    await getPool().query(`INSERT INTO schema_migrations (name) VALUES ('999_future_canary.sql')`);
    await waitFor(() => old.state === 'outdated', 8_000, 'old outdated after the floor moved');
    await sleep(cfg.leaseTtlMs + 500);
    expect(old.state).toBe('outdated');
    const r = await runClusterBootMigrations({ pool: getPool(), me, secretFingerprint: null, selfPodId: () => null, syncEnvProviders: async () => {}, budgetMs: 1_000 });
    expect(r).toBe('hard_outdated');
  }, 30_000);

  it('same-version graceful rollover: SIGTERM on the leader hands over to the standby at once', async () => {
    const { c: p1, t: t1 } = pod();
    await p1.registerPod();
    await p1.start('standby');
    await waitFor(() => p1.state === 'active', 5_000, 'P1 active');
    const { c: p2 } = pod();
    await p2.registerPod();
    await p2.start('standby');
    const t0 = performance.now();
    await p1.beginStepDown('sigterm');
    expect(p1.state).toBe('stopped');
    expect(t1.drained).toEqual(['sigterm']);
    await waitFor(() => p2.state === 'active', 5_000, 'P2 active');
    // The NOTIFY wakes the standby: well under the TTL.
    expect(performance.now() - t0).toBeLessThan(cfg.leaseTtlMs);
  }, 20_000);
});

describe('boot migrations and the shared secret (AC2)', () => {
  it('refuses a different FOLIO_SECRET while a pod is live, adopts it after a full stop', async () => {
    const fpA = secretFingerprint(SECRET);
    const fpB = secretFingerprint(`${SECRET}-rotated`);
    const base = { pool: getPool(), me, selfPodId: () => null, syncEnvProviders: async () => {}, budgetMs: 2_000 };
    expect(await runClusterBootMigrations({ ...base, secretFingerprint: fpA })).toBe('applied');
    const { c: live } = pod();
    await live.registerPod();
    await expect(runClusterBootMigrations({ ...base, secretFingerprint: fpB })).rejects.toThrow(/FOLIO_SECRET does not match/);
    await live.deregister();
    expect(await runClusterBootMigrations({ ...base, secretFingerprint: fpB })).toBe('applied');
    const { rows } = await getPool().query<{ secret_fingerprint: string }>('SELECT secret_fingerprint FROM cluster_meta WHERE id = 1');
    expect(rows[0]?.secret_fingerprint).toBe(fpB);
  }, 20_000);

  it('waits while a live older leader drains instead of migrating under it, and stops waiting for a newer pod', async () => {
    const { c: older } = pod({ version: { codeVersion: '0.4.13' }, drainMs: 2_500 });
    await older.registerPod();
    await older.start('standby');
    await waitFor(() => older.state === 'active', 5_000, 'older active');
    const { c: booting } = pod();
    await booting.registerPod();
    booting.startLoops();
    await waitFor(() => older.state === 'draining', 5_000, 'older draining');
    // Draining still holds the lease: a short budget runs out.
    await expect(booting.waitForOlderLeader(500)).rejects.toThrow(/older pod still holds/);
    const { c: booting2 } = pod();
    await booting2.registerPod();
    booting2.startLoops();
    expect(await booting2.waitForOlderLeader(6_000)).toBe('clear');
    expect(older.state).toBe('outdated');
    const { c: newer } = pod({ version: { codeVersion: '0.5.0' } });
    await newer.registerPod();
    const { c: booting3 } = pod();
    await booting3.registerPod();
    expect(await booting3.waitForOlderLeader(2_000)).toBe('superseded');
  }, 20_000);

  it.each(['hangs', 'rejects'])('exits hard without releasing the lease when hooks.drain %s', async (failure) => {
    let exitedHard = false;
    const shortCfg = parseClusterConfig({
      FOLIO_CLUSTER_MODE: 'hot-standby',
      FOLIO_SECRET: SECRET,
      FOLIO_CLUSTER_LEASE_TTL_MS: '4000',
      FOLIO_CLUSTER_RENEW_INTERVAL_MS: '1000',
      FOLIO_CLUSTER_LEASE_MARGIN_MS: '1000',
      FOLIO_CLUSTER_HANDOVER_TIMEOUT_MS: '2000',
    });
    const c = new ClusterCoordinator({
      config: shortCfg,
      me,
      hooks: {
        acquire: async () => {},
        drain: () => failure === 'hangs' ? new Promise<void>(() => {}) : Promise.reject(new Error('flush failed')),
        fenceLocal: () => new Promise<void>(() => {}), // async cleanup (e.g. warm slot) also hangs
        afterRelease: () => {},
        runMigrations: async () => 'applied',
        exitHard: () => {
          exitedHard = true;
        },
      },
      newClient: newClusterLeaseClient,
      migrationsApplied: true,
      log: () => {},
    });
    pods.push(c);
    await c.registerPod();
    await c.start('standby');
    await waitFor(() => c.state === 'active', 5_000, 'active');
    const t0 = performance.now();
    await c.beginStepDown('sigterm');
    expect(exitedHard).toBe(true);
    expect(c.state).toBe('fenced');
    expect(c.getHeldLease()).toBeNull();
    expect(performance.now() - t0).toBeLessThan(3_500);
    // Lease was NOT prematurely released in PG; standby waits for lease_until to expire.
    expect((await leaseRow()).holder_pod_id).toBe(c.podId);
  }, 15_000);

  it('backs off on persistent acquisition failures instead of spinning tight fence/term loops', async () => {
    const fastCfg = parseClusterConfig({
      FOLIO_CLUSTER_MODE: 'hot-standby',
      FOLIO_SECRET: SECRET,
      FOLIO_CLUSTER_LEASE_TTL_MS: '4000',
      FOLIO_CLUSTER_RENEW_INTERVAL_MS: '500',
      FOLIO_CLUSTER_LEASE_MARGIN_MS: '1000',
      FOLIO_CLUSTER_HANDOVER_TIMEOUT_MS: '3000',
    });
    const c = new ClusterCoordinator({
      config: fastCfg,
      me,
      hooks: {
        acquire: async () => {
          throw new Error('simulated read-only volume');
        },
        drain: async () => {},
        fenceLocal: async () => {},
        afterRelease: () => {},
        runMigrations: async () => 'applied',
        exitHard: () => {},
      },
      newClient: newClusterLeaseClient,
      migrationsApplied: true,
      log: () => {},
    });
    pods.push(c);
    await c.registerPod();
    await c.start('standby');
    // After fencing, even this pod must wait for the previous instance lease to expire.
    await sleep(2_200);
    expect(c.fencesCount).toBe(1);
    await waitFor(() => c.fencesCount === 2, fastCfg.leaseTtlMs, 'retry after expiry');
  }, 10_000);
});

describe('Stage 3 foundations: migration 085, bidirectional term continuity & mode coexistence (010-AC1, 010-AC11)', () => {
  it('010-AC1: migration 085 schema has all tables/columns and zero foreign keys referencing cluster_pods', async () => {
    const fks = await getPool().query<{ conname: string }>(
      `SELECT c.conname
         FROM pg_constraint c
         JOIN pg_class ref ON ref.oid = c.confrelid
         JOIN pg_namespace ns ON ns.oid = ref.relnamespace
        WHERE c.contype = 'f'
          AND ns.nspname = current_schema()
          AND ref.relname = 'cluster_pods'`,
    );
    expect(fks.rows).toEqual([]);

    const unlogged = await getPool().query<{ relname: string; relpersistence: string }>(
      `SELECT c.relname, c.relpersistence
         FROM pg_class c
         JOIN pg_namespace ns ON ns.oid = c.relnamespace
        WHERE ns.nspname = current_schema()
          AND c.relname IN ('cluster_rate_limits', 'cluster_print_tickets', 'cluster_import_jobs', 'cluster_space_import_progress')
        ORDER BY c.relname`,
    );
    expect(unlogged.rows).toEqual([
      { relname: 'cluster_import_jobs', relpersistence: 'u' },
      { relname: 'cluster_print_tickets', relpersistence: 'u' },
      { relname: 'cluster_rate_limits', relpersistence: 'u' },
      { relname: 'cluster_space_import_progress', relpersistence: 'u' },
    ]);
  });

  it('010-AC1: hot-standby tryClaim advances term strictly above space_owners and all late-write term sources', async () => {
    await getPool().query(`UPDATE cluster_instance_lease SET term = 3 WHERE id = 1`);
    await getPool().query(`INSERT INTO space_owners (space_slug, pod_id, term) VALUES ('docs', NULL, 42)`);
    await getPool().query(
      `INSERT INTO page_file_generations (space_slug, rel_path, file_sha256, lease_term) VALUES ('docs', 'a.md', 'abc', 15)`,
    );
    await getPool().query(
      `INSERT INTO cluster_accepted_hashes (space_slug, rel_path, file_sha256, lease_term) VALUES ('docs', 'a.md', 'abc', 50)`,
    );

    const { c } = pod();
    await c.registerPod();
    await c.start('standby');
    await waitFor(() => c.state === 'active', 5_000, 'active with monotonic term');
    expect(c.term).toBe(51n);
    expect((await leaseRow()).term).toBe('51');
  }, 15_000);

  it('010-AC1: symmetric mode lock refuses hot-standby while an active-active pod (even draining) or live space_owners row exists', async () => {
    // 1. Live draining active-active pod blocks hot-standby registerPod (without inserting a row), tryClaim, and boot migrations.
    await getPool().query(
      `INSERT INTO cluster_pods (id, code_version, migration_count, max_migration, lease_until, draining, cluster_mode)
       VALUES ('aa-draining', $1, $2, $3, now() + interval '30 seconds', true, 'active-active')`,
      [me.codeVersion, me.migrationCount, me.maxMigration],
    );
    const { c: hs } = pod();
    await expect(hs.registerPod()).rejects.toThrow(/cannot run hot-standby/);
    const hsRow = await getPool().query('SELECT id FROM cluster_pods WHERE id = $1', [hs.podId]);
    expect(hsRow.rows).toEqual([]);

    await expect(
      runClusterBootMigrations({
        pool: getPool(),
        me,
        secretFingerprint: null,
        selfPodId: () => hs.podId,
        syncEnvProviders: async () => {},
        budgetMs: 1_000,
        mode: 'hot-standby',
      }),
    ).rejects.toThrow(/cannot run hot-standby/);

    // If a hot-standby pod was already registered before the conflict appeared, tryClaim aborts and never claims.
    await getPool().query(`UPDATE cluster_pods SET lease_until = now() - interval '1 second' WHERE id = 'aa-draining'`);
    await hs.registerPod();
    await getPool().query(`UPDATE cluster_pods SET lease_until = now() + interval '30 seconds' WHERE id = 'aa-draining'`);
    await hs.start('standby');
    expect(hs.state).toBe('standby');
    expect((await leaseRow()).holder_pod_id).toBeNull();

    // 2. Live pod holding a space_owners row blocks hot-standby even if cluster_mode were hot-standby.
    await getPool().query(`UPDATE cluster_pods SET cluster_mode = 'hot-standby' WHERE id = 'aa-draining'`);
    await getPool().query(`INSERT INTO space_owners (space_slug, pod_id, term) VALUES ('docs', 'aa-draining', 7)`);
    await expect(assertNoConflictingClusterMode(getPool(), 'hot-standby', hs.podId)).rejects.toThrow(/space_owners/);

    // 3. onRefuse callback runs abortBoot cleanup so a refused pod leaves no live row in cluster_pods.
    await expect(
      runClusterBootMigrations({
        pool: getPool(),
        me,
        secretFingerprint: null,
        selfPodId: () => hs.podId,
        syncEnvProviders: async () => {},
        budgetMs: 1_000,
        mode: 'hot-standby',
        onRefuse: () => hs.abortBoot(),
      }),
    ).rejects.toThrow(/space_owners/);
    const afterRefuse = await getPool().query<{ live: boolean }>(
      `SELECT lease_until > now() AS live FROM cluster_pods WHERE id = $1`,
      [hs.podId],
    );
    expect(afterRefuse.rows[0]?.live).toBe(false);
  }, 15_000);

  it('010-AC1: active-active refuses boot when a Stage 2 instance lease is live (even after its cluster_pods heartbeat expires) or a draining hot-standby pod exists', async () => {
    const { c: leader } = pod();
    await leader.registerPod();
    await leader.start('standby');
    await waitFor(() => leader.isServing(), 5_000, 'leader active');

    // Expire the leader's cluster_pods heartbeat while cluster_instance_lease remains live (coordinator.test.ts:214-228 shape).
    leader.freezeRenew(true);
    await getPool().query(`UPDATE cluster_pods SET lease_until = now() - interval '5 seconds' WHERE id = $1`, [leader.podId]);
    await expect(assertNoConflictingClusterMode(getPool(), 'active-active', 'aa-pod-1')).rejects.toThrow(/Stage 2 instance lease/);

    // Release instance lease, keep a draining hot-standby pod row live -> still refused.
    await getPool().query(`UPDATE cluster_instance_lease SET holder_pod_id = NULL, lease_until = to_timestamp(0) WHERE id = 1`);
    await getPool().query(`UPDATE cluster_pods SET draining = true, lease_until = now() + interval '30 seconds' WHERE id = $1`, [leader.podId]);
    await expect(assertNoConflictingClusterMode(getPool(), 'active-active', 'aa-pod-1')).rejects.toThrow(/cannot run active-active/);

    // Once all hot-standby pods expire, active-active check passes cleanly.
    await getPool().query(`UPDATE cluster_pods SET lease_until = now() - interval '1 second' WHERE id = $1`, [leader.podId]);
    await expect(assertNoConflictingClusterMode(getPool(), 'active-active', 'aa-pod-1')).resolves.toBeUndefined();
  }, 15_000);

  it('010-AC1: pre-085 Path A allows hot-standby rolling upgrade while active-active refuses live pre-085 pods', async () => {
    const pre085Schema = `test_pre085_${Date.now().toString(36)}`;
    const client = new Client({ connectionString: process.env.DATABASE_URL });
    await client.connect();
    try {
      await client.query(`CREATE SCHEMA ${pre085Schema}`);
      await client.query(`SET search_path TO ${pre085Schema}, public`);
      // Create minimal 078 cluster tables (without the cluster_mode of 085 or space_owners).
      await client.query(`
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
        INSERT INTO cluster_instance_lease (id, holder_pod_id, term, lease_until) VALUES (1, NULL, 0, to_timestamp(0));
        CREATE TABLE page_file_generations (space_slug text, rel_path text, file_sha256 text, lease_term bigint NOT NULL);
        CREATE TABLE page_inflight_writes (space_slug text, rel_path text, lease_term bigint NOT NULL);
        CREATE TABLE cluster_accepted_hashes (space_slug text, rel_path text, file_sha256 text, lease_term bigint NOT NULL);
        CREATE TABLE schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());
      `);
      await client.query(
        `INSERT INTO cluster_pods (id, code_version, migration_count, max_migration, lease_until)
         VALUES ('old-078-pod', '0.4.13', 1, '079_cluster_mutation_sources.sql', now() + interval '30 seconds')`,
      );

      // Path A: hot-standby succeeds without querying cluster_mode or space_owners.
      await expect(assertNoConflictingClusterMode(client, 'hot-standby', 'new-hs-pod')).resolves.toBeUndefined();
      // Path B: active-active refuses while any pre-085 pod is live.
      await expect(assertNoConflictingClusterMode(client, 'active-active', 'new-aa-pod')).rejects.toThrow(/pre-085 pods are live/);

      // Full ClusterCoordinator pre-085 Path A: registerPod uses 078 columns and tryClaim advances term without space_owners.
      await client.query(`INSERT INTO page_file_generations (space_slug, rel_path, file_sha256, lease_term) VALUES ('docs', 'a.md', 'abc', 11)`);
      await client.query(`INSERT INTO schema_migrations (name) VALUES ('079_cluster_mutation_sources.sql')`);
      const preMe: ClusterVersion = { migrationCount: 1, maxMigration: '079_cluster_mutation_sources.sql', codeVersion: '0.4.14' };
      const prePod = new ClusterCoordinator({
        config: cfg,
        me: preMe,
        hooks: {
          acquire: async () => {},
          drain: async () => {},
          fenceLocal: async () => {},
          afterRelease: () => {},
          runMigrations: async () => 'applied',
          exitHard: () => {},
        },
        newClient: () => new Client({ connectionString: process.env.DATABASE_URL, options: `-c search_path=${pre085Schema},public` }),
        migrationsApplied: true,
        log: () => undefined,
      });
      try {
        expect(await prePod.registerPod()).toBe(true);
        await prePod.start('standby');
        await waitFor(() => prePod.state === 'active', 5_000, 'pre-085 hot-standby active');
        expect(prePod.term).toBe(12n);
      } finally {
        await prePod.kill();
      }
    } finally {
      await client.query(`DROP SCHEMA IF EXISTS ${pre085Schema} CASCADE`).catch(() => undefined);
      await client.end();
    }
  }, 15_000);
});
