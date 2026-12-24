import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import * as path from 'node:path';
import * as Y from 'yjs';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import type { User } from '../../shared/contracts.js';
import { auditContextAls, runWithAuditContext } from '../audit.js';
import * as authStore from '../auth/store.js';
import * as collab from '../collab.js';
import { getLocalSchemaVersion } from '../../db/migrate.js';
import * as dbPool from '../db/pool.js';
import { newClusterLeaseClient, poolQuery } from '../db/pool.js';
import { allowDelete, deleteTestSpace, setUpTestSchema } from '../db/testSchema.js';
import * as gitSync from '../gitSync.js';
import { REPOS_DIR } from '../reposDir.js';
import * as storage from '../storage.js';
import type { ClusterConfig } from './config.js';
import * as cluster from './index.js';
import { runWithSpaceContext, SpaceOwnershipLostError } from './spaceContext.js';
import { ActiveActiveCoordinator } from './spaceOwners.js';
import type { ClusterVersion } from './version.js';

const require = createRequire(import.meta.url);
const yws = require('y-websocket/bin/utils') as {
  docs: Map<string, Y.Doc>;
  getPersistence: () => { writeState: (docName: string, ydoc: Y.Doc) => Promise<void> };
};

let teardown: () => Promise<void>;
let me: ClusterVersion;
let admin: User;
const createdSlugs: string[] = [];
const pods: ActiveActiveCoordinator[] = [];

function aaConfig(): ClusterConfig {
  return {
    mode: 'active-active',
    leaseTtlMs: 5_000,
    renewIntervalMs: 1_000,
    leaseMarginMs: 1_000,
    handoverTimeoutMs: 5_000,
    mountCheck: 'off',
    codeVersion: '0.4.14',
    secretFingerprint: 'fp-detached-timers',
    internalPort: 4872,
    internalBind: '127.0.0.1',
    advertiseAddr: '127.0.0.1:4872',
    mtls: null,
    publicUrl: 'https://wiki.acme.example',
    trustProxyCidrs: ['127.0.0.1/32'],
    internalAllowlist: [],
    allowGitSsh: false,
    trustOperatorProxyDns: false,
    pdfMaxConcurrent: 2,
  };
}

async function startActiveActivePod(): Promise<ActiveActiveCoordinator> {
  const cfg = aaConfig();
  cluster.configureCluster(cfg);
  const pod = new ActiveActiveCoordinator({
    config: cfg,
    me,
    addr: '127.0.0.1:4872',
    certFp: 'fp-detached',
    newClient: newClusterLeaseClient,
    log: () => undefined,
  });
  pods.push(pod);
  cluster.setClusterRuntime(pod);
  await pod.registerPod('127.0.0.1:4872', 'fp-detached');
  await pod.start('ready');
  return pod;
}

describe('active-active detached timers (gitSync & collab kept-retry spaceContext)', () => {
  beforeAll(async () => {
    teardown = await setUpTestSchema();
    me = { ...(await getLocalSchemaVersion()), codeVersion: '0.4.14' };
    admin = await authStore.createUser({
      email: `timers-${randomBytes(3).toString('hex')}@acme.example`,
      name: 'Timer Admin',
      passwordHash: 'x',
      isAdmin: true,
    });
    collab.initCollab({ startPruning: false });
  }, 60_000);

  afterEach(async () => {
    vi.restoreAllMocks();
    collab.fenceAllRooms();
    gitSync.cancelAllQuietTimers();
    gitSync.stopAllPeriodicFetch();
    for (const p of pods.splice(0)) await p.kill().catch(() => undefined);
    cluster.setClusterRuntime(null);
    cluster.configureCluster(null);
  });

  afterAll(async () => {
    for (const slug of createdSlugs) {
      await deleteTestSpace(slug).catch(() => undefined);
      await fs.rm(path.join(REPOS_DIR, slug), { recursive: true, force: true }).catch(() => undefined);
    }
    await teardown();
  });

  it('runDetachedSpaceSync succeeds outside spaceContextAls and clears inherited HTTP audit/lease ALS', async () => {
    const pod = await startActiveActivePod();
    const sp = await storage.createSpace(`timer-sync-${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.push(sp.slug);
    await authStore.setMembership(sp.slug, admin.id, 'admin');

    const owned = pod.getOwnedSpace(sp.slug)!;
    await runWithSpaceContext({ kind: 'space', space: sp.slug, term: owned.term, generation: owned.generation }, async () => {
      await storage.createPage({ space: sp.slug, parentPath: '', title: 'Detached Commit', kind: 'doc' });
    });

    // Simulate a detached timer firing from a stale/unrelated HTTP ALS (clientIp + wrong boundGeneration + no spaceContextAls).
    let spyCalled = false;
    let auditClientIpDuringSync: string | null | undefined;
    let podLeaseDuringSync: cluster.HeldLease | null = null;
    const origGetHeldSpaceLease = pod.getHeldSpaceLease.bind(pod);
    const spySpaceLease = vi.spyOn(pod, 'getHeldSpaceLease').mockImplementation((space) => {
      spyCalled = true;
      auditClientIpDuringSync = auditContextAls.getStore()?.clientIp;
      podLeaseDuringSync = cluster.getHeldPodLease();
      return origGetHeldSpaceLease(space);
    });
    try {
      await runWithAuditContext({ clientIp: '203.0.113.99', podId: pod.podId }, () =>
        cluster.withLeaseGeneration(999_999, () => gitSync.runDetachedSpaceSync(sp.slug)),
      );
    } finally {
      spySpaceLease.mockRestore();
    }

    expect(spyCalled).toBe(true);
    expect(auditClientIpDuringSync).toBeNull();
    expect(podLeaseDuringSync).not.toBeNull();

    // If the space is no longer owned, runDetachedSpaceSync exits cleanly without throwing SpaceOwnershipLostError.
    await pod.drainSpace(sp.slug);
    await expect(gitSync.runDetachedSpaceSync(sp.slug)).resolves.toBeUndefined();
  });

  it('collab retryKeptStates binds each pending live page to its own space context even when armed from another space', async () => {
    const pod = await startActiveActivePod();
    const s1 = await storage.createSpace(`kept-s1-${randomBytes(3).toString('hex')}`, admin.id);
    const s2 = await storage.createSpace(`kept-s2-${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.push(s1.slug, s2.slug);
    await authStore.setMembership(s1.slug, admin.id, 'admin');
    await authStore.setMembership(s2.slug, admin.id, 'admin');

    const owned1 = pod.getOwnedSpace(s1.slug)!;
    const owned2 = pod.getOwnedSpace(s2.slug)!;

    let page2Id = '';
    await runWithSpaceContext({ kind: 'space', space: s2.slug, term: owned2.term, generation: owned2.generation }, async () => {
      const p2 = await storage.createPage({ space: s2.slug, parentPath: '', title: 'Kept S2 Page', kind: 'doc' });
      page2Id = p2.id;
    });

    // Open room for page2 under S2 context, edit it, and fail ydoc_state save on close so its state is kept in unstoredStates.
    await runWithSpaceContext({ kind: 'space', space: s2.slug, term: owned2.term, generation: owned2.generation }, async () => {
      await collab.ensureDocSeeded(page2Id);
      const ydoc = yws.docs.get(page2Id)!;
      expect(ydoc).toBeDefined();
      ydoc.getText('content').insert(ydoc.getText('content').length, '\nRecovered across space contexts.\n');

      const realQuery = dbPool.query;
      const querySpy = vi.spyOn(dbPool, 'query').mockImplementation((async (sql: string, params?: unknown[]) => {
        if (typeof sql === 'string' && sql.includes('ydoc_state')) {
          throw new Error('transient db outage for kept state test');
        }
        return realQuery(sql, params);
      }) as never);
      try {
        const saving = yws.getPersistence().writeState(page2Id, ydoc);
        yws.docs.delete(page2Id);
        await saving;
      } finally {
        querySpy.mockRestore();
      }
    });

    // Confirm ydoc_state does NOT yet hold the edited text before retryKeptStates runs.
    const beforeSnap = await poolQuery<{ snapshot: Buffer }>('SELECT snapshot FROM ydoc_state WHERE page_id = $1', [page2Id]);
    const beforeDoc = new Y.Doc();
    try {
      if (beforeSnap[0]) Y.applyUpdate(beforeDoc, new Uint8Array(beforeSnap[0].snapshot));
      expect(beforeDoc.getText('content').toString()).not.toContain('Recovered across space contexts.');
    } finally {
      beforeDoc.destroy();
    }

    // Now invoke retryKeptStates from INSIDE S1's spaceContextAls (simulating a timer armed by S1!).
    const errors: unknown[][] = [];
    const errSpy = vi.spyOn(console, 'error').mockImplementation((...args) => {
      errors.push(args);
    });
    try {
      await runWithSpaceContext({ kind: 'space', space: s1.slug, term: owned1.term, generation: owned1.generation }, async () => {
        await collab.retryKeptStates({ once: true });
      });
    } finally {
      errSpy.mockRestore();
    }

    // Must drain unstoredStates cleanly with zero errors (neither SpaceOwnershipLostError nor leftover kept states).
    expect(errors).toEqual([]);

    // Verify S2's edited content was persisted to disk, pages_index, and ydoc_state.
    const md = await runWithSpaceContext({ kind: 'space', space: s2.slug, term: owned2.term, generation: owned2.generation }, async () => {
      const entry = await storage.requireEntry(page2Id);
      return fs.readFile(entry.absPath, 'utf8');
    });
    expect(md).toContain('Recovered across space contexts.');

    const idxRows = await poolQuery<{ plain_text: string }>('SELECT plain_text FROM pages_index WHERE id = $1', [page2Id]);
    expect(idxRows).toHaveLength(1);
    expect(idxRows[0]!.plain_text).toContain('Recovered across space contexts.');

    const snap = await poolQuery<{ snapshot: Buffer }>('SELECT snapshot FROM ydoc_state WHERE page_id = $1', [page2Id]);
    expect(snap).toHaveLength(1);
    const checkDoc = new Y.Doc();
    try {
      Y.applyUpdate(checkDoc, new Uint8Array(snap[0]!.snapshot));
      expect(checkDoc.getText('content').toString()).toContain('Recovered across space contexts.');
    } finally {
      checkDoc.destroy();
    }
  });

  it('collab retryKeptStates backs up a deleted page under its own space context and skips when ownership is absent', async () => {
    const pod = await startActiveActivePod();
    const s1 = await storage.createSpace(`kept-del-s1-${randomBytes(3).toString('hex')}`, admin.id);
    const s2 = await storage.createSpace(`kept-del-s2-${randomBytes(3).toString('hex')}`, admin.id);
    createdSlugs.push(s1.slug, s2.slug);
    await authStore.setMembership(s1.slug, admin.id, 'admin');
    await authStore.setMembership(s2.slug, admin.id, 'admin');

    const owned1 = pod.getOwnedSpace(s1.slug)!;
    const owned2 = pod.getOwnedSpace(s2.slug)!;

    let deletedPageId = '';
    await runWithSpaceContext({ kind: 'space', space: s2.slug, term: owned2.term, generation: owned2.generation }, async () => {
      const p = await storage.createPage({ space: s2.slug, parentPath: '', title: 'Deleted Kept Page', kind: 'doc' });
      deletedPageId = p.id;

      await collab.ensureDocSeeded(deletedPageId);
      const ydoc = yws.docs.get(deletedPageId)!;
      expect(ydoc).toBeDefined();
      ydoc.getText('content').insert(ydoc.getText('content').length, '\nText preserved after deletion.\n');

      const realQuery = dbPool.query;
      const querySpy = vi.spyOn(dbPool, 'query').mockImplementation((async (sql: string, params?: unknown[]) => {
        if (typeof sql === 'string' && sql.includes('ydoc_state')) {
          throw new Error('transient db outage for deleted kept state test');
        }
        return realQuery(sql, params);
      }) as never);
      try {
        const saving = yws.getPersistence().writeState(deletedPageId, ydoc);
        yws.docs.delete(deletedPageId);
        await saving;
      } finally {
        querySpy.mockRestore();
      }

      // Delete the page while its last save is still kept in unstoredStates.
      await storage.deletePage(deletedPageId, admin.id, allowDelete);
    });

    expect(await storage.getEntry(deletedPageId)).toBeUndefined();

    // When ownership of S2 is momentarily absent, retryKeptStates skips without dropping unstoredStates.
    const origGetLease = pod.getHeldSpaceLease.bind(pod);
    const unownedSpy = vi.spyOn(pod, 'getHeldSpaceLease').mockImplementation((space) =>
      space === s2.slug ? null : origGetLease(space),
    );
    const skipErrors: unknown[][] = [];
    const skipErrSpy = vi.spyOn(console, 'error').mockImplementation((...args) => {
      skipErrors.push(args);
    });
    try {
      await collab.retryKeptStates({ once: true });
    } finally {
      unownedSpy.mockRestore();
      skipErrSpy.mockRestore();
    }
    expect(await poolQuery('SELECT id FROM page_text_backups WHERE page_id = $1', [deletedPageId])).toHaveLength(0);
    // Kept state remained in memory because S2 was skipped (once: true logs the remaining count).
    expect(skipErrors.some((args) => String(args[0]).includes('kept room state(s) could not be saved'))).toBe(true);

    // Once ownership of S2 is held, retrying from inside S1's foreign context binds S2 and writes page_text_backups under spaceTx.
    const errors: unknown[][] = [];
    const errSpy = vi.spyOn(console, 'error').mockImplementation((...args) => {
      errors.push(args);
    });
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      await runWithSpaceContext({ kind: 'space', space: s1.slug, term: owned1.term, generation: owned1.generation }, async () => {
        await collab.retryKeptStates({ once: true });
      });
    } finally {
      errSpy.mockRestore();
      warnSpy.mockRestore();
    }

    expect(errors).toEqual([]);
    const backups = await poolQuery<{ body: string; reason: string }>(
      'SELECT body, reason FROM page_text_backups WHERE page_id = $1',
      [deletedPageId],
    );
    expect(backups).toHaveLength(1);
    expect(backups[0]!.body).toContain('Text preserved after deletion.');
    expect(backups[0]!.reason).toContain('deleted');
  });
});
