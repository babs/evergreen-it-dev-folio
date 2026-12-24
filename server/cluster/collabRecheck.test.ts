/**
 * Spec 010 §§5.1 Req #4/#9, 5.2 #5, 6.2 / 010-AC3 & 010-AC6 —
 *  - Anonymous public table viewing over mTLS `/collab/<pageId>` WS relay (read-only + `makeSilentViewer`)
 *  - Restricted child under a public space rejected (`401`) on front pod WITHOUT claiming or relaying
 *  - Relayed `/collab` sockets (`session`, `share`, `public`) are judged by collabAccess.ts on the owner pod: closed with
 *    `4403` when the access notification (migration 082) or the periodic check finds less than they were given, while
 *    still-public visitors stay connected
 *  - 60 s periodic PG re-check on `/events` closing revoked sessions and disabled users with `4401`
 */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import * as decoding from 'lib0/decoding';
import * as encoding from 'lib0/encoding';
import * as syncProtocol from 'y-protocols/sync';
import * as Y from 'yjs';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WebSocket } from 'ws';
import type { User } from '../../shared/contracts.js';
import * as session from '../auth/session.js';
import * as authStore from '../auth/store.js';
import * as collab from '../collab.js';
import { poolQuery } from '../db/pool.js';
import { deleteTestSpace, setUpTestSchema } from '../db/testSchema.js';
import { ACCESS_CHANGED_CLOSE_CODE, recheckOpenSockets } from '../collabAccess.js';
import { SESSION_ENDED_CLOSE_CODE } from '../liveConnections.js';
import * as notificationsSocket from '../notifications/socket.js';
import * as pageAccess from '../pageAccess.js';
import * as shares from '../shares.js';
import * as storage from '../storage.js';
import { startTreeSignal, stopTreeSignal } from '../treeSignal.js';
import type { ClusterConfig } from './config.js';
import * as cluster from './index.js';
import type { ClusterRuntime, HeldLease } from './index.js';
import { setInternalRpcTransport, type OwnedSpaceLeaseInfo } from './internalRpc.js';
import { createInternalServer, type InternalServerHandle } from './internalServer.js';
import { loadAndValidateMtlsMaterial, MtlsManager } from './mtls.js';
import type { RelayCoordinator } from './relay.js';
import { runWithSpaceContext } from './spaceContext.js';
import type { LiveOwnerResult, OwnedSpace } from './spaceOwners.js';

const SECRET = 'test-secret-for-vitest-at-least-32-bytes';

interface IssuedLeaf {
  certPath: string;
  keyPath: string;
  certFp: string;
}

function createCertAuthorityFixture(): { dir: string; caPath: string; issueLeaf(name: string): IssuedLeaf } {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'folio-collab-mtls-'));
  const openssl = (args: string[]) => execFileSync('openssl', args, { stdio: 'pipe' });

  const caKeyPath = path.join(dir, 'ca.key');
  const caPath = path.join(dir, 'ca.crt');
  openssl([
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
    '-keyout', caKeyPath, '-out', caPath, '-days', '10', '-subj', '/CN=Folio Collab Test CA',
  ]);

  const extFile = path.join(dir, 'leaf-ext.cnf');
  writeFileSync(extFile, 'basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,clientAuth\n');

  const issueLeaf = (name: string): IssuedLeaf => {
    const keyPath = path.join(dir, `${name}.key`);
    const csrPath = path.join(dir, `${name}.csr`);
    const certPath = path.join(dir, `${name}.crt`);
    openssl([
      'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
      '-keyout', keyPath, '-out', csrPath, '-subj', `/CN=${name}.acme.example`,
    ]);
    openssl([
      'x509', '-req', '-in', csrPath, '-CA', caPath, '-CAkey', caKeyPath, '-CAcreateserial',
      '-out', certPath, '-days', '10', '-extfile', extFile,
    ]);
    const mat = loadAndValidateMtlsMaterial({ caPath, certPath, keyPath });
    return { certPath, keyPath, certFp: mat.certFp };
  };

  return { dir, caPath, issueLeaf };
}

function makeActiveActiveConfig(): ClusterConfig {
  return {
    mode: 'active-active',
    leaseTtlMs: 10_000,
    renewIntervalMs: 3_000,
    leaseMarginMs: 1_500,
    handoverTimeoutMs: 15_000,
    mountCheck: 'warn',
    codeVersion: '0.4.14',
    secretFingerprint: 'test-fp',
    internalPort: 4872,
    internalBind: '127.0.0.1',
    advertiseAddr: '127.0.0.1:4872',
    publicUrl: 'http://127.0.0.1:4870',
    trustProxyCidrs: ['127.0.0.1/32'],
    allowGitSsh: false,
    trustOperatorProxyDns: false,
    pdfMaxConcurrent: 2,
    internalAllowlist: [],
    mtls: null,
  };
}

async function upsertClusterPod(id: string, addr: string, certFp: string): Promise<void> {
  await poolQuery(
    `INSERT INTO cluster_pods (
       id, code_version, migration_count, max_migration, lease_until,
       cluster_mode, outdated, draining, fenced_at, addr, cert_fp
     )
     VALUES ($1, '0.4.14', 84, '085_cluster_active_active.sql', now() + interval '5 minutes',
             'active-active', false, false, NULL, $2, $3)
     ON CONFLICT (id) DO UPDATE SET
       lease_until = EXCLUDED.lease_until,
       fenced_at = NULL,
       draining = false,
       outdated = false,
       addr = EXCLUDED.addr,
       cert_fp = EXCLUDED.cert_fp`,
    [id, addr, certFp],
  );
}

async function upsertSpaceOwner(space: string, podId: string, term: bigint): Promise<void> {
  await poolQuery(
    `INSERT INTO space_owners (space_slug, pod_id, term, claimed_at, released_at)
     VALUES ($1, $2, $3, now(), NULL)
     ON CONFLICT (space_slug) DO UPDATE SET
       pod_id = EXCLUDED.pod_id,
       term = EXCLUDED.term,
       claimed_at = now(),
       released_at = NULL`,
    [space, podId, term.toString()],
  );
}

function connectWs(url: string, headers: Record<string, string> = {}): Promise<{ ws: WebSocket } | { rejectedStatus: number }> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, { headers });
    let settled = false;
    ws.once('open', () => {
      if (settled) return;
      settled = true;
      resolve({ ws });
    });
    ws.once('unexpected-response', (_req, res) => {
      if (settled) return;
      settled = true;
      res.resume();
      resolve({ rejectedStatus: res.statusCode ?? 0 });
    });
    ws.once('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

function waitForClose(ws: WebSocket, timeoutMs = 4_000): Promise<{ code: number; reason: string }> {
  return new Promise((resolve, reject) => {
    if (ws.readyState === WebSocket.CLOSED) {
      resolve({ code: 1006, reason: '' });
      return;
    }
    const timer = setTimeout(() => reject(new Error('timed out waiting for WebSocket close')), timeoutMs);
    ws.once('close', (code, reasonBuf) => {
      clearTimeout(timer);
      resolve({ code, reason: reasonBuf.toString('utf8') });
    });
  });
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

describe('server/cluster/collabRecheck.ts — 010-AC3 & 010-AC6', () => {
  let teardownSchema: () => Promise<void>;
  let ca: { dir: string; caPath: string; issueLeaf(name: string): IssuedLeaf };

  const podA = 'pod-collab-front-a';
  const podB = 'pod-collab-owner-b';
  let mtlsA: MtlsManager;
  let mtlsB: MtlsManager;
  let internalB: InternalServerHandle;
  let publicHttpA: http.Server;
  let publicPortA: number;

  const createdSpaces: string[] = [];
  let pubSpace: string;
  let memberSpace: string;

  let owner: User;
  let viewer: User;
  let viewerTwo: User;

  let pubTableId: string;
  let pubParentId: string;
  let pubChildId: string;
  let restrictedChildId: string;
  let memberDocId: string;

  const pubTerm = 41n;
  const memberTerm = 42n;
  const ownedByPodB = new Map<string, OwnedSpaceLeaseInfo>();
  let claimCalls = 0;
  let relayUpgradesSeenOnB = 0;

  const prevSecret = process.env.FOLIO_SECRET;

  beforeAll(async () => {
    process.env.FOLIO_SECRET = SECRET;
    teardownSchema = await setUpTestSchema();
    ca = createCertAuthorityFixture();

    const leafA = ca.issueLeaf('pod-collab-front-a');
    const leafB = ca.issueLeaf('pod-collab-owner-b');

    mtlsA = new MtlsManager({
      podId: podA,
      mtls: { caPath: ca.caPath, certPath: leafA.certPath, keyPath: leafA.keyPath },
      leaseMarginMs: 1_500,
    });
    mtlsB = new MtlsManager({
      podId: podB,
      mtls: { caPath: ca.caPath, certPath: leafB.certPath, keyPath: leafB.keyPath },
      leaseMarginMs: 1_500,
    });

    const stamp = Date.now();
    owner = await authStore.createUser({
      email: `collab-owner-${stamp}@acme.example`,
      name: 'Collab Owner',
      passwordHash: 'x',
      isAdmin: false,
    });
    viewer = await authStore.createUser({
      email: `collab-viewer-${stamp}@acme.example`,
      name: 'Collab Viewer',
      passwordHash: 'x',
      isAdmin: false,
    });
    viewerTwo = await authStore.createUser({
      email: `collab-viewer2-${stamp}@acme.example`,
      name: 'Collab Viewer Two',
      passwordHash: 'x',
      isAdmin: false,
    });

    const sPub = await storage.createSpace(`Collab Public ${stamp}`, owner.id);
    const sMem = await storage.createSpace(`Collab Member ${stamp}`, owner.id);
    pubSpace = sPub.slug;
    memberSpace = sMem.slug;
    createdSpaces.push(pubSpace, memberSpace);

    await authStore.setMembership(pubSpace, owner.id, 'admin');
    await authStore.setMembership(memberSpace, owner.id, 'admin');
    await authStore.setMembership(memberSpace, viewer.id, 'viewer');
    await authStore.setMembership(memberSpace, viewerTwo.id, 'viewer');
    await poolQuery(`UPDATE spaces SET visibility = 'public' WHERE slug = $1`, [pubSpace]);

    const pubTable = await storage.createPage({
      space: pubSpace,
      parentPath: '',
      title: 'Public Status Table',
      kind: 'table',
      columns: [{ id: 'service', name: 'Service', type: 'text' }],
    });
    pubTableId = pubTable.id;

    const pubParent = await storage.createPage({
      space: pubSpace,
      parentPath: '',
      title: 'Public Section',
      kind: 'doc',
    });
    await storage.writeDocBody(pubParent.id, '# Public Section\n\nPublic section root.');
    pubParentId = pubParent.id;
    const pubParentEntry = await storage.requireEntry(pubParentId);
    const pubParentDir = storage.relPathStem(pubParentEntry.relPath, pubParentEntry.kind);

    const pubChild = await storage.createPage({
      space: pubSpace,
      parentPath: pubParentDir,
      title: 'Public Child',
      kind: 'doc',
    });
    await storage.writeDocBody(pubChild.id, '# Public Child\n\nOpen child page.');
    pubChildId = pubChild.id;

    const restrictedChild = await storage.createPage({
      space: pubSpace,
      parentPath: pubParentDir,
      title: 'Private Child',
      kind: 'doc',
    });
    await storage.writeDocBody(restrictedChild.id, '# Private Child\n\nRestricted child page.');
    restrictedChildId = restrictedChild.id;
    await pageAccess.setAccess(owner, await storage.requireEntry(restrictedChildId), 'restricted', []);

    const memberDoc = await storage.createPage({
      space: memberSpace,
      parentPath: '',
      title: 'Team Notes',
      kind: 'doc',
    });
    await storage.writeDocBody(memberDoc.id, '# Team Notes\n\nInternal notes.');
    memberDocId = memberDoc.id;

    ownedByPodB.set(pubSpace, { term: pubTerm, generation: 1 });
    ownedByPodB.set(memberSpace, { term: memberTerm, generation: 2 });

    internalB = createInternalServer({
      mtls: mtlsB,
      podId: podB,
      secretOverride: SECRET,
      onCollabUpgrade: async (req, socket, head, meta) => {
        relayUpgradesSeenOnB += 1;
        await collab.handleInternalCollabUpgrade(req, socket, head, meta, {
          getOwnedSpaceLease: (space) => ownedByPodB.get(space) ?? null,
        });
      },
    });
    await internalB.listen(0, '127.0.0.1');
    const addrB = `127.0.0.1:${internalB.address()!.port}`;

    await upsertClusterPod(podA, '127.0.0.1:49992', leafA.certFp);
    await upsertClusterPod(podB, addrB, leafB.certFp);
    await upsertSpaceOwner(pubSpace, podB, pubTerm);
    await upsertSpaceOwner(memberSpace, podB, memberTerm);

    const coordinatorA: RelayCoordinator = {
      podId: podA,
      async resolveLiveOwner(space: string): Promise<LiveOwnerResult> {
        const lease = ownedByPodB.get(space);
        if (lease) {
          return {
            status: 'live',
            podId: podB,
            addr: addrB,
            certFp: leafB.certFp,
            prevCertFp: null,
            certRotatedAt: null,
            term: lease.term,
          };
        }
        return { status: 'unowned' };
      },
      async waitForOwnerChange(space: string): Promise<LiveOwnerResult> {
        return this.resolveLiveOwner(space, { bypassCache: true });
      },
      invalidateOwnerCache(): void {},
      async acquireSpace(space: string): Promise<OwnedSpace> {
        claimCalls += 1;
        throw new Error(`unexpected acquireSpace(${space})`);
      },
    };

    const runtime: ClusterRuntime = {
      state: 'ready',
      podId: podA,
      isServing: () => true,
      getHeldLease: () => ({ podId: podA, term: 1n, generation: 1 }),
      getHeldPodLease: () => ({ podId: podA, term: 1n, generation: 1 }),
      getHeldSpaceLease: (space: string): HeldLease | null => {
        const b = ownedByPodB.get(space);
        return b ? { podId: podB, term: b.term, generation: b.generation } : null;
      },
      isSpaceOwned: (space: string) => ownedByPodB.has(space),
      fencePod: () => undefined,
    };

    cluster.configureCluster(makeActiveActiveConfig());
    cluster.setClusterRuntime(runtime);
    setInternalRpcTransport({ mtls: mtlsA, coordinator: coordinatorA, secretOverride: SECRET });

    // The real LISTEN connection. The timer behind it is kept short for what no trigger sees (a session revoked on another pod).
    vi.stubEnv('FOLIO_CLUSTER_ALLOW_TEST_FAILPOINTS', '1');
    vi.stubEnv('FOLIO_CLUSTER_TEST_RECHECK_INTERVAL_MS', '50');
    await startTreeSignal();
    notificationsSocket.setEventsRecheckIntervalForTests(50);

    publicHttpA = http.createServer((_req, res) => {
      res.statusCode = 404;
      res.end();
    });
    collab.attachToServer(publicHttpA, {
      clusterRelay: { mtls: mtlsA, coordinator: coordinatorA, secretOverride: SECRET },
    });
    notificationsSocket.attachToServer(publicHttpA);
    await new Promise<void>((resolve) => publicHttpA.listen(0, '127.0.0.1', () => resolve()));
    publicPortA = (publicHttpA.address() as AddressInfo).port;
  });

  afterAll(async () => {
    await stopTreeSignal();
    vi.unstubAllEnvs();
    notificationsSocket.setEventsRecheckIntervalForTests(60_000);
    notificationsSocket.closeAll(true);
    collab.fenceAllRooms();
    setInternalRpcTransport(null);
    cluster.setClusterRuntime(null);
    cluster.configureCluster(null);
    if (prevSecret === undefined) delete process.env.FOLIO_SECRET;
    else process.env.FOLIO_SECRET = prevSecret;
    await new Promise<void>((resolve) => publicHttpA?.close(() => resolve()));
    await internalB?.close().catch(() => undefined);
    mtlsA?.close();
    mtlsB?.close();
    for (const s of createdSpaces) {
      await deleteTestSpace(s).catch(() => undefined);
    }
    await teardownSchema?.().catch(() => undefined);
    if (ca?.dir) rmSync(ca.dir, { recursive: true, force: true });
  });

  it('010-AC3 & 010-AC6: anonymous visitor connects to public table via mTLS WS relay (read-only makeSilentViewer) while restricted child is rejected 401 on front pod without claiming', async () => {
    claimCalls = 0;
    const beforeUpgrades = relayUpgradesSeenOnB;

    // (b) Restricted child in the same public space -> rejected 401 on podA without claiming or relaying!
    const restrictedRes = await connectWs(`ws://127.0.0.1:${publicPortA}/collab/${restrictedChildId}`);
    expect('rejectedStatus' in restrictedRes ? restrictedRes.rejectedStatus : 0).toBe(401);
    expect(claimCalls).toBe(0);
    expect(relayUpgradesSeenOnB).toBe(beforeUpgrades);

    // (a) Published public table -> relays via mTLS to podB, streams read-only state, and drops edits via makeSilentViewer!
    const pubRes = await connectWs(`ws://127.0.0.1:${publicPortA}/collab/${pubTableId}?tableOrder=rank`);
    expect('ws' in pubRes).toBe(true);
    const ws = (pubRes as { ws: WebSocket }).ws;
    expect(relayUpgradesSeenOnB).toBe(beforeUpgrades + 1);

    try {
      const clientDoc = new Y.Doc();
      let receivedSyncStep2 = false;
      let receivedAwareness = false;

      ws.on('message', (data: Buffer) => {
        const bytes = new Uint8Array(data);
        const dec = decoding.createDecoder(bytes);
        const msgType = decoding.readVarUint(dec);
        if (msgType === 1) {
          receivedAwareness = true;
          return;
        }
        if (msgType === 0) {
          const enc = encoding.createEncoder();
          encoding.writeVarUint(enc, 0);
          const syncType = syncProtocol.readSyncMessage(dec, enc, clientDoc, 'server');
          if (syncType === 1) receivedSyncStep2 = true;
          if (encoding.length(enc) > 1) ws.send(encoding.toUint8Array(enc));
        }
      });

      // Send Sync Step 1 so owner responds with Sync Step 2 containing the table doc.
      const step1 = encoding.createEncoder();
      encoding.writeVarUint(step1, 0);
      syncProtocol.writeSyncStep1(step1, clientDoc);
      ws.send(encoding.toUint8Array(step1));

      for (let i = 0; i < 40 && !receivedSyncStep2; i += 1) await sleep(25);
      expect(receivedSyncStep2).toBe(true);
      // makeSilentViewer drops outbound awareness too.
      expect(receivedAwareness).toBe(false);

      // Attempt to inject a malicious Yjs update frame from the anonymous visitor.
      const attackDoc = new Y.Doc();
      attackDoc.getText('content').insert(0, 'UNAUTHORIZED_EDIT');
      const updateBytes = Y.encodeStateAsUpdate(attackDoc);
      const updEnc = encoding.createEncoder();
      encoding.writeVarUint(updEnc, 0);
      syncProtocol.writeUpdate(updEnc, updateBytes);
      ws.send(encoding.toUint8Array(updEnc));

      await sleep(100);
      // Owner room must not contain the unauthorized edit.
      expect(collab.getLiveText(pubTableId) ?? '').not.toContain('UNAUTHORIZED_EDIT');
    } finally {
      ws.close();
      await waitForClose(ws).catch(() => undefined);
    }
  });

  it('010-AC3 & 010-AC6: recheck keeps still-public visitor connected and closes with 4403 when space turns private or page/ancestor is restricted', async () => {
    // Connect anonymous visitor to public child page.
    const res1 = await connectWs(`ws://127.0.0.1:${publicPortA}/collab/${pubChildId}`);
    expect('ws' in res1).toBe(true);
    const ws1 = (res1 as { ws: WebSocket }).ws;

    // Wait across several 50 ms periodic recheck ticks: still-public visitor MUST stay connected!
    await recheckOpenSockets();
    await sleep(180);
    expect(ws1.readyState).toBe(WebSocket.OPEN);

    // Restrict the ancestor folder -> the recheck MUST close the socket with 4403!
    const closePromise1 = waitForClose(ws1);
    await pageAccess.setAccess(owner, await storage.requireEntry(pubParentId), 'restricted', []);
    const closed1 = await closePromise1;
    expect(closed1.code).toBe(ACCESS_CHANGED_CLOSE_CODE);

    // Unrestrict ancestor, reconnect anonymous visitor, then turn entire space private -> 4403!
    await pageAccess.setAccess(owner, await storage.requireEntry(pubParentId), 'space', []);
    const res2 = await connectWs(`ws://127.0.0.1:${publicPortA}/collab/${pubChildId}`);
    expect('ws' in res2).toBe(true);
    const ws2 = (res2 as { ws: WebSocket }).ws;

    await sleep(120);
    expect(ws2.readyState).toBe(WebSocket.OPEN);

    const closePromise2 = waitForClose(ws2);
    await poolQuery(`UPDATE spaces SET visibility = 'private' WHERE slug = $1`, [pubSpace]);
    const closed2 = await closePromise2;
    expect(closed2.code).toBe(ACCESS_CHANGED_CLOSE_CODE);

    // Restore public visibility for clean teardown.
    await poolQuery(`UPDATE spaces SET visibility = 'public' WHERE slug = $1`, [pubSpace]);
  });

  it('010-AC3: a public page that leaves the index closes the relayed socket of an anonymous visitor with 4403', async () => {
    const page = await runWithSpaceContext({ kind: 'space', space: pubSpace, term: pubTerm, generation: 1 }, () =>
      storage.createPage({ space: pubSpace, parentPath: '', title: 'Public Notice', kind: 'doc' }),
    );
    const upgrades = relayUpgradesSeenOnB;
    const res = await connectWs(`ws://127.0.0.1:${publicPortA}/collab/${page.id}`);
    expect('ws' in res).toBe(true);
    const ws = (res as { ws: WebSocket }).ws;
    expect(relayUpgradesSeenOnB).toBe(upgrades + 1);
    await sleep(120);
    expect(ws.readyState).toBe(WebSocket.OPEN);

    const closed = waitForClose(ws);
    await poolQuery('DELETE FROM pages_index WHERE id = $1', [page.id]);
    expect((await closed).code).toBe(ACCESS_CHANGED_CLOSE_CODE);
  });

  it('010-AC3: a revocation or a disabled user closes /collab session & share sockets (4403) and /events sockets (4401)', async () => {
    // 1. /collab session socket: revoke session directly in PG (simulating revocation on another pod) -> 4403, and the client's reconnect is answered 401.
    const sessionToken1 = (await authStore.createSession(viewer.id)).token;
    const collabRes1 = await connectWs(`ws://127.0.0.1:${publicPortA}/collab/${memberDocId}`, {
      cookie: `${session.SESSION_COOKIE_NAME}=${sessionToken1}`,
    });
    expect('ws' in collabRes1).toBe(true);
    const collabWs1 = (collabRes1 as { ws: WebSocket }).ws;
    await sleep(120);
    expect(collabWs1.readyState).toBe(WebSocket.OPEN);

    const collabClose1 = waitForClose(collabWs1);
    await poolQuery('DELETE FROM sessions WHERE user_id = $1', [viewer.id]);
    expect((await collabClose1).code).toBe(ACCESS_CHANGED_CLOSE_CODE);

    // 2. /collab share-link socket: revoke share directly in PG -> 4403.
    const share = await shares.createShareLink(memberDocId, owner.id, 'view', `http://127.0.0.1:${publicPortA}`);
    const shareToken = share.url.split('/share/')[1]!;
    const shareRes = await connectWs(
      `ws://127.0.0.1:${publicPortA}/collab/${memberDocId}?share=${encodeURIComponent(shareToken)}`,
    );
    expect('ws' in shareRes).toBe(true);
    const shareWs = (shareRes as { ws: WebSocket }).ws;
    await sleep(120);
    expect(shareWs.readyState).toBe(WebSocket.OPEN);

    const shareClose = waitForClose(shareWs);
    await poolQuery('DELETE FROM share_links WHERE id = $1', [share.id]);
    expect((await shareClose).code).toBe(ACCESS_CHANGED_CLOSE_CODE);

    // 3. /events socket: revoke session in PG -> 4401.
    const eventsToken1 = (await authStore.createSession(viewer.id)).token;
    const eventsRes1 = await connectWs(`ws://127.0.0.1:${publicPortA}/events`, {
      cookie: `${session.SESSION_COOKIE_NAME}=${eventsToken1}`,
    });
    expect('ws' in eventsRes1).toBe(true);
    const eventsWs1 = (eventsRes1 as { ws: WebSocket }).ws;
    await sleep(120);
    expect(eventsWs1.readyState).toBe(WebSocket.OPEN);

    const eventsClose1 = waitForClose(eventsWs1);
    await poolQuery('DELETE FROM sessions WHERE user_id = $1', [viewer.id]);
    expect((await eventsClose1).code).toBe(SESSION_ENDED_CLOSE_CODE);

    // 4. /events socket + /collab socket: disabling user in PG -> BOTH close!
    const token2 = (await authStore.createSession(viewerTwo.id)).token;
    const eventsRes2 = await connectWs(`ws://127.0.0.1:${publicPortA}/events`, {
      cookie: `${session.SESSION_COOKIE_NAME}=${token2}`,
    });
    const collabRes2 = await connectWs(`ws://127.0.0.1:${publicPortA}/collab/${memberDocId}`, {
      cookie: `${session.SESSION_COOKIE_NAME}=${token2}`,
    });
    expect('ws' in eventsRes2).toBe(true);
    expect('ws' in collabRes2).toBe(true);
    const eventsWs2 = (eventsRes2 as { ws: WebSocket }).ws;
    const collabWs2 = (collabRes2 as { ws: WebSocket }).ws;

    await sleep(120);
    expect(eventsWs2.readyState).toBe(WebSocket.OPEN);
    expect(collabWs2.readyState).toBe(WebSocket.OPEN);

    const eventsClose2 = waitForClose(eventsWs2);
    const collabClose2 = waitForClose(collabWs2);
    await poolQuery('UPDATE users SET disabled = true WHERE id = $1', [viewerTwo.id]);
    expect((await eventsClose2).code).toBe(SESSION_ENDED_CLOSE_CODE);
    // Whichever notices first: the ended session (4401) or the withdrawn access (4403).
    expect([SESSION_ENDED_CLOSE_CODE, ACCESS_CHANGED_CLOSE_CODE]).toContain((await collabClose2).code);

    // 5. High #1: Editor downgraded to viewer -> writable /collab socket closes with 4403 so client reconnects read-only!
    const editorUser = await authStore.createUser({
      email: `collab-downgrade-${Date.now()}@acme.example`,
      name: 'Collab Editor',
      passwordHash: 'x',
      isAdmin: false,
    });
    await authStore.setMembership(memberSpace, editorUser.id, 'editor');
    const editorToken = (await authStore.createSession(editorUser.id)).token;
    const editorRes = await connectWs(`ws://127.0.0.1:${publicPortA}/collab/${memberDocId}`, {
      cookie: `${session.SESSION_COOKIE_NAME}=${editorToken}`,
    });
    expect('ws' in editorRes).toBe(true);
    const editorWs = (editorRes as { ws: WebSocket }).ws;
    await sleep(120);
    expect(editorWs.readyState).toBe(WebSocket.OPEN);

    const editorDowngradeClose = waitForClose(editorWs);
    await authStore.setMembership(memberSpace, editorUser.id, 'viewer');
    expect((await editorDowngradeClose).code).toBe(ACCESS_CHANGED_CLOSE_CODE);

    // High #1: Edit share downgraded to view mode -> writable share socket closes with 4403!
    const editShare = await shares.createShareLink(memberDocId, owner.id, 'edit', `http://127.0.0.1:${publicPortA}`);
    const editShareToken = editShare.url.split('/share/')[1]!;
    const editShareRes = await connectWs(
      `ws://127.0.0.1:${publicPortA}/collab/${memberDocId}?share=${encodeURIComponent(editShareToken)}`,
    );
    expect('ws' in editShareRes).toBe(true);
    const editShareWs = (editShareRes as { ws: WebSocket }).ws;
    await sleep(120);
    expect(editShareWs.readyState).toBe(WebSocket.OPEN);

    const editShareClose = waitForClose(editShareWs);
    await poolQuery(`UPDATE share_links SET mode = 'view' WHERE id = $1`, [editShare.id]);
    expect((await editShareClose).code).toBe(ACCESS_CHANGED_CLOSE_CODE);

    // Low #11: Malformed percent-encoding in /collab/<pageId> returns HTTP 400 cleanly.
    const badEncodingRes = await connectWs(`ws://127.0.0.1:${publicPortA}/collab/%E0%A4%A`);
    expect('rejectedStatus' in badEncodingRes ? badEncodingRes.rejectedStatus : 0).toBe(400);
  });
});
