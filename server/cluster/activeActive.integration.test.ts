/**
 * Real two-pod Active/Active clustering integration tests (issue #39, stage 3, Spec 010-AC6 & 010-AC11):
 * spawns two independent Folio server processes (Pod A and Pod B) sharing one PostgreSQL schema and one
 * throwaway data/ directory, communicating over real mTLS + HMAC internal HTTP/WebSocket listeners.
 *
 *   1. Isolated 2-pod /collab WS relay & zero-interruption SIGTERM failover (S2 stays connected while S1 fails over)
 *   2. Anonymous public table viewing over non-owner WS relay (makeSilentViewer) & 4403 revocation
 *   3. Public SEO fail-closed pre-scan, post-scan unlisted/seo_image/"llms": false, & spaces.git_conflicts filtering
 *   4. Cross-pod HTTP relay (POST /api/pages, GET /files/:space/*), front-pod authz on resolve-conflict, zero 421 leakage
 */
import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import * as fs from 'node:fs/promises';
import * as http from 'node:http';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import * as decoding from 'lib0/decoding';
import * as encoding from 'lib0/encoding';
import * as syncProtocol from 'y-protocols/sync';
import * as WS from 'ws';
import * as Y from 'yjs';
import { WebsocketProvider } from 'y-websocket';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { setUpTestSchema } from '../db/testSchema.js';
import { query, queryOne } from '../db/pool.js';
import * as authStore from '../auth/store.js';
import { SESSION_COOKIE_NAME } from '../auth/session.js';
import type { ApiTokenScope } from '../../shared/contracts.js';

const WORKTREE = path.resolve(import.meta.dirname, '../..');
const DB_URL = new URL(process.env.DATABASE_URL ?? 'postgres://folio:folio@localhost:5490/folio');
const SECRET = 'active-active-test-secret-of-32-bytes-or-more';
const TTL = 4_000;

let teardownSchema: () => Promise<void>;
let rootDir: string;
let appDir: string;
let logDir: string;
let certDir: string;
let caPath: string;
let caKeyPath: string;
let extFile: string;

let adminId: string;
let adminCookie: string;
let editorId: string;
let editorPat: string;
let outsiderAdminId: string;
let outsiderAdminCookie: string;
let outsiderAdminPat: string;
let viewerId: string;
let viewerCookie: string;

const externalStatuses: number[] = [];

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function waitFor<T>(
  fn: () => Promise<T | undefined | false> | T | undefined | false,
  timeoutMs: number,
  label: string,
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const v = await fn();
    if (v) return v as T;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`);
    await sleep(100);
  }
}

async function freePort(): Promise<number> {
  const s = net.createServer();
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  const port = (s.address() as net.AddressInfo).port;
  await new Promise<void>((r) => s.close(() => r()));
  return port;
}

function issuePodCert(name: string): { certPath: string; keyPath: string } {
  const openssl = (args: string[]) => execFileSync('openssl', args, { stdio: 'pipe' });
  const keyPath = path.join(certDir, `${name}.key`);
  const csrPath = path.join(certDir, `${name}.csr`);
  const certPath = path.join(certDir, `${name}.crt`);
  openssl([
    'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
    '-keyout', keyPath, '-out', csrPath, '-subj', `/CN=${name}.acme.example`,
  ]);
  openssl([
    'x509', '-req', '-in', csrPath, '-CA', caPath, '-CAkey', caKeyPath, '-CAcreateserial',
    '-out', certPath, '-days', '10', '-extfile', extFile,
  ]);
  return { certPath, keyPath };
}

interface Pod {
  name: string;
  port: number;
  internalPort: number;
  podId: string;
  child: ChildProcess;
  log: string;
  exited: Promise<number | null>;
}

const pods: Pod[] = [];

async function readyz(p: Pod): Promise<{ status: number; body: { ok?: boolean; podId?: string; state?: string } } | null> {
  try {
    const res = await fetch(`http://127.0.0.1:${p.port}/readyz`, { signal: AbortSignal.timeout(3_000) });
    return { status: res.status, body: (await res.json()) as { ok?: boolean; podId?: string; state?: string } };
  } catch {
    return null;
  }
}

async function startPod(
  name: string,
  extraEnv: Record<string, string> = {},
  opts: {
    waitForState?: 'ready' | 'outdated';
    internalPort?: number;
    cert?: { certPath: string; keyPath: string };
  } = {},
): Promise<Pod> {
  const port = await freePort();
  const internalPort = opts.internalPort ?? (await freePort());
  const { certPath, keyPath } = opts.cert ?? issuePodCert(name);
  const log = path.join(logDir, `${name}.log`);
  const out = createWriteStream(log);
  const child = spawn(process.execPath, ['--import', 'tsx', 'server/index.ts'], {
    cwd: appDir,
    env: {
      PATH: process.env.PATH,
      HOME: process.env.HOME,
      TMPDIR: process.env.TMPDIR ?? os.tmpdir(),
      NODE_ENV: 'production',
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_CONFIG_NOSYSTEM: '1',
      PORT: String(port),
      DATABASE_URL: DB_URL.toString(),
      DB_SCHEMA: process.env.DB_SCHEMA!,
      REDIS_URL: process.env.REDIS_URL ?? 'redis://localhost:6390',
      PUBLIC_URL: 'http://folio.example.com',
      TRUST_PROXY: '127.0.0.1/32',
      FOLIO_SECRET: SECRET,
      FOLIO_CLUSTER_MODE: 'active-active',
      FOLIO_CLUSTER_INTERNAL_PORT: String(internalPort),
      FOLIO_CLUSTER_INTERNAL_BIND: '127.0.0.1',
      FOLIO_CLUSTER_ADVERTISE_ADDR: `127.0.0.1:${internalPort}`,
      FOLIO_CLUSTER_ALLOW_LOOPBACK_ADDR: '1',
      FOLIO_CLUSTER_MTLS_CA: caPath,
      FOLIO_CLUSTER_MTLS_CERT: certPath,
      FOLIO_CLUSTER_MTLS_KEY: keyPath,
      FOLIO_CLUSTER_LEASE_TTL_MS: String(TTL),
      FOLIO_CLUSTER_RENEW_INTERVAL_MS: '800',
      FOLIO_CLUSTER_LEASE_MARGIN_MS: '1000',
      FOLIO_CLUSTER_HANDOVER_TIMEOUT_MS: '10000',
      FOLIO_CLUSTER_MOUNT_CHECK: 'warn',
      FOLIO_CLUSTER_ALLOW_TEST_FAILPOINTS: '1',
      FOLIO_CLUSTER_TEST_RECHECK_INTERVAL_MS: '100',
      ...extraEnv,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout!.pipe(out);
  child.stderr!.pipe(out);
  const exited = new Promise<number | null>((r) => child.once('exit', (code) => r(code)));
  const pod: Pod = { name, port, internalPort, podId: '', child, log, exited };
  pods.push(pod);

  const wantState = opts.waitForState ?? 'ready';
  const ready = await waitFor(async () => {
    const r = await readyz(pod);
    if (wantState === 'outdated') {
      return r?.status === 503 && r.body.state === 'outdated' && r.body.podId ? r : undefined;
    }
    return r?.status === 200 && r.body.podId ? r : undefined;
  }, 60_000, `${name} /readyz ${wantState}`);
  pod.podId = ready.body.podId!;
  return pod;
}

async function stopPod(p: Pod, signal: NodeJS.Signals): Promise<void> {
  if (p.child.exitCode !== null || p.child.signalCode !== null) return;
  process.kill(p.child.pid!, signal);
  await Promise.race([p.exited, sleep(20_000)]);
}

async function rawFetch(
  p: Pod,
  method: string,
  url: string,
  opts: { cookie?: string; pat?: string; headers?: Record<string, string>; body?: string | FormData } = {},
): Promise<{ status: number; text: string; headers: Headers }> {
  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  if (opts.cookie) headers.cookie = opts.cookie;
  if (opts.pat) headers.authorization = `Bearer ${opts.pat}`;
  const res = await fetch(`http://127.0.0.1:${p.port}${url}`, {
    method,
    headers,
    body: opts.body,
    signal: AbortSignal.timeout(30_000),
  });
  externalStatuses.push(res.status);
  return { status: res.status, text: await res.text(), headers: res.headers };
}

async function api<T = unknown>(
  p: Pod,
  method: string,
  url: string,
  body?: unknown,
  auth: { cookie?: string; pat?: string } = { cookie: adminCookie },
): Promise<{ status: number; json: T }> {
  const res = await rawFetch(p, method, url, {
    ...auth,
    headers: body !== undefined ? { 'content-type': 'application/json' } : {},
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, json: (res.text ? JSON.parse(res.text) : null) as T };
}

async function spaceOwnerPodId(space: string): Promise<string | null> {
  const row = await queryOne<{ pod_id: string | null }>('SELECT pod_id FROM space_owners WHERE space_slug = $1', [space]);
  return row?.pod_id ?? null;
}

function cookieSocket(cookieHeader: string): typeof WS.WebSocket {
  return class extends WS.WebSocket {
    constructor(url: string, protocols?: string | string[]) {
      super(url, protocols, { headers: { cookie: cookieHeader } });
    }
  } as unknown as typeof WS.WebSocket;
}

function connectCollab(p: Pod, pageId: string, doc: Y.Doc, cookieHeader: string): WebsocketProvider {
  return new WebsocketProvider(`ws://127.0.0.1:${p.port}/collab`, pageId, doc, {
    WebSocketPolyfill: cookieSocket(cookieHeader) as never,
    disableBc: true,
  });
}

async function synced(provider: WebsocketProvider): Promise<void> {
  await waitFor(() => provider.synced, 15_000, 'collab sync');
}

function openRawWs(url: string, headers: Record<string, string> = {}): Promise<{
  ws?: WS.WebSocket;
  statusCode?: number;
}> {
  return new Promise((resolve) => {
    const ws = new WS.WebSocket(url, { headers });
    let settled = false;
    ws.once('open', () => {
      if (settled) return;
      settled = true;
      resolve({ ws, statusCode: 101 });
    });
    ws.once('unexpected-response', (_req, res) => {
      if (settled) return;
      settled = true;
      res.resume();
      resolve({ statusCode: res.statusCode ?? 0 });
    });
    ws.once('error', () => {
      if (settled) return;
      settled = true;
      resolve({ statusCode: 0 });
    });
  });
}

function sendYjsSyncStep1(ws: WS.WebSocket, doc: Y.Doc): void {
  const enc = encoding.createEncoder();
  encoding.writeVarUint(enc, 0); // messageSync
  syncProtocol.writeSyncStep1(enc, doc);
  ws.send(encoding.toUint8Array(enc));
}

function sendYjsUpdate(ws: WS.WebSocket, update: Uint8Array): void {
  const enc = encoding.createEncoder();
  encoding.writeVarUint(enc, 0); // messageSync
  syncProtocol.writeUpdate(enc, update);
  ws.send(encoding.toUint8Array(enc));
}

async function waitForWsClose(ws: WS.WebSocket, timeoutMs: number): Promise<number> {
  if (ws.readyState === WS.WebSocket.CLOSED) return -1;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`timed out after ${timeoutMs} ms waiting for WS close`)), timeoutMs);
    ws.once('close', (code) => {
      clearTimeout(timer);
      resolve(code);
    });
  });
}

async function dumpLogs(): Promise<void> {
  for (const p of pods) {
    const text = await fs.readFile(p.log, 'utf8').catch(() => '');
    // eslint-disable-next-line no-console
    console.log(`----- ${p.name} (port=${p.port} int=${p.internalPort} pod=${p.podId}) -----\n${text.split('\n').slice(-80).join('\n')}`);
  }
}

beforeAll(async () => {
  teardownSchema = await setUpTestSchema();
  rootDir = await fs.mkdtemp(path.join(os.tmpdir(), 'folio-aa-int-'));
  appDir = path.join(rootDir, 'app');
  logDir = path.join(rootDir, 'logs');
  certDir = path.join(rootDir, 'certs');
  await fs.mkdir(logDir, { recursive: true });
  await fs.mkdir(certDir, { recursive: true });
  await fs.mkdir(appDir, { recursive: true });

  for (const d of ['server', 'db', 'shared']) {
    await fs.cp(path.join(WORKTREE, d), path.join(appDir, d), { recursive: true });
  }
  await fs.mkdir(path.join(appDir, 'web'), { recursive: true });
  await fs.symlink(path.join(WORKTREE, 'web', 'dist'), path.join(appDir, 'web', 'dist'));
  for (const f of ['package.json', 'tsconfig.json', 'tsconfig.node.json']) {
    await fs.copyFile(path.join(WORKTREE, f), path.join(appDir, f));
  }
  await fs.symlink(path.join(WORKTREE, 'node_modules'), path.join(appDir, 'node_modules'));

  // Ephemeral test CA + leaf extension profile (serverAuth + clientAuth + loopback SAN).
  caKeyPath = path.join(certDir, 'ca.key');
  caPath = path.join(certDir, 'ca.crt');
  execFileSync(
    'openssl',
    [
      'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
      '-keyout', caKeyPath, '-out', caPath, '-days', '10', '-subj', '/CN=Folio ActiveActive Test CA',
    ],
    { stdio: 'pipe' },
  );
  extFile = path.join(certDir, 'leaf-ext.cnf');
  await fs.writeFile(
    extFile,
    'basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n',
    'utf8',
  );

  const suffix = randomBytes(4).toString('hex');
  const admin = await authStore.createUser({ email: `admin-${suffix}@example.com`, name: 'Admin User', passwordHash: 'x', isAdmin: true });
  adminId = admin.id;
  adminCookie = `${SESSION_COOKIE_NAME}=${(await authStore.createSession(admin.id)).token}`;

  const editor = await authStore.createUser({ email: `editor-${suffix}@example.com`, name: 'Editor User', passwordHash: 'x', isAdmin: false });
  editorId = editor.id;
  editorPat = (await authStore.createApiToken(editor.id, 'editor-pat', ['read', 'write'] as ApiTokenScope[])).token;

  const outsider = await authStore.createUser({ email: `outsider-${suffix}@example.com`, name: 'Outsider Admin', passwordHash: 'x', isAdmin: true });
  outsiderAdminId = outsider.id;
  outsiderAdminCookie = `${SESSION_COOKIE_NAME}=${(await authStore.createSession(outsider.id)).token}`;
  outsiderAdminPat = (await authStore.createApiToken(outsider.id, 'outsider-pat', ['read', 'write'] as ApiTokenScope[])).token;

  const viewer = await authStore.createUser({ email: `viewer-${suffix}@example.com`, name: 'Viewer User', passwordHash: 'x', isAdmin: false });
  viewerId = viewer.id;
  viewerCookie = `${SESSION_COOKIE_NAME}=${(await authStore.createSession(viewer.id)).token}`;
}, 120_000);

afterAll(async () => {
  try {
    for (const p of pods) {
      if (p.child.exitCode === null && p.child.signalCode === null && p.child.pid) {
        try {
          process.kill(p.child.pid, 'SIGKILL');
        } catch {
          // Process may have exited between the status check and kill.
        }
        await Promise.race([p.exited, sleep(5_000)]);
      }
    }
    for (const p of pods) expect(p.child.exitCode !== null || p.child.signalCode !== null).toBe(true);
    if (teardownSchema) await teardownSchema();
  } finally {
    if (rootDir) await fs.rm(rootDir, { recursive: true, force: true }).catch(() => undefined);
  }
}, 60_000);

afterEach(async (ctx) => {
  if (ctx.task.result?.state === 'fail') await dumpLogs();
});

describe('two-pod active-active integration (010-AC6, 010-AC11)', () => {
  let podA: Pod;
  let podB: Pod;

  it('010-AC6: boots two ready active-active pods and isolates /collab WS relay + zero-interruption SIGTERM failover', async () => {
    podA = await startPod('pod-a1');
    podB = await startPod('pod-b1');

    // Create S1 on Pod B (Pod B owns S1) and S2 on Pod A (Pod A owns S2).
    const s1Res = await api<{ slug: string }>(podB, 'POST', '/api/spaces', { name: `Space One ${randomBytes(2).toString('hex')}` });
    expect(s1Res.status).toBeLessThan(300);
    const s1 = s1Res.json.slug;

    const s2Res = await api<{ slug: string }>(podA, 'POST', '/api/spaces', { name: `Space Two ${randomBytes(2).toString('hex')}` });
    expect(s2Res.status).toBeLessThan(300);
    const s2 = s2Res.json.slug;

    expect(await spaceOwnerPodId(s1)).toBe(podB.podId);
    expect(await spaceOwnerPodId(s2)).toBe(podA.podId);

    const s1Page = await api<{ id: string }>(podB, 'POST', '/api/pages', { space: s1, parentPath: '', title: 'Relay Doc', kind: 'doc' });
    expect(s1Page.status).toBeLessThan(300);
    const s1DocId = s1Page.json.id;

    const s2Page = await api<{ id: string }>(podA, 'POST', '/api/pages', { space: s2, parentPath: '', title: 'Local Doc', kind: 'doc' });
    expect(s2Page.status).toBeLessThan(300);
    const s2DocId = s2Page.json.id;

    // Two WS clients connect to S1 through non-owner Pod A (relayed over mTLS WS to Pod B).
    const doc1 = new Y.Doc();
    const doc2 = new Y.Doc();
    const p1 = connectCollab(podA, s1DocId, doc1, adminCookie);
    const p2 = connectCollab(podA, s1DocId, doc2, adminCookie);
    await Promise.all([synced(p1), synced(p2)]);

    // Third WS client edits S2 directly on Pod A and monitors for ANY disconnect.
    const docS2 = new Y.Doc();
    const pS2 = connectCollab(podA, s2DocId, docS2, adminCookie);
    await synced(pS2);
    let s2CloseCount = 0;
    const s2Ws = pS2.ws;
    expect(s2Ws).toBeTruthy();
    s2Ws!.addEventListener('close', () => {
      s2CloseCount += 1;
    });

    // Confirm S1 is still owned by Pod B (Pod A relayed without claiming).
    expect(await spaceOwnerPodId(s1)).toBe(podB.podId);

    // Concurrent edits from both S1 relayed clients converge with zero duplication.
    const t1 = doc1.getText('content');
    const t2 = doc2.getText('content');
    doc1.transact(() => t1.insert(t1.length, '\nEdit from relayed client one.\n'));
    doc2.transact(() => t2.insert(t2.length, '\nEdit from relayed client two.\n'));

    await waitFor(
      () =>
        t1.toString() === t2.toString() &&
        t1.toString().includes('Edit from relayed client one.') &&
        t1.toString().includes('Edit from relayed client two.'),
      15_000,
      'S1 relayed clients converged',
    );
    const expectedS1 = t1.toString();
    expect(expectedS1.split('Edit from relayed client one.').length).toBe(2);
    expect(expectedS1.split('Edit from relayed client two.').length).toBe(2);

    // S2 client also writes before failover.
    const tS2 = docS2.getText('content');
    docS2.transact(() => tS2.insert(tS2.length, '\nS2 edit before peer SIGTERM.\n'));

    await sleep(1_500); // past write debounce so both rooms flush cleanly

    // Graceful SIGTERM on Pod B -> hands S1 over; Pod A's S2 WS must stay connected!
    p1.destroy();
    p2.destroy();
    await stopPod(podB, 'SIGTERM');
    expect(podB.child.exitCode).toBe(0);

    // Reconnect to S1 via Pod A -> Pod A claims S1 cleanly with all edits intact and zero duplication.
    const docAfter = new Y.Doc();
    const pAfter = connectCollab(podA, s1DocId, docAfter, adminCookie);
    await synced(pAfter);
    expect(await spaceOwnerPodId(s1)).toBe(podA.podId);
    expect(docAfter.getText('content').toString()).toBe(expectedS1);
    const mdAfter = await api<{ markdown: string }>(podA, 'GET', `/api/pages/${s1DocId}`);
    expect(mdAfter.status).toBe(200);
    expect(mdAfter.json.markdown).toBe(expectedS1);

    // S2 client on Pod A NEVER disconnected and continues editing seamlessly.
    expect(s2CloseCount).toBe(0);
    expect(pS2.wsconnected).toBe(true);
    docS2.transact(() => tS2.insert(tS2.length, '\nS2 edit after peer SIGTERM.\n'));
    const expectedS2 = tS2.toString();
    await waitFor(async () => {
      const r = await api<{ markdown: string }>(podA, 'GET', `/api/pages/${s2DocId}`);
      return r.status === 200 && r.json.markdown === expectedS2;
    }, 10_000, 'S2 post-failover edit persisted');
    expect(s2CloseCount).toBe(0);

    pAfter.destroy();
    docAfter.destroy();
    pS2.destroy();
    docS2.destroy();
    doc1.destroy();
    doc2.destroy();

    // Bring up fresh Pod B for subsequent cross-pod tests (Pod B owns spaces, Pod A is non-owner).
    podB = await startPod('pod-b2');
  }, 180_000);

  it('010-AC6: anonymous public table viewing & 4403 revocation over non-owner pod WS relay', async () => {
    const pubRes = await api<{ slug: string }>(podB, 'POST', '/api/spaces', { name: `Public Lab ${randomBytes(2).toString('hex')}` });
    expect(pubRes.status).toBeLessThan(300);
    const pubSpace = pubRes.json.slug;
    expect(await spaceOwnerPodId(pubSpace)).toBe(podB.podId);

    const visRes = await api(podB, 'PATCH', `/api/spaces/${pubSpace}`, { visibility: 'public' });
    expect(visRes.status).toBeLessThan(300);

    // Create a parent folder doc, a public table under it, and a restricted child doc.
    const folderRes = await api<{ id: string; path: string }>(podB, 'POST', '/api/pages', {
      space: pubSpace,
      parentPath: '',
      title: 'Public Section',
      kind: 'doc',
    });
    expect(folderRes.status).toBeLessThan(300);
    const folderId = folderRes.json.id;
    const folderStem = folderRes.json.path.replace(/\.md$/, '');

    const tableRes = await api<{ id: string }>(podB, 'POST', '/api/pages', {
      space: pubSpace,
      parentPath: folderStem,
      title: 'Public Data Table',
      kind: 'table',
    });
    expect(tableRes.status).toBeLessThan(300);
    const tableId = tableRes.json.id;

    const restrictedRes = await api<{ id: string }>(podB, 'POST', '/api/pages', {
      space: pubSpace,
      parentPath: folderStem,
      title: 'Restricted Child',
      kind: 'doc',
    });
    expect(restrictedRes.status).toBeLessThan(300);
    const restrictedId = restrictedRes.json.id;
    const restrictChild = await api(podB, 'PUT', `/api/pages/${restrictedId}/access`, {
      visibility: 'restricted',
      grants: [],
    });
    expect(restrictChild.status).toBeLessThan(300);

    // (a) Anonymous visitor connects to restricted child via non-owner Pod A -> 401 without claiming!
    const denied = await openRawWs(`ws://127.0.0.1:${podA.port}/collab/${restrictedId}`);
    expect(denied.statusCode).toBe(401);
    expect(await spaceOwnerPodId(pubSpace)).toBe(podB.podId);

    // (b) Anonymous visitor connects to public table via non-owner Pod A -> 101, read-only makeSilentViewer.
    const anonConn = await openRawWs(`ws://127.0.0.1:${podA.port}/collab/${tableId}?tableOrder=rank`);
    expect(anonConn.statusCode).toBe(101);
    const ws = anonConn.ws!;
    const anonDoc = new Y.Doc();
    let gotSyncStep2 = false;
    ws.on('message', (raw) => {
      const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw as ArrayBuffer);
      const dec = decoding.createDecoder(new Uint8Array(buf));
      const msgType = decoding.readVarUint(dec);
      if (msgType === 0) {
        const subType = decoding.peekVarUint(dec);
        if (subType === syncProtocol.messageYjsSyncStep2) gotSyncStep2 = true;
        const replyEnc = encoding.createEncoder();
        encoding.writeVarUint(replyEnc, 0);
        syncProtocol.readSyncMessage(dec, replyEnc, anonDoc, 'remote');
      }
    });
    sendYjsSyncStep1(ws, anonDoc);
    await waitFor(() => gotSyncStep2, 10_000, 'anonymous table SyncStep2');
    expect(await spaceOwnerPodId(pubSpace)).toBe(podB.podId);

    // Attempt to inject a Yjs mutation from the anonymous visitor -> makeSilentViewer on Pod B drops it.
    const attackDoc = new Y.Doc();
    Y.applyUpdate(attackDoc, Y.encodeStateAsUpdate(anonDoc));
    const attackUpdate = await new Promise<Uint8Array>((resolve) => {
      attackDoc.once('update', (u: Uint8Array) => resolve(u));
      attackDoc.transact(() => {
        attackDoc.getText('content').insert(0, 'UNAUTHORIZED-VISITOR-INJECTION');
        const rows = attackDoc.getArray<Y.Map<unknown>>('rows');
        const row = new Y.Map<unknown>();
        rows.push([row]);
        row.set('id', 'injected-row');
        row.set('Name', 'UNAUTHORIZED-VISITOR-INJECTION');
      });
    });
    sendYjsUpdate(ws, attackUpdate);
    await sleep(1_200);
    const tableAfterAttack = await api<{ markdown: string }>(podB, 'GET', `/api/pages/${tableId}`);
    expect(tableAfterAttack.status).toBe(200);
    expect(tableAfterAttack.json.markdown).not.toContain('UNAUTHORIZED-VISITOR-INJECTION');
    attackDoc.destroy();

    // (c) Still-public visitor stays connected across multiple periodic recheck ticks (100 ms interval).
    await sleep(450);
    expect(ws.readyState).toBe(WS.WebSocket.OPEN);

    // (d) Restrict ancestor folder -> the recheck closes the socket with code 4403!
    const closePromise1 = waitForWsClose(ws, 5_000);
    const restrictParent = await api(podB, 'PUT', `/api/pages/${folderId}/access`, {
      visibility: 'restricted',
      grants: [],
    });
    expect(restrictParent.status).toBeLessThan(300);
    expect(await closePromise1).toBe(4403);
    anonDoc.destroy();

    // (e) Unrestrict parent, reconnect anonymous visitor, then turn entire space private -> closes with 4403!
    const unrestrictParent = await api(podB, 'PUT', `/api/pages/${folderId}/access`, {
      visibility: 'space',
      grants: [],
    });
    expect(unrestrictParent.status).toBeLessThan(300);

    const anonConn2 = await openRawWs(`ws://127.0.0.1:${podA.port}/collab/${tableId}?tableOrder=rank`);
    expect(anonConn2.statusCode).toBe(101);
    const ws2 = anonConn2.ws!;
    await sleep(350);
    expect(ws2.readyState).toBe(WS.WebSocket.OPEN);

    const closePromise2 = waitForWsClose(ws2, 5_000);
    const makePrivate = await api(podB, 'PATCH', `/api/spaces/${pubSpace}`, { visibility: 'private' });
    expect(makePrivate.status).toBeLessThan(300);
    expect(await closePromise2).toBe(4403);
  }, 120_000);

  it('010-AC6: public SEO fail-closed pre-scan, post-scan unlisted/seo_image/"llms": false, and viewer-filtered spaces.git_conflicts', async () => {
    const seoRes = await api<{ slug: string }>(podB, 'POST', '/api/spaces', { name: `Seo Lab ${randomBytes(2).toString('hex')}` });
    expect(seoRes.status).toBeLessThan(300);
    const seoSpace = seoRes.json.slug;
    expect(await spaceOwnerPodId(seoSpace)).toBe(podB.podId);

    expect((await api(podB, 'PATCH', `/api/spaces/${seoSpace}`, { visibility: 'public' })).status).toBeLessThan(300);
    await authStore.setMembership(seoSpace, viewerId, 'viewer');

    const listedPage = await api<{ id: string; path: string }>(podB, 'POST', '/api/pages', {
      space: seoSpace,
      parentPath: '',
      title: 'Public Guide',
      kind: 'doc',
    });
    expect(listedPage.status).toBeLessThan(300);
    const listedId = listedPage.json.id;
    const listedPath = listedPage.json.path;

    const unlistedPage = await api<{ id: string; path: string }>(podB, 'POST', '/api/pages', {
      space: seoSpace,
      parentPath: '',
      title: 'Hidden Draft',
      kind: 'doc',
    });
    expect(unlistedPage.status).toBeLessThan(300);
    const unlistedId = unlistedPage.json.id;
    const unlistedPath = unlistedPage.json.path;

    const secretPage = await api<{ id: string; path: string }>(podB, 'POST', '/api/pages', {
      space: seoSpace,
      parentPath: '',
      title: 'Secret Notes',
      kind: 'doc',
    });
    expect(secretPage.status).toBeLessThan(300);
    const secretId = secretPage.json.id;
    const secretPath = secretPage.json.path;
    expect(
      (await api(podB, 'PUT', `/api/pages/${secretId}/access`, { visibility: 'restricted', grants: [] })).status,
    ).toBeLessThan(300);

    // Stamp SEO front matter onto the files on disk, then simulate post-085 pre-scan NULL PG state.
    const repoDir = path.join(appDir, 'data', 'repos', seoSpace);
    await fs.writeFile(
      path.join(repoDir, listedPath),
      `---\nid: ${listedId}\ntitle: Public Guide\ndescription: Guide summary\nimage: https://cdn.example.com/guide-og.png\n---\n\n# Public Guide\n\nVisible content.\n`,
      'utf8',
    );
    await fs.writeFile(
      path.join(repoDir, unlistedPath),
      `---\nid: ${unlistedId}\ntitle: Hidden Draft\nunlisted: true\n---\n\n# Hidden Draft\n\nDo not index.\n`,
      'utf8',
    );
    await query(
      `UPDATE pages_index SET seo_unlisted = NULL, seo_title = NULL, seo_description = NULL, seo_image = NULL, meta_version = 3 WHERE space_slug = $1`,
      [seoSpace],
    );
    await query(`UPDATE spaces SET public_site_meta = NULL WHERE slug = $1`, [seoSpace]);

    // Pre-scan fail-closed on non-owner Pod A (never claims ownership).
    const preHtml = await rawFetch(podA, 'GET', `/public/${seoSpace}/p/${listedId}`);
    expect(preHtml.status).toBe(200);
    expect(preHtml.text).toContain('<meta name="robots" content="noindex" />');
    const preSitemap = await rawFetch(podA, 'GET', `/public/${seoSpace}/sitemap.xml`);
    expect(preSitemap.status).toBe(200);
    expect(preSitemap.text).not.toContain(listedId);
    expect(preSitemap.text).not.toContain(unlistedId);
    const preLlms = await rawFetch(podA, 'GET', `/public/${seoSpace}/llms.txt`);
    expect(preLlms.status).toBe(404);
    expect(await spaceOwnerPodId(seoSpace)).toBe(podB.podId);

    // Trigger full scan on owner Pod B via scan-settings.
    const scanTrigger = await api(podB, 'PATCH', `/api/spaces/${seoSpace}/scan-settings`, {
      scanIgnore: ['_rescan_probe'],
      lightFootprint: false,
    });
    expect(scanTrigger.status).toBeLessThan(300);

    // Post-scan on non-owner Pod A: unlisted stays noindex + out of sitemap/llms, seo_image survives.
    const postListedHtml = await rawFetch(podA, 'GET', `/public/${seoSpace}/p/${listedId}`);
    expect(postListedHtml.status).toBe(200);
    expect(postListedHtml.text).not.toContain('<meta name="robots" content="noindex" />');
    expect(postListedHtml.text).toContain('<meta property="og:image" content="https://cdn.example.com/guide-og.png" />');

    const postUnlistedHtml = await rawFetch(podA, 'GET', `/public/${seoSpace}/p/${unlistedId}`);
    expect(postUnlistedHtml.status).toBe(200);
    expect(postUnlistedHtml.text).toContain('<meta name="robots" content="noindex" />');

    const postSitemap = await rawFetch(podA, 'GET', `/public/${seoSpace}/sitemap.xml`);
    expect(postSitemap.status).toBe(200);
    expect(postSitemap.text).toContain(listedId);
    expect(postSitemap.text).not.toContain(unlistedId);
    expect(postSitemap.text).not.toContain(secretId);

    const postLlms = await rawFetch(podA, 'GET', `/public/${seoSpace}/llms.txt`);
    expect(postLlms.status).toBe(200);
    expect(postLlms.text).toContain('Public Guide');
    expect(postLlms.text).not.toContain('Hidden Draft');
    expect(postLlms.text).not.toContain('Secret Notes');

    // Setting "llms": false in .folio/site.json (relayed via Pod A to Pod B) stays enforced (404 on /llms.txt).
    const disableLlms = await api(podA, 'PUT', `/api/spaces/${seoSpace}/appearance`, {
      changes: [{ file: 'site.json', content: JSON.stringify({ llms: false }), etag: null }],
    });
    expect(disableLlms.status).toBeLessThan(300);
    const llmsOff = await rawFetch(podA, 'GET', `/public/${seoSpace}/llms.txt`);
    expect(llmsOff.status).toBe(404);

    // spaces.git_conflicts hides restricted pages from unauthorized viewers on GET /api/spaces & GET /api/admin/spaces.
    const conflictsPayload = [
      { path: listedPath, kind: 'content', title: 'Public Guide' },
      { path: secretPath, kind: 'content', title: 'Secret Notes' },
    ];
    await query(`UPDATE spaces SET status = 'conflict', git_conflicts = $2::jsonb WHERE slug = $1`, [
      seoSpace,
      JSON.stringify(conflictsPayload),
    ]);

    const viewerSpaces = await api<{ spaces: Array<{ slug: string; git?: { conflicts?: Array<{ path: string }> } }> }>(
      podA,
      'GET',
      '/api/spaces',
      undefined,
      { cookie: viewerCookie },
    );
    expect(viewerSpaces.status).toBe(200);
    const viewerSeo = viewerSpaces.json.spaces.find((s) => s.slug === seoSpace);
    expect(viewerSeo?.git?.conflicts?.map((c) => c.path)).toEqual([listedPath]);

    // Instance admin with no grant on the restricted page must also have the restricted conflict filtered on /api/admin/spaces.
    const adminSpaces = await api<Array<{ slug: string; git?: { conflicts?: Array<{ path: string }> } }>>(
      podA,
      'GET',
      '/api/admin/spaces',
      undefined,
      { cookie: outsiderAdminCookie },
    );
    expect(adminSpaces.status).toBe(200);
    const outsiderSeo = adminSpaces.json.find((s) => s.slug === seoSpace);
    expect(outsiderSeo?.git?.conflicts?.map((c) => c.path)).toEqual([listedPath]);

    // Owner/admin with access to the restricted page sees both conflicts.
    const ownerAdminSpaces = await api<Array<{ slug: string; git?: { conflicts?: Array<{ path: string }> } }>>(
      podA,
      'GET',
      '/api/admin/spaces',
      undefined,
      { cookie: adminCookie },
    );
    expect(ownerAdminSpaces.status).toBe(200);
    const ownerSeo = ownerAdminSpaces.json.find((s) => s.slug === seoSpace);
    expect(ownerSeo?.git?.conflicts?.map((c) => c.path).sort()).toEqual([listedPath, secretPath].sort());

    expect(await spaceOwnerPodId(seoSpace)).toBe(podB.podId);
  }, 120_000);

  it('010-AC6 & 010-AC11: cross-pod HTTP relay, front-pod authz on resolve-conflict, and zero 421 leakage', async () => {
    const relayRes = await api<{ slug: string }>(podB, 'POST', '/api/spaces', { name: `Relay Lab ${randomBytes(2).toString('hex')}` });
    expect(relayRes.status).toBeLessThan(300);
    const relaySpace = relayRes.json.slug;
    expect(await spaceOwnerPodId(relaySpace)).toBe(podB.podId);
    await authStore.setMembership(relaySpace, editorId, 'editor');

    // POST /api/pages hits non-owner Pod A and relays cleanly to owner Pod B.
    const createdPage = await api<{ id: string; path: string }>(
      podA,
      'POST',
      '/api/pages',
      { space: relaySpace, parentPath: '', title: 'Relayed Page', kind: 'doc' },
      { pat: editorPat },
    );
    expect(createdPage.status).toBe(201);
    expect(await spaceOwnerPodId(relaySpace)).toBe(podB.podId);

    // Upload a repo asset via Pod A (relayed) and read it back through GET /files/:space/* on non-owner Pod A.
    expect((await api(podB, 'PUT', `/api/spaces/${relaySpace}/asset-mode`, { assetMode: 'repo' })).status).toBeLessThan(300);
    const form = new FormData();
    const fileBytes = Buffer.from('hello-cross-pod-file-relay');
    form.append('file', new Blob([fileBytes], { type: 'text/plain' }), 'sample.txt');
    const uploadRes = await rawFetch(podA, 'POST', `/api/spaces/${relaySpace}/assets`, {
      pat: editorPat,
      body: form,
    });
    expect(uploadRes.status).toBeLessThan(300);
    const uploaded = JSON.parse(uploadRes.text) as { url: string };
    // Repo asset URL is relative (e.g. assets/sample.txt); fetch it through GET /files/:space/*.
    const fileUrl = uploaded.url.startsWith('/files/')
      ? uploaded.url
      : `/files/${relaySpace}/${uploaded.url.replace(/^\/+/, '')}`;
    const fetchedFile = await rawFetch(podA, 'GET', fileUrl, { pat: editorPat });
    expect(fetchedFile.status).toBe(200);
    expect(fetchedFile.text).toBe('hello-cross-pod-file-relay');
    expect(await spaceOwnerPodId(relaySpace)).toBe(podB.podId);

    // POST /api/spaces/:space/git/resolve-conflict on non-owner Pod A:
    // (a) Outsider instance-admin PAT gets 404 on front pod without claiming!
    const outsiderResolve = await api(
      podA,
      'POST',
      `/api/spaces/${relaySpace}/git/resolve-conflict`,
      { path: createdPage.json.path, choice: 'keep-mine' },
      { pat: outsiderAdminPat },
    );
    expect(outsiderResolve.status).toBe(404);
    expect(await spaceOwnerPodId(relaySpace)).toBe(podB.podId);

    // (b) Editor PAT with write scope passes front-pod authz, relays to Pod B, and reaches the conflict handler (never 401/403/404/421).
    const editorResolve = await api(
      podA,
      'POST',
      `/api/spaces/${relaySpace}/git/resolve-conflict`,
      { path: createdPage.json.path, choice: 'keep-mine' },
      { pat: editorPat },
    );
    expect([200, 400, 409]).toContain(editorResolve.status);
    expect(await spaceOwnerPodId(relaySpace)).toBe(podB.podId);

    // Zero 421 Misdirected Request ever leaked to external callers across the entire suite.
    expect(externalStatuses).not.toContain(421);

    // SIGTERM on the front (non-owner) pod while a relayed /collab WS is actively open closes the relayed socket
    // and exits cleanly (exitCode === 0) within seconds instead of hanging app.close().
    const docRelayed = new Y.Doc();
    const pRelayed = connectCollab(podA, createdPage.json.id, docRelayed, adminCookie);
    await synced(pRelayed);
    expect(await spaceOwnerPodId(relaySpace)).toBe(podB.podId);

    const stopStart = performance.now();
    await stopPod(podA, 'SIGTERM');
    const stopMs = performance.now() - stopStart;
    expect(podA.child.exitCode).toBe(0);
    expect(stopMs).toBeLessThan(10_000);

    pRelayed.destroy();
    docRelayed.destroy();

    // A superseded active-active pod booting alongside a newer ready pod (podB) joins as outdated (503)
    // and never touches shared data/ (including data/assistant/codex-run).
    const sentinelFile = path.join(appDir, 'data', 'assistant', 'codex-run', 'run-live', 'home', 'auth.json');
    await fs.mkdir(path.dirname(sentinelFile), { recursive: true });
    await fs.writeFile(sentinelFile, '{"sentinel":true}\n', 'utf8');
    const podSuperseded = await startPod('pod-superseded', { FOLIO_CLUSTER_VERSION: '0.0.1' }, { waitForState: 'outdated' });
    expect(await fs.readFile(sentinelFile, 'utf8')).toBe('{"sentinel":true}\n');
    await stopPod(podSuperseded, 'SIGTERM');
  }, 120_000);

  it('Case #11 & Case #16 (two real pods): 70 aborted relayed GETs never exhaust 64-socket pool; restarting owner on same address within lease TTL never returns 401', async () => {
    const sharedPort = await freePort();
    const sharedCert = issuePodCert('pod-shared-owner');
    const podFront = await startPod('pod-w11-front');
    const podOwner1 = await startPod('pod-w11-owner1', {}, { internalPort: sharedPort, cert: sharedCert });

    // Create a private space and page owned by podOwner1.
    const spRes = await api<{ slug: string }>(podOwner1, 'POST', '/api/spaces', {
      name: `WaveB Lab ${randomBytes(2).toString('hex')}`,
    });
    expect(spRes.status).toBeLessThan(300);
    const spSlug = spRes.json.slug;
    expect(await spaceOwnerPodId(spSlug)).toBe(podOwner1.podId);

    const pgRes = await api<{ id: string }>(podOwner1, 'POST', '/api/pages', {
      space: spSlug,
      parentPath: '',
      title: 'Relay Pool Page',
      kind: 'doc',
    });
    expect(pgRes.status).toBe(201);
    const pageId = pgRes.json.id;

    // Warm the relay path from podFront -> podOwner1.
    const warm = await rawFetch(podFront, 'GET', `/api/pages/${pageId}`, { cookie: adminCookie });
    expect(warm.status).toBe(200);

    // Case #11 (two real pods): fire 70 (> 64 socket pool cap) GET requests through non-owner podFront
    // and abort every client before completion.
    const abortRelayedGet = () =>
      new Promise<void>((resolve) => {
        const req = http.request({
          hostname: '127.0.0.1',
          port: podFront.port,
          method: 'GET',
          path: `/api/pages/${pageId}`,
          headers: { cookie: adminCookie },
          agent: false,
        });
        req.on('error', () => resolve());
        req.on('close', () => resolve());
        req.on('socket', (sock) => {
          sock.once('connect', () => {
            setTimeout(() => req.destroy(), 5);
          });
        });
        req.end();
      });

    await Promise.all(Array.from({ length: 70 }, () => abortRelayedGet()));
    await sleep(200);

    // Very next normal GET through podFront MUST answer 200 promptly (pool not exhausted).
    const tAfterAbort = performance.now();
    const afterAbort = await rawFetch(podFront, 'GET', `/api/pages/${pageId}`, { cookie: adminCookie });
    expect(afterAbort.status).toBe(200);
    expect(performance.now() - tAfterAbort).toBeLessThan(5_000);

    // Case #16 (two real pods): SIGKILL podOwner1 (leaving its PG lease live for ~4s TTL) and start podOwner2
    // on the EXACT SAME internalPort + leaf cert (new podId) within the lease window!
    // Extend podOwner1's lease slightly so it stays live while podOwner2 boots on the same address.
    await query(`UPDATE cluster_pods SET lease_until = now() + interval '12 seconds' WHERE id = $1`, [podOwner1.podId]);
    await stopPod(podOwner1, 'SIGKILL');

    const podOwner2 = await startPod('pod-w11-owner2', {}, { internalPort: sharedPort, cert: sharedCert });
    expect(podOwner2.podId).not.toBe(podOwner1.podId);

    // podFront still routes to podOwner1's address -> hits podOwner2 -> internalServer rejects with 401 + x-folio-internal-auth-error: target_mismatch.
    // Browser MUST NEVER see 401 (must see 503 Retry-After: 2 or 200 if already recovered) and never see the internal auth error header!
    const duringStaleLease = await rawFetch(podFront, 'GET', `/api/pages/${pageId}`, { cookie: adminCookie });
    expect([200, 503]).toContain(duringStaleLease.status);
    expect(duringStaleLease.status).not.toBe(401);
    expect(duringStaleLease.headers.get('x-folio-internal-auth-error')).toBeNull();

    // Expire podOwner1's lease so podOwner2 / podFront can recover cleanly -> 200!
    await query(`UPDATE cluster_pods SET lease_until = now() - interval '1 second' WHERE id = $1`, [podOwner1.podId]);
    await waitFor(async () => {
      const r = await rawFetch(podFront, 'GET', `/api/pages/${pageId}`, { cookie: adminCookie });
      expect(r.status).not.toBe(401);
      return r.status === 200 ? r : false;
    }, 15_000, 'recovery after podOwner1 lease expiry');

    // Genuine unauthenticated request to a private space page still returns 401.
    const unauth = await rawFetch(podFront, 'GET', `/api/pages/${pageId}`);
    expect(unauth.status).toBe(401);

    await stopPod(podFront, 'SIGTERM');
    await stopPod(podOwner2, 'SIGTERM');
  }, 120_000);
});

process.on('exit', () => {
  for (const p of pods) {
    if (p.child.exitCode === null && p.child.signalCode === null) p.child.kill('SIGKILL');
  }
});
