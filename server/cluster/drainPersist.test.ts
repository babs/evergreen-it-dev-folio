/**
 * Handover of rooms whose last save meets a failing database: a clean handover needs every edit in the page's file or in
 * ydoc_state, and a drain that cannot get there keeps the space and the room state for the next attempt.
 */
import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import * as path from 'node:path';
import type * as Y from 'yjs';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { User } from '../../shared/contracts.js';
import { getLocalSchemaVersion } from '../../db/migrate.js';
import * as authStore from '../auth/store.js';
import * as collab from '../collab.js';
import { decodeScenePayload, extractScenePayload, renderSceneSvg } from '../confluenceWhiteboard.js';
import * as dbPool from '../db/pool.js';
import { deleteTestSpace, setUpTestSchema } from '../db/testSchema.js';
import { HttpError } from '../errors.js';
import * as gitSync from '../gitSync.js';
import * as storage from '../storage.js';
import type { ClusterConfig } from './config.js';
import * as cluster from './index.js';
import { runWithSpaceContext } from './spaceContext.js';
import { ActiveActiveCoordinator } from './spaceOwners.js';
import type { ClusterVersion } from './version.js';

const { docs, getPersistence } = createRequire(import.meta.url)('y-websocket/bin/utils') as {
  docs: Map<string, Y.Doc>;
  getPersistence: () => { writeState(id: string, room: Y.Doc): Promise<void> };
};
const SNAPSHOT = /INSERT INTO ydoc_state/;
const SNAPSHOT_READ = /SELECT snapshot, file_body_sha256/;
const LOOKUP = /SELECT p\.\*, s\.root_path/;
const BOARD_INDEX = /UPDATE pages_index SET updated_at/;
const TABLE_INDEX = /UPDATE pages_index SET\s+title/;

let teardown: () => Promise<void>;
let me: ClusterVersion;
let admin: User;
const slugs: string[] = [];
const pods: ActiveActiveCoordinator[] = [];

const config: ClusterConfig = {
  mode: 'active-active',
  leaseTtlMs: 10_000,
  renewIntervalMs: 2_000,
  leaseMarginMs: 1_000,
  handoverTimeoutMs: 1_500,
  mountCheck: 'off',
  codeVersion: '0.4.14',
  secretFingerprint: 'fp-drain-persist',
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

async function startPod(): Promise<ActiveActiveCoordinator> {
  const pod = new ActiveActiveCoordinator({ config, me, addr: '127.0.0.1:4872', certFp: 'fp', log: () => undefined });
  pods.push(pod);
  await pod.registerPod();
  await pod.start('ready');
  return pod;
}

function inSpace<T>(pod: ActiveActiveCoordinator, space: string, fn: () => Promise<T>): Promise<T> {
  const owned = pod.getOwnedSpace(space)!;
  return runWithSpaceContext({ kind: 'space', space, term: owned.term, generation: owned.generation }, fn);
}

/** Rejects matching statements until the returned function is called. */
function cutDatabase(match: RegExp[]): () => void {
  const { query, queryOne } = dbPool;
  const cut = <F extends (...args: never[]) => unknown>(real: F) =>
    (async (sql: string, params?: unknown[]) => {
      if (match.some((re) => re.test(sql))) throw new Error('database cut (test)');
      return (real as unknown as (s: string, p?: unknown[]) => unknown)(sql, params);
    }) as never;
  const spies = [vi.spyOn(dbPool, 'query').mockImplementation(cut(query)), vi.spyOn(dbPool, 'queryOne').mockImplementation(cut(queryOne))];
  return () => spies.forEach((s) => s.mockRestore());
}

/** A space owned by `pod` with one board whose open room holds an element nothing has saved yet. */
async function boardWithUnsavedEdit(pod: ActiveActiveCoordinator): Promise<{ space: string; id: string }> {
  cluster.configureCluster(config);
  cluster.setClusterRuntime(pod);
  const { slug } = await storage.createSpace(`drain-${randomBytes(3).toString('hex')}`, admin.id);
  slugs.push(slug);
  return inSpace(pod, slug, async () => {
    const page = await storage.createPage({ space: slug, parentPath: '', title: 'Sketch', kind: 'board' });
    await collab.ensureDocSeeded(page.id);
    const room = docs.get(page.id)!;
    const element = { id: 'last-edit', type: 'rectangle', x: 1, y: 1, width: 10, height: 10, version: 2, versionNonce: 2, isDeleted: false, index: 'a0' };
    room.transact(() => collab.boardRoots(room).elements.set(element.id, element as never));
    return { space: slug, id: page.id };
  });
}

/** The same board once its file and snapshot are saved, with a background color set since then that nothing has saved yet. */
async function boardWithUnsavedColor(pod: ActiveActiveCoordinator): Promise<{ space: string; id: string }> {
  const { space, id } = await boardWithUnsavedEdit(pod);
  const room = docs.get(id)!;
  expect(await inSpace(pod, space, () => collab.persistDoc(id, room))).toBe(true);
  expect((await boardFile(id)).appState?.viewBackgroundColor).toBe('#ffffff');
  room.transact(() => collab.boardRoots(room).board.set('viewBackgroundColor', '#ffc9c9'));
  return { space, id };
}

async function boardFile(id: string) {
  return decodeScenePayload(extractScenePayload(await fs.readFile((await storage.requireEntry(id)).absPath, 'utf8'))!);
}

/** What the database holds beside the room state of a board or table: the hashes of its file, and the date of its last write. */
async function boardRow(id: string) {
  const [row] = await dbPool.poolQuery<{ marker: string | null; pending: string | null; updated_at: string }>(
    `SELECT y.file_body_sha256 AS marker, y.pending_file_sha256 AS pending, p.updated_at::text
       FROM ydoc_state y JOIN pages_index p ON p.id = y.page_id WHERE y.page_id = $1`,
    [id],
  );
  return row!;
}

const sceneHash = (svg: string) => collab.fileBodyHash(extractScenePayload(svg)!);

async function colorSeenBy(pod: ActiveActiveCoordinator, space: string, id: string): Promise<unknown> {
  await boardSeenBy(pod, space, id);
  return collab.getLiveBoardScene(id)!.appState?.viewBackgroundColor;
}

async function boardSeenBy(pod: ActiveActiveCoordinator, space: string, id: string): Promise<string[]> {
  cluster.setClusterRuntime(pod);
  await pod.acquireSpace(space);
  return inSpace(pod, space, async () => {
    await collab.ensureDocSeeded(id);
    return collab.getLiveBoardScene(id)!.elements.map((e) => e.id);
  });
}

/** Board writes reach the file and then fail, until the returned function is called. */
function failAfterBoardWrite(): () => void {
  const { writeRoomBoardSvg } = storage;
  const spy = vi.spyOn(storage, 'writeRoomBoardSvg').mockImplementation(async (...args) => {
    await writeRoomBoardSvg(...args);
    throw diskFull();
  });
  return () => spy.mockRestore();
}

const diskFull = () => Object.assign(new Error('ENOSPC: no space left on device (test)'), { code: 'ENOSPC' });

/** A space owned by `pod` with one table whose open room holds an edit nothing has saved yet. */
async function tableWithUnsavedEdit(pod: ActiveActiveCoordinator): Promise<{ space: string; id: string; dir: string }> {
  cluster.configureCluster(config);
  cluster.setClusterRuntime(pod);
  const { slug } = await storage.createSpace(`drain-${randomBytes(3).toString('hex')}`, admin.id);
  slugs.push(slug);
  return inSpace(pod, slug, async () => {
    const page = await storage.createPage({ space: slug, parentPath: '', title: 'Plan', kind: 'table', columns: [{ id: 'owner', name: 'Owner', type: 'text' }] });
    const file = await storage.readFreshTableDoc(page.id);
    await storage.writeTableDoc(page.id, { ...file, rows: [{ id: '01HZZZZZZZZZZZZZZZZZZZZZR1', values: { owner: 'first' } }] });
    await collab.ensureDocSeeded(page.id);
    const room = docs.get(page.id)!;
    room.transact(() => collab.tableRoots(room).rows.get(0).set('owner', 'last edit'));
    return { space: slug, id: page.id, dir: path.dirname((await storage.requireEntry(page.id)).absPath) };
  });
}

/** What y-websocket does for a room's last connection: start the final save, drop the room at once. */
function closeRoom(id: string): Promise<void> {
  const saving = getPersistence().writeState(id, docs.get(id)!);
  docs.delete(id);
  return saving;
}

async function ownerSeenBy(pod: ActiveActiveCoordinator, space: string, id: string): Promise<unknown> {
  cluster.setClusterRuntime(pod);
  await pod.acquireSpace(space);
  return inSpace(pod, space, async () => {
    await collab.ensureDocSeeded(id);
    return collab.getLiveTable(id)!.rows[0]!.values.owner;
  });
}

beforeAll(async () => {
  teardown = await setUpTestSchema();
  me = { ...(await getLocalSchemaVersion()), codeVersion: '0.4.14' };
  admin = await authStore.createUser({ email: 'drain@acme.example', name: 'Drain Admin', passwordHash: 'x', isAdmin: true });
  collab.initCollab({ startPruning: false });
}, 60_000);

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});

afterEach(async () => {
  vi.restoreAllMocks();
  collab.fenceAllRooms();
  gitSync.cancelAllQuietTimers();
  gitSync.stopAllPeriodicFetch();
  for (const p of pods.splice(0)) await p.kill();
  cluster.setClusterRuntime(null);
  cluster.configureCluster(null);
});

afterAll(async () => {
  for (const slug of slugs) await deleteTestSpace(slug);
  await teardown();
});

describe('handover with a failing database', () => {
  it('a table whose snapshot AND page lookup fail hands its last edit to the next owner through its file', async () => {
    const podA = await startPod();
    const { space, id } = await tableWithUnsavedEdit(podA);

    const restore = cutDatabase([SNAPSHOT, LOOKUP]);
    await podA.drainSpace(space);
    restore();
    expect(podA.isSpaceOwned(space)).toBe(false);
    expect(docs.has(id)).toBe(false);

    expect(await ownerSeenBy(await startPod(), space, id)).toBe('last edit');
  });

  it('a room saved nowhere is not a clean handover: the pod keeps the space, and the next drain hands the edit over', async () => {
    const podA = await startPod();
    const { space, id, dir } = await tableWithUnsavedEdit(podA);

    const restore = cutDatabase([SNAPSHOT, LOOKUP]);
    await fs.chmod(dir, 0o555);
    try {
      await expect(podA.drainSpace(space)).rejects.toThrow(/could not be saved/);
    } finally {
      await fs.chmod(dir, 0o755);
      restore();
    }
    const [row] = await dbPool.poolQuery<{ pod_id: string }>('SELECT pod_id FROM space_owners WHERE space_slug = $1', [space]);
    expect(row!.pod_id).toBe(podA.podId);
    // The pod still serves, so the space goes back to work.
    expect(podA.getOwnedSpace(space)?.state).toBe('owned');

    await podA.drainSpace(space);
    expect(await ownerSeenBy(await startPod(), space, id)).toBe('last edit');
  });

  it('a board whose file cannot be written hands its last edit over through ydoc_state', async () => {
    const podA = await startPod();
    const { space, id } = await boardWithUnsavedEdit(podA);

    const write = vi.spyOn(storage, 'writeRoomBoardSvg').mockRejectedValue(diskFull());
    // While the room is open, its writer is told to try again.
    expect(await inSpace(podA, space, () => collab.persistDoc(id, docs.get(id)!))).toBe(false);
    await podA.drainSpace(space);
    expect(write).toHaveBeenCalled();
    write.mockRestore();
    expect(podA.isSpaceOwned(space)).toBe(false);

    expect(await boardSeenBy(await startPod(), space, id)).toEqual(['last-edit']);
  });

  it.each([
    ['a full disk', diskFull],
    ['a server-side refusal', () => new HttpError(503, 'the page is still being saved (test)')],
  ])('a board saved nowhere (%s, no database) is not a clean handover: the next drain hands the edit over', async (_name, failure) => {
    const podA = await startPod();
    const { space, id } = await boardWithUnsavedEdit(podA);

    const restore = cutDatabase([SNAPSHOT]);
    const write = vi.spyOn(storage, 'writeRoomBoardSvg').mockRejectedValue(failure());
    try {
      await expect(podA.drainSpace(space)).rejects.toThrow(/could not be saved/);
    } finally {
      write.mockRestore();
      restore();
    }
    expect(podA.getOwnedSpace(space)?.state).toBe('owned');

    await podA.drainSpace(space);
    expect(await boardSeenBy(await startPod(), space, id)).toEqual(['last-edit']);
  });

  it.each([
    ['in ydoc_state', false],
    ['in memory only, then in ydoc_state', true],
  ])('a board whose file cannot be written keeps its background color, saved %s, and the next owner rewrites the file', async (_name, databaseDown) => {
    const podA = await startPod();
    const { space, id } = await boardWithUnsavedColor(podA);
    const write = vi.spyOn(storage, 'writeRoomBoardSvg').mockRejectedValue(diskFull());
    if (databaseDown) {
      const restore = cutDatabase([SNAPSHOT]);
      await expect(podA.drainSpace(space)).rejects.toThrow(/could not be saved/);
      restore();
      // The kept state is resumed over the file its room knew.
      expect(await colorSeenBy(podA, space, id)).toBe('#ffc9c9');
    }
    await podA.drainSpace(space);
    write.mockRestore();
    expect((await boardFile(id)).appState?.viewBackgroundColor).toBe('#ffffff');

    const podB = await startPod();
    expect(await colorSeenBy(podB, space, id)).toBe('#ffc9c9');
    // Nobody edits: the open itself schedules the rewrite.
    await vi.waitFor(async () => expect((await boardFile(id)).appState?.viewBackgroundColor).toBe('#ffc9c9'), { timeout: 10_000, interval: 100 });
  });

  it.each([
    ['saved', false],
    ['whose own write failed', true],
  ])('a board file changed outside wins over a snapshot %s, and is then the file the room knows', async (_name, writeFails) => {
    const podA = await startPod();
    const { space, id } = await boardWithUnsavedColor(podA);
    const { absPath } = await storage.requireEntry(id);
    const older = await fs.readFile(absPath, 'utf8');
    const write = writeFails ? vi.spyOn(storage, 'writeRoomBoardSvg').mockRejectedValue(diskFull()) : undefined;
    await podA.drainSpace(space);
    write?.mockRestore();
    // While no room is open: the previous version comes back, or another one arrives.
    const scene = await boardFile(id);
    const other = renderSceneSvg({ ...scene, appState: { viewBackgroundColor: '#b2f2bb' } });
    await fs.writeFile(absPath, writeFails ? storage.withBoardHeader(other, id, undefined, 'Sketch', undefined) : older);
    const podB = await startPod();
    expect(await colorSeenBy(podB, space, id)).toBe(writeFails ? '#b2f2bb' : '#ffffff');

    // The next edit reaches ydoc_state only (the page lookup fails), and is newer than that file.
    docs.get(id)!.transact(() => collab.boardRoots(docs.get(id)!).board.set('viewBackgroundColor', '#a5d8ff'));
    const restore = cutDatabase([LOOKUP]);
    await podB.drainSpace(space);
    restore();
    expect(await colorSeenBy(await startPod(), space, id)).toBe('#a5d8ff');
  });

  it('a saved board remembers its file: an edit stored without the file wins over it, an earlier version of the file does not count as its own', async () => {
    const podA = await startPod();
    const { space, id } = await boardWithUnsavedColor(podA);
    let restore = cutDatabase([LOOKUP]);
    await podA.drainSpace(space);
    restore();
    const podB = await startPod();
    expect(await colorSeenBy(podB, space, id)).toBe('#ffc9c9');

    // A write that fails leaves its hash as pending; the save that follows it must clear it.
    const write = vi.spyOn(storage, 'writeRoomBoardSvg').mockRejectedValueOnce(diskFull());
    const room = docs.get(id)!;
    const persist = () => inSpace(podB, space, () => collab.persistDoc(id, room));
    const failed = renderSceneSvg(collab.getLiveBoardScene(id)!);
    expect(await persist()).toBe(false);
    write.mockRestore();
    room.transact(() => collab.boardRoots(room).board.set('viewBackgroundColor', '#a5d8ff'));
    expect(await persist()).toBe(true);
    await podB.drainSpace(space);
    await fs.writeFile((await storage.requireEntry(id)).absPath, storage.withBoardHeader(failed, id, undefined, 'Sketch', undefined));
    expect(await colorSeenBy(await startPod(), space, id)).toBe('#ffc9c9');
  });

  it('a board file written just before the database fails is still the room\'s own: later edits kept in memory win over it', async () => {
    const podA = await startPod();
    const { space, id } = await boardWithUnsavedColor(podA);
    const room = docs.get(id)!;
    const persist = () => inSpace(podA, space, () => collab.persistDoc(id, room));
    let restore = cutDatabase([SNAPSHOT, BOARD_INDEX]);
    expect(await persist()).toBe(false);
    expect((await boardFile(id)).appState?.viewBackgroundColor).toBe('#ffc9c9');
    restore();
    restore = cutDatabase([SNAPSHOT, LOOKUP]);
    room.transact(() => collab.boardRoots(room).board.set('viewBackgroundColor', '#a5d8ff'));
    await expect(podA.drainSpace(space)).rejects.toThrow(/could not be saved/);
    restore();
    expect(await colorSeenBy(podA, space, id)).toBe('#a5d8ff');
  });

  it('a board whose snapshot cannot be read does not open from its older file, and opens with the saved edit afterwards', async () => {
    const podA = await startPod();
    const { space, id } = await boardWithUnsavedColor(podA);
    const write = vi.spyOn(storage, 'writeRoomBoardSvg').mockRejectedValue(diskFull());
    await podA.drainSpace(space);
    write.mockRestore();
    const stored = () => dbPool.poolQuery('SELECT snapshot, room_epoch FROM ydoc_state WHERE page_id = $1', [id]);
    const before = await stored();

    const podB = await startPod();
    const restore = cutDatabase([SNAPSHOT_READ]);
    await expect(boardSeenBy(podB, space, id)).rejects.toThrow('database cut (test)');
    restore();
    expect(docs.has(id)).toBe(false);
    expect(await stored()).toEqual(before);

    expect(await colorSeenBy(podB, space, id)).toBe('#ffc9c9');
  });

  it('an open board whose snapshot cannot be stored is saved again, and its written file is reported to Git once', async () => {
    const podA = await startPod();
    const { space, id } = await boardWithUnsavedColor(podA);
    const noted = vi.spyOn(gitSync, 'noteActivity');
    const persist = () => inSpace(podA, space, () => collab.persistDoc(id, docs.get(id)!));
    const restore = cutDatabase([SNAPSHOT]);
    expect(await persist()).toBe(false);
    expect((await boardFile(id)).appState?.viewBackgroundColor).toBe('#ffc9c9');
    expect(noted.mock.calls).toEqual([[space]]);
    // The file already holds the scene now; the snapshot is still owed.
    expect(await persist()).toBe(false);
    restore();
    expect(await persist()).toBe(true);
    expect(noted).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['last saved', false],
    ['last tried to write', true],
  ])('after a reset of a closed board, the discarded file its room %s wins when it comes back', async (_name, writeFails) => {
    const podA = await startPod();
    const { space, id } = await boardWithUnsavedColor(podA);
    const { absPath } = await storage.requireEntry(id);
    const discarded = storage.withBoardHeader(renderSceneSvg(collab.getLiveBoardScene(id)!), id, undefined, 'Sketch', undefined);
    const write = writeFails ? vi.spyOn(storage, 'writeRoomBoardSvg').mockRejectedValue(diskFull()) : undefined;
    await podA.drainSpace(space);
    write?.mockRestore();
    const row = await boardRow(id);
    expect(writeFails ? row.pending : row.marker).toBe(sceneHash(discarded));

    const podB = await startPod();
    cluster.setClusterRuntime(podB);
    await podB.acquireSpace(space);
    const reset = renderSceneSvg({ ...(await boardFile(id)), appState: { viewBackgroundColor: '#b2f2bb' } });
    await fs.writeFile(absPath, storage.withBoardHeader(reset, id, undefined, 'Sketch', undefined));
    await inSpace(podB, space, () => collab.reconcileLiveRoomsAfterReset([id]));
    expect(await boardRow(id)).toMatchObject({ marker: sceneHash(reset), pending: null });

    await fs.writeFile(absPath, discarded);
    expect(await colorSeenBy(podB, space, id)).toBe('#ffc9c9');
  });

  it.each([
    ['while the snapshot failed', false],
    ['in a write that then failed', true],
  ])('a board edit stored without the page lookup wins over the file its room wrote %s', async (_name, writeFails) => {
    const podA = await startPod();
    const { space, id } = await boardWithUnsavedColor(podA);
    const room = docs.get(id)!;
    let restore = writeFails ? failAfterBoardWrite() : cutDatabase([SNAPSHOT]);
    expect(await inSpace(podA, space, () => collab.persistDoc(id, room))).toBe(false);
    restore();
    expect((await boardFile(id)).appState?.viewBackgroundColor).toBe('#ffc9c9');

    room.transact(() => collab.boardRoots(room).board.set('viewBackgroundColor', '#a5d8ff'));
    restore = cutDatabase([LOOKUP]);
    await podA.drainSpace(space);
    restore();
    expect(await colorSeenBy(await startPod(), space, id)).toBe('#a5d8ff');
  });

  it('a table edit stored without the page lookup wins over the outside file its room adopted while the snapshot failed', async () => {
    const podA = await startPod();
    const { space, id } = await tableWithUnsavedEdit(podA);
    await podA.drainSpace(space);
    const { absPath } = await storage.requireEntry(id);
    await fs.writeFile(absPath, (await fs.readFile(absPath, 'utf8')).replace('last edit', 'outside'));

    const podB = await startPod();
    let restore = cutDatabase([SNAPSHOT]);
    expect(await ownerSeenBy(podB, space, id)).toBe('outside');
    restore();
    const room = docs.get(id)!;
    room.transact(() => collab.tableRoots(room).rows.get(0).set('owner', 'newest'));
    restore = cutDatabase([LOOKUP]);
    expect(await inSpace(podB, space, () => collab.persistDoc(id, room))).toBe(false);
    restore();
    // The process dies here: only the database and the file remain.
    collab.fenceAllRooms();
    expect(await ownerSeenBy(podB, space, id)).toBe('newest');
  });

  it('a board file written just before its index update fails is reported to Git once, and the retries redo the index', async () => {
    const podA = await startPod();
    const { space, id } = await boardWithUnsavedColor(podA);
    const before = await boardRow(id);
    const noted = vi.spyOn(gitSync, 'noteActivity');
    const persist = () => inSpace(podA, space, () => collab.persistDoc(id, docs.get(id)!));
    const restore = cutDatabase([BOARD_INDEX]);
    expect(await persist()).toBe(false);
    expect((await boardFile(id)).appState?.viewBackgroundColor).toBe('#ffc9c9');
    expect(noted.mock.calls).toEqual([[space]]);
    expect(await persist()).toBe(false);
    restore();
    const written = sceneHash(await fs.readFile((await storage.requireEntry(id)).absPath, 'utf8'));
    expect(await boardRow(id)).toMatchObject({ pending: written, updated_at: before.updated_at });

    expect(await persist()).toBe(true);
    const after = await boardRow(id);
    expect(after).toMatchObject({ marker: written, pending: null });
    expect(after.updated_at).not.toBe(before.updated_at);
    // Nothing is owed any more: a further save leaves the date alone.
    expect(await persist()).toBe(true);
    expect((await boardRow(id)).updated_at).toBe(after.updated_at);
    expect(noted).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['index update failed', false],
    ['write failed after it reached the file', true],
  ])('opening a board whose %s records its file and redoes the index, so the version before it wins when it comes back', async (_name, writeFails) => {
    const podA = await startPod();
    const { space, id } = await boardWithUnsavedColor(podA);
    const { absPath } = await storage.requireEntry(id);
    const older = await fs.readFile(absPath, 'utf8');
    const restore = writeFails ? failAfterBoardWrite() : cutDatabase([BOARD_INDEX]);
    expect(await inSpace(podA, space, () => collab.persistDoc(id, docs.get(id)!))).toBe(false);
    restore();
    collab.fenceAllRooms();
    const before = await boardRow(id);
    if (writeFails) expect(before.marker).toBe(sceneHash(older));

    // Opened and never edited, then the process dies.
    expect(await colorSeenBy(podA, space, id)).toBe('#ffc9c9');
    const opened = await boardRow(id);
    expect(opened).toMatchObject({ marker: sceneHash(await fs.readFile(absPath, 'utf8')), pending: null });
    expect(opened.updated_at).not.toBe(before.updated_at);
    collab.fenceAllRooms();

    await fs.writeFile(absPath, older);
    expect(await colorSeenBy(podA, space, id)).toBe('#ffffff');
  });

  it.each([
    ['board', BOARD_INDEX],
    ['table', TABLE_INDEX],
  ] as const)('a %s whose owed index update fails again on open is indexed by the next open', async (kind, index) => {
    const podA = await startPod();
    const { space, id } = kind === 'table' ? await tableWithUnsavedEdit(podA) : await boardWithUnsavedColor(podA);
    const open = () => (kind === 'table' ? ownerSeenBy(podA, space, id) : colorSeenBy(podA, space, id));
    const edit = kind === 'table' ? 'last edit' : '#ffc9c9';
    const restore = cutDatabase([index]);
    expect(await inSpace(podA, space, () => collab.persistDoc(id, docs.get(id)!))).toBe(false);
    collab.fenceAllRooms();
    const owed = await boardRow(id);
    expect(owed.pending).not.toBeNull();

    expect(await open()).toBe(edit);
    restore();
    // The process dies before this room saves anything.
    collab.fenceAllRooms();
    expect(await boardRow(id)).toEqual(owed);

    expect(await open()).toBe(edit);
    const indexed = await boardRow(id);
    expect(indexed).toMatchObject({ marker: owed.pending, pending: null });
    expect(indexed.updated_at).not.toBe(owed.updated_at);
  });

  it('a table edit stored after an open that could not redo the index wins over the file of that open', async () => {
    const podA = await startPod();
    const { space, id } = await tableWithUnsavedEdit(podA);
    const persist = () => inSpace(podA, space, () => collab.persistDoc(id, docs.get(id)!));
    const restore = cutDatabase([TABLE_INDEX]);
    expect(await persist()).toBe(false);
    collab.fenceAllRooms();
    expect(await ownerSeenBy(podA, space, id)).toBe('last edit');
    restore();

    const room = docs.get(id)!;
    room.transact(() => collab.tableRoots(room).rows.get(0).set('owner', 'newest'));
    const write = vi.spyOn(storage, 'writeTableDoc').mockRejectedValue(diskFull());
    expect(await persist()).toBe(false);
    write.mockRestore();
    collab.fenceAllRooms();
    expect(await ownerSeenBy(podA, space, id)).toBe('newest');
  });

  it('a board whose index update and snapshot both fail is kept with the index still owed: its next room redoes it', async () => {
    const podA = await startPod();
    const { space, id } = await boardWithUnsavedColor(podA);
    const before = await boardRow(id);
    const persist = () => inSpace(podA, space, () => collab.persistDoc(id, docs.get(id)!));
    const restore = cutDatabase([SNAPSHOT, BOARD_INDEX]);
    expect(await persist()).toBe(false);
    await expect(podA.drainSpace(space)).rejects.toThrow(/could not be saved/);
    restore();
    expect((await boardFile(id)).appState?.viewBackgroundColor).toBe('#ffc9c9');
    expect(await boardRow(id)).toEqual(before);

    expect(await colorSeenBy(podA, space, id)).toBe('#ffc9c9');
    expect(await persist()).toBe(true);
    expect((await boardRow(id)).updated_at).not.toBe(before.updated_at);
  });

  it('a table whose index update fails on open and on close without edit still redoes the index on the next open', async () => {
    const podA = await startPod();
    const { space, id } = await tableWithUnsavedEdit(podA);
    const persist = () => inSpace(podA, space, () => collab.persistDoc(id, docs.get(id)!));
    const restore = cutDatabase([TABLE_INDEX]);
    expect(await persist()).toBe(false);
    collab.fenceAllRooms();
    const owed = await boardRow(id);
    expect(owed.pending).not.toBeNull();

    // First reopen: promoteOpenedPending fails reindex; close persists with marker == pending == fileHash.
    expect(await ownerSeenBy(podA, space, id)).toBe('last edit');
    expect(await persist()).toBe(false);
    const afterSecondFail = await boardRow(id);
    expect(afterSecondFail).toMatchObject({ marker: owed.pending, pending: owed.pending });
    collab.fenceAllRooms();
    restore();

    // Next reopen: ownPending must still promote and redo the index even though ownMarker also matches.
    expect(await ownerSeenBy(podA, space, id)).toBe('last edit');
    const indexed = await boardRow(id);
    expect(indexed).toMatchObject({ marker: owed.pending, pending: null });
    expect(indexed.updated_at).not.toBe(owed.updated_at);
  });

  it('a table closed while its index update and snapshot both fail blocks drain and redoes the index on reopen', async () => {
    const podA = await startPod();
    const { space, id } = await tableWithUnsavedEdit(podA);
    const before = await boardRow(id);
    const restore = cutDatabase([SNAPSHOT, TABLE_INDEX]);
    expect(await inSpace(podA, space, () => collab.persistDoc(id, docs.get(id)!))).toBe(false);
    // Drain must refuse to hand over while the table's index update is still owed and unstored.
    await expect(podA.drainSpace(space)).rejects.toThrow(/could not be saved/);
    restore();

    // Reopen must NOT adoptOpenedFile/clear unstoredStates before the owed index update completes.
    expect(await ownerSeenBy(podA, space, id)).toBe('last edit');
    expect(await inSpace(podA, space, () => collab.persistDoc(id, docs.get(id)!))).toBe(true);
    expect((await boardRow(id)).updated_at).not.toBe(before.updated_at);
  });

  it('a table closed while its index update and snapshot both fail is kept with the index still owed: its next room redoes it', async () => {
    const podA = await startPod();
    const { space, id } = await tableWithUnsavedEdit(podA);
    const before = await boardRow(id);
    const restore = cutDatabase([SNAPSHOT, TABLE_INDEX]);
    await inSpace(podA, space, () => closeRoom(id));
    restore();

    expect(await ownerSeenBy(podA, space, id)).toBe('last edit');
    expect(await inSpace(podA, space, () => collab.persistDoc(id, docs.get(id)!))).toBe(true);
    expect((await boardRow(id)).updated_at).not.toBe(before.updated_at);
  });

  it('a board closed during a merge hands the index update it owes to the room that opens meanwhile', async () => {
    const podA = await startPod();
    const { space, id } = await boardWithUnsavedColor(podA);
    const before = await boardRow(id);
    const persist = () => inSpace(podA, space, () => collab.persistDoc(id, docs.get(id)!));
    const restore = cutDatabase([BOARD_INDEX]);
    expect(await persist()).toBe(false);
    restore();
    const merge = async () => {
      await closeRoom(id);
      await collab.ensureDocSeeded(id);
    };
    await inSpace(podA, space, () => collab.withSpaceSavesPaused(space, merge, { resumeClosed: new Map() }));

    expect(await persist()).toBe(true);
    expect((await boardRow(id)).updated_at).not.toBe(before.updated_at);
  });

  it('a board whose scene is refused is not kept: the drain ends clean', async () => {
    const podA = await startPod();
    const { space } = await boardWithUnsavedEdit(podA);
    const write = vi.spyOn(storage, 'writeRoomBoardSvg').mockRejectedValue(new HttpError(400, 'empty scene over a non-empty board (test)'));
    await podA.drainSpace(space);
    expect(write).toHaveBeenCalledTimes(1);
    expect(podA.isSpaceOwned(space)).toBe(false);
  });

  it.each(['table', 'board'] as const)('a %s room whose snapshot is refused for a higher epoch saves again within the drain', async (kind) => {
    const podA = await startPod();
    const { space, id } = kind === 'table' ? await tableWithUnsavedEdit(podA) : await boardWithUnsavedEdit(podA);
    // What an out-of-room write leaves: a row numbered above the open room.
    await dbPool.poolQuery(`UPDATE ydoc_state SET room_epoch = nextval('ydoc_room_epoch_seq') WHERE page_id = $1`, [id]);

    await podA.drainSpace(space);
    const next = await startPod();
    if (kind === 'table') expect(await ownerSeenBy(next, space, id)).toBe('last edit');
    else expect(await boardSeenBy(next, space, id)).toEqual(['last-edit']);
  });

  it('retries within the budget when the database comes back during the drain', async () => {
    const podA = await startPod();
    const { space, id, dir } = await tableWithUnsavedEdit(podA);

    const restore = cutDatabase([SNAPSHOT, LOOKUP]);
    await fs.chmod(dir, 0o555);
    const back = setTimeout(() => {
      restore();
      void fs.chmod(dir, 0o755);
    }, 400);
    try {
      await podA.drainSpace(space);
    } finally {
      clearTimeout(back);
      await fs.chmod(dir, 0o755);
    }
    expect(await ownerSeenBy(await startPod(), space, id)).toBe('last edit');
  });

  it('a fence during the drain leaves no room and no kept state behind', async () => {
    const podA = await startPod();
    const { space, id, dir } = await tableWithUnsavedEdit(podA);

    const restore = cutDatabase([SNAPSHOT, LOOKUP]);
    await fs.chmod(dir, 0o555);
    try {
      const drain = podA.drainSpace(space);
      await new Promise((r) => setTimeout(r, 300));
      podA.fencePod('test');
      await drain;
    } finally {
      await fs.chmod(dir, 0o755);
      restore();
    }
    await podA.fenceSettled();
    expect(docs.has(id)).toBe(false);
    // Nothing kept from the fenced generation: the next open reads the file.
    expect(await ownerSeenBy(podA, space, id)).toBe('first');
  });
});
