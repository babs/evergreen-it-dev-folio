/**
 * Choke Point 1 — single filesystem gateway for `REPOS_DIR` (issue #39, docs/HANDOFF.md).
 *
 * Enforces three runtime invariants in `active-active` mode:
 *  1. No repo disk I/O inside an open `spaceTx` (`txClientAls`).
 *  2. Current pod owns the target space (`owned` / `acquiring` / `draining` with valid local deadline).
 *  3. Active `spaceContextAls` explicitly permits the target space.
 *
 * In every mode, reads, writes, moves, removals and mkdir refuse a path that a symbolic link leads out of the space's
 * repository (server/repoBoundary.ts). The other calls (readdir, stat, lstat, realpath) do not: their callers check the
 * folder they start from.
 */
import type { Dirent, MakeDirectoryOptions, ObjectEncodingOptions, Stats } from 'node:fs';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { Readable } from 'node:stream';
import {
  writeFileAtomic as atomicWriteFile,
  writeFileAtomicExclusive as atomicWriteFileExclusive,
  writeFileAtomicExclusivePath,
} from '../atomicWrite.js';
import { getActiveTxStore } from '../db/pool.js';
import { assertInsideOwnRepo } from '../repoBoundary.js';
import { REPOS_DIR } from '../reposDir.js';
import * as cluster from './index.js';
import {
  assertCopyInsideRepos,
  copyRepoPath,
  openValidatedRepoHandle,
  physicalPath as physicalRepoPath,
  readRepoBytes,
  readRepoTextFile,
  readRepoTextFileOptional,
  removeRepoPath,
  renameRepoPath,
  replaceRepoDir as replaceRepoDirLateWrite,
  unlinkRepoFile,
} from './lateWrite.js';
import { assertSpaceContextAllowed, SpaceOwnershipLostError } from './spaceContext.js';

/** Extracts the space slug if `abs` is a space root or inside one under `REPOS_DIR`, else null. */
export function spaceSlugForPath(abs: string): string | null {
  const rel = path.relative(REPOS_DIR, path.resolve(abs));
  if (!rel || rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) return null;
  const first = rel.split(path.sep)[0];
  return first || null;
}

/** Verifies local ownership + AsyncLocalStorage space context in `active-active` mode. */
export function assertOwned(space: string): void {
  if (cluster.clusterConfig()?.mode !== 'active-active') return;
  assertSpaceContextAllowed(space);
  const rt = cluster.clusterRuntime();
  if (rt?.isSpaceOwned && !rt.isSpaceOwned(space)) {
    throw new SpaceOwnershipLostError(space);
  }
  if (!cluster.getHeldLease(space)) {
    throw new SpaceOwnershipLostError(space);
  }
}

/**
 * Maps `abs` to its space slug and enforces all three `spaceFs` invariants when under `REPOS_DIR`.
 * Returns the space slug for paths under `REPOS_DIR`, or `null` for non-repo paths.
 */
export function assertPathAllowed(abs: string): string | null {
  const spaceSlug = spaceSlugForPath(abs);
  if (!spaceSlug) return null;
  if (cluster.clusterConfig()?.mode === 'active-active') {
    if (getActiveTxStore()) {
      throw new Error(`Cannot perform repo disk I/O inside an open spaceTx (space "${spaceSlug}")`);
    }
    assertOwned(spaceSlug);
  }
  return spaceSlug;
}

export async function readFile(abs: string): Promise<Buffer> {
  assertPathAllowed(abs);
  return readRepoBytes(abs);
}

export async function readTextFile(abs: string): Promise<string> {
  assertPathAllowed(abs);
  return readRepoTextFile(abs);
}

export async function readTextFileOptional(abs: string): Promise<string | undefined> {
  assertPathAllowed(abs);
  return readRepoTextFileOptional(abs);
}

export async function openRead(abs: string): Promise<{ fh: fs.FileHandle; stat: Stats }> {
  assertPathAllowed(abs);
  return openValidatedRepoHandle(abs);
}

export async function createReadStream(
  abs: string,
  opts?: { start?: number; end?: number },
): Promise<{ stream: Readable; stat: Stats; fh: fs.FileHandle | null }> {
  assertPathAllowed(abs);
  const { fh, stat } = await openValidatedRepoHandle(abs);
  if (stat.size === 0) {
    // Node rejects `{ start: 0, end: -1 }` with ERR_OUT_OF_RANGE; close fd immediately for empty files.
    await fh.close().catch(() => undefined);
    return { stream: Readable.from([]), stat, fh: null };
  }
  const streamOpts: { start?: number; end?: number; autoClose: boolean } = { autoClose: true };
  if (opts?.start !== undefined) streamOpts.start = opts.start;
  if (opts?.end !== undefined) streamOpts.end = opts.end;
  try {
    const stream = fh.createReadStream(streamOpts);
    return { stream, stat, fh };
  } catch (err) {
    await fh.close().catch(() => undefined);
    throw err;
  }
}

export async function writeFileAtomic(abs: string, data: string | Buffer): Promise<void> {
  assertPathAllowed(abs);
  return atomicWriteFile(abs, data);
}

export async function writeFileAtomicExclusive(abs: string, data: string | Buffer): Promise<void> {
  assertPathAllowed(abs);
  return writeFileAtomicExclusivePath(abs, data);
}

export async function writeFileAtomicExclusiveInDir(
  dir: string,
  stem: string,
  ext: string,
  data: Buffer,
): Promise<{ name: string; absPath: string }> {
  assertPathAllowed(dir);
  return atomicWriteFileExclusive(dir, stem, ext, data);
}

export async function replaceRepoDir(tmpAbs: string, targetAbs: string, backupAbs: string): Promise<void> {
  assertPathAllowed(tmpAbs);
  assertPathAllowed(targetAbs);
  assertPathAllowed(backupAbs);
  return replaceRepoDirLateWrite(tmpAbs, targetAbs, backupAbs);
}

export async function rename(
  from: string,
  to: string,
  opts?: { assertLock?: () => void; allowGitStaging?: boolean },
): Promise<void> {
  assertPathAllowed(from);
  assertPathAllowed(to);
  return renameRepoPath(from, to, opts);
}

/** The path checks of copyFile alone, for a caller that writes something else first. */
export async function assertCopyAllowed(
  from: string,
  to: string,
  opts?: { filter?: (src: string, dest: string) => boolean | Promise<boolean> },
): Promise<void> {
  assertPathAllowed(from);
  assertPathAllowed(to);
  return assertCopyInsideRepos(from, to, opts);
}

export async function copyFile(
  from: string,
  to: string,
  opts?: { filter?: (src: string, dest: string) => boolean | Promise<boolean> },
): Promise<void> {
  assertPathAllowed(from);
  assertPathAllowed(to);
  return copyRepoPath(from, to, opts);
}

export async function rm(abs: string, opts?: { recursive?: boolean; force?: boolean }): Promise<void> {
  assertPathAllowed(abs);
  return removeRepoPath(abs, opts);
}

export async function unlink(abs: string): Promise<void> {
  assertPathAllowed(abs);
  return unlinkRepoFile(abs);
}

export async function mkdir(abs: string, opts?: MakeDirectoryOptions): Promise<string | undefined> {
  assertPathAllowed(abs);
  await assertInsideOwnRepo(abs);
  return fs.mkdir(abs, opts);
}

export function readdir(abs: string, opts: ObjectEncodingOptions & { withFileTypes: true; recursive?: boolean }): Promise<Dirent[]>;
export function readdir(abs: string, opts?: ObjectEncodingOptions & { withFileTypes?: false; recursive?: boolean }): Promise<string[]>;
export async function readdir(
  abs: string,
  opts?: ObjectEncodingOptions & { withFileTypes?: boolean; recursive?: boolean },
): Promise<string[] | Dirent[]> {
  assertPathAllowed(abs);
  if (opts?.withFileTypes) {
    return fs.readdir(abs, { ...opts, withFileTypes: true });
  }
  return fs.readdir(abs, opts as ObjectEncodingOptions & { withFileTypes?: false; recursive?: boolean });
}

export async function lstat(abs: string): Promise<Stats> {
  assertPathAllowed(abs);
  return fs.lstat(abs);
}

export async function stat(abs: string): Promise<Stats> {
  assertPathAllowed(abs);
  return fs.stat(abs);
}

export async function realpath(abs: string): Promise<string> {
  assertPathAllowed(abs);
  return fs.realpath(abs);
}

/** realpath of a path that need not exist: what is missing is kept as written. */
export async function physicalPath(abs: string): Promise<string> {
  assertPathAllowed(abs);
  return physicalRepoPath(abs);
}

export async function access(abs: string, mode?: number): Promise<void> {
  assertPathAllowed(abs);
  return fs.access(abs, mode);
}

export async function rmdir(abs: string): Promise<void> {
  assertPathAllowed(abs);
  await assertInsideOwnRepo(path.dirname(abs)); // rmdir refuses a link itself
  return fs.rmdir(abs);
}

/** Moves a space's repository root to trash while enforcing ownership (allows `draining` state). */
export async function moveSpaceToTrash(space: string, trashAbs: string, opts?: { assertLock?: () => void }): Promise<void> {
  if (!space || space === '.' || space === '..' || space.includes('/') || space.includes('\\')) {
    throw new Error(`Invalid space slug for moveSpaceToTrash: "${space}"`);
  }
  const repoAbs = path.resolve(REPOS_DIR, space);
  if (path.dirname(repoAbs) !== path.resolve(REPOS_DIR) || spaceSlugForPath(repoAbs) !== space) {
    throw new Error(`Resolved repo path escapes REPOS_DIR for space "${space}"`);
  }
  assertPathAllowed(repoAbs);
  assertPathAllowed(trashAbs);
  return renameRepoPath(repoAbs, trashAbs, opts);
}
