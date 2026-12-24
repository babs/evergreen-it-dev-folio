/**
 * The files the restricted pages in the trash still close. A deletion takes their rules out of page_access into the
 * trash item (./access.ts), but the pictures and attachments they reference stay in the space: without this they would
 * be open to every member and go to git with the next sync. The pages are read where their files are now (the trash,
 * or the destination of an unfinished restore); links are resolved from where each page was written. Restoring or
 * purging the item removes its row, and with it what is derived here.
 */
import path from 'node:path';
import * as spaceFs from '../cluster/spaceFs.js';
import { query } from '../db/pool.js';
import { pageSaving } from '../errors.js';
import * as pageAccess from '../pageAccess.js';
import * as storage from '../storage.js';
import type { TrashAccessEntry } from '../storage.js';
import { sourceReferences } from '../fileAccess.js';
import { accessEntriesOf } from './access.js';
import { getTrashRoot } from './paths.js';
import type { TrashRow } from './service.js';

/** The pages whose source references other files. */
const SOURCE_RE = /\.(mdx?|canvas)$/i;
const SOURCE_MAX_BYTES = 4 * 1024 * 1024;

const cache = new Map<string, { key: string; refs: Set<string> }>();
const CACHE_MAX = 5000;

function isMissingFsCode(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | null)?.code;
  return code === 'ENOENT' || code === 'ENOTDIR' || code === 'EISDIR';
}

const present = (abs: string, kind: 'any' | 'dir' | 'file' = 'any'): Promise<boolean> =>
  spaceFs.lstat(abs).then(
    (st) => (kind === 'dir' ? st.isDirectory() : kind === 'file' ? st.isFile() : true),
    (err) => {
      if (isMissingFsCode(err)) return false;
      throw err;
    },
  );

interface LocatedPath {
  abs: string;
  /** The root observed present on disk during `locate`, if any (used to detect a concurrent move before `lstat`/`readdir`). */
  presentRoot?: string;
}

/** Where the file that was at `rel` (content-relative) before the deletion of `row` is now. */
async function locate(row: TrashRow): Promise<(rel: string) => LocatedPath | undefined> {
  const root = storage.getSpaceDir(row.space_slug);
  const stem = row.kind === 'folder' ? undefined : storage.relPathStem(row.orig_path, row.kind as storage.PageIndexEntry['kind']);
  const trashed = path.join(getTrashRoot(), row.trash_path);
  const marker = row.restoring;
  const mainKind = row.kind === 'folder' ? 'dir' : 'file';
  // In the trash, else where an unfinished restore put it, else still in place (the row is written before the move).
  const trashedPresent = await present(trashed, mainKind);
  const main = trashedPresent ? trashed : marker ? path.join(storage.REPOS_DIR, marker.item) : path.join(root, row.orig_path);
  const mainPresentRoot = trashedPresent || (await present(main, mainKind)) ? main : undefined;
  let children: string | undefined;
  let childrenPresentRoot: string | undefined;
  if (stem !== undefined) {
    const inTrash = path.join(path.dirname(trashed), path.posix.basename(stem));
    const inTrashPresent = await present(inTrash, 'dir');
    children = inTrashPresent ? inTrash : marker?.childDir ? path.join(storage.REPOS_DIR, marker.childDir.to) : path.join(root, stem);
    if (inTrashPresent || (await present(children, 'dir'))) childrenPresentRoot = children;
  }
  return (rel) => {
    if (rel === row.orig_path) return { abs: main, presentRoot: mainPresentRoot };
    if (row.kind === 'folder' && rel.startsWith(`${row.orig_path}/`)) return { abs: path.join(main, rel.slice(row.orig_path.length + 1)), presentRoot: mainPresentRoot };
    if (stem !== undefined && (rel === stem || rel.startsWith(`${stem}/`))) return { abs: path.join(children!, rel.slice(stem.length + 1)), presentRoot: childrenPresentRoot };
    return undefined;
  };
}

async function walk(abs: string, rel: string, out: Set<string>, walked: Set<string>, presentRoot?: string, seenDir = false): Promise<void> {
  let entries;
  try {
    entries = await spaceFs.readdir(abs, { withFileTypes: true });
  } catch (err) {
    if (!isMissingFsCode(err)) throw err;
    if (seenDir || abs === presentRoot || (presentRoot && !(await present(presentRoot, 'dir')))) throw pageSaving();
    return;
  }
  for (const entry of entries) {
    const name = `${rel}${entry.name}`;
    if (entry.isDirectory()) await walk(path.join(abs, entry.name), `${name}/`, out, walked, presentRoot, true);
    else if (entry.isFile() && SOURCE_RE.test(name)) {
      out.add(name);
      walked.add(name);
    }
  }
}

async function referencesOf(located: LocatedPath, rel: string, space: string, seenByWalk: boolean): Promise<Set<string>> {
  const { abs, presentRoot } = located;
  let stat;
  try {
    stat = await spaceFs.lstat(abs);
  } catch (err) {
    if (!isMissingFsCode(err)) throw err;
    // Source was observed on disk during locate/walk and disappeared before lstat (e.g. concurrent restore): fail closed.
    if (seenByWalk || abs === presentRoot || (presentRoot && !(await present(presentRoot, 'dir')))) throw pageSaving();
    return new Set();
  }
  if (!stat.isFile() || stat.size > SOURCE_MAX_BYTES) return new Set();
  const key = `${rel}\0${stat.mtimeMs}\0${stat.size}`;
  const cached = cache.get(abs);
  if (cached?.key === key) return cached.refs;
  let text: string;
  try {
    text = await spaceFs.readTextFile(abs);
  } catch (err) {
    // File existed at lstat and moved mid-read (e.g. concurrent restore): fail closed instead of dropping its references.
    if (isMissingFsCode(err)) throw pageSaving();
    throw err;
  }
  const refs = await sourceReferences(text, rel, space);
  cache.set(abs, { key, refs });
  if (cache.size > CACHE_MAX) cache.delete(cache.keys().next().value!);
  return refs;
}

/**
 * File path -> one rule set per trashed restricted page that references it: a reader of that page passes every rule
 * of its set. Without restricted items in the trash this is one query.
 */
export async function trashedRefs(space: string): Promise<Map<string, TrashAccessEntry[][]>> {
  const out = new Map<string, TrashAccessEntry[][]>();
  const rows = await query<TrashRow>("SELECT * FROM trash_items WHERE space_slug = $1 AND kind <> 'space' AND jsonb_typeof(payload->'access') = 'array'", [space]);
  for (const row of rows) {
    const entries = accessEntriesOf(row);
    if (entries.length === 0) continue;
    const whereIs = await locate(row);
    // Every restricted page, and every page in its folder (they are under its rules).
    const pages = new Set<string>();
    const walked = new Set<string>();
    for (const entry of entries) {
      pages.add(entry.relPath);
      for (const prefix of storage.orphanPrefixes(entry.relPath)) {
        const located = whereIs(prefix.replace(/\/$/, ''));
        if (located) await walk(located.abs, prefix, pages, walked, located.presentRoot);
      }
    }
    for (const page of pages) {
      const located = SOURCE_RE.test(page) ? whereIs(page) : undefined;
      if (!located) continue;
      const rules = entries.filter((entry) => entry.relPath === page || storage.orphanPrefixes(entry.relPath).some((prefix) => page.startsWith(prefix)));
      for (const file of await referencesOf(located, page, space, walked.has(page))) out.set(file, [...(out.get(file) ?? []), rules]);
    }
  }
  return out;
}

/** Whether `userId` (null: nobody) is let in by every rule of one trashed page. */
async function letIn(space: string, userId: string | null): Promise<(rules: TrashAccessEntry[]) => boolean> {
  if (!userId || !(await pageAccess.activeMemberIds(space)).has(userId)) return () => false;
  const groups = new Set((await query<{ group_id: string }>('SELECT group_id FROM group_members WHERE user_id = $1', [userId])).map((r) => r.group_id));
  return (rules) =>
    rules.every((rule) => rule.ownerId === userId || rule.grants.some((g) => g.userId === userId) || (rule.groupGrants ?? []).some((g) => groups.has(g.groupId)));
}

/**
 * What trashed restricted pages say about one file for one reader: `open` — one of them that references it lets the
 * reader in; `closed` — they reference it and none does; `silent` — none references it.
 */
export async function trashedNaming(space: string, relPath: string, userId: string | null): Promise<'open' | 'closed' | 'silent'> {
  const sets = (await trashedRefs(space)).get(relPath);
  if (!sets) return 'silent';
  return sets.some(await letIn(space, userId)) ? 'open' : 'closed';
}

/** The non-page files trashed restricted pages close to `userId`; whether a live page also shows one is the caller's question. */
export async function filesClosedByTrash(space: string, userId: string | null): Promise<Set<string>> {
  const refs = await trashedRefs(space);
  const closed = new Set<string>();
  if (refs.size === 0) return closed;
  const allows = await letIn(space, userId);
  const pages = new Set((await query<{ path: string }>('SELECT path FROM pages_index WHERE space_slug = $1', [space])).map((r) => r.path));
  for (const [file, sets] of refs) if (!pages.has(file) && !sets.some(allows)) closed.add(file);
  return closed;
}
