/** Symlinks committed to a space's repository: nothing is written, uploaded or indexed through one that leads out of it. */
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import * as authStore from './auth/store.js';
import * as cluster from './cluster/index.js';
import * as lateWrite from './cluster/lateWrite.js';
import * as spaceFs from './cluster/spaceFs.js';
import { query } from './db/pool.js';
import { setUpTestSchema } from './db/testSchema.js';
import { matter } from '../shared/frontMatter.js';
import * as roles from './access/roles.js';
import { closedPagesSql } from './access/roleSql.js';
import { readFileForExport } from './fileAccess.js';
import * as git from './git.js';
import { restrictedPlanFor } from './gitRestricted.js';
import * as propsSidecar from './propsSidecar.js';
import { assertInsideOwnRepo } from './repoBoundary.js';
import { REPOS_DIR } from './reposDir.js';
import * as storage from './storage.js';

git.__allowLocalRepoPathsForTests(); // the remotes below are plain local bare repositories

const OUT = { status: 400, message: 'this path is a symbolic link that leads out of the space' };
const run = Date.now();
const repo = (slug: string, ...rest: string[]) => path.join(REPOS_DIR, slug, ...rest);

describe('symlinks in a space repository', () => {
  let down: () => Promise<void>;
  let tmp = '';
  let uid = '';
  let slug = '';
  let neighbour = '';
  const slugs: string[] = [];
  const newSpace = async (name: string) => {
    const made = (await storage.createSpace(`${name} ${run}`, uid)).slug;
    slugs.push(made);
    return made;
  };
  /** A bare repository whose `docs` is a symlink to `target`. */
  const remoteWithDocsLink = async (name: string, target: string, extra?: (work: string) => Promise<void>) => {
    const work = path.join(tmp, `${name}-work`);
    const bare = path.join(tmp, `${name}.git`);
    await fs.mkdir(work);
    await fs.writeFile(path.join(work, 'README.md'), '# Readme\n');
    await extra?.(work);
    await fs.symlink(target, path.join(work, 'docs'));
    await git.initWithCommit(work, 'init');
    await git.commitAll(work, 'seed', { name: 'Tester', email: 't@example.test' });
    execFileSync('git', ['clone', '--bare', work, bare], { stdio: 'pipe' });
    return bare;
  };

  beforeAll(async () => {
    down = await setUpTestSchema();
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'folio-links-'));
    uid = (await authStore.createUser({ email: 'links@example.com', name: 'Links', passwordHash: 'x', isAdmin: false })).id;
    slug = await newSpace('Links');
    neighbour = await newSpace('Neighbour');
    await storage.createPage({ space: neighbour, parentPath: '', title: 'Private plan', kind: 'doc' });
    await fs.symlink(path.join('..', neighbour), repo(slug, 'out'));
    await fs.symlink(path.join('..', neighbour, 'not-there'), repo(slug, 'dangling'));
    await fs.symlink('.git', repo(slug, 'internals'));
    await fs.mkdir(repo(slug, 'real'));
    await fs.symlink('real', repo(slug, 'alias'));
  });

  afterAll(async () => {
    await down();
    await Promise.all([tmp, ...slugs.map((s) => repo(s))].map((dir) => fs.rm(dir, { recursive: true, force: true })));
  });

  it.each(['out', 'out/deeper', 'dangling', 'internals'])('refuses to create a page in %s and leaves the target alone', async (parentPath) => {
    const before = [await fs.readdir(repo(neighbour)), await fs.readdir(repo(slug, '.git'))];
    await expect(storage.createPage({ space: slug, parentPath, title: 'Planted', kind: 'doc' })).rejects.toMatchObject(OUT);
    expect([await fs.readdir(repo(neighbour)), await fs.readdir(repo(slug, '.git'))]).toEqual(before);
  });

  it('refuses to open, stream and create a file through the link, and to follow a link that is the file itself', async () => {
    const inside = path.posix.join('out', (await fs.readdir(repo(neighbour))).find((name) => name.endsWith('.md'))!);
    await expect(spaceFs.openRead(repo(slug, inside))).rejects.toMatchObject(OUT);
    await expect(spaceFs.createReadStream(repo(slug, inside))).rejects.toMatchObject(OUT);
    await expect(spaceFs.openRead(repo(slug, 'internals', 'HEAD'))).rejects.toMatchObject(OUT);
    await fs.symlink(path.join('..', inside.replace('out', neighbour)), repo(slug, 'leaf.md'));
    await expect(spaceFs.openRead(repo(slug, 'leaf.md'))).rejects.toMatchObject(OUT);
    await fs.rm(repo(slug, 'leaf.md'));
    const before = await fs.readdir(repo(neighbour));
    await expect(spaceFs.writeFileAtomicExclusive(repo(slug, 'out', 'planted.md'), 'x')).rejects.toMatchObject(OUT);
    await expect(spaceFs.unlink(repo(slug, inside))).rejects.toMatchObject(OUT);
    expect(await fs.readdir(repo(neighbour))).toEqual(before);
  });

  it('refuses to move a page through the link', async () => {
    const page = await storage.createPage({ space: slug, parentPath: '', title: 'Stays', kind: 'doc' });
    const before = await fs.readdir(repo(neighbour));
    await expect(storage.movePage(page.id, 'out')).rejects.toMatchObject(OUT);
    expect(await fs.readdir(repo(neighbour))).toEqual(before);
    await fs.access(repo(slug, page.path));
  });

  it('refuses an upload when assets/ is such a link', async () => {
    const space = await newSpace('Linked assets');
    await fs.symlink(path.join('..', neighbour), repo(space, 'assets'));
    const before = await fs.readdir(repo(neighbour));
    await expect(storage.saveAssetIntoRepo(space, 'a.png', Buffer.from('x'))).rejects.toMatchObject(OUT);
    expect(await fs.readdir(repo(neighbour))).toEqual(before);
  });

  it('still writes through a link that stays inside the repository', async () => {
    const page = await storage.createPage({ space: slug, parentPath: 'alias', title: 'Inside', kind: 'doc' });
    expect(await fs.readdir(repo(slug, 'real'))).toContain(path.basename(page.path));
  });

  it('refuses a content root that is a link to another space', async () => {
    const repoUrl = await remoteWithDocsLink('outside', path.join('..', neighbour));
    await expect(storage.createSpaceFromRepo({ name: `Outside ${run}`, repoUrl, branch: 'main', rootPath: 'docs', createdBy: null })).rejects.toMatchObject(OUT);
  });

  it('refuses to scan a content root that a later commit turned into such a link', async () => {
    const repoUrl = await remoteWithDocsLink('later', 'handbook', async (work) => {
      await fs.mkdir(path.join(work, 'handbook'));
      await fs.writeFile(path.join(work, 'handbook', 'start.md'), '# Start\n');
    });
    const space = (await storage.createSpaceFromRepo({ name: `Later ${run}`, repoUrl, branch: 'main', rootPath: 'docs', createdBy: null })).slug;
    slugs.push(space);
    expect(JSON.stringify(await storage.getTree(space))).toContain('Start');
    await fs.unlink(repo(space, 'docs'));
    await fs.symlink(path.join('..', neighbour), repo(space, 'docs'));
    await expect(storage.scanSpace(space)).rejects.toMatchObject(OUT);
    expect(JSON.stringify(await storage.getTree(space))).not.toContain('Private plan');
  });
});

describe('reading and removing through a folder that became a link after it was indexed', () => {
  let down: () => Promise<void>;
  const slugs: string[] = [];
  let slug = '';
  let neighbour = '';

  beforeAll(async () => {
    down = await setUpTestSchema();
    const uid = (await authStore.createUser({ email: 'stale@example.com', name: 'Stale', passwordHash: 'x', isAdmin: false })).id;
    for (const name of ['Stale', 'Stale neighbour']) slugs.push((await storage.createSpace(`${name} ${run}`, uid)).slug);
    [slug, neighbour] = slugs as [string, string];
    await fs.mkdir(repo(neighbour, 'notes'));
    await fs.writeFile(repo(neighbour, 'notes', 'plan.txt'), 'private plan');
    await fs.mkdir(repo(neighbour, 'notes', 'empty'));
    await fs.symlink(path.join('..', neighbour, 'notes'), repo(slug, 'notes'));
  });

  afterAll(async () => {
    await down();
    await Promise.all(slugs.map((s) => fs.rm(repo(s), { recursive: true, force: true })));
  });

  it('refuses to read, remove, move or copy what is behind it', async () => {
    const through = repo(slug, 'notes', 'plan.txt');
    await expect(lateWrite.readRepoBytes(through)).rejects.toMatchObject(OUT);
    await expect(lateWrite.removeRepoPath(through)).rejects.toMatchObject(OUT);
    await expect(lateWrite.renameRepoPath(through, repo(slug, 'taken.txt'))).rejects.toMatchObject(OUT);
    await expect(lateWrite.copyRepoPath(through, repo(slug, 'taken.txt'))).rejects.toMatchObject(OUT);
    expect(await fs.readFile(repo(neighbour, 'notes', 'plan.txt'), 'utf8')).toBe('private plan');
  });

  it('moves nothing once the caller has lost its lock', async () => {
    await fs.writeFile(repo(slug, 'kept.txt'), 'kept');
    const assertLock = () => {
      throw new Error('lock lost');
    };
    await expect(spaceFs.rename(repo(slug, 'kept.txt'), repo(slug, 'moved.txt'), { assertLock })).rejects.toThrow('lock lost');
    expect(await fs.readFile(repo(slug, 'kept.txt'), 'utf8')).toBe('kept');
  });

  it('copies neither a link that leads out nor through one, at either end and below them', async () => {
    const plan = repo(neighbour, 'notes', 'plan.txt');
    await fs.symlink(path.relative(repo(slug), plan), repo(slug, 'plan-link.txt'));
    await fs.writeFile(repo(slug, 'own.txt'), 'own');
    await fs.mkdir(repo(slug, 'from', 'sub'), { recursive: true });
    await fs.writeFile(repo(slug, 'from', 'plan-link.txt'), 'own');
    await fs.writeFile(repo(slug, 'from', 'sub', 'planted.txt'), 'own');
    await fs.mkdir(repo(slug, 'to-file'));
    await fs.symlink(plan, repo(slug, 'to-file', 'plan-link.txt'));
    await fs.mkdir(repo(slug, 'to-dir'));
    await fs.symlink(repo(neighbour, 'notes'), repo(slug, 'to-dir', 'sub'));
    for (const [from, to] of [
      ['plan-link.txt', 'taken.txt'],
      ['notes', 'taken'],
      ['own.txt', 'plan-link.txt'],
      ['own.txt', 'notes/planted.txt'],
      ['from', 'notes'],
      ['from', 'to-file'],
      ['from', 'to-dir'],
    ] as const) {
      await expect(lateWrite.copyRepoPath(repo(slug, from), repo(slug, to)), `${from} -> ${to}`).rejects.toMatchObject(OUT);
    }
    expect(await fs.readFile(plan, 'utf8')).toBe('private plan');
    expect((await fs.readdir(repo(neighbour, 'notes'))).sort()).toEqual(['empty', 'plan.txt']);
    for (const name of ['taken.txt', 'taken']) await expect(fs.lstat(repo(slug, name))).rejects.toMatchObject({ code: 'ENOENT' });
  });

  it('removes no folder behind the link', async () => {
    await expect(spaceFs.rmdir(repo(slug, 'notes', 'empty'))).rejects.toMatchObject(OUT);
    await expect(spaceFs.rmdir(repo(slug, 'notes'))).rejects.toMatchObject({ code: 'ENOTDIR' });
    expect(await fs.readdir(repo(neighbour, 'notes', 'empty'))).toEqual([]);
  });

  it('removes the link itself', async () => {
    await lateWrite.removeRepoPath(repo(slug, 'notes'));
    expect((await fs.readdir(repo(neighbour, 'notes'))).sort()).toEqual(['empty', 'plan.txt']);
  });

  it('matches .git whatever its case', async () => {
    await fs.mkdir(repo(slug, '.GIT', 'x'), { recursive: true });
    await expect(assertInsideOwnRepo(repo(slug, '.GIT', 'x', 'f.md'))).rejects.toMatchObject(OUT);
  });
});

describe('a copy of a restricted page that is refused or fails', () => {
  let down: () => Promise<void>;
  let uid = '';
  const slugs: string[] = [];
  const newSpace = async (name: string) => {
    const { slug } = await storage.createSpace(`${name} ${run}`, uid);
    slugs.push(slug);
    return slug;
  };
  const scope = () => ({ actorId: uid, hiddenPageIds: new Set<string>(), privateFiles: new Set<string>(), skipAgentFolder: true });
  const restrict = (id: string) => query('INSERT INTO page_access (page_id, owner_id) VALUES ($1, $2)', [id, uid]);
  const everything = async (slug: string) => (await fs.readdir(repo(slug), { recursive: true })).filter((rel) => rel !== '.git' && !rel.startsWith('.git/')).sort();
  const indexed = async (slug: string) => (await query<{ path: string }>('SELECT path FROM pages_index WHERE space_slug = $1 ORDER BY path', [slug])).map((row) => row.path);

  beforeAll(async () => {
    down = await setUpTestSchema();
    uid = (await authStore.createUser({ email: 'copies@example.com', name: 'Copies', passwordHash: 'x', isAdmin: false })).id;
  });

  afterAll(async () => {
    await down();
    await Promise.all(slugs.map((s) => fs.rm(repo(s), { recursive: true, force: true })));
  });

  it.each(['a link below the children folder', 'a link below a folder page'] as const)('writes nothing at all: %s', async (shape) => {
    const slug = await newSpace(`Refused ${shape.length}`);
    const neighbour = await newSpace(`Refused neighbour ${shape.length}`);
    const folderPage = shape === 'a link below a folder page';
    const page = await storage.createPage({ space: slug, parentPath: folderPage ? 'secret' : '', title: 'Secret', kind: 'doc', ...(folderPage ? { fileStem: 'index' } : {}) });
    await restrict(page.id);
    await storage.createPage({ space: slug, parentPath: 'secret/deep', title: 'Child', kind: 'doc' });
    await fs.symlink(path.join('..', '..', '..', neighbour), repo(slug, 'secret', 'deep', 'out'));
    const before = [await everything(slug), await indexed(slug)];
    // Not even the folders it was to go into.
    await expect(storage.copyPage(page.id, slug, 'new/folder', undefined, true, scope())).rejects.toMatchObject(OUT);
    expect([await everything(slug), await indexed(slug)]).toEqual(before);
    const rm = vi.spyOn(spaceFs, 'rm');
    try {
      await expect(storage.copyPage(page.id, slug, '', undefined, true, scope())).rejects.toMatchObject(OUT);
      // Refused before the first write, not cleaned up after it.
      expect(rm).not.toHaveBeenCalled();
    } finally {
      rm.mockRestore();
    }
    await storage.scanSpace(slug);
    expect([await everything(slug), await indexed(slug)]).toEqual(before);
  });

  it('removes its files, sidecars and index rows when the access rules cannot be written, and nothing else', async () => {
    const slug = await newSpace('Failed');
    const board = await storage.createPage({ space: slug, parentPath: '', title: 'Secret', kind: 'board' });
    await storage.createPage({ space: slug, parentPath: 'secret', title: 'Child', kind: 'doc' });
    await propsSidecar.putSidecarText(repo(slug), board.path, 'owner: someone\n');
    // A folder of the name the copy would take first: it is neither merged into nor removed.
    await storage.createPage({ space: slug, parentPath: 'secret-2', title: 'Already there', kind: 'doc' });
    await restrict(board.id);
    const before = [await everything(slug), await indexed(slug)];
    await query(`CREATE FUNCTION refuse_rule() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF EXISTS (SELECT 1 FROM pages_index WHERE id = NEW.page_id) THEN RAISE EXCEPTION 'rule refused'; END IF; RETURN NEW; END $$`);
    await query('CREATE TRIGGER refuse_rule BEFORE INSERT ON page_access FOR EACH ROW EXECUTE FUNCTION refuse_rule()');
    try {
      await expect(storage.copyPage(board.id, slug, '', undefined, true, scope())).rejects.toThrow('rule refused');
    } finally {
      await query('DROP FUNCTION refuse_rule CASCADE');
    }
    expect([await everything(slug), await indexed(slug)]).toEqual(before);
    await storage.scanSpace(slug);
    expect(await indexed(slug)).toEqual(before[1]);

    const copy = await storage.copyPage(board.id, slug, '', undefined, true, scope());
    expect(copy.path).toBe('secret-3.excalidraw.svg');
    expect(await query('SELECT owner_id FROM page_access WHERE page_id = $1', [copy.id])).toEqual([{ owner_id: uid }]);
  });

  /** Runs `fn` while the access rule of an indexed page cannot be written: a copy fails at its last step. */
  const refusingRules = async (fn: () => Promise<unknown>) => {
    await query(`CREATE FUNCTION refuse_rule() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF EXISTS (SELECT 1 FROM pages_index WHERE id = NEW.page_id) THEN RAISE EXCEPTION 'rule refused'; END IF; RETURN NEW; END $$`);
    await query('CREATE TRIGGER refuse_rule BEFORE INSERT ON page_access FOR EACH ROW EXECUTE FUNCTION refuse_rule()');
    try {
      await expect(fn()).rejects.toThrow('rule refused');
    } finally {
      await query('DROP FUNCTION refuse_rule CASCADE');
    }
  };

  it('removes the folders it made for the destination when it fails, and only those', async () => {
    const slug = await newSpace('Failed below');
    const page = await storage.createPage({ space: slug, parentPath: '', title: 'Secret', kind: 'doc' });
    await fs.mkdir(repo(slug, 'kept'));
    await restrict(page.id);
    const before = [await everything(slug), await indexed(slug)];
    await refusingRules(() => storage.copyPage(page.id, slug, 'kept/new/folder', undefined, true, scope()));
    expect([await everything(slug), await indexed(slug)]).toEqual(before);
    // Nor the rules that closed the copy while it was written.
    expect(await query('SELECT page_id FROM page_access WHERE space_slug = $1', [slug])).toEqual([{ page_id: page.id }]);
    // A folder that cannot be made: the ones above it, made just before, go too.
    await expect(storage.copyPage(page.id, slug, `kept/new/folder/${'x'.repeat(256)}`, undefined, true, scope())).rejects.toMatchObject({ code: 'ENAMETOOLONG' });
    expect([await everything(slug), await indexed(slug)]).toEqual(before);
  });

  it.each(['a folder page', 'a page with children'] as const)('refuses to copy a folder into itself by way of a link, and writes nothing: %s', async (shape) => {
    const slug = await newSpace(`Alias ${shape}`);
    const book = await storage.createPage({ space: slug, parentPath: shape === 'a folder page' ? 'book' : '', title: 'Book', kind: 'doc', ...(shape === 'a folder page' ? { fileStem: 'index' } : {}) });
    await storage.createPage({ space: slug, parentPath: 'book/part', title: 'Chapter', kind: 'doc' });
    await fs.symlink('book', repo(slug, 'alias'));
    const before = [await everything(slug), await indexed(slug)];
    const refused = { status: 400, message: 'cannot copy a page into its own subtree' };
    for (const target of ['alias', 'alias/sub', 'alias/sub/deeper', 'alias/part']) {
      await expect(storage.copyPage(book.id, slug, target, undefined, true, scope())).rejects.toMatchObject(refused);
      expect([await everything(slug), await indexed(slug)]).toEqual(before);
    }
    // The copy itself, in every mode; a neighbour whose name only starts the same is no part of the folder.
    for (const clustered of [false, true]) {
      const mode = vi.spyOn(cluster, 'isClusterMode').mockReturnValue(clustered);
      try {
        for (const target of ['alias', 'alias/sub/copy']) await expect(lateWrite.copyRepoPath(repo(slug, 'book'), repo(slug, target))).rejects.toMatchObject(refused);
      } finally {
        mode.mockRestore();
      }
      expect(await everything(slug)).toEqual(before[0]);
    }
    await fs.mkdir(repo(slug, 'book-two'));
    await fs.symlink('book-two', repo(slug, 'other'));
    // Named by its real path, the only one a full scan knows.
    expect((await storage.copyPage(book.id, slug, 'other', undefined, true, scope())).path).toMatch(/^book-two\/book/);
  });

  it.each(['secret.md', 'secret/index.md'] as const)('keeps the rule of a copied page that the scan could not index, and those of the pages below it, until it can: %s', async (file) => {
    const slug = await newSpace(`Unread ${file}`);
    const page = await storage.createPage({ space: slug, parentPath: '', title: 'Book', kind: 'doc' });
    const secret = await storage.createPage({ space: slug, parentPath: path.posix.dirname(`book/${file}`), title: 'Secret', kind: 'doc', fileStem: path.posix.basename(file, '.md') });
    await storage.createPage({ space: slug, parentPath: 'book/secret/deep', title: 'Below', kind: 'doc' });
    await storage.createPage({ space: slug, parentPath: 'book', title: 'Secretary', kind: 'doc' });
    await restrict(secret.id);
    const real = spaceFs.readTextFile;
    const read = vi.spyOn(spaceFs, 'readTextFile').mockImplementation(async (abs) => {
      if (abs === repo(slug, 'book-2', file)) throw new Error('unreadable for a moment');
      return real(abs);
    });
    try {
      expect((await storage.copyPage(page.id, slug, '', undefined, true, scope())).path).toBe('book-2.md');
    } finally {
      read.mockRestore();
    }
    expect(await indexed(slug)).not.toContain(`book-2/${file}`);
    const other = (await authStore.createUser({ email: `other-${file.length}@example.com`, name: 'Other', passwordHash: 'x', isAdmin: false })).id;
    const roleOf = async (user: string, rel: string) => roles.resolvePageRole(user, 'editor', await roles.loadPageRoleSources(user, (await storage.getEntryIdByExactPath(slug, rel))!));
    const below = 'book-2/secret/deep/below.md';
    expect([await roleOf(uid, below), await roleOf(other, below), await roleOf(other, 'book-2/secretary.md')]).toEqual(['editor', undefined, 'editor']);
    await storage.scanSpace(slug);
    expect(await roleOf(other, below)).toBeUndefined();
    expect(await query(`SELECT p.path, a.owner_id FROM pages_index p LEFT JOIN page_access a ON a.page_id = p.id WHERE p.space_slug = $1 AND p.path LIKE 'book-2%' ORDER BY p.path`, [slug])).toEqual([
      { path: 'book-2.md', owner_id: null },
      ...[`book-2/${file}`, below].sort().map((rel) => ({ path: rel, owner_id: uid })),
      { path: 'book-2/secretary.md', owner_id: null },
    ].sort((a, b) => (a.path < b.path ? -1 : 1)));
  });

  it.each([
    { shape: 'a folder page', scoped: true, live: true },
    { shape: 'a folder page', scoped: false, live: false },
    { shape: 'a page with children', scoped: true, live: true },
    { shape: 'a page with children', scoped: false, live: false },
  ] as const)('keeps the front matter of other tools in every page it copies: $shape, with a scope: $scoped, live text: $live', async ({ shape, scoped, live }) => {
    const slug = await newSpace(`Keys ${shape} ${scoped}`);
    const root = shape === 'a folder page' ? 'book/index.md' : 'book.md';
    const keys = { title: 'Handbook', tags: ['one', 'two'], owner: 'someone', due: '2030-01-31', unlisted: true, status: 'draft', icon: 'book' };
    const block = Object.entries({ ...keys, order: 3 }).map(([key, value]) => `${key}: ${JSON.stringify(value)}\n`).join('');
    await fs.mkdir(repo(slug, 'book'));
    for (const rel of [root, 'book/child.md']) await fs.writeFile(repo(slug, rel), `---\n${block}---\n# Saved\n`);
    await storage.scanSpace(slug);
    const id = (await storage.getEntryIdByExactPath(slug, root))!;
    const copy = await storage.copyPage(id, slug, '', live ? '# Live\n' : undefined, true, scoped ? scope() : undefined);
    const read = async (rel: string) => matter(await fs.readFile(repo(slug, rel), 'utf8'));
    const folder = shape === 'a folder page' ? path.posix.dirname(copy.path) : copy.path.replace(/\.md$/, '');
    const [top, child] = [await read(copy.path), await read(`${folder}/child.md`)];
    expect([top.data, top.content.trim()]).toEqual([{ ...keys, id: copy.id }, live ? '# Live' : '# Saved']);
    expect([child.data, child.content.trim()]).toEqual([{ ...keys, order: 3, id: await storage.getEntryIdByExactPath(slug, `${folder}/child.md`) }, '# Saved']);
  });

  it.each([
    { shape: 'a folder page', root: false },
    { shape: 'a page with children', root: false },
    { shape: 'a page with children', root: true },
  ] as const)('leaves no rule waiting for a file that is never indexed: $shape, restricted itself: $root', async ({ shape, root }) => {
    const slug = await newSpace(`Assets ${shape} ${root}`);
    const folderPage = shape === 'a folder page';
    const page = await storage.createPage({ space: slug, parentPath: folderPage ? 'book' : '', title: 'Book', kind: 'doc', ...(folderPage ? { fileStem: 'index' } : {}) });
    const secret = await storage.createPage({ space: slug, parentPath: 'book', title: 'Secret', kind: 'doc' });
    await fs.mkdir(repo(slug, 'book', 'assets', 'old'), { recursive: true });
    for (const rel of ['spec.pdf', 'old/notes.md']) await fs.writeFile(repo(slug, 'book', 'assets', rel), 'attachment\n');
    await fs.writeFile(repo(slug, 'book', 'open.md'), '# Open\n\n[Spec](assets/spec.pdf)\n');
    await storage.scanSpace(slug);
    for (const id of root ? [page.id, secret.id] : [secret.id]) await restrict(id);
    await storage.copyPage(page.id, slug, '', undefined, true, scope());
    await fs.access(repo(slug, 'book-2', 'assets', 'spec.pdf'));
    const book = folderPage ? 'index.md' : '../book-2.md';
    const wanted = [...(root ? [path.posix.join('book-2', book)] : []), 'book-2/secret.md'].sort();
    const rules = await query<{ last_path: string }>('SELECT last_path FROM page_access WHERE space_slug = $1 ORDER BY last_path', [slug]);
    expect(rules.map((row) => row.last_path).filter((rel) => rel.startsWith('book-2'))).toEqual(wanted);
    const plan = await restrictedPlanFor(slug);
    expect([...plan.ruledPages.values()].filter((rel) => rel.startsWith('book-2')).sort()).toEqual(wanted);
    if (!root) expect(plan.set.files.has('book-2/assets/spec.pdf')).toBe(false);
  });

  it.each(['a folder page', 'a page with children'] as const)('never gives the folder of a copy a name the scan skips: %s titled "Assets"', async (shape) => {
    const slug = await newSpace(`Named assets ${shape}`);
    const folderPage = shape === 'a folder page';
    const page = await storage.createPage({ space: slug, parentPath: folderPage ? 'files' : '', title: 'Assets', kind: 'doc', fileStem: folderPage ? 'index' : 'files' });
    await fs.mkdir(repo(slug, 'files', 'assets'), { recursive: true });
    for (const rel of ['child.pdf', 'assets/spec.pdf']) await fs.writeFile(repo(slug, 'files', rel), '%PDF-1.4\n');
    await storage.scanSpace(slug);
    for (const id of [page.id, (await storage.getEntryIdByExactPath(slug, 'files/child.pdf'))!]) await restrict(id);
    const root = folderPage ? 'assets-2/index.md' : 'assets-2.md';
    expect((await storage.copyPage(page.id, slug, '', undefined, true, scope())).path).toBe(root);
    await fs.access(repo(slug, 'assets-2', 'assets', 'spec.pdf'));
    const wanted = [root, 'assets-2/child.pdf'].sort();
    expect((await indexed(slug)).filter((rel) => rel.startsWith('assets'))).toEqual(wanted);
    const rules = await query<{ last_path: string }>('SELECT last_path FROM page_access WHERE space_slug = $1 AND owner_id = $2', [slug, uid]);
    expect(rules.map((row) => row.last_path).filter((rel) => rel.startsWith('assets')).sort()).toEqual(wanted);
    expect([...(await restrictedPlanFor(slug)).ruledPages.values()].filter((rel) => rel.startsWith('assets')).sort()).toEqual(wanted);
    // Without children there is nothing to hide.
    expect((await storage.copyPage(page.id, slug, '', undefined, false, scope())).path).toBe('assets.md');
  });

  it('refuses to copy into a folder the scan skips, an artifact or .agent, also by way of a link', async () => {
    const slug = await newSpace('Refused targets');
    const page = await storage.createPage({ space: slug, parentPath: '', title: 'Page', kind: 'doc' });
    for (const dir of ['x/assets', 'x/.hidden', '.agent', 'box.artifact/sub']) await fs.mkdir(repo(slug, dir), { recursive: true });
    for (const [link, target] of [['to-assets', 'x/assets'], ['to-agent', '.agent'], ['to-box', 'box.artifact'], ['to-sub', 'box.artifact/sub']] as const) await fs.symlink(target, repo(slug, link));
    const before = await everything(slug);
    for (const [parent, message] of [
      ['x/assets', /assets folder/],
      ['x/assets/new', /assets folder/],
      ['x/.hidden', /assets folder/],
      ['to-assets', /assets folder/],
      ['to-agent', /into \.agent/],
      ['to-agent/new', /into \.agent/],
      ['to-box', /inside an artifact/],
      ['to-sub/new', /inside an artifact/],
    ] as const) {
      await expect(storage.copyPage(page.id, slug, parent, undefined, true, scope()), parent).rejects.toMatchObject({ status: 400, message: expect.stringMatching(message) });
      expect(await everything(slug)).toEqual(before);
    }
    // Named as such, its caller has checked who may write there.
    expect((await storage.copyPage(page.id, slug, '.agent', undefined, true, scope())).path).toBe('.agent/page.md');
  });

  it('leaves no rule waiting in a copied .agent folder, which is indexed at the content root only', async () => {
    const [slug, target] = [await newSpace('Home'), await newSpace('Home target')];
    await fs.mkdir(repo(slug, '.agent'));
    await fs.writeFile(repo(slug, '.agent', 'rules.md'), '# Rules\n');
    await storage.scanSpace(slug);
    await restrict((await storage.getEntryIdByExactPath(slug, '.agent/rules.md'))!);
    const home = (await storage.listEntries(slug)).find((entry) => entry.isIndex && entry.dirPath === '')!;
    const copy = await storage.copyPage(home.id, target, '', undefined, true, { ...scope(), skipAgentFolder: false });
    await fs.access(repo(target, path.posix.dirname(copy.path), '.agent', 'rules.md'));
    expect(await query('SELECT last_path FROM page_access WHERE space_slug = $1', [target])).toEqual([]);
    // The content root's own `.agent` is indexed: a copy killed there, before any scan or cleanup, was closed first.
    const killed = () => Promise.reject(new Error('killed'));
    const spies = [vi.spyOn(lateWrite, 'repairStaleLateWritesForSpace').mockImplementation(killed), vi.spyOn(spaceFs, 'rm').mockImplementation(killed), vi.spyOn(console, 'error').mockImplementation(() => undefined)];
    try {
      await expect(storage.copyPage((await storage.getEntryIdByExactPath(slug, '.agent/rules.md'))!, target, '.agent', undefined, true, scope())).rejects.toThrow('killed');
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
    expect(await query('SELECT last_path FROM page_access WHERE space_slug = $1', [target])).toEqual([{ last_path: '.agent/rules.md' }]);
  });

  it('does not take the pages behind a children folder that is a link', async () => {
    const [slug, neighbour] = [await newSpace('Linked children'), await newSpace('Linked children neighbour')];
    const front = await storage.createPage({ space: slug, parentPath: '', title: 'Front', kind: 'doc' });
    const hidden = await storage.createPage({ space: slug, parentPath: 'vault', title: 'Hidden', kind: 'doc' });
    await restrict(hidden.id);
    const bob = { ...scope(), hiddenPageIds: new Set([hidden.id]) };
    let copies = 0;
    for (const target of ['vault', path.join('..', neighbour)]) {
      await fs.symlink(target, repo(slug, 'front'));
      const before = await everything(slug);
      const copy = await storage.copyPage(front.id, slug, '', undefined, true, bob);
      expect((await everything(slug)).filter((rel) => !before.includes(rel))).toEqual([copy.path]);
      expect(copy.path).toBe(`front-${++copies + 1}.md`);
      await fs.unlink(repo(slug, 'front'));
    }

    // Indexed through a link, there or higher up, until the next full scan: the folder is not a real one either.
    const deep = await storage.createPage({ space: slug, parentPath: 'vault/deep/leaf', title: 'Hidden deep', kind: 'doc' });
    await restrict(deep.id);
    bob.hiddenPageIds.add(deep.id);
    await fs.symlink('vault', repo(slug, 'alias'));
    for (const at of ['alias/index.md', 'alias/deep/index.md', 'alias/deep/leaf.md']) {
      const through = await storage.createPage({ space: slug, parentPath: path.posix.dirname(at), title: 'Through', kind: 'doc', fileStem: path.posix.basename(at, '.md') });
      expect(through.path).toBe(at);
      const before = await everything(slug);
      await expect(storage.copyPage(through.id, slug, '', undefined, true, bob)).rejects.toMatchObject({ status: 404 });
      expect(await everything(slug)).toEqual(before);
    }
  });

  it('does not copy a folder into itself for a page whose children folder is a link to it', async () => {
    const slug = await newSpace('Self alias');
    await storage.createPage({ space: slug, parentPath: 'book/part', title: 'Chapter', kind: 'doc' });
    const alias = await storage.createPage({ space: slug, parentPath: '', title: 'Alias', kind: 'doc' });
    await fs.symlink('book', repo(slug, 'alias'));
    for (const [target, made] of [['book/sub', ['book/sub', 'book/sub/alias.md']], ['alias/sub', ['book/sub/alias-2.md']]] as const) {
      const before = await everything(slug);
      await storage.copyPage(alias.id, slug, target, undefined, true, scope());
      // `alias/…` is `book/…` once more.
      expect((await everything(slug)).filter((rel) => !before.includes(rel) && !rel.startsWith('alias/'))).toEqual(made);
    }
  });

  it.each(['target', 'target/new/folder'] as const)('keeps the id and the rule of a restricted PDF copied into a folder that is a link: %s', async (parent) => {
    const slug = await newSpace(`Linked target ${parent}`);
    await fs.mkdir(repo(slug, 'real'));
    await fs.symlink('real', repo(slug, 'target'));
    await fs.writeFile(repo(slug, 'paper.pdf'), '%PDF-1.4\n');
    await storage.scanSpace(slug);
    const id = (await storage.getEntryIdByExactPath(slug, 'paper.pdf'))!;
    await restrict(id);
    const real = parent.replace('target', 'real');
    const copies = () => query<{ id: string; path: string; owner_id: string | null }>(`SELECT p.id, p.path, a.owner_id FROM pages_index p LEFT JOIN page_access a ON a.page_id = p.id WHERE p.space_slug = $1 AND p.id <> $2 AND p.kind = 'pdf' ORDER BY p.path`, [slug, id]);
    // The next process: no claimed id is remembered, and the whole space is scanned.
    const restart = async () => {
      storage.clearSpaceCaches();
      await storage.prepareSpacesRegistry();
      await storage.scanSpace(slug);
    };

    // Killed once the file is there: neither a scan nor a cleanup runs.
    const killed = () => Promise.reject(new Error('killed'));
    const spies = [vi.spyOn(lateWrite, 'repairStaleLateWritesForSpace').mockImplementation(killed), vi.spyOn(spaceFs, 'rm').mockImplementation(killed), vi.spyOn(console, 'error').mockImplementation(() => undefined)];
    try {
      await expect(storage.copyPage(id, slug, parent, undefined, true, scope())).rejects.toThrow('killed');
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
    const [waiting] = await query<{ page_id: string }>('SELECT page_id FROM page_access WHERE space_slug = $1 AND page_id <> $2', [slug, id]);
    await restart();
    const first = { id: waiting!.page_id, path: `${real}/paper.pdf`, owner_id: uid };
    expect(await copies()).toEqual([first]);

    // And of one that finished.
    const copy = await storage.copyPage(id, slug, parent, undefined, true, scope());
    await restart();
    expect(await copies()).toEqual([{ id: copy.id, path: `${real}/paper-2.pdf`, owner_id: uid }, first]);
  });

  it('refuses a folder that a link puts in the repository but outside the content root', async () => {
    const slug = await newSpace('Below the root');
    await fs.mkdir(repo(slug, 'docs'));
    await fs.mkdir(repo(slug, 'elsewhere'));
    await fs.symlink(path.join('..', 'elsewhere'), repo(slug, 'docs', 'out'));
    await storage.setSpaceRootPathCache(slug, 'docs');
    try {
      const page = await storage.createPage({ space: slug, parentPath: '', title: 'Page', kind: 'doc' });
      await expect(storage.copyPage(page.id, slug, 'out', undefined, true, scope())).rejects.toMatchObject(OUT);
      expect(await fs.readdir(repo(slug, 'elsewhere'))).toEqual([]);
    } finally {
      await storage.setSpaceRootPathCache(slug, '');
    }
  });

  it.each([
    { shape: 'a folder page', root: true },
    { shape: 'a page with children', root: true },
    { shape: 'a folder page', root: false },
    { shape: 'a page with children', root: false },
  ] as const)('a process killed anywhere in a copy leaves no page of it open that was closed: $shape, restricted itself: $root', async ({ shape, root }) => {
    const slug = await newSpace(`Killed ${shape} ${root}`);
    const folderPage = shape === 'a folder page';
    const page = await storage.createPage({ space: slug, parentPath: folderPage ? 'book' : '', title: 'Book', kind: 'doc', ...(folderPage ? { fileStem: 'index' } : {}) });
    const secret = await storage.createPage({ space: slug, parentPath: 'book', title: 'Secret', kind: 'board' });
    for (const kind of ['doc', 'board', 'table'] as const) await storage.createPage({ space: slug, parentPath: 'book/secret', title: `Below ${kind}`, kind });
    await storage.createPage({ space: slug, parentPath: 'book', title: 'Open', kind: 'doc' });
    await fs.writeFile(repo(slug, 'book', 'secret', 'paper.pdf'), '%PDF-1.4\n');
    // Restricted itself, with nothing above to close it and no id in the file.
    await fs.writeFile(repo(slug, 'book', 'own.pdf'), '%PDF-1.4\n%own\n');
    await fs.mkdir(repo(slug, 'book', 'secret', 'app.artifact'));
    await fs.writeFile(repo(slug, 'book', 'secret', 'app.artifact', 'index.html'), '<p>app</p>\n');
    await fs.writeFile(repo(slug, 'book', 'secret', 'notes.txt'), 'plain\n');
    // Another tool's id: the page's own is in the index only.
    await fs.writeFile(repo(slug, 'book', 'secret', 'foreign.md'), `---\nid: ${page.id}\n---\n# Foreign\n`);
    await storage.scanSpace(slug);
    await restrict(secret.id);
    await restrict((await storage.getEntryIdByExactPath(slug, 'book/own.pdf'))!);
    if (root) await restrict(page.id);
    const originals = await query('SELECT path, id FROM pages_index WHERE space_slug = $1 ORDER BY path', [slug]);
    const closed = async () =>
      new Set((await query<{ path: string }>(`SELECT path FROM pages_index WHERE id IN (SELECT id FROM (${closedPagesSql({ space: '$1' })}) c)`, [slug])).map((row) => row.path));
    const before = await closed();
    expect(before.size).toBe(root ? 10 : 8);
    const isCopy = (rel: string) => rel.startsWith('book-2');

    let last = false;
    let stops = 0;
    for (let stop = 1; !last; stop++) {
      // Dead from the `stop`-th file system step on: nothing is written, nothing is cleaned up, no claimed id is remembered.
      let steps = 0;
      const dead = () => {
        if (++steps >= stop) throw new Error('killed');
      };
      const real = { mkdir: spaceFs.mkdir, copyFile: spaceFs.copyFile, rm: spaceFs.rm, readTextFile: spaceFs.readTextFile, repair: lateWrite.repairStaleLateWritesForSpace };
      const spies = [
        vi.spyOn(spaceFs, 'mkdir').mockImplementation(async (...args) => (dead(), real.mkdir(...args))),
        vi.spyOn(spaceFs, 'copyFile').mockImplementation(async (...args) => (dead(), real.copyFile(...args))),
        vi.spyOn(spaceFs, 'rm').mockImplementation(async (...args) => (dead(), real.rm(...args))),
        vi.spyOn(spaceFs, 'readTextFile').mockImplementation(async (...args) => (dead(), real.readTextFile(...args))),
        // The first thing a scan does: that of the cleanup does not run either.
        vi.spyOn(lateWrite, 'repairStaleLateWritesForSpace').mockImplementation(async (...args) => (dead(), real.repair(...args))),
      ];
      const quiet = vi.spyOn(console, 'error').mockImplementation(() => undefined);
      const done = await storage.copyPage(page.id, slug, '', undefined, true, scope()).then(
        () => true,
        () => false,
      );
      for (const spy of [...spies, quiet]) spy.mockRestore();
      // A copy may finish although the scan could not read one of its pages: only an undisturbed one ends the loop.
      last = steps < stop;
      if (!last) stops += 1;
      expect([stop, done || !last]).toEqual([stop, true]);
      storage.clearSpaceCaches();
      await storage.prepareSpacesRegistry();
      await storage.scanSpace(slug);
      const now = await closed();
      const copies = (await indexed(slug)).filter(isCopy);
      for (const rel of copies) expect([stop, rel, now.has(rel)]).toEqual([stop, rel, before.has(rel.replace('book-2', 'book'))]);
      // The originals keep their rows, ids and rules.
      expect((await query<{ path: string }>('SELECT path, id FROM pages_index WHERE space_slug = $1 ORDER BY path', [slug])).filter((row) => !isCopy(row.path))).toEqual(originals);
      expect([...now].filter((rel) => !isCopy(rel)).sort()).toEqual([...before].sort());
      if (last) {
        // The finished copy keeps the rules it needs and no other.
        expect(copies).toHaveLength(10);
        const rules = await query<{ last_path: string }>('SELECT last_path FROM page_access WHERE space_slug = $1 ORDER BY last_path', [slug]);
        expect(rules.map((row) => row.last_path).filter(isCopy).sort()).toEqual([...(root ? [folderPage ? 'book-2/index.md' : 'book-2.md'] : []), 'book-2/own.pdf', 'book-2/secret.excalidraw.svg'].sort());
      }
      for (const rel of await fs.readdir(repo(slug))) if (isCopy(rel)) await fs.rm(repo(slug, rel), { recursive: true });
      await storage.scanSpace(slug);
      await query(`DELETE FROM page_access WHERE space_slug = $1 AND last_path LIKE 'book-2%'`, [slug]);
    }
    expect(stops).toBeGreaterThan(8);
  });

  it.each(['a page', 'a page with children', 'a folder page', 'a pdf'] as const)('takes a link that leads nowhere for a taken name and leaves it alone: %s', async (shape) => {
    const slug = await newSpace(`Dangling ${shape}`);
    const neighbour = await newSpace(`Dangling neighbour ${shape}`);
    const folderPage = shape === 'a folder page';
    let id: string;
    if (shape === 'a pdf') {
      await fs.writeFile(repo(slug, 'secret.pdf'), '%PDF-1.4\n');
      await storage.scanSpace(slug);
      id = (await query<{ id: string }>(`SELECT id FROM pages_index WHERE space_slug = $1 AND path = 'secret.pdf'`, [slug]))[0]!.id;
    } else {
      id = (await storage.createPage({ space: slug, parentPath: folderPage ? 'secret' : '', title: 'Secret', kind: 'doc', ...(folderPage ? { fileStem: 'index' } : {}) })).id;
      if (shape === 'a page with children') await storage.createPage({ space: slug, parentPath: 'secret', title: 'Child', kind: 'doc' });
    }
    await restrict(id);
    const link = shape === 'a page' ? 'secret-2.md' : shape === 'a pdf' ? 'secret-2.pdf' : 'secret-2';
    const target = path.join('..', neighbour, 'not-there');
    await fs.symlink(target, repo(slug, link));
    const before = [await everything(slug), await indexed(slug)];
    await refusingRules(() => storage.copyPage(id, slug, '', undefined, true, scope()));
    expect(await fs.readlink(repo(slug, link))).toBe(target);
    expect([await everything(slug), await indexed(slug)]).toEqual(before);

    expect((await storage.copyPage(id, slug, '', undefined, true, scope())).path).toMatch(/^secret-3/);
    expect(await fs.readlink(repo(slug, link))).toBe(target);
  });

  it.each(['a page with children', 'a folder page'] as const)('copies a read-only folder into a writable one, and removes it again when it fails: %s', async (shape) => {
    const slug = await newSpace(`Read only ${shape}`);
    const folderPage = shape === 'a folder page';
    const page = await storage.createPage({ space: slug, parentPath: folderPage ? 'secret' : '', title: 'Secret', kind: 'doc', ...(folderPage ? { fileStem: 'index' } : {}) });
    await storage.createPage({ space: slug, parentPath: 'secret/deep', title: 'Child', kind: 'doc' });
    await fs.symlink('child.md', repo(slug, 'secret', 'deep', 'alias.txt'));
    await restrict(page.id);
    const before = [await everything(slug), await indexed(slug)];
    const readOnly = [repo(slug, 'secret', 'deep'), repo(slug, 'secret')];
    for (const dir of readOnly) await fs.chmod(dir, 0o555);
    try {
      await refusingRules(() => storage.copyPage(page.id, slug, '', undefined, true, scope()));
      expect([await everything(slug), await indexed(slug)]).toEqual(before);
      await storage.scanSpace(slug);
      expect(await indexed(slug)).toEqual(before[1]);

      const copy = await storage.copyPage(page.id, slug, '', undefined, true, scope());
      expect(await query('SELECT owner_id FROM page_access WHERE page_id = $1', [copy.id])).toEqual([{ owner_id: uid }]);
      expect((await indexed(slug)).filter((rel) => rel.startsWith('secret-2'))).toEqual(folderPage ? ['secret-2/deep/child.md', 'secret-2/index.md'] : ['secret-2.md', 'secret-2/deep/child.md']);
      expect((await fs.lstat(repo(slug, 'secret-2', 'deep', 'alias.txt'))).isSymbolicLink()).toBe(true);
    } finally {
      for (const dir of readOnly.reverse()) await fs.chmod(dir, 0o755);
    }
  });
});

describe('a content root that became a link', () => {
  let down: () => Promise<void>;
  const slugs: string[] = [];

  beforeAll(async () => {
    down = await setUpTestSchema();
    const uid = (await authStore.createUser({ email: 'root@example.com', name: 'Root', passwordHash: 'x', isAdmin: false })).id;
    for (const name of ['Root', 'Root neighbour']) slugs.push((await storage.createSpace(`${name} ${run}`, uid)).slug);
    await fs.writeFile(repo(slugs[1]!, 'plan.txt'), 'private plan');
    await fs.symlink(path.join('..', slugs[1]!), repo(slugs[0]!, 'docs'));
    await storage.setSpaceRootPathCache(slugs[0]!, 'docs');
  });

  afterAll(async () => {
    await storage.setSpaceRootPathCache(slugs[0]!, '');
    await down();
    await Promise.all(slugs.map((s) => fs.rm(repo(s), { recursive: true, force: true })));
  });

  it('serves no file through it', async () => {
    expect(await readFileForExport(slugs[0]!, 'plan.txt', async () => true)).toBeUndefined();
  });
});
