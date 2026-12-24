/**
 * Security review F-01: GET /files/<space>/<path> served any file of the
 * space to anyone with a viewer role there, and to anyone holding a share
 * link to ANY one page of it. Driven through app.inject against the exact
 * plugin server/index.ts registers (registerFileRoutes), real PG schema,
 * real files in the space's working tree.
 *
 * Fixture, space-relative:
 *   guide.md                 open; embeds guide/diagram.png, links files/report.zip,
 *                            embeds the repo-mode upload /files/<space>/assets/upload.png,
 *                            and the two boards below
 *   guide/chapter.md         open child of guide; embeds img/chapter.png
 *   guide/hidden.md          RESTRICTED child of guide; embeds hidden-shot.png
 *   secret.md                RESTRICTED (owner only); embeds secret/chart.png
 *                            AND guide/diagram.png (also shown on guide.md)
 *   other.md                 open; embeds other/pic.png
 *   whiteboard.excalidraw.svg        open board page
 *   private-board.excalidraw.svg     RESTRICTED board page
 *   misc/notes.txt           referenced by nothing
 *
 * Security review F-04 (second half): the response headers of a served file
 * come from the byte-derived policy of safeServe.ts — see the last describe.
 */
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';
import * as fastifyCookieModule from '@fastify/cookie';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { User } from '../shared/contracts.js';
import * as authStore from './auth/store.js';
import * as session from './auth/session.js';
import { setUpTestSchema, deleteTestSpace } from './db/testSchema.js';
import { HttpError, pageSaving } from './errors.js';
import { __clearFileReferenceCacheForTests, normalizeFilePath, readRepositoryCover, referencedFiles, registerFileRoutes, userMayReadFile } from './fileAccess.js';
import { SpaceOwnershipLostError } from './cluster/spaceContext.js';
import * as spaceFs from './cluster/spaceFs.js';
import * as pageAccess from './pageAccess.js';
import { SANDBOX_CSP } from './safeServe.js';
import * as shares from './shares.js';
import * as storage from './storage.js';

// The live-collaboration half of a page's references, without a WebSocket:
// fileAccess.ts reads exactly these two functions of collab.ts, and nothing
// else this file imports touches collab.ts at all.
const liveTexts = vi.hoisted(() => new Map<string, string>());
vi.mock('./collab.js', () => ({
  isDocLive: (id: string) => liveTexts.has(id),
  getLiveText: (id: string) => liveTexts.get(id),
}));

async function buildApp(): Promise<FastifyInstance> {
  const app = Fastify();
  app.decorateRequest('authUser', null);
  app.setErrorHandler((err, _request, reply) => {
    if (err instanceof HttpError) return reply.status(err.status).send({ error: err.message });
    return reply.status(500).send({ error: err instanceof Error ? err.message : 'internal error' });
  });
  await app.register(fastifyCookieModule.default);
  await app.register(registerFileRoutes); // exactly as server/index.ts registers it
  await app.ready();
  return app;
}

describe('pure helpers', () => {
  it('normalizeFilePath refuses dot segments, .folio metadata, NUL and backslashes; collapses empty segments', () => {
    expect(normalizeFilePath('guide/diagram.png')).toBe('guide/diagram.png');
    expect(normalizeFilePath('guide//diagram.png')).toBe('guide/diagram.png');
    for (const bad of ['.git/config', 'a/../b.png', './x.png', '.agent/rules.md', 'notes/.env', 'acme.folio', 'a\\b.png', 'a\0b', '', '/']) {
      expect(normalizeFilePath(bad), bad).toBeUndefined();
    }
  });

  it('referencedFiles resolves relative links/images, reference definitions, HTML src and app-absolute /files URLs of this space only', () => {
    const text = [
      '---',
      'cover: /files/acme/assets/cover.png',
      '---',
      '![shot](img/shot.png "Title") and [doc](../files/manual.pdf#page=2)',
      '![spaced](<my file.png>) [encoded](my%20other.png?x=1)',
      '[ref]: ../shared/logo.svg',
      '<img src="raw/html.png"> <a href=\'raw/link.zip\'>zip</a>',
      '![upload](/files/acme/assets/upload.png) ![foreign](/files/other-space/x.png)',
      '[outside](https://example.com/x.png) [escape](../../../etc/passwd) [git](.git/config) [anchor](#top)',
    ].join('\n');
    expect([...referencedFiles(text, 'docs/page.md', 'acme')].sort()).toEqual(
      [
        'assets/cover.png',
        'assets/upload.png',
        'docs/img/shot.png',
        'docs/my file.png',
        'docs/my other.png',
        'docs/raw/html.png',
        'docs/raw/link.zip',
        'files/manual.pdf',
        'shared/logo.svg',
      ].sort(),
    );
  });
});

describe('F-01: GET /files/:space/* follows page access and the share boundary', () => {
  let teardownSchema: () => Promise<void>;
  let app: FastifyInstance;
  let space: string;
  let spaceDir: string;
  let owner: User;
  let viewerUser: User;
  let viewerCookie: string;
  let ownerCookie: string;
  let outsiderCookie: string;

  let guide: storage.PageIndexEntry;
  let chapter: storage.PageIndexEntry;
  let hidden: storage.PageIndexEntry;
  let secret: storage.PageIndexEntry;
  let other: storage.PageIndexEntry;
  let board: storage.PageIndexEntry;
  let privateBoard: storage.PageIndexEntry;

  async function doc(parentPath: string, title: string, body: string): Promise<storage.PageIndexEntry> {
    const meta = await storage.createPage({ space, parentPath, title, kind: 'doc' });
    await storage.writeDocBody(meta.id, `# ${title}\n\n${body}\n`);
    return storage.requireEntry(meta.id);
  }

  async function putFile(relPath: string, content: string | Buffer): Promise<void> {
    await fs.mkdir(path.dirname(path.join(spaceDir, relPath)), { recursive: true });
    await fs.writeFile(path.join(spaceDir, relPath), content);
  }

  function get(url: string, cookie?: string) {
    return app.inject({ method: 'GET', url, headers: cookie ? { cookie } : {} });
  }

  async function shareToken(rootId: string, includeChildren = false): Promise<string> {
    const link = await shares.createShareLink(rootId, owner.id, 'view', 'http://acme.example.com', includeChildren);
    return link.url.split('/share/')[1];
  }

  beforeAll(async () => {
    teardownSchema = await setUpTestSchema();
    const stamp = Date.now();
    owner = await authStore.createUser({ email: `files-owner-${stamp}@example.com`, name: 'Owner', passwordHash: 'x', isAdmin: false });
    viewerUser = await authStore.createUser({ email: `files-viewer-${stamp}@example.com`, name: 'Viewer', passwordHash: 'x', isAdmin: false });
    const viewer = viewerUser;
    const outsider = await authStore.createUser({ email: `files-outsider-${stamp}@example.com`, name: 'Outsider', passwordHash: 'x', isAdmin: false });
    space = (await storage.createSpace(`Files ACL ${stamp}`, owner.id)).slug;
    spaceDir = storage.getSpaceDir(space);
    await authStore.setMembership(space, owner.id, 'admin');
    await authStore.setMembership(space, viewer.id, 'viewer');
    ownerCookie = `${session.SESSION_COOKIE_NAME}=${(await authStore.createSession(owner.id)).token}`;
    viewerCookie = `${session.SESSION_COOKIE_NAME}=${(await authStore.createSession(viewer.id)).token}`;
    outsiderCookie = `${session.SESSION_COOKIE_NAME}=${(await authStore.createSession(outsider.id)).token}`;

    board = await storage.requireEntry((await storage.createPage({ space, parentPath: '', title: 'Whiteboard', kind: 'board' })).id);
    privateBoard = await storage.requireEntry((await storage.createPage({ space, parentPath: '', title: 'Private Board', kind: 'board' })).id);
    guide = await doc(
      '',
      'Guide',
      [
        '![diagram](guide/diagram.png)',
        '![spaced](<guide/screen shot.png>) ![encoded](guide/%D0%B7%D0%BD%D1%96%D0%BC%D0%BE%D0%BA.png)',
        '[report](files/report.zip)',
        `![upload](/files/${space}/assets/upload.png)`,
        `![board](${board.relPath})`,
        `![private board](${privateBoard.relPath})`,
      ].join('\n\n'),
    );
    chapter = await doc('guide', 'Chapter', '![chapter](img/chapter.png)');
    hidden = await doc('guide', 'Hidden', '![hidden](hidden-shot.png)');
    secret = await doc('', 'Secret', 'Salary table text.\n\n![chart](secret/chart.png)\n\n![logo](guide/diagram.png)');
    other = await doc('', 'Other', 'Other text.\n\n![pic](other/pic.png)');
    await doc('.agent', 'Rules', 'Assistant rules.'); // admin-only: hidden from the viewer, not from the owner

    await putFile('guide/diagram.png', 'DIAGRAM');
    await putFile('guide/screen shot.png', 'SPACED');
    await putFile('guide/\u0437\u043d\u0456\u043c\u043e\u043a.png', 'CYRILLIC');
    await putFile('files/report.zip', 'REPORT');
    await putFile('assets/upload.png', 'UPLOAD');
    await putFile('guide/img/chapter.png', 'CHAPTER-IMG');
    await putFile('guide/hidden-shot.png', 'HIDDEN-SHOT');
    await putFile('secret/chart.png', 'SECRET-CHART');
    await putFile('other/pic.png', 'OTHER-PIC');
    await putFile('misc/notes.txt', 'NOTES');

    await pageAccess.setAccess(owner, secret, 'restricted', []);
    await pageAccess.setAccess(owner, hidden, 'restricted', []);
    await pageAccess.setAccess(owner, privateBoard, 'restricted', []);

    app = await buildApp();
  });

  afterAll(async () => {
    await app?.close();
    await deleteTestSpace(space).catch(() => {});
    await teardownSchema();
  });

  describe('session caller', () => {
    it('a viewer cannot read the file of a page that page access hides from them (same verdict as the page API)', async () => {
      expect(await session.effectivePageRole((await authStore.findUserById(owner.id))!, secret)).toBe('editor');
      const res = await get(`/files/${space}/${secret.relPath}`, viewerCookie);
      expect(res.statusCode).toBe(404);
      expect(res.body).not.toContain('Salary table text.');
      expect((await get(`/files/${space}/${privateBoard.relPath}`, viewerCookie)).statusCode).toBe(404);
    });

    it('nor an attachment only that hidden page references', async () => {
      const res = await get(`/files/${space}/secret/chart.png`, viewerCookie);
      expect(res.statusCode).toBe(404);
      expect(res.body).not.toContain('SECRET-CHART');
    });

    it('nor one the hidden page names without a path: ![[embed]], [[link]], a Markdown image kept in another folder', async () => {
      await putFile('Attachments/embed.png', 'WIKI-EMBED');
      await putFile('Attachments/link.csv', 'WIKI-LINK');
      await putFile('Attachments/named.png', 'BY-NAME');
      await putFile('Attachments/both.png', 'WIKI-BOTH');
      const closed = await doc('', 'Closed Notes', '![[embed.png]]\n\n[[link.csv]]\n\n![n](named.png)\n\n![[both.png|200]]');
      const open = await doc('', 'Open Notes', '![[both.png]]');
      await storage.scanSpace(space); // the files are in the index
      await pageAccess.setAccess(owner, closed, 'restricted', []);

      for (const [name, body] of [['embed.png', 'WIKI-EMBED'], ['link.csv', 'WIKI-LINK'], ['named.png', 'BY-NAME']]) {
        expect((await get(`/files/${space}/Attachments/${name}`, viewerCookie)).statusCode, name).toBe(404);
        expect((await get(`/files/${space}/Attachments/${name}`, ownerCookie)).body, name).toBe(body);
      }
      expect((await get(`/files/${space}/Attachments/both.png`, viewerCookie)).body).toBe('WIKI-BOTH');

      // Text being typed counts before it is saved, on either side.
      await putFile('Attachments/typed.png', 'WIKI-TYPED');
      await storage.scanSpace(space);
      liveTexts.set(closed.id, '# Closed Notes\n\n![[typed.png]]\n');
      try {
        expect((await get(`/files/${space}/Attachments/typed.png`, viewerCookie)).statusCode).toBe(404);
        liveTexts.set(open.id, '# Open Notes\n\n![[typed.png]]\n');
        expect((await get(`/files/${space}/Attachments/typed.png`, viewerCookie)).body).toBe('WIKI-TYPED');
      } finally {
        liveTexts.clear();
      }
    });

    it('a file the hidden page shares with a page the viewer CAN open is still served', async () => {
      const res = await get(`/files/${space}/guide/diagram.png`, viewerCookie);
      expect(res.statusCode).toBe(200);
      expect(res.body).toBe('DIAGRAM');
    });

    it('ordinary images and files of readable pages, repo-mode uploads and unreferenced files keep working', async () => {
      for (const [rel, body] of [
        [guide.relPath, 'Guide'],
        ['files/report.zip', 'REPORT'],
        ['assets/upload.png', 'UPLOAD'],
        ['guide/img/chapter.png', 'CHAPTER-IMG'],
        ['other/pic.png', 'OTHER-PIC'],
        ['misc/notes.txt', 'NOTES'],
        [board.relPath, '<svg'],
      ]) {
        const res = await get(`/files/${space}/${rel}`, viewerCookie);
        expect(res.statusCode, rel).toBe(200);
        expect(res.body, rel).toContain(body);
      }
    });

    it('the owner of the restricted page reads its file and its attachment', async () => {
      expect((await get(`/files/${space}/${secret.relPath}`, ownerCookie)).body).toContain('Salary table text.');
      expect((await get(`/files/${space}/secret/chart.png`, ownerCookie)).body).toBe('SECRET-CHART');
    });

    it('a case variant of the hidden page path does not slip through as "not a page"', async () => {
      const res = await get(`/files/${space}/${secret.relPath.toUpperCase()}`, viewerCookie);
      expect(res.statusCode).not.toBe(200);
      expect(res.body).not.toContain('Salary table text.');
    });

    it('pageAccess.hiddenPages is the exact complement of readablePageIds (the two must never disagree)', async () => {
      for (const cookie of [viewerCookie, ownerCookie]) {
        const userId = (await authStore.resolveSessionUserId(cookie.split('=')[1]))!;
        const user = (await authStore.findUserById(userId))!;
        const readable = await session.readablePageIds(user, space);
        const hiddenIds = new Set((await pageAccess.hiddenPages(user.id, space, await session.canAdministerSpace(user, space))).map((p) => p.id));
        const all = (await storage.listEntries(space)).map((e) => e.id);
        expect(all.filter((id) => !readable.has(id)).sort()).toEqual([...hiddenIds].sort());
      }
    });

    it('no session is 401; a session without a role in the space is 404, as for a missing space', async () => {
      expect((await get(`/files/${space}/guide/diagram.png`)).statusCode).toBe(401);
      expect((await get(`/files/${space}/guide/diagram.png`, outsiderCookie)).statusCode).toBe(404);
    });
  });

  describe('share-token caller', () => {
    it('a link to ONE page serves that page, its attachments, its repo-mode upload and the open board it embeds', async () => {
      const token = await shareToken(guide.id);
      for (const [rel, body] of [
        [guide.relPath, 'Guide'],
        ['guide/diagram.png', 'DIAGRAM'],
        ['guide/screen%20shot.png', 'SPACED'],
        [`guide/${encodeURIComponent('\u0437\u043d\u0456\u043c\u043e\u043a')}.png`, 'CYRILLIC'],
        ['files/report.zip', 'REPORT'],
        ['assets/upload.png', 'UPLOAD'],
        [board.relPath, '<svg'],
      ]) {
        const res = await get(`/files/${space}/${rel}?share=${token}`);
        expect(res.statusCode, rel).toBe(200);
        expect(res.body, rel).toContain(body);
      }
    });

    it('…and nothing else of the space: other pages\' Markdown, their attachments, restricted pages, unreferenced files', async () => {
      const token = await shareToken(guide.id);
      for (const [rel, secretBody] of [
        [other.relPath, 'Other text.'],
        ['other/pic.png', 'OTHER-PIC'],
        [secret.relPath, 'Salary table text.'],
        ['secret/chart.png', 'SECRET-CHART'],
        ['misc/notes.txt', 'NOTES'],
        [chapter.relPath, 'Chapter'], // a child, but this link has no includeChildren
        ['guide/img/chapter.png', 'CHAPTER-IMG'],
        [privateBoard.relPath, '<svg'], // embedded by the shared page, but itself restricted
      ]) {
        const res = await get(`/files/${space}/${rel}?share=${token}`);
        expect(res.statusCode, rel).toBe(403);
        expect(res.body, rel).not.toContain(secretBody);
      }
    });

    it('a subtree link adds its open children and their attachments — not a restricted child or its attachment', async () => {
      const token = await shareToken(guide.id, true);
      expect((await get(`/files/${space}/${chapter.relPath}?share=${token}`)).statusCode).toBe(200);
      expect((await get(`/files/${space}/guide/img/chapter.png?share=${token}`)).body).toBe('CHAPTER-IMG');
      expect((await get(`/files/${space}/${hidden.relPath}?share=${token}`)).statusCode).toBe(403);
      expect((await get(`/files/${space}/guide/hidden-shot.png?share=${token}`)).statusCode).toBe(403);
    });

    it('an image that so far exists only in the live (not yet flushed) text of the shared page is served', async () => {
      const token = await shareToken(other.id);
      await putFile('other/live.png', 'LIVE');
      expect((await get(`/files/${space}/other/live.png?share=${token}`)).statusCode).toBe(403);
      liveTexts.set(other.id, '# Other\n\nOther text.\n\n![live](other/live.png)\n');
      try {
        expect((await get(`/files/${space}/other/live.png?share=${token}`)).body).toBe('LIVE');
      } finally {
        liveTexts.delete(other.id);
      }
    });

    it('a restricted page shared by its own link serves its own attachments', async () => {
      const token = await shareToken(secret.id);
      expect((await get(`/files/${space}/secret/chart.png?share=${token}`)).body).toBe('SECRET-CHART');
    });

    it('unknown and revoked tokens are 401; a token used against another space is 403', async () => {
      expect((await get(`/files/${space}/guide/diagram.png?share=deadbeef`)).statusCode).toBe(401);
      const link = await shares.createShareLink(guide.id, owner.id, 'view', 'http://acme.example.com');
      const token = link.url.split('/share/')[1];
      await shares.revokeShare(link.id);
      expect((await get(`/files/${space}/guide/diagram.png?share=${token}`)).statusCode).toBe(401);

      const elsewhere = (await storage.createSpace(`Files Elsewhere ${Date.now()}`, owner.id)).slug;
      try {
        await fs.writeFile(path.join(storage.getSpaceDir(elsewhere), 'x.png'), 'X');
        const res = await get(`/files/${elsewhere}/x.png?share=${await shareToken(guide.id)}`);
        expect(res.statusCode).toBe(403);
      } finally {
        await deleteTestSpace(elsewhere).catch(() => {});
      }
    });
  });

  describe('never served: Git internals, dotfiles, .folio metadata, traversal, symlinks', () => {
    it('.git/** and the space .folio file are 404 even for the space admin and for a share of a page that "links" them', async () => {
      await fs.access(path.join(spaceDir, '.git', 'config'));
      await fs.access(path.join(spaceDir, `${space}.folio`));
      const token = await shareToken(guide.id);
      for (const rel of ['.git/config', '.git/HEAD', `${space}.folio`, '.agent/rules.md', '%2Egit/config']) {
        expect((await get(`/files/${space}/${rel}`, ownerCookie)).statusCode, rel).toBe(404);
        expect((await get(`/files/${space}/${rel}?share=${token}`)).statusCode, rel).not.toBe(200);
      }
    });

    it('encoded traversal never leaves the space', async () => {
      for (const rel of ['..%2F..%2Fpackage.json', '%2E%2E/%2E%2E/package.json', 'guide/..%2F..%2F..%2Fpackage.json']) {
        const res = await get(`/files/${space}/${rel}`, ownerCookie);
        expect(res.statusCode, rel).not.toBe(200);
        expect(res.body, rel).not.toContain('"name": "folio"');
      }
    });

    it('a symlink inside the repository is not followed — not even to a page the caller may read', async () => {
      await fs.symlink(secret.relPath, path.join(spaceDir, 'alias.png'));
      await fs.symlink('guide/diagram.png', path.join(spaceDir, 'diagram-alias.png'));
      try {
        const res = await get(`/files/${space}/alias.png`, viewerCookie);
        expect(res.statusCode).toBe(404);
        expect(res.body).not.toContain('Salary table text.');
        expect((await get(`/files/${space}/diagram-alias.png`, ownerCookie)).statusCode).toBe(404);
      } finally {
        await fs.rm(path.join(spaceDir, 'alias.png'), { force: true });
        await fs.rm(path.join(spaceDir, 'diagram-alias.png'), { force: true });
      }
    });

    it('the file sent is the file authorized: a literal percent sequence in a name is not decoded a second time', async () => {
      await putFile('misc/%41.txt', 'LITERAL');
      await putFile('misc/A.txt', 'WRONG FILE');
      const res = await get(`/files/${space}/misc/%2541.txt`, viewerCookie);
      expect(res.statusCode).toBe(200);
      expect(res.body).toBe('LITERAL');
    });
  });
  describe('F-04: repository files are served with the safe headers (safeServe.ts)', () => {
    const PNG = Buffer.concat([Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex'), Buffer.alloc(24)]);
    const JPEG = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.alloc(24)]);
    const WEBP = Buffer.concat([Buffer.from('RIFF'), Buffer.alloc(4), Buffer.from('WEBPVP8 '), Buffer.alloc(16)]);
    const PDF = Buffer.from('%PDF-1.7\n%%EOF\n');
    const SCRIPTED_SVG = '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><script>alert(document.cookie)</script></svg>';
    const SCRIPTED_HTML = '<!doctype html><html><body><script>alert(document.cookie)</script></body></html>';

    function header(res: { headers: Record<string, unknown> }, name: string): string {
      return String(res.headers[name] ?? '');
    }

    async function fetchFile(rel: string, init: { cookie?: string; method?: 'GET' | 'HEAD'; headers?: Record<string, string> } = {}) {
      return app.inject({
        method: init.method ?? 'GET',
        url: `/files/${space}/${rel}`,
        headers: { cookie: init.cookie ?? viewerCookie, ...init.headers },
      });
    }

    it('a repository SVG is still an image: inline, image/svg+xml, nosniff and the sandbox CSP — scripts in it cannot run when opened directly', async () => {
      await putFile('safe/logo.svg', SCRIPTED_SVG);
      const res = await fetchFile('safe/logo.svg');
      expect(res.statusCode).toBe(200);
      expect(res.body).toBe(SCRIPTED_SVG);
      expect(header(res, 'content-type')).toBe('image/svg+xml');
      expect(header(res, 'content-disposition')).toMatch(/^inline;/);
      expect(header(res, 'x-content-type-options')).toBe('nosniff');
      expect(header(res, 'content-security-policy')).toBe(SANDBOX_CSP);
    });

    it('an SVG saved under a raster name is still recognised by its bytes and sandboxed', async () => {
      await putFile('safe/disguised-svg.png', SCRIPTED_SVG);
      const res = await fetchFile('safe/disguised-svg.png');
      expect(header(res, 'content-type')).toBe('image/svg+xml');
      expect(header(res, 'content-security-policy')).toBe(SANDBOX_CSP);
    });

    it('a board page (its .excalidraw.svg) keeps rendering inline under the sandbox, for a session and for a share link', async () => {
      const res = await fetchFile(board.relPath);
      expect(res.statusCode).toBe(200);
      expect(header(res, 'content-type')).toBe('image/svg+xml');
      expect(header(res, 'content-disposition')).toMatch(/^inline;/);
      expect(header(res, 'content-security-policy')).toBe(SANDBOX_CSP);

      const shared = await app.inject({ method: 'GET', url: `/files/${space}/${board.relPath}?share=${await shareToken(guide.id)}` });
      expect(shared.statusCode).toBe(200);
      expect(header(shared, 'content-type')).toBe('image/svg+xml');
      expect(header(shared, 'content-security-policy')).toBe(SANDBOX_CSP);
      expect(header(shared, 'x-content-type-options')).toBe('nosniff');
    });

    it('an HTML file is a download, never a page of this origin — by its name and under a raster name', async () => {
      await putFile('safe/page.html', SCRIPTED_HTML);
      await putFile('safe/fake.png', SCRIPTED_HTML);
      await putFile('safe/notes.xhtml', SCRIPTED_HTML);
      for (const rel of ['safe/page.html', 'safe/fake.png', 'safe/notes.xhtml']) {
        const res = await fetchFile(rel);
        expect(res.statusCode, rel).toBe(200);
        expect(header(res, 'content-type'), rel).toBe('application/octet-stream');
        expect(header(res, 'content-disposition'), rel).toMatch(/^attachment;/);
        expect(header(res, 'x-content-type-options'), rel).toBe('nosniff');
        expect(header(res, 'content-security-policy'), rel).toBe(SANDBOX_CSP);
      }
    });

    it('real rasters and PDF stay inline images/documents with their true type and no CSP', async () => {
      await putFile('safe/shot.png', PNG);
      await putFile('safe/photo.jpg', JPEG);
      await putFile('safe/anim.webp', WEBP);
      await putFile('safe/manual.pdf', PDF);
      for (const [rel, type] of [
        ['safe/shot.png', 'image/png'],
        ['safe/photo.jpg', 'image/jpeg'],
        ['safe/anim.webp', 'image/webp'],
        ['safe/manual.pdf', 'application/pdf'],
      ]) {
        const res = await fetchFile(rel);
        expect(res.statusCode, rel).toBe(200);
        expect(header(res, 'content-type'), rel).toBe(type);
        expect(header(res, 'content-disposition'), rel).toMatch(/^inline;/);
        expect(header(res, 'x-content-type-options'), rel).toBe('nosniff');
        expect(res.headers['content-security-policy'], rel).toBeUndefined();
      }
      expect((await fetchFile('safe/shot.png')).rawPayload.equals(PNG)).toBe(true);
    });

    it('text, data and unknown files are downloads with a stable type (UTF-8 declared for text)', async () => {
      await putFile('safe/readme.md', '# Title\n');
      await putFile('safe/plain.txt', 'text\n');
      await putFile('safe/data.json', '{"a":1}');
      await putFile('safe/rows.csv', 'a,b\n1,2\n');
      await putFile('safe/scene.excalidraw', '{"type":"excalidraw"}');
      await putFile('safe/blob.bin', Buffer.from([0, 1, 2, 3]));
      for (const [rel, type] of [
        ['safe/readme.md', 'text/markdown; charset=utf-8'],
        ['safe/plain.txt', 'text/plain; charset=utf-8'],
        ['safe/data.json', 'application/json'],
        ['safe/rows.csv', 'text/csv; charset=utf-8'],
        ['safe/scene.excalidraw', 'application/octet-stream'],
        ['safe/blob.bin', 'application/octet-stream'],
      ]) {
        const res = await fetchFile(rel);
        expect(res.statusCode, rel).toBe(200);
        expect(header(res, 'content-type'), rel).toBe(type);
        expect(header(res, 'content-disposition'), rel).toMatch(/^attachment;/);
        expect(header(res, 'x-content-type-options'), rel).toBe('nosniff');
      }
    });

    it('audio and video keep streaming: the type is exact and a Range request is answered 206 with the headers', async () => {
      const mp4 = Buffer.concat([Buffer.from([0, 0, 0, 24]), Buffer.from('ftypisom'), Buffer.alloc(64, 7)]);
      await putFile('safe/clip.mp4', mp4);
      const res = await fetchFile('safe/clip.mp4', { headers: { range: 'bytes=0-9' } });
      expect(res.statusCode).toBe(206);
      expect(header(res, 'content-type')).toBe('video/mp4');
      expect(header(res, 'content-range')).toBe(`bytes 0-9/${mp4.length}`);
      expect(header(res, 'x-content-type-options')).toBe('nosniff');
      expect(res.rawPayload.equals(mp4.subarray(0, 10))).toBe(true);
    });

    it('a file with a non-ASCII name is served with a well-formed Content-Disposition', async () => {
      const res = await fetchFile(`guide/${encodeURIComponent('\u0437\u043d\u0456\u043c\u043e\u043a')}.png`);
      expect(res.statusCode).toBe(200);
      expect(header(res, 'content-disposition')).toContain("filename*=UTF-8''%D0%B7%D0%BD%D1%96%D0%BC%D0%BE%D0%BA.png");
      expect(header(res, 'content-disposition')).not.toMatch(/[^\x20-\x7e]/);
    });

    it('revalidation (304) and HEAD carry the same policy as the full response', async () => {
      await putFile('safe/cached.svg', SCRIPTED_SVG);
      const first = await fetchFile('safe/cached.svg');
      const etag = header(first, 'etag');
      expect(etag).not.toBe('');

      const revalidated = await fetchFile('safe/cached.svg', { headers: { 'if-none-match': etag } });
      expect(revalidated.statusCode).toBe(304);
      expect(header(revalidated, 'x-content-type-options')).toBe('nosniff');
      expect(header(revalidated, 'content-security-policy')).toBe(SANDBOX_CSP);
      expect(header(revalidated, 'content-type')).toBe('image/svg+xml');

      const head = await fetchFile('safe/cached.svg', { method: 'HEAD' });
      expect(head.statusCode).toBe(200);
      expect(head.body).toBe('');
      expect(header(head, 'content-type')).toBe('image/svg+xml');
      expect(header(head, 'content-security-policy')).toBe(SANDBOX_CSP);
      expect(header(head, 'x-content-type-options')).toBe('nosniff');
    });

    it('refusals carry no file headers: 401 and 404 answer plain JSON errors', async () => {
      await putFile('safe/hidden-by-name.png', PNG);
      const refusals = [
        { res: await app.inject({ method: 'GET', url: `/files/${space}/safe/shot.png` }), status: 401 }, // no session
        { res: await fetchFile('safe/shot.png', { cookie: outsiderCookie }), status: 404 }, // no role in the space
        { res: await fetchFile(secret.relPath), status: 404 }, // hidden page
        { res: await fetchFile('safe/does-not-exist.png'), status: 404 },
        { res: await fetchFile('.git/config', { cookie: ownerCookie }), status: 404 }, // never served
        { res: await fetchFile('safe/%2e%2e/%2e%2e/package.json', { cookie: ownerCookie }), status: 404 },
      ];
      for (const { res, status } of refusals) {
        expect(res.statusCode).toBe(status);
        expect(header(res, 'content-type')).toContain('application/json');
        expect(res.headers['content-disposition']).toBeUndefined();
        expect(res.headers['content-security-policy']).toBeUndefined();
        expect(res.headers['x-content-type-options']).toBeUndefined();
      }
      const badToken = await app.inject({ method: 'GET', url: `/files/${space}/safe/shot.png?share=deadbeef` });
      expect(badToken.statusCode).toBe(401);
      expect(badToken.headers['content-disposition']).toBeUndefined();
    });

    it('the headers describe the file that was authorized: a literal %41 name is not decoded for the type check either', async () => {
      await putFile('safe/%41.png', PNG); // a real PNG at the literal name
      await putFile('safe/A.png', SCRIPTED_HTML); // what a second decoding would land on
      const res = await fetchFile('safe/%2541.png');
      expect(res.statusCode).toBe(200);
      expect(header(res, 'content-type')).toBe('image/png');
      expect(res.rawPayload.equals(PNG)).toBe(true);
    });
  });

  describe('010-AC2 / 010-AC11: spaceFs.openRead streaming, Range/416/304/HEAD/empty fd cleanup, and pageReferences error propagation', () => {
    function header(res: { headers: Record<string, unknown> }, name: string): string {
      return String(res.headers[name] ?? '');
    }

    async function fetchFile(rel: string, init: { cookie?: string; method?: 'GET' | 'HEAD'; headers?: Record<string, string> } = {}) {
      return app.inject({
        method: init.method ?? 'GET',
        url: `/files/${space}/${rel}`,
        headers: { cookie: init.cookie ?? viewerCookie, ...init.headers },
      });
    }

    it('010-AC2: Range/206/416/304/HEAD/size===0 all close their open FileHandle with zero fd leaks', async () => {
      const payload = Buffer.from('0123456789abcdefghijklmnopqrstuvwxyz');
      await putFile('ac2/sample.txt', payload);
      await putFile('ac2/empty.txt', Buffer.alloc(0));

      let openCount = 0;
      let closeCount = 0;
      const origOpenRead = spaceFs.openRead;
      const openSpy = vi.spyOn(spaceFs, 'openRead').mockImplementation(async (abs) => {
        const res = await origOpenRead(abs);
        openCount += 1;
        const origClose = res.fh.close.bind(res.fh);
        let closed = false;
        res.fh.close = async () => {
          if (!closed) {
            closed = true;
            closeCount += 1;
          }
          return origClose();
        };
        return res;
      });

      try {
        // 1. Full GET (streaming handoff + autoClose)
        const full = await fetchFile('ac2/sample.txt');
        expect(full.statusCode).toBe(200);
        expect(full.rawPayload.equals(payload)).toBe(true);
        expect(header(full, 'accept-ranges')).toBe('bytes');
        expect(header(full, 'cache-control')).toBe('private, no-cache');
        const etag = header(full, 'etag');
        const lastMod = header(full, 'last-modified');

        // 2. Partial Range 206 (bounded, open-ended, suffix)
        const r1 = await fetchFile('ac2/sample.txt', { headers: { range: 'bytes=0-9' } });
        expect(r1.statusCode).toBe(206);
        expect(header(r1, 'cache-control')).toBe('private, no-cache');
        expect(header(r1, 'content-range')).toBe(`bytes 0-9/${payload.length}`);
        expect(r1.body).toBe('0123456789');

        const r2 = await fetchFile('ac2/sample.txt', { headers: { range: 'bytes=30-' } });
        expect(r2.statusCode).toBe(206);
        expect(r2.body).toBe('uvwxyz');

        const r3 = await fetchFile('ac2/sample.txt', { headers: { range: 'bytes=-6' } });
        expect(r3.statusCode).toBe(206);
        expect(r3.body).toBe('uvwxyz');

        // 3. Unsatisfiable Range 416 (must close fh in finally)
        const r416 = await fetchFile('ac2/sample.txt', { headers: { range: `bytes=${payload.length + 10}-` } });
        expect(r416.statusCode).toBe(416);
        expect(header(r416, 'content-range')).toBe(`bytes */${payload.length}`);

        const r416Empty = await fetchFile('ac2/empty.txt', { headers: { range: 'bytes=0-0' } });
        expect(r416Empty.statusCode).toBe(416);
        expect(header(r416Empty, 'content-range')).toBe('bytes */0');

        // 4. Conditional 304 (If-None-Match and If-Modified-Since, must close fh in finally)
        const r304Etag = await fetchFile('ac2/sample.txt', { headers: { 'if-none-match': etag } });
        expect(r304Etag.statusCode).toBe(304);
        expect(header(r304Etag, 'cache-control')).toBe('private, no-cache');
        expect(r304Etag.body).toBe('');

        const r304Ims = await fetchFile('ac2/sample.txt', { headers: { 'if-modified-since': lastMod } });
        expect(r304Ims.statusCode).toBe(304);
        expect(header(r304Ims, 'cache-control')).toBe('private, no-cache');

        // 5. HEAD (must preserve Content-Length and close fh in finally without streaming)
        const head = await fetchFile('ac2/sample.txt', { method: 'HEAD' });
        expect(head.statusCode).toBe(200);
        expect(head.body).toBe('');
        expect(header(head, 'content-length')).toBe(String(payload.length));
        expect(header(head, 'cache-control')).toBe('private, no-cache');

        // 6. Empty file (stat.size === 0: must not throw ERR_OUT_OF_RANGE and must close fh in finally)
        const empty = await fetchFile('ac2/empty.txt');
        expect(empty.statusCode).toBe(200);
        expect(empty.rawPayload.byteLength).toBe(0);
        expect(header(empty, 'content-length')).toBe('0');

        // 7. readRepositoryCover closes its FileHandle cleanly
        const cover = await readRepositoryCover(guide, owner, 'guide/diagram.png', 1024 * 1024);
        expect(cover?.toString('utf8')).toBe('DIAGRAM');

        // Allow autoClose streams a tick to invoke fh.close()
        await new Promise((r) => setTimeout(r, 25));
        expect(openCount).toBe(11);
        expect(closeCount).toBe(openCount);
      } finally {
        openSpy.mockRestore();
      }
    });

    it('010-AC2: pageReferences does not cache an empty reference list on a transient PG error', async () => {
      __clearFileReferenceCacheForTests();
      const token = await shareToken(guide.id);
      const pgErr = Object.assign(new Error('terminating connection due to administrator command'), { code: '57P01' });
      const spy = vi.spyOn(spaceFs, 'readTextFileOptional').mockRejectedValueOnce(pgErr);
      try {
        const failed = await app.inject({ method: 'GET', url: `/files/${space}/guide/diagram.png?share=${token}` });
        expect(failed.statusCode).toBe(500);
      } finally {
        spy.mockRestore();
      }
      // Next call must NOT see a cached empty reference set; the diagram is served cleanly.
      const recovered = await app.inject({ method: 'GET', url: `/files/${space}/guide/diagram.png?share=${token}` });
      expect(recovered.statusCode).toBe(200);
      expect(recovered.body).toBe('DIAGRAM');
    });

    it('v0.4.16: userMayReadFile propagates SpaceOwnershipLostError and 503 pageSaving instead of returning false', async () => {
      __clearFileReferenceCacheForTests();
      const check = userMayReadFile(viewerUser, space);
      // Normal hidden-page attachment denial returns false (404).
      expect(await check('secret/chart.png')).toBe(false);

      const ownershipSpy = vi.spyOn(spaceFs, 'readTextFileOptional').mockRejectedValueOnce(new SpaceOwnershipLostError(space));
      try {
        __clearFileReferenceCacheForTests();
        await expect(check('secret/chart.png')).rejects.toBeInstanceOf(SpaceOwnershipLostError);
      } finally {
        ownershipSpy.mockRestore();
      }

      const savingSpy = vi.spyOn(spaceFs, 'readTextFileOptional').mockRejectedValueOnce(pageSaving());
      try {
        __clearFileReferenceCacheForTests();
        await expect(check('secret/chart.png')).rejects.toMatchObject({ status: 503, code: 'page_saving' });
      } finally {
        savingSpy.mockRestore();
      }
    });

    it('v0.4.16: closedFiles fails closed with 503 page_saving when a trashed restricted page moves between lstat and readTextFile', async () => {
      const { purgeTrashItem, requireVisibleRow } = await import('./trash/service.js');
      const { requireUnindexedFileAccess } = await import('./fileAccess.js');
      const root = storage.getSpaceDir(space);
      const privAttach = 'trashed-race/private.png';
      await fs.mkdir(path.join(root, 'trashed-race'), { recursive: true });
      await fs.writeFile(path.join(root, privAttach), 'TRASHED-PRIVATE');
      const created = await storage.createPage({
        space,
        parentPath: '',
        title: 'Trashed Race Secret',
        kind: 'doc',
      });
      await fs.writeFile(path.join(root, created.path), `# Secret\n\n![](${privAttach})\n`, 'utf8');
      await storage.scanSpace(space);
      await pageAccess.setAccess(owner, await storage.requireEntry(created.id), 'restricted', []);
      const trashId = await storage.deletePage(created.id, owner.id, async () => undefined);
      const trashRow = await requireVisibleRow(owner, trashId, false);
      try {
        // Baseline: viewer cannot read the attachment while the restricted page sits in trash.
        await expect(requireUnindexedFileAccess(viewerUser, space, privAttach)).rejects.toMatchObject({ status: 404 });

        // Bump mtime so closedFiles's stat cache misses, then simulate concurrent restore moving the trashed file after lstat.
        const { getTrashRoot } = await import('./trash/paths.js');
        const future = new Date(Date.now() + 5_000);
        await fs.utimes(path.join(getTrashRoot(), trashRow.trash_path), future, future);
        const enoent = Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
        const origRead = spaceFs.readTextFile;
        const readSpy = vi.spyOn(spaceFs, 'readTextFile').mockImplementation(async (abs: string) => {
          if (abs.includes(trashRow.trash_path)) throw enoent;
          return origRead(abs);
        });
        try {
          await expect(requireUnindexedFileAccess(viewerUser, space, privAttach)).rejects.toMatchObject({
            status: 503,
            code: 'page_saving',
          });
          await expect(userMayReadFile(viewerUser, space)(privAttach)).rejects.toMatchObject({
            status: 503,
            code: 'page_saving',
          });
        } finally {
          readSpy.mockRestore();
        }

        // Simulate concurrent restore moving the trashed file between locate's lstat and referencesOf's lstat: fails closed 503.
        const trashedAbs = path.join(getTrashRoot(), trashRow.trash_path);
        const movedTempAbs = `${trashedAbs}.moved-for-test`;
        const origLstat = spaceFs.lstat;
        let lstatSeen = 0;
        const lstatSpy = vi.spyOn(spaceFs, 'lstat').mockImplementation(async (abs: string) => {
          const st = await origLstat(abs);
          if (abs === trashedAbs) {
            lstatSeen += 1;
            if (lstatSeen === 1) await fs.rename(trashedAbs, movedTempAbs);
          }
          return st;
        });
        try {
          await expect(requireUnindexedFileAccess(viewerUser, space, privAttach)).rejects.toMatchObject({
            status: 503,
            code: 'page_saving',
          });
        } finally {
          lstatSpy.mockRestore();
        }

        // When the trashed file is already absent before locate runs (e.g. already purged), does NOT fail with 503.
        try {
          await expect(requireUnindexedFileAccess(viewerUser, space, privAttach)).resolves.toBeUndefined();
        } finally {
          await fs.rename(movedTempAbs, trashedAbs).catch(() => undefined);
        }

        // Aborted/rolled-back restore (ENOENT on 2nd lstat, then file is back) and transient EIO both fail closed.
        let rollbackSeen = 0;
        const rollbackSpy = vi.spyOn(spaceFs, 'lstat').mockImplementation(async (abs: string) => {
          if (abs === trashedAbs) {
            rollbackSeen += 1;
            if (rollbackSeen === 2) throw enoent;
          }
          return origLstat(abs);
        });
        try {
          await expect(requireUnindexedFileAccess(viewerUser, space, privAttach)).rejects.toMatchObject({
            status: 503,
            code: 'page_saving',
          });
        } finally {
          rollbackSpy.mockRestore();
        }

        const eio = Object.assign(new Error('EIO'), { code: 'EIO' });
        let eioSeen = 0;
        const eioSpy = vi.spyOn(spaceFs, 'lstat').mockImplementation(async (abs: string) => {
          if (abs === trashedAbs) {
            eioSeen += 1;
            if (eioSeen === 2) throw eio;
          }
          return origLstat(abs);
        });
        try {
          await expect(requireUnindexedFileAccess(viewerUser, space, privAttach)).rejects.toMatchObject({ code: 'EIO' });
        } finally {
          eioSpy.mockRestore();
        }

        // Child directory observed present during locate disappearing before walk's readdir fails closed 503.
        const childDirAbs = path.join(path.dirname(trashedAbs), path.posix.basename(storage.relPathStem(trashRow.orig_path, 'doc')));
        await fs.mkdir(childDirAbs, { recursive: true });
        await fs.writeFile(path.join(childDirAbs, 'sub.md'), `# Sub\n\n![](${privAttach})\n`, 'utf8');
        const origReaddir = spaceFs.readdir;
        const readdirSpy = vi.spyOn(spaceFs, 'readdir').mockImplementation(((abs: string, opts?: unknown) => {
          if (abs === childDirAbs) return Promise.reject(enoent);
          return (origReaddir as (a: string, o?: unknown) => Promise<unknown>)(abs, opts);
        }) as typeof spaceFs.readdir);
        try {
          await expect(requireUnindexedFileAccess(viewerUser, space, privAttach)).rejects.toMatchObject({
            status: 503,
            code: 'page_saving',
          });
        } finally {
          readdirSpy.mockRestore();
          await fs.rm(childDirAbs, { recursive: true, force: true }).catch(() => undefined);
        }

        // Plain file at the trashed page's stem (e.g. LICENSE alongside trashed LICENSE.md) must NOT trigger 503.
        const stemFileAbs = path.join(root, storage.relPathStem(trashRow.orig_path, 'doc'));
        await fs.writeFile(stemFileAbs, 'PLAIN-FILE-AT-STEM\n', 'utf8');
        try {
          await expect(requireUnindexedFileAccess(viewerUser, space, privAttach)).rejects.toMatchObject({ status: 404 });
          await expect(requireUnindexedFileAccess(viewerUser, space, 'misc/notes.txt')).resolves.toBeUndefined();
        } finally {
          await fs.rm(stemFileAbs, { force: true }).catch(() => undefined);
        }
      } finally {
        await purgeTrashItem(owner, trashId, false).catch(() => undefined);
        await fs.rm(path.join(root, 'trashed-race'), { recursive: true, force: true });
      }
    });
  });
});
