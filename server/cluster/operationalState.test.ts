/**
 * Phase 1 operational state & PG-backed public metadata integration tests (Spec 010).
 * Real PostgreSQL 17, real files, and real module calls covering:
 *  - 010-AC6: fail-closed NULL SEO/site metadata after migration 085, post-scan PG persistence
 *             with zero disk reads in active-active mode, and viewer-filtered spaces.git_conflicts;
 *  - 010-AC8: creating/deleting space filters across publicSites.ts and storage.ts (including
 *             registerReposOnBoot and unfinished trash restores) and rowToEntry root_path join;
 *  - 010-AC9: cross-pod cluster_space_import_progress and spaces.last_scan_report;
 *  - 010-AC11: INDEX_META_VERSION bump triggers re-index of unchanged files without regression.
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { INDEX_META_VERSION, type User } from '../../shared/contracts.js';
import * as authStore from '../auth/store.js';
import { query, queryOne } from '../db/pool.js';
import { deleteTestSpace, setUpTestSchema } from '../db/testSchema.js';
import { HttpError } from '../errors.js';
import * as gitSync from '../gitSync.js';
import * as pageAccess from '../pageAccess.js';
import { llmsTxt, pageMarkdown, registerPublicLlmsRoutes } from '../publicLlms.js';
import { sitemapXml } from '../publicSeo.js';
import { resolvePublicSiteHead } from '../publicSiteMeta.js';
import { registerPublicSiteRoutes, updatePublicSettings } from '../publicSiteRoutes.js';
import {
  buildPublicSiteInfo,
  getPublicSiteMeta,
  getPublicSpace,
  invalidatePublicSiteCache,
  isPublicPage,
  listPublicSpaces,
  resolvePublicSiteByHost,
} from '../publicSites.js';
import * as spaceAppearance from '../spaceAppearance.js';
import { writeAppearance } from '../spaceAppearance.js';
import {
  clearLocalSpaceImportCache,
  finishSpaceImport,
  getSpaceImport,
  startSpaceImport,
  updateSpaceImport,
} from '../spaceImportProgress.js';
import * as storage from '../storage.js';
import type { ClusterConfig } from './config.js';
import * as cluster from './index.js';

const ORIGIN = 'https://folio.example.com';
const SITES_DOMAIN = 'sites.example.com';
const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==', 'base64');

function activeActiveConfig(): ClusterConfig {
  return {
    mode: 'active-active',
    leaseTtlMs: 10_000,
    renewIntervalMs: 3_000,
    leaseMarginMs: 1_500,
    handoverTimeoutMs: 25_000,
    mountCheck: 'off',
    codeVersion: '0.0.0-test',
    secretFingerprint: 'test-secret-fingerprint',
    internalPort: 4872,
    internalBind: '127.0.0.1',
    advertiseAddr: '127.0.0.1:4872',
    mtls: null,
    publicUrl: ORIGIN,
    trustProxyCidrs: ['127.0.0.1/32'],
    internalAllowlist: [],
    allowGitSsh: false,
    trustOperatorProxyDns: false,
    pdfMaxConcurrent: 2,
  };
}

async function buildPublicApp(): Promise<FastifyInstance> {
  const app = Fastify();
  app.decorateRequest('authUser', null);
  app.setErrorHandler((err, _request, reply) => {
    if (err instanceof HttpError) return reply.status(err.status).send({ error: err.message });
    return reply.status(500).send({ error: err instanceof Error ? err.message : 'internal error' });
  });
  registerPublicSiteRoutes(app);
  registerPublicLlmsRoutes(app);
  await app.ready();
  return app;
}

describe('cluster operational state & PG-backed public metadata (real PG)', () => {
  const savedEnv = { url: process.env.PUBLIC_URL, sites: process.env.PUBLIC_SITES_DOMAIN, demo: process.env.FOLIO_DEMO_MODE };
  let teardownSchema: () => Promise<void>;
  let app: FastifyInstance;
  let admin: User;
  const createdSpaces: string[] = [];

  beforeAll(async () => {
    process.env.PUBLIC_URL = ORIGIN;
    process.env.PUBLIC_SITES_DOMAIN = SITES_DOMAIN;
    delete process.env.FOLIO_DEMO_MODE;
    teardownSchema = await setUpTestSchema();
    const stamp = Date.now();
    admin = await authStore.createUser({ email: `ops-admin-${stamp}@example.com`, name: 'Ops Admin', passwordHash: 'x', isAdmin: true });
    app = await buildPublicApp();
  });

  afterEach(() => {
    cluster.configureCluster(null);
    invalidatePublicSiteCache();
  });

  afterAll(async () => {
    cluster.configureCluster(null);
    await app?.close();
    for (const slug of createdSpaces) await deleteTestSpace(slug).catch(() => {});
    await teardownSchema();
    for (const [key, value] of [
      ['PUBLIC_URL', savedEnv.url],
      ['PUBLIC_SITES_DOMAIN', savedEnv.sites],
      ['FOLIO_DEMO_MODE', savedEnv.demo],
    ] as const) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });

  it('010-AC6 / 010-AC9 / 010-AC11: fails closed on NULL post-085 SEO/site meta, populates via scanSpace, and serves active-active without disk I/O', async () => {
    expect(INDEX_META_VERSION).toBe(4);
    const stamp = Date.now();
    const slug = (await storage.createSpace(`Acme SEO ${stamp}`, admin.id)).slug;
    createdSpaces.push(slug);
    await authStore.setMembership(slug, admin.id, 'admin');
    await authStore.setSpaceVisibility(slug, 'public');
    const sub = `acme-${stamp % 100000}`;
    await updatePublicSettings(admin, slug, { subdomain: sub, domain: null, allowDownload: false, allowAssistant: false }, ORIGIN);
    const siteHost = `${sub}.${SITES_DOMAIN}`;

    const guideMeta = await storage.createPage({ space: slug, parentPath: '', title: 'Guide', kind: 'doc' });
    await storage.writeDocBody(guideMeta.id, '# Guide\n\nAll about widgets.\n');
    const draftMeta = await storage.createPage({ space: slug, parentPath: '', title: 'Draft', kind: 'doc' });
    await storage.writeDocBody(draftMeta.id, '# Draft\n\nWork in progress.\n');

    const guideEntry = await storage.requireEntry(guideMeta.id);
    const draftEntry = await storage.requireEntry(draftMeta.id);
    const guideRaw = await fs.readFile(guideEntry.absPath, 'utf8');
    await fs.writeFile(
      guideEntry.absPath,
      guideRaw.replace(/^---\n/, '---\ntitle: Guide SEO Title\ndescription: "Widget handbook"\nimage: /a/abc/cover.png\n'),
    );
    const draftRaw = await fs.readFile(draftEntry.absPath, 'utf8');
    await fs.writeFile(draftEntry.absPath, draftRaw.replace(/^---\n/, '---\nunlisted: true\n'));

    const folioDir = path.join(storage.getSpaceDir(slug), '.folio');
    await fs.mkdir(path.join(folioDir, 'assets'), { recursive: true });
    await fs.writeFile(
      path.join(folioDir, 'site.json'),
      JSON.stringify({ v: 1, title: 'Acme Docs', description: 'Acme public handbook.', lang: 'en', favicon: 'icon.svg', ogImage: 'og.png' }),
    );
    await fs.writeFile(path.join(folioDir, 'site.css'), '.hero { color: navy }\n');
    await fs.writeFile(path.join(folioDir, 'assets', 'icon.svg'), '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"/>');
    await fs.writeFile(path.join(folioDir, 'assets', 'og.png'), PNG);

    // 1. Simulate state right after migration 085 (before scan): NULL seo_* & public_site_meta, meta_version = 3.
    await query(
      `UPDATE pages_index
          SET seo_unlisted = NULL, seo_title = NULL, seo_description = NULL, seo_image = NULL, meta_version = 3
        WHERE space_slug = $1`,
      [slug],
    );
    await query(`UPDATE spaces SET public_site_meta = NULL, last_scan_report = NULL WHERE slug = $1`, [slug]);

    cluster.configureCluster(activeActiveConfig());
    invalidatePublicSiteCache();
    const record = (await getPublicSpace(slug))!;
    expect(record).toBeDefined();

    const preHead = await resolvePublicSiteHead(siteHost, `/p/${guideEntry.id}`, `https://${siteHost}`);
    expect(preHead?.status).toBe(200);
    expect(preHead?.site?.seo?.noindex).toBe(true);
    expect(preHead?.site?.seo?.llmsUrl).toBeUndefined();

    const preSitemap = await sitemapXml(record, `https://${siteHost}`);
    expect(preSitemap).not.toContain(guideEntry.id);
    expect(preSitemap).not.toContain(draftEntry.id);

    // High #4 (010-AC6): publicLlms fails closed when spaces.public_site_meta IS NULL in active-active.
    expect(await llmsTxt(record, `https://${siteHost}`)).toBeNull();
    expect(await pageMarkdown(record, guideEntry.id, `https://${siteHost}`)).toBeNull();
    expect((await app.inject({ method: 'GET', url: '/llms.txt', headers: { host: siteHost } })).statusCode).toBe(404);

    // 2. Owner runs scanSpace: meta_version bump (3 -> 4) forces re-parse of unchanged files and persists PG metadata.
    cluster.configureCluster(null);
    await storage.scanSpace(slug);

    const indexedGuide = await queryOne<{
      seo_unlisted: boolean | null;
      seo_title: string | null;
      seo_description: string | null;
      seo_image: string | null;
      meta_version: number;
    }>(`SELECT seo_unlisted, seo_title, seo_description, seo_image, meta_version FROM pages_index WHERE id = $1`, [guideEntry.id]);
    expect(indexedGuide).toEqual({
      seo_unlisted: false,
      seo_title: 'Guide SEO Title',
      seo_description: 'Widget handbook',
      seo_image: '/a/abc/cover.png',
      meta_version: INDEX_META_VERSION,
    });

    const indexedDraft = await queryOne<{ seo_unlisted: boolean | null }>(`SELECT seo_unlisted FROM pages_index WHERE id = $1`, [draftEntry.id]);
    expect(indexedDraft?.seo_unlisted).toBe(true);

    const siteMeta = await getPublicSiteMeta(slug);
    expect(siteMeta?.settings.title).toBe('Acme Docs');
    expect(siteMeta?.css).toContain('.hero');
    expect(siteMeta?.assets['icon.svg']?.version).toBeTruthy();
    expect(siteMeta?.assets['og.png']?.version).toBeTruthy();

    const scanRow = await queryOne<{ last_scan_report: storage.SpaceScanReport | null }>(
      `SELECT last_scan_report FROM spaces WHERE slug = $1`,
      [slug],
    );
    expect(scanRow?.last_scan_report).toMatchObject({ ok: true });
    expect(typeof scanRow?.last_scan_report?.scannedAt).toBe('string');

    // 3. Remove disk files and query in active-active mode to prove ZERO disk I/O on non-owner pod.
    await fs.rm(guideEntry.absPath);
    await fs.rm(draftEntry.absPath);
    await fs.rm(folioDir, { recursive: true, force: true });

    cluster.configureCluster(activeActiveConfig());
    invalidatePublicSiteCache();

    const postHead = await resolvePublicSiteHead(siteHost, `/p/${guideEntry.id}`, `https://${siteHost}`);
    expect(postHead?.status).toBe(200);
    expect(postHead?.site?.seo?.noindex).toBe(false);
    expect(postHead?.site?.seo?.title).toBe('Guide SEO Title · Acme Docs');
    expect(postHead?.site?.seo?.description).toBe('Widget handbook');
    expect(postHead?.site?.seo?.image).toBe(`https://${siteHost}/a/abc/cover.png`);
    expect(postHead?.site?.seo?.favicon).toMatch(new RegExp(`^/api/public/spaces/${slug}/site-assets/icon\\.svg\\?v=`));
    expect(postHead?.site?.seo?.llmsUrl).toBe(`https://${siteHost}/llms.txt`);

    const draftHead = await resolvePublicSiteHead(siteHost, `/p/${draftEntry.id}`, `https://${siteHost}`);
    expect(draftHead?.status).toBe(200);
    expect(draftHead?.site?.seo?.noindex).toBe(true);

    const postSitemap = await sitemapXml(record, `https://${siteHost}`);
    expect(postSitemap).toContain(guideEntry.id);
    expect(postSitemap).not.toContain(draftEntry.id);

    const info = await buildPublicSiteInfo(record, 'host', `https://${siteHost}`);
    expect(info.title).toBe('Acme Docs');
    expect(info.faviconUrl).toMatch(new RegExp(`^/api/public/spaces/${slug}/site-assets/icon\\.svg\\?v=`));
    expect(info.cssUrl).toMatch(new RegExp(`^/api/public/spaces/${slug}/site\\.css\\?v=`));

    const cssRes = await app.inject({ method: 'GET', url: info.cssUrl!, headers: { host: siteHost } });
    expect(cssRes.statusCode).toBe(200);
    expect(cssRes.body).toContain('.hero');

    // 4. Setting "llms": false via writeAppearance syncs public_site_meta and enforces llms off in active-active.
    cluster.configureCluster(null);
    await writeAppearance(slug, { name: admin.name, email: admin.email }, [
      { file: 'site.json', content: JSON.stringify({ v: 1, title: 'Acme Docs', llms: false }), etag: null },
    ]);
    await fs.rm(folioDir, { recursive: true, force: true });

    cluster.configureCluster(activeActiveConfig());
    const noLlmsHead = await resolvePublicSiteHead(siteHost, `/p/${guideEntry.id}`, `https://${siteHost}`);
    expect(noLlmsHead?.site?.seo?.llmsUrl).toBeUndefined();
    // High #4 (010-AC6): publicLlms enforces llms: false from PG public_site_meta in active-active (404).
    expect(await llmsTxt(record, `https://${siteHost}`)).toBeNull();
    expect((await app.inject({ method: 'GET', url: '/llms.txt', headers: { host: siteHost } })).statusCode).toBe(404);

    // High #4 (010-AC6): outside active-active, SpaceOwnershipLostError is propagated and other read errors fail closed.
    cluster.configureCluster(null);
    const lostErr = new Error('space ownership lost');
    lostErr.name = 'SpaceOwnershipLostError';
    const spyLost = vi.spyOn(spaceAppearance, 'readSiteSettings').mockRejectedValueOnce(lostErr);
    try {
      await expect(llmsTxt(record, `https://${siteHost}`)).rejects.toThrow('space ownership lost');
    } finally {
      spyLost.mockRestore();
    }
    const spyIo = vi.spyOn(spaceAppearance, 'readSiteSettings').mockRejectedValueOnce(new Error('EIO'));
    try {
      expect(await llmsTxt(record, `https://${siteHost}`)).toBeNull();
    } finally {
      spyIo.mockRestore();
    }
  });

  it('010-AC8: hides creating and deleting spaces across publicSites.ts and storage.ts, respects unfinished trash restores, and joins spaces.root_path in rowToEntry', async () => {
    const stamp = Date.now();
    const creatingSlug = (await storage.createSpace(`Creating ${stamp}`, admin.id)).slug;
    const deletingSlug = (await storage.createSpace(`Deleting ${stamp}`, admin.id)).slug;
    const activeSlug = (await storage.createSpace(`Active ${stamp}`, admin.id)).slug;
    createdSpaces.push(creatingSlug, deletingSlug, activeSlug);

    for (const s of [creatingSlug, deletingSlug, activeSlug]) {
      await authStore.setMembership(s, admin.id, 'admin');
      await authStore.setSpaceVisibility(s, 'public');
    }
    const cSub = `cr-${stamp % 100000}`;
    const dSub = `dl-${stamp % 100000}`;
    const cDomain = `creating-${stamp % 100000}.acme.example`;
    const dDomain = `deleting-${stamp % 100000}.acme.example`;
    await updatePublicSettings(admin, creatingSlug, { subdomain: cSub, domain: cDomain, allowDownload: false, allowAssistant: false }, ORIGIN);
    await updatePublicSettings(admin, deletingSlug, { subdomain: dSub, domain: dDomain, allowDownload: false, allowAssistant: false }, ORIGIN);

    const cPage = await storage.createPage({ space: creatingSlug, parentPath: '', title: 'Hidden Creating', kind: 'doc' });
    const dPage = await storage.createPage({ space: deletingSlug, parentPath: '', title: 'Hidden Deleting', kind: 'doc' });

    await query(`UPDATE spaces SET creating = true WHERE slug = $1`, [creatingSlug]);
    await query(`UPDATE spaces SET deleting = true WHERE slug = $1`, [deletingSlug]);
    invalidatePublicSiteCache();

    // Public site lookups hide creating & deleting completely (list, get, isPublicPage, subdomain, custom domain).
    const pubSlugs = (await listPublicSpaces()).map((s) => s.slug);
    expect(pubSlugs).toContain(activeSlug);
    expect(pubSlugs).not.toContain(creatingSlug);
    expect(pubSlugs).not.toContain(deletingSlug);

    expect(await getPublicSpace(creatingSlug)).toBeUndefined();
    expect(await getPublicSpace(deletingSlug)).toBeUndefined();
    expect(await isPublicPage({ id: cPage.id, space: creatingSlug, relPath: cPage.path })).toBe(false);
    expect(await isPublicPage({ id: dPage.id, space: deletingSlug, relPath: dPage.path })).toBe(false);
    expect(await resolvePublicSiteByHost(`${cSub}.${SITES_DOMAIN}`)).toBeUndefined();
    expect(await resolvePublicSiteByHost(cDomain)).toBeUndefined();
    expect(await resolvePublicSiteByHost(`${dSub}.${SITES_DOMAIN}`)).toBeUndefined();
    expect(await resolvePublicSiteByHost(dDomain)).toBeUndefined();

    // Storage listing / existence hide creating & deleting, while isSpaceSlugTaken keeps reserving them.
    expect(await storage.spaceExists(creatingSlug)).toBe(false);
    expect(await storage.spaceExists(deletingSlug)).toBe(false);
    expect(await storage.getSpaceInfo(creatingSlug)).toBeUndefined();
    expect(await storage.getSpaceInfo(deletingSlug)).toBeUndefined();
    const visibleSlugs = (await storage.listSpaces()).map((s) => s.slug);
    expect(visibleSlugs).not.toContain(creatingSlug);
    expect(visibleSlugs).not.toContain(deletingSlug);
    expect(await storage.isSpaceSlugTaken(creatingSlug)).toBe(true);
    expect(await storage.isSpaceSlugTaken(deletingSlug)).toBe(true);

    // registerReposOnBoot skips creating/deleting and the targets of unfinished trash restores without adopting them.
    const restoreSlug = `restore-target-${stamp % 100000}`;
    const restoreDir = path.join(storage.REPOS_DIR, restoreSlug);
    await fs.mkdir(restoreDir, { recursive: true });
    await fs.writeFile(path.join(restoreDir, 'index.md'), '# Pending restore\n');
    const oldSlug = `old-${stamp}`;
    const insertedTrash = await queryOne<{ id: string }>(
      `INSERT INTO trash_items (kind, space_slug, page_id, title, orig_path, trash_path, restoring)
       VALUES ('space', $1, $1, 'Restoring', '', $2, jsonb_build_object('version', 1, 'space', $3::text))
       RETURNING id`,
      [oldSlug, `spaces/${oldSlug}`, restoreSlug],
    );
    const trashId = insertedTrash!.id;
    try {
      expect(await storage.isSpaceSlugTaken(restoreSlug)).toBe(true);
      const registered = await storage.registerReposOnBoot([creatingSlug, deletingSlug, activeSlug, restoreSlug]);
      expect(registered).toEqual([activeSlug]);
      expect(await queryOne(`SELECT slug FROM spaces WHERE slug = $1`, [restoreSlug])).toBeUndefined();
    } finally {
      await query(`DELETE FROM trash_items WHERE id = $1`, [trashId]);
      await fs.rm(restoreDir, { recursive: true, force: true }).catch(() => {});
    }

    // rowToEntry derives absPath from PG spaces.root_path even when local rootPathCache is empty.
    await query(`UPDATE spaces SET root_path = 'docs' WHERE slug = $1`, [activeSlug]);
    const pageMeta = await storage.createPage({ space: activeSlug, parentPath: '', title: 'Subpath Doc', kind: 'doc' });
    storage.clearSpaceCaches();
    const fetched = await storage.getEntry(pageMeta.id);
    expect(fetched?.absPath).toBe(path.join(storage.REPOS_DIR, activeSlug, 'docs', pageMeta.path));
  });

  it('010-AC6: spaces.git_conflicts hides restricted pages and .agent/** from unauthorized viewers in active-active mode', async () => {
    const stamp = Date.now();
    const slug = (await storage.createSpace(`Conflicts ${stamp}`, admin.id)).slug;
    createdSpaces.push(slug);

    const spaceAdmin = await authStore.createUser({ email: `cf-adm-${stamp}@example.com`, name: 'Space Admin', passwordHash: 'x', isAdmin: false });
    const editor = await authStore.createUser({ email: `cf-ed-${stamp}@example.com`, name: 'Editor', passwordHash: 'x', isAdmin: false });
    const granted = await authStore.createUser({ email: `cf-gr-${stamp}@example.com`, name: 'Granted', passwordHash: 'x', isAdmin: false });
    const outsiderAdmin = await authStore.createUser({ email: `cf-root-${stamp}@example.com`, name: 'Outsider Root', passwordHash: 'x', isAdmin: true });

    await authStore.setMembership(slug, spaceAdmin.id, 'admin');
    await authStore.setMembership(slug, editor.id, 'editor');
    await authStore.setMembership(slug, granted.id, 'viewer');

    const openPage = await storage.createPage({ space: slug, parentPath: '', title: 'Open Note', kind: 'doc' });
    const secretPage = await storage.createPage({ space: slug, parentPath: '', title: 'Secret Plan', kind: 'doc' });
    const agentPage = await storage.createPage({ space: slug, parentPath: '.agent', title: 'Rules', kind: 'doc' });

    const secretEntry = await storage.requireEntry(secretPage.id);
    await pageAccess.setAccess(spaceAdmin, secretEntry, 'restricted', [{ userId: granted.id, role: 'viewer' }]);

    await query(`UPDATE spaces SET status = 'conflict', git_conflicts = $2::jsonb WHERE slug = $1`, [
      slug,
      JSON.stringify([
        { path: openPage.path, kind: 'text' },
        { path: secretPage.path, kind: 'text' },
        { path: agentPage.path, kind: 'text' },
      ]),
    ]);

    cluster.configureCluster(activeActiveConfig());

    // Plain editor sees only the open page: restricted page and .agent/** never leak path or title.
    const editorConflicts = await gitSync.getSpaceConflicts(slug, editor);
    expect(editorConflicts.map((c) => c.path)).toEqual([openPage.path]);

    // Non-member instance admin sees nothing for a private space.
    expect(await gitSync.getSpaceConflicts(slug, outsiderAdmin)).toEqual([]);

    // Granted viewer sees open + restricted page, still not .agent/**.
    const grantedConflicts = await gitSync.getSpaceConflicts(slug, granted);
    expect(grantedConflicts.map((c) => c.path).sort()).toEqual([openPage.path, secretPage.path].sort());

    // Space admin who owns the restriction sees all three.
    const adminConflicts = await gitSync.getSpaceConflicts(slug, spaceAdmin);
    expect(adminConflicts.map((c) => c.path).sort()).toEqual([agentPage.path, openPage.path, secretPage.path].sort());
  });

  it('010-AC6 (High #5): hides repo-root .agent/** with non-empty root_path and avoids disk reads for unindexed conflicts in active-active', async () => {
    const stamp = Date.now();
    const slug = (await storage.createSpace(`ConfRoot ${stamp}`, admin.id)).slug;
    createdSpaces.push(slug);

    const spaceAdmin = await authStore.createUser({ email: `cfr-adm-${stamp}@example.com`, name: 'Root Space Admin', passwordHash: 'x', isAdmin: false });
    const otherAdmin = await authStore.createUser({ email: `cfr-adm2-${stamp}@example.com`, name: 'Other Space Admin', passwordHash: 'x', isAdmin: false });
    const editor = await authStore.createUser({ email: `cfr-ed-${stamp}@example.com`, name: 'Root Editor', passwordHash: 'x', isAdmin: false });
    await authStore.setMembership(slug, spaceAdmin.id, 'admin');
    await authStore.setMembership(slug, otherAdmin.id, 'admin');
    await authStore.setMembership(slug, editor.id, 'editor');

    const openPage = await storage.createPage({ space: slug, parentPath: '', title: 'Open Ref', kind: 'doc' });
    const secretPage = await storage.createPage({ space: slug, parentPath: '', title: 'Secret Ref', kind: 'doc' });
    await pageAccess.setAccess(spaceAdmin, await storage.requireEntry(secretPage.id), 'restricted', []);
    // Retain an unindexed page_access rule for docs/unindexed-secret.md owned solely by spaceAdmin (no grant to otherAdmin).
    await query(
      `INSERT INTO page_access (page_id, space_slug, owner_id, last_path)
       VALUES ($1, $2, $3, 'unindexed-secret.md')`,
      [`unidx-${stamp}`, slug, spaceAdmin.id],
    );

    // Record PG page_links: open-asset.png referenced only by openPage; secret-asset.png referenced by secretPage.
    await query(
      `INSERT INTO page_links (source_page_id, target_path, link_path, syntax, kind)
       VALUES ($1, 'assets/open-asset.png', 'assets/open-asset.png', 'image', 'asset'),
              ($2, 'assets/secret-asset.png', 'assets/secret-asset.png', 'image', 'asset')`,
      [openPage.id, secretPage.id],
    );

    // Set non-empty root_path = 'docs' and store conflicts:
    // - .agent/config.md at repo root (outside root_path)
    // - docs/unindexed-secret.md (unindexed doc inside root_path)
    // - docs/assets/secret-asset.png (unindexed attachment referenced by restricted page)
    // - docs/assets/orphan.png (unindexed unreferenced attachment -> fail closed)
    // - docs/assets/open-asset.png (unindexed attachment proven readable via PG page_links)
    await query(`UPDATE spaces SET root_path = 'docs', status = 'conflict', git_conflicts = $2::jsonb WHERE slug = $1`, [
      slug,
      JSON.stringify([
        { path: '.agent/config.md', kind: 'text' },
        { path: 'docs/unindexed-secret.md', kind: 'text' },
        { path: 'docs/assets/secret-asset.png', kind: 'binary' },
        { path: 'docs/assets/orphan.png', kind: 'binary' },
        { path: 'docs/assets/open-asset.png', kind: 'binary' },
      ]),
    ]);

    // Remove the repo directory completely to prove active-active getSpaceConflicts does ZERO disk I/O.
    await fs.rm(storage.getRepoDir(slug), { recursive: true, force: true });
    cluster.configureCluster(activeActiveConfig());

    // Non-admin editor sees ONLY docs/assets/open-asset.png (proven accessible via PG page_links);
    // repo-root .agent/config.md, unindexed .md, restricted attachment, and unreferenced attachment are all omitted fail-closed.
    const editorConflicts = await gitSync.getSpaceConflicts(slug, editor);
    expect(editorConflicts.map((c) => c.path)).toEqual(['docs/assets/open-asset.png']);

    // Space admin who owns the restricted pages sees all 5 conflicts without touching disk.
    const adminConflicts = await gitSync.getSpaceConflicts(slug, spaceAdmin);
    expect(adminConflicts.map((c) => c.path).sort()).toEqual([
      '.agent/config.md',
      'docs/assets/open-asset.png',
      'docs/assets/orphan.png',
      'docs/assets/secret-asset.png',
      'docs/unindexed-secret.md',
    ]);

    // Second space admin without grants on secretPage/unindexed-secret.md has NO ACL bypass in active-active.
    const otherAdminConflicts = await gitSync.getSpaceConflicts(slug, otherAdmin);
    expect(otherAdminConflicts.map((c) => c.path).sort()).toEqual([
      '.agent/config.md',
      'docs/assets/open-asset.png',
      'docs/assets/orphan.png',
    ]);
  });

  it('010-AC9: cluster_space_import_progress written on pod A is readable from PG on pod B with cleared local cache', async () => {
    cluster.configureCluster(activeActiveConfig());
    const importId = `imp-${Date.now()}`;
    const userA = '00000000-0000-4000-8000-000000000001';
    const userB = '00000000-0000-4000-8000-000000000002';

    await startSpaceImport(importId, userA);
    await updateSpaceImport(importId, { phase: 'scanning', percent: 62, processedFiles: 31, totalFiles: 50 });

    // Simulate pod B: clear local in-memory map before polling progress.
    clearLocalSpaceImportCache();

    expect(await getSpaceImport(importId, userB)).toBeUndefined();
    const mid = await getSpaceImport(importId, userA);
    expect(mid).toMatchObject({
      id: importId,
      phase: 'scanning',
      percent: 62,
      processedFiles: 31,
      totalFiles: 50,
      done: false,
    });

    // Re-start/finish on pod A and verify terminal state persists to PG.
    await startSpaceImport(`${importId}-done`, userA);
    await finishSpaceImport(`${importId}-done`);
    clearLocalSpaceImportCache();

    const done = await getSpaceImport(`${importId}-done`, userA);
    expect(done).toMatchObject({
      id: `${importId}-done`,
      phase: 'done',
      percent: 100,
      done: true,
    });
  });
});
