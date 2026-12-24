/**
 * Spec 010 §§5.1, 6.1, 6.2, 6.4 / 010-AC4 — Route completeness, non-route surface manifest
 * audit, and front-pod pre-claim authorization enforcement.
 */
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import * as fs from 'node:fs';
import type { IncomingMessage } from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as fastifyCookieModule from '@fastify/cookie';
import Fastify from 'fastify';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import * as authStore from '../auth/store.js';
import * as session from '../auth/session.js';
import { configureAppBase, registerAppRoutes } from '../appRoutes.js';
import { poolQuery } from '../db/pool.js';
import { deleteTestSpace, setUpTestSchema } from '../db/testSchema.js';
import { __resetRateLimitBucketForTests } from '../rateLimit.js';
import { createShareLink } from '../shares.js';
import * as storage from '../storage.js';
import { createTrustedClientIdentityExtractor } from '../trustProxy.js';
import { registerProbesAndGate } from './httpGate.js';
import { createInternalServer } from './internalServer.js';
import { loadAndValidateMtlsMaterial, MtlsManager } from './mtls.js';
import {
  clusterRoute,
  registerActiveActiveRouting,
  registerInternalRouteGuard,
  validateClusterRouteDeclaration,
  type ActiveActiveRoutingCoordinator,
  type RouteClusterConfig,
} from './routeConfig.js';
import { getActiveSpaceContext } from './spaceContext.js';
import type { OwnedSpace } from './spaceOwners.js';

const SERVER_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

interface CapturedRoute {
  method: string;
  url: string;
  routeOptions: { config?: Partial<RouteClusterConfig> };
}

function walkServerTsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkServerTsFiles(abs));
    } else if (entry.isFile() && entry.name.endsWith('.ts') && !entry.name.endsWith('.test.ts')) {
      out.push(abs);
    }
  }
  return out;
}

describe('010-AC4: Fastify route completeness & non-route surface audit', () => {
  const routes: CapturedRoute[] = [];
  const byKey = new Map<string, CapturedRoute>();

  beforeAll(async () => {
    const app = Fastify();
    configureAppBase(app);
    app.addHook('onRoute', (routeOptions) => {
      const methods = Array.isArray(routeOptions.method) ? routeOptions.method : [routeOptions.method];
      for (const method of methods) {
        const entry: CapturedRoute = {
          method: method.toUpperCase(),
          url: routeOptions.url,
          routeOptions: routeOptions as { config?: Partial<RouteClusterConfig> },
        };
        routes.push(entry);
        byKey.set(`${entry.method} ${entry.url}`, entry);
      }
    });

    registerProbesAndGate(app, async () => ({ status: 200, body: { ok: true } }));
    await registerAppRoutes(app, { skipBootBackfill: true, includeSpa: false });
    await app.ready();
    await app.close();
  });

  it('010-AC4: 100% of registered Fastify routes carry valid clusterSpace and authz declarations', () => {
    // Sanity check that the full application surface was actually registered (~350+ routes incl. HEAD siblings).
    expect(routes.length).toBeGreaterThan(300);

    const violations: string[] = [];
    for (const r of routes) {
      violations.push(...validateClusterRouteDeclaration(r.method, r.url, r.routeOptions.config));
    }
    expect(violations).toEqual([]);
  });

  it('010-AC4: zero /internal/rpc/* or unaudited /internal/* routes exist on the public Fastify instance, and internal app omits codexRunMcp', async () => {
    const internalRoutes = routes.filter((r) => r.url.startsWith('/internal/'));
    // Only the pre-existing loopback-only per-run Codex CLI MCP route may live under /internal/.
    const disallowed = internalRoutes.filter((r) => r.url !== '/internal/assistant-run/:id/mcp');
    expect(disallowed).toEqual([]);
    expect(routes.some((r) => r.url.startsWith('/internal/rpc'))).toBe(false);

    // Internal mTLS listener must NOT mount /internal/assistant-run/:id/mcp.
    const internalCaptured: string[] = [];
    const internalApp = Fastify();
    configureAppBase(internalApp);
    internalApp.addHook('onRoute', (routeOptions) => {
      internalCaptured.push(routeOptions.url);
    });
    await registerAppRoutes(internalApp, { skipBootBackfill: true, isInternal: true });
    await internalApp.ready();
    await internalApp.close();
    expect(internalCaptured.filter((u) => u.startsWith('/internal/'))).toEqual([]);
  });

  it('010-AC4: enforces critical security and correctness route classifications verbatim', () => {
    const getConfig = (key: string) => {
      const r = byKey.get(key);
      expect(r, `expected route "${key}" to be registered`).toBeDefined();
      return r!.routeOptions.config!;
    };

    // Mandatory live-room comment route
    expect(getConfig('POST /api/pages/:id/comments')).toMatchObject({
      clusterSpace: { kind: 'page', param: 'id' },
      authz: 'member',
    });

    // resolve-conflict MUST NOT be cookieOnly (permits editor PAT, restricts admin bypass to cookie)
    const resolveConflict = getConfig('POST /api/spaces/:space/git/resolve-conflict');
    expect(resolveConflict.clusterSpace).toEqual({ kind: 'param', name: 'space' });
    expect(resolveConflict.authz).toBe('editor-or-cookie-instance-admin');
    expect(resolveConflict.cookieOnly).not.toBe(true);

    // Sync permits editor or instance admin
    expect(getConfig('POST /api/spaces/:space/sync')).toMatchObject({
      clusterSpace: { kind: 'param', name: 'space' },
      authz: 'editor-or-instance-admin',
    });

    // Strict member + cookieOnly routes (NO isAdmin non-member bypass)
    for (const key of [
      'GET /api/admin/spaces/:space/export.zip',
      'PUT /api/spaces/:space/git/token',
      'PATCH /api/spaces/:space/scan-settings',
    ]) {
      expect(getConfig(key)).toMatchObject({
        clusterSpace: { kind: 'param', name: 'space' },
        authz: 'member',
        cookieOnly: true,
      });
    }

    // Instance-admin cookieOnly routes
    for (const key of [
      'DELETE /api/admin/spaces/:space',
      'PATCH /api/admin/spaces/:space',
      'POST /api/spaces/:space/connect-git',
      'GET /api/spaces/:space/git/restricted-count',
    ]) {
      expect(getConfig(key)).toMatchObject({
        clusterSpace: { kind: 'param', name: 'space' },
        authz: 'instance-admin',
        cookieOnly: true,
      });
    }

    // Confluence import mirrors targetSpaceMode
    expect(getConfig('POST /api/import/confluence')).toMatchObject({
      clusterSpace: { kind: 'confluenceImport' },
      authz: 'none',
    });

    // Trash restore & abandon-restore
    expect(getConfig('POST /api/trash/:id/restore')).toMatchObject({
      clusterSpace: { kind: 'trash', param: 'id' },
      authz: 'trash-visible',
    });
    expect(getConfig('POST /api/trash/:id/abandon-restore')).toMatchObject({
      clusterSpace: { kind: 'trash', param: 'id' },
      authz: 'instance-admin',
      cookieOnly: true,
    });

    // Wildcard capability routes
    expect(getConfig('GET /art/*')).toMatchObject({
      clusterSpace: { kind: 'artWildcard' },
      authz: 'capability',
    });
    expect(getConfig('GET /a/teams-card/*')).toMatchObject({
      clusterSpace: { kind: 'teamsCardWildcard' },
      authz: 'capability',
    });
    expect(getConfig('GET /api/link-preview/image.png')).toMatchObject({
      clusterSpace: { kind: 'queryPageOrShare', pageParam: 'page', shareParam: 'share' },
      authz: 'capability',
    });

    // Copy routes to destination body.toSpace; move stays same-space on page(:id)
    expect(getConfig('POST /api/pages/:id/copy')).toMatchObject({
      clusterSpace: { kind: 'body', field: 'toSpace' },
      authz: 'member',
    });
    expect(getConfig('POST /api/pages/:id/move')).toMatchObject({
      clusterSpace: { kind: 'page', param: 'id' },
      authz: 'member',
    });

    // All 8 publicLlms.ts routes use site (host) or param('slug') (path)
    for (const suffix of ['/llms.txt', '/llms-full.txt', '/index.md', '/p/:id.md']) {
      expect(getConfig(`GET ${suffix}`)).toMatchObject({
        clusterSpace: { kind: 'site' },
        authz: 'public',
      });
      expect(getConfig(`GET /public/:slug${suffix}`)).toMatchObject({
        clusterSpace: { kind: 'param', name: 'slug' },
        authz: 'public',
      });
    }
  });

  it('010-AC4: audits all 4 non-route surfaces (upgrade listeners and SPA/onRequest hooks)', () => {
    const serverUpgradeFiles: string[] = [];
    for (const file of walkServerTsFiles(SERVER_DIR)) {
      const src = fs.readFileSync(file, 'utf8');
      const matches = [...src.matchAll(/(\w+)\.on\(\s*['"]upgrade['"]/g)].map((m) => m[1]!);
      if (matches.length === 0) continue;
      const rel = path.relative(SERVER_DIR, file).split(path.sep).join('/');
      // cluster/relay.ts only listens for `upgrade` on outbound `https.ClientRequest` (`upstreamReq`), never an inbound server.
      if (rel === 'cluster/relay.ts' && matches.every((target) => target === 'upstreamReq')) continue;
      serverUpgradeFiles.push(rel);
    }
    serverUpgradeFiles.sort();
    expect(serverUpgradeFiles).toEqual([
      'cluster/internalServer.ts',
      'collab.ts',
      'notifications/socket.ts',
    ]);

    // Verify SPA / onRequest shell hooks in appRoutes.ts & index.ts never read REPOS_DIR or data/repos directly.
    const appRoutesSrc = fs.readFileSync(path.join(SERVER_DIR, 'appRoutes.ts'), 'utf8');
    expect(appRoutesSrc).not.toMatch(/REPOS_DIR|data\/repos/);
    expect(appRoutesSrc).toContain('resolvePublicSiteHead');
    expect(appRoutesSrc).toContain('renderShareIndexHtml');
  });
});

describe('010-AC4: front-pod pre-claim authz enforcement (Spec §5.1 Req #4)', () => {
  let teardownSchema: (() => Promise<void>) | undefined;
  const createdSpaces: string[] = [];

  let ownerId = '';
  let ownerCookie = '';
  let outsiderAdminCookie = '';
  let outsiderAdminPat = '';
  let editorCookie = '';
  let editorWritePat = '';
  let editorReadPat = '';
  let viewerCookie = '';
  let privateSpace = '';
  let publicSpace = '';
  let otherPublicSpace = '';
  let creatingSpace = '';
  let pageInPrivateSpace = '';
  let privateTrashId = '';
  let privateRunId = '';
  let otherPublicRunId = '';

  const resolveLiveOwnerSpy = vi.fn();
  const acquireSpaceSpy = vi.fn();
  const getPeerCertSpy = vi.fn(async () => null);
  let app!: ReturnType<typeof Fastify>;

  beforeAll(async () => {
    teardownSchema = await setUpTestSchema();

    const owner = await authStore.createUser({
      email: 'owner@acme.example',
      name: 'Owner',
      passwordHash: 'hash',
      isAdmin: false,
    });
    ownerId = owner.id;
    const outsiderAdmin = await authStore.createUser({
      email: 'admin@acme.example',
      name: 'Outsider Admin',
      passwordHash: 'hash',
      isAdmin: true,
    });
    const editor = await authStore.createUser({
      email: 'editor@acme.example',
      name: 'Editor',
      passwordHash: 'hash',
      isAdmin: false,
    });
    const viewer = await authStore.createUser({
      email: 'viewer@acme.example',
      name: 'Viewer',
      passwordHash: 'hash',
      isAdmin: false,
    });

    const sp = await storage.createSpace('Private Alpha', owner.id);
    privateSpace = sp.slug;
    createdSpaces.push(privateSpace);
    await authStore.setMembership(privateSpace, owner.id, 'admin');
    await authStore.setMembership(privateSpace, editor.id, 'editor');
    await authStore.setMembership(privateSpace, viewer.id, 'viewer');

    const createdPage = await storage.createPage({ space: privateSpace, parentPath: '', title: 'Secret Note', kind: 'doc' });
    pageInPrivateSpace = createdPage.id;

    // Public spaces with public assistant enabled for cross-tenant run isolation checks.
    const pub1 = await storage.createSpace('Public Docs', owner.id);
    publicSpace = pub1.slug;
    createdSpaces.push(publicSpace);
    await poolQuery(`UPDATE spaces SET visibility = 'public', public_allow_assistant = true WHERE slug = $1`, [publicSpace]);

    const pub2 = await storage.createSpace('Other Public Docs', owner.id);
    otherPublicSpace = pub2.slug;
    createdSpaces.push(otherPublicSpace);
    await poolQuery(`UPDATE spaces SET visibility = 'public', public_allow_assistant = true WHERE slug = $1`, [otherPublicSpace]);

    // Private user's running assistant run + another public space's running assistant run on a peer pod.
    const privConvId = randomUUID();
    privateRunId = randomUUID();
    await poolQuery(
      `INSERT INTO ai_conversations (id, user_id, title, cursor_agent_id, model, public_space)
       VALUES ($1, $2, 'Private Conv', 'agent-priv', 'auto', NULL)`,
      [privConvId, owner.id],
    );
    await poolQuery(
      `INSERT INTO ai_runs (id, conversation_id, user_id, run_mode, status, pod_id)
       VALUES ($1, $2, $3, 'ask', 'running', 'pod-peer')`,
      [privateRunId, privConvId, owner.id],
    );

    const otherPubConvId = randomUUID();
    otherPublicRunId = randomUUID();
    await poolQuery(
      `INSERT INTO ai_conversations (id, user_id, title, cursor_agent_id, model, public_space)
       VALUES ($1, $2, 'Other Pub Conv', 'agent-other-pub', 'auto', $3)`,
      [otherPubConvId, authStore.PUBLIC_VISITOR_USER_ID, otherPublicSpace],
    );
    await poolQuery(
      `INSERT INTO ai_runs (id, conversation_id, user_id, run_mode, status, pod_id)
       VALUES ($1, $2, $3, 'ask', 'running', 'pod-peer')`,
      [otherPublicRunId, otherPubConvId, authStore.PUBLIC_VISITOR_USER_ID],
    );

    // Trash item inside privateSpace for trash-visible pre-claim check.
    privateTrashId = randomUUID();
    await poolQuery(
      `INSERT INTO trash_items (
         id, space_slug, page_id, kind, orig_path, title, deleted_by, trash_path
       )
       VALUES ($1, $2, 'deleted-page-id', 'doc', 'deleted.md', 'Deleted Note', $3, $4)`,
      [privateTrashId, privateSpace, owner.id, `2026-12-23/${privateSpace}/${privateTrashId}.md`],
    );

    // Insert a hidden creating=true space directly in PG to test active-space guard.
    creatingSpace = `creating-${Date.now()}`;
    await poolQuery(
      `INSERT INTO spaces (slug, name, visibility, creating) VALUES ($1, $2, 'private', true)`,
      [creatingSpace, 'Hidden Creating'],
    );
    await authStore.setMembership(creatingSpace, owner.id, 'admin');

    ownerCookie = (await authStore.createSession(owner.id, {})).token;
    outsiderAdminCookie = (await authStore.createSession(outsiderAdmin.id, {})).token;
    outsiderAdminPat = (await authStore.createApiToken(outsiderAdmin.id, 'admin-pat', ['read', 'write'])).token;
    editorCookie = (await authStore.createSession(editor.id, {})).token;
    editorWritePat = (await authStore.createApiToken(editor.id, 'editor-write', ['read', 'write'])).token;
    editorReadPat = (await authStore.createApiToken(editor.id, 'editor-read', ['read'])).token;
    viewerCookie = (await authStore.createSession(viewer.id, {})).token;

    const ownedMap = new Map<string, OwnedSpace>();
    ownedMap.set(privateSpace, {
      space: privateSpace,
      podId: 'pod-local',
      term: 1n,
      generation: 1,
      state: 'owned',
      inFlight: 0,
    });

    const fakeCoordinator: ActiveActiveRoutingCoordinator = {
      podId: 'pod-local',
      resolveLiveOwner: async (space: string) => {
        resolveLiveOwnerSpy(space);
        return {
          status: 'live',
          podId: 'pod-local',
          addr: '127.0.0.1:4872',
          certFp: 'a'.repeat(64),
          prevCertFp: null,
          certRotatedAt: null,
          term: 1n,
        };
      },
      waitForOwnerChange: async () => ({ status: 'unowned' }),
      invalidateOwnerCache: () => {},
      acquireSpace: async (space: string) => {
        acquireSpaceSpy(space);
        return ownedMap.get(space)!;
      },
      getOwnedSpace: (space: string) => ownedMap.get(space),
      enterInFlight: (space: string) => ownedMap.has(space),
      leaveInFlight: () => {},
    };

    app = Fastify();
    configureAppBase(app);
    registerActiveActiveRouting(app, {
      coordinator: fakeCoordinator,
      mtls: { getPeerCert: getPeerCertSpy } as unknown as MtlsManager,
    });
    await registerAppRoutes(app, { skipBootBackfill: true, includeSpa: false });
    await app.ready();
  });

  afterAll(async () => {
    await app?.close();
    for (const s of createdSpaces) {
      await deleteTestSpace(s).catch(() => undefined);
    }
    await teardownSchema?.();
  });

  const cookieHeader = (tok: string) => ({ cookie: `${session.SESSION_COOKIE_NAME}=${tok}` });
  const bearerHeader = (tok: string) => ({ authorization: `Bearer ${tok}` });

  it('010-AC4: cookieOnly rejects Bearer PAT with 403 without resolving or claiming space', async () => {
    resolveLiveOwnerSpy.mockClear();
    acquireSpaceSpy.mockClear();

    const res = await app.inject({
      method: 'PUT',
      url: `/api/spaces/${privateSpace}/git/token`,
      headers: bearerHeader(editorWritePat),
      payload: { token: 'ghp_example' },
    });
    expect(res.statusCode).toBe(403);
    expect(resolveLiveOwnerSpy).not.toHaveBeenCalled();
    expect(acquireSpaceSpy).not.toHaveBeenCalled();
  });

  it('010-AC4: editor-or-cookie-instance-admin permits editor PAT & admin cookie, rejects outsider admin PAT with 404 without claiming', async () => {
    // 1. Outsider instance-admin PAT -> 404 WITHOUT calling resolveLiveOwner/acquireSpace!
    resolveLiveOwnerSpy.mockClear();
    acquireSpaceSpy.mockClear();
    const outsiderPatRes = await app.inject({
      method: 'POST',
      url: `/api/spaces/${privateSpace}/git/resolve-conflict`,
      headers: bearerHeader(outsiderAdminPat),
      payload: { path: 'nothing.md', choice: 'keep-page' },
    });
    expect(outsiderPatRes.statusCode).toBe(404);
    expect(resolveLiveOwnerSpy).not.toHaveBeenCalled();
    expect(acquireSpaceSpy).not.toHaveBeenCalled();

    // 2. Editor read-only PAT -> 403 WITHOUT claiming!
    const readPatRes = await app.inject({
      method: 'POST',
      url: `/api/spaces/${privateSpace}/git/resolve-conflict`,
      headers: bearerHeader(editorReadPat),
      payload: { path: 'nothing.md', choice: 'keep-page' },
    });
    expect(readPatRes.statusCode).toBe(403);
    expect(resolveLiveOwnerSpy).not.toHaveBeenCalled();

    // 3. Editor write PAT -> passes pre-claim authz and reaches owner/handler (400 no conflict).
    const editorPatRes = await app.inject({
      method: 'POST',
      url: `/api/spaces/${privateSpace}/git/resolve-conflict`,
      headers: bearerHeader(editorWritePat),
      payload: { path: 'nothing.md', choice: 'keep-page' },
    });
    expect(editorPatRes.statusCode).toBe(400);
    expect(resolveLiveOwnerSpy).toHaveBeenCalledWith(privateSpace);

    // 4. Outsider instance-admin cookie -> passes pre-claim authz and reaches owner/handler (400 no conflict).
    resolveLiveOwnerSpy.mockClear();
    const adminCookieRes = await app.inject({
      method: 'POST',
      url: `/api/spaces/${privateSpace}/git/resolve-conflict`,
      headers: cookieHeader(outsiderAdminCookie),
      payload: { path: 'nothing.md', choice: 'keep-page' },
    });
    expect(adminCookieRes.statusCode).toBe(400);
    expect(resolveLiveOwnerSpy).toHaveBeenCalledWith(privateSpace);
  });

  it('010-AC4: member + cookieOnly rejects outsider instance-admin cookie (404) and non-admin member (403) without claiming', async () => {
    resolveLiveOwnerSpy.mockClear();
    acquireSpaceSpy.mockClear();

    const outsiderRes = await app.inject({
      method: 'GET',
      url: `/api/admin/spaces/${privateSpace}/export.zip`,
      headers: cookieHeader(outsiderAdminCookie),
    });
    expect(outsiderRes.statusCode).toBe(404);
    expect(resolveLiveOwnerSpy).not.toHaveBeenCalled();

    const editorRes = await app.inject({
      method: 'GET',
      url: `/api/admin/spaces/${privateSpace}/export.zip`,
      headers: cookieHeader(editorCookie),
    });
    expect(editorRes.statusCode).toBe(403);
    expect(resolveLiveOwnerSpy).not.toHaveBeenCalled();
  });

  it('010-AC4: public route rejects private space with 404 without claiming', async () => {
    resolveLiveOwnerSpy.mockClear();
    acquireSpaceSpy.mockClear();

    const res = await app.inject({
      method: 'GET',
      url: `/api/public/spaces/${privateSpace}/pages/${pageInPrivateSpace}`,
    });
    expect(res.statusCode).toBe(404);
    expect(resolveLiveOwnerSpy).not.toHaveBeenCalled();
    expect(acquireSpaceSpy).not.toHaveBeenCalled();
  });

  it('010-AC4: instance-admin rejects non-admin user (403) and hidden creating space (404) without claiming', async () => {
    resolveLiveOwnerSpy.mockClear();
    acquireSpaceSpy.mockClear();

    const nonAdminRes = await app.inject({
      method: 'DELETE',
      url: `/api/admin/spaces/${privateSpace}`,
      headers: cookieHeader(viewerCookie),
    });
    expect(nonAdminRes.statusCode).toBe(403);
    expect(resolveLiveOwnerSpy).not.toHaveBeenCalled();

    const creatingRes = await app.inject({
      method: 'DELETE',
      url: `/api/admin/spaces/${creatingSpace}`,
      headers: cookieHeader(outsiderAdminCookie),
    });
    expect(creatingRes.statusCode).toBe(404);
    expect(resolveLiveOwnerSpy).not.toHaveBeenCalled();
  });

  it('010-AC4: confluenceImport existing private space without access returns 404 without claiming', async () => {
    resolveLiveOwnerSpy.mockClear();
    acquireSpaceSpy.mockClear();

    const res = await app.inject({
      method: 'POST',
      url: '/api/import/confluence',
      headers: cookieHeader(outsiderAdminCookie),
      payload: { targetSpace: privateSpace, targetSpaceMode: 'existing' },
    });
    expect(res.statusCode).toBe(404);
    expect(resolveLiveOwnerSpy).not.toHaveBeenCalled();
    expect(acquireSpaceSpy).not.toHaveBeenCalled();
  });

  it('010-AC4: trash-visible and space-admin reject unauthorized callers without claiming', async () => {
    resolveLiveOwnerSpy.mockClear();
    acquireSpaceSpy.mockClear();

    // trash-visible: viewer has no restore permission on privateSpace's trash item (only editor/admin or deleter).
    const trashRes = await app.inject({
      method: 'POST',
      url: `/api/trash/${privateTrashId}/restore`,
      headers: cookieHeader(viewerCookie),
      payload: {},
    });
    expect([403, 404]).toContain(trashRes.statusCode);
    expect(resolveLiveOwnerSpy).not.toHaveBeenCalled();
    expect(acquireSpaceSpy).not.toHaveBeenCalled();

    // space-admin: editor is rejected with 403 without claiming; non-member viewer cannot administer.
    const editorKeyRes = await app.inject({
      method: 'GET',
      url: `/api/spaces/${privateSpace}/assistant-key`,
      headers: cookieHeader(editorCookie),
    });
    expect(editorKeyRes.statusCode).toBe(403);
    expect(resolveLiveOwnerSpy).not.toHaveBeenCalled();

    const viewerKeyRes = await app.inject({
      method: 'GET',
      url: `/api/spaces/${privateSpace}/assistant-key`,
      headers: cookieHeader(viewerCookie),
    });
    expect(viewerKeyRes.statusCode).toBe(403);
    expect(resolveLiveOwnerSpy).not.toHaveBeenCalled();
  });

  it('010-AC4: public assistant run route isolates tenants (private & other-public runIds return 404 without relay)', async () => {
    getPeerCertSpy.mockClear();
    resolveLiveOwnerSpy.mockClear();

    const privRes = await app.inject({
      method: 'GET',
      url: `/api/public/spaces/${publicSpace}/assistant/runs/${privateRunId}/events`,
    });
    expect(privRes.statusCode).toBe(404);
    expect(getPeerCertSpy).not.toHaveBeenCalled();

    const otherPubRes = await app.inject({
      method: 'GET',
      url: `/api/public/spaces/${publicSpace}/assistant/runs/${otherPublicRunId}/events`,
    });
    expect(otherPubRes.statusCode).toBe(404);
    expect(getPeerCertSpy).not.toHaveBeenCalled();
  });

  it('010-AC4: anonymous capability route enforces IP rate limit (429 + Retry-After) BEFORE any lookup or claim', async () => {
    __resetRateLimitBucketForTests('cap-art');
    const rlResolveSpy = vi.fn();
    const rlApp = Fastify();
    configureAppBase(rlApp);
    registerActiveActiveRouting(rlApp, {
      coordinator: {
        podId: 'pod-local',
        resolveLiveOwner: async () => {
          rlResolveSpy();
          return { status: 'unowned' };
        },
        waitForOwnerChange: async () => ({ status: 'unowned' }),
        invalidateOwnerCache: () => {},
        acquireSpace: async () => {
          throw new Error('must not acquire');
        },
        getOwnedSpace: () => undefined,
        enterInFlight: () => false,
        leaveInFlight: () => {},
      },
      mtls: {} as MtlsManager,
      capabilityRateLimit: 2,
      capabilityRateWindowMs: 60_000,
    });
    const handlerSpy = vi.fn(async () => ({ ok: true }));
    rlApp.get('/art/*', clusterRoute({ kind: 'artWildcard' }, 'capability'), handlerSpy);
    await rlApp.ready();

    try {
      const r1 = await rlApp.inject({ method: 'GET', url: '/art/bad-token-1', remoteAddress: '198.51.100.77' });
      expect(r1.statusCode).toBe(404);
      const r2 = await rlApp.inject({ method: 'GET', url: '/art/bad-token-2', remoteAddress: '198.51.100.77' });
      expect(r2.statusCode).toBe(404);
      const r3 = await rlApp.inject({ method: 'GET', url: '/art/bad-token-3', remoteAddress: '198.51.100.77' });
      expect(r3.statusCode).toBe(429);
      expect(Number(r3.headers['retry-after'])).toBeGreaterThanOrEqual(1);
      expect(rlResolveSpy).not.toHaveBeenCalled();
      expect(handlerSpy).not.toHaveBeenCalled();
    } finally {
      await rlApp.close();
      __resetRateLimitBucketForTests('cap-art');
    }
  });

  it('010-AC4: rejected requests with an async onSend hook NEVER execute route handlers (403, 404, 421, 429)', async () => {
    __resetRateLimitBucketForTests('cap-art');
    const handlerSpy = vi.fn(async () => ({ leaked: true }));

    // 1. Public front-pod routing with async onSend hook
    const pubApp = Fastify();
    configureAppBase(pubApp);
    pubApp.addHook('onSend', async (_req, _reply, payload) => {
      await new Promise((r) => setTimeout(r, 10));
      return payload;
    });
    registerActiveActiveRouting(pubApp, {
      coordinator: {
        podId: 'pod-local',
        resolveLiveOwner: async () => ({ status: 'unowned' }),
        waitForOwnerChange: async () => ({ status: 'unowned' }),
        invalidateOwnerCache: () => {},
        acquireSpace: async () => {
          throw new Error('must not acquire');
        },
        getOwnedSpace: () => undefined,
        enterInFlight: () => false,
        leaveInFlight: () => {},
      },
      mtls: {} as MtlsManager,
      capabilityRateLimit: 1,
      capabilityRateWindowMs: 60_000,
    });
    pubApp.put('/t/cookie-only/:space', clusterRoute({ kind: 'param', name: 'space' }, 'member', true), handlerSpy);
    pubApp.get('/t/public/:space', clusterRoute({ kind: 'param', name: 'space' }, 'public'), handlerSpy);
    pubApp.post('/t/body-copy', clusterRoute({ kind: 'body', field: 'toSpace' }, 'member', true), handlerSpy);
    pubApp.get('/t/cap/*', clusterRoute({ kind: 'artWildcard' }, 'capability'), handlerSpy);
    await pubApp.ready();

    try {
      // 403 on preParsing (cookieOnly + Bearer header)
      const r403 = await pubApp.inject({
        method: 'PUT',
        url: `/t/cookie-only/${privateSpace}`,
        headers: { authorization: 'Bearer some-pat' },
      });
      expect(r403.statusCode).toBe(403);

      // 404 on preParsing (private space on public route)
      const r404 = await pubApp.inject({ method: 'GET', url: `/t/public/${privateSpace}` });
      expect(r404.statusCode).toBe(404);

      // 403 on preHandler (body-dependent cookieOnly + Bearer header)
      const rBody403 = await pubApp.inject({
        method: 'POST',
        url: '/t/body-copy',
        headers: { authorization: 'Bearer some-pat' },
        payload: { toSpace: privateSpace },
      });
      expect(rBody403.statusCode).toBe(403);

      // 429 on preParsing (capability rate limit)
      await pubApp.inject({ method: 'GET', url: '/t/cap/tok1', remoteAddress: '203.0.113.42' });
      const r429 = await pubApp.inject({ method: 'GET', url: '/t/cap/tok2', remoteAddress: '203.0.113.42' });
      expect(r429.statusCode).toBe(429);

      expect(handlerSpy).not.toHaveBeenCalled();
    } finally {
      await pubApp.close();
      __resetRateLimitBucketForTests('cap-art');
    }

    // 2. Internal route guard (421) with async onSend hook on both preParsing & preHandler
    const intApp = Fastify();
    configureAppBase(intApp);
    intApp.addHook('onSend', async (_req, _reply, payload) => {
      await new Promise((r) => setTimeout(r, 10));
      return payload;
    });
    registerInternalRouteGuard(intApp, {
      getOwnedSpace: () => undefined,
      enterInFlight: () => false,
      leaveInFlight: () => {},
    });
    intApp.get('/t/int/:space', clusterRoute({ kind: 'param', name: 'space' }, 'member'), handlerSpy);
    intApp.post('/t/int-body', clusterRoute({ kind: 'body', field: 'toSpace' }, 'member'), handlerSpy);
    await intApp.ready();

    try {
      const r421Get = await intApp.inject({ method: 'GET', url: `/t/int/${privateSpace}` });
      expect(r421Get.statusCode).toBe(421);
      const r421Body = await intApp.inject({ method: 'POST', url: '/t/int-body', payload: { toSpace: privateSpace } });
      expect(r421Body.statusCode).toBe(421);
      expect(handlerSpy).not.toHaveBeenCalled();
    } finally {
      await intApp.close();
    }
  });

  it('010-AC4: registerInternalRouteGuard rejects non-owned and draining spaces (421) and runs owned inside spaceContextAls + inFlight', async () => {
    const ownedMap = new Map<string, OwnedSpace>();
    ownedMap.set('owned-space', {
      space: 'owned-space',
      podId: 'pod-local',
      term: 7n,
      generation: 3,
      state: 'owned',
      inFlight: 0,
    });
    ownedMap.set('draining-space', {
      space: 'draining-space',
      podId: 'pod-local',
      term: 8n,
      generation: 4,
      state: 'draining',
      inFlight: 0,
    });

    const enterSpy = vi.fn((space: string) => {
      const o = ownedMap.get(space);
      if (!o || o.state !== 'owned') return false;
      o.inFlight += 1;
      return true;
    });
    const leaveSpy = vi.fn((space: string) => {
      const o = ownedMap.get(space);
      if (o) o.inFlight = Math.max(0, o.inFlight - 1);
    });
    const handlerSpy = vi.fn(async () => {
      const ctx = getActiveSpaceContext();
      return {
        ctx:
          ctx?.kind === 'space'
            ? { kind: ctx.kind, space: ctx.space, term: ctx.term?.toString(), generation: ctx.generation }
            : ctx,
        inFlightDuringHandler: ownedMap.get('owned-space')?.inFlight ?? -1,
      };
    });

    const intApp = Fastify();
    configureAppBase(intApp);
    registerInternalRouteGuard(intApp, {
      getOwnedSpace: (space) => ownedMap.get(space),
      enterInFlight: enterSpy,
      leaveInFlight: leaveSpy,
    });
    intApp.get('/g/:space', clusterRoute({ kind: 'param', name: 'space' }, 'member'), handlerSpy);
    intApp.post('/g/:space', clusterRoute({ kind: 'param', name: 'space' }, 'member'), handlerSpy);
    intApp.post('/g-body', clusterRoute({ kind: 'body', field: 'toSpace' }, 'member'), handlerSpy);
    await intApp.ready();

    try {
      // Non-owned space -> 421 on GET, POST, and body route
      expect((await intApp.inject({ method: 'GET', url: '/g/unknown-space' })).statusCode).toBe(421);
      expect((await intApp.inject({ method: 'POST', url: '/g/unknown-space', payload: {} })).statusCode).toBe(421);
      expect((await intApp.inject({ method: 'POST', url: '/g-body', payload: { toSpace: 'unknown-space' } })).statusCode).toBe(421);

      // Draining space -> 421 on GET, POST, and body route
      expect((await intApp.inject({ method: 'GET', url: '/g/draining-space' })).statusCode).toBe(421);
      expect((await intApp.inject({ method: 'POST', url: '/g/draining-space', payload: {} })).statusCode).toBe(421);
      expect((await intApp.inject({ method: 'POST', url: '/g-body', payload: { toSpace: 'draining-space' } })).statusCode).toBe(421);
      expect(handlerSpy).not.toHaveBeenCalled();

      // Owned space -> executes inside spaceContextAls with inFlight incremented during handler and decremented on finish
      const okGet = await intApp.inject({ method: 'GET', url: '/g/owned-space' });
      expect(okGet.statusCode).toBe(200);
      expect(okGet.json()).toEqual({
        ctx: { kind: 'space', space: 'owned-space', term: '7', generation: 3 },
        inFlightDuringHandler: 1,
      });
      expect(ownedMap.get('owned-space')!.inFlight).toBe(0);
      expect(enterSpy).toHaveBeenCalledWith('owned-space');
      expect(leaveSpy).toHaveBeenCalledWith('owned-space');

      // Owned space on body-dependent route
      const okBody = await intApp.inject({ method: 'POST', url: '/g-body', payload: { toSpace: 'owned-space' } });
      expect(okBody.statusCode).toBe(200);
      expect(okBody.json()).toEqual({
        ctx: { kind: 'space', space: 'owned-space', term: '7', generation: 3 },
        inFlightDuringHandler: 1,
      });
      expect(ownedMap.get('owned-space')!.inFlight).toBe(0);
    } finally {
      await intApp.close();
    }
  });

  it('010-AC4: codexLogin routes relay to the live peer pod recorded in cluster_codex_logins', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'folio-codex-relay-'));
    const openssl = (args: string[]) => execFileSync('openssl', args, { stdio: 'pipe' });
    const caKey = path.join(tmpDir, 'ca.key');
    const caCert = path.join(tmpDir, 'ca.crt');
    const extFile = path.join(tmpDir, 'leaf.cnf');
    openssl(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', caKey, '-out', caCert, '-days', '5', '-subj', '/CN=Codex Relay Test CA']);
    fs.writeFileSync(extFile, 'basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,clientAuth\n');

    const issueLeaf = (name: string) => {
      const keyPath = path.join(tmpDir, `${name}.key`);
      const csrPath = path.join(tmpDir, `${name}.csr`);
      const certPath = path.join(tmpDir, `${name}.crt`);
      openssl(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', keyPath, '-out', csrPath, '-subj', `/CN=${name}.acme.example`]);
      openssl(['x509', '-req', '-in', csrPath, '-CA', caCert, '-CAkey', caKey, '-CAcreateserial', '-out', certPath, '-days', '5', '-extfile', extFile]);
      const mat = loadAndValidateMtlsMaterial({ caPath: caCert, certPath, keyPath });
      return { certPath, keyPath, certFp: mat.certFp };
    };

    const secret = 'codex-relay-test-secret-at-least-32-bytes';
    const frontPodId = `pod-front-${randomUUID()}`;
    const peerPodId = `pod-peer-${randomUUID()}`;
    const frontLeaf = issueLeaf('front');
    const peerLeaf = issueLeaf('peer');

    const frontMtls = new MtlsManager({ mtls: { caPath: caCert, certPath: frontLeaf.certPath, keyPath: frontLeaf.keyPath }, podId: frontPodId, log: () => undefined });
    const peerMtls = new MtlsManager({ mtls: { caPath: caCert, certPath: peerLeaf.certPath, keyPath: peerLeaf.keyPath }, podId: peerPodId, log: () => undefined });

    const peerInternal = createInternalServer({ mtls: peerMtls, podId: peerPodId, secretOverride: secret });
    configureAppBase(peerInternal.app);
    peerInternal.app.get(
      '/api/assistant/settings/providers/codex/login',
      clusterRoute({ kind: 'codexLogin' }, 'none', true),
      async () => ({ status: 'pending', userCode: 'PEER-1234', verificationUrl: 'https://auth.example.com/device' }),
    );
    await peerInternal.listen(0, '127.0.0.1');
    const peerAddr = `127.0.0.1:${peerInternal.address()!.port}`;

    await poolQuery(
      `INSERT INTO cluster_pods (id, code_version, migration_count, max_migration, lease_until, cluster_mode, addr, cert_fp)
       VALUES ($1, '0.4.14', 84, '085_cluster_active_active.sql', now() + interval '5 minutes', 'active-active', '127.0.0.1:4872', $2),
              ($3, '0.4.14', 84, '085_cluster_active_active.sql', now() + interval '5 minutes', 'active-active', $4, $5)`,
      [frontPodId, frontLeaf.certFp, peerPodId, peerAddr, peerLeaf.certFp],
    );
    await poolQuery(
      `INSERT INTO cluster_codex_logins (user_id, pod_id, expires_at)
       VALUES ($1, $2, now() + interval '20 minutes')
       ON CONFLICT (user_id) DO UPDATE SET pod_id = EXCLUDED.pod_id, expires_at = EXCLUDED.expires_at`,
      [ownerId, peerPodId],
    );

    const frontApp = Fastify();
    configureAppBase(frontApp);
    await frontApp.register(fastifyCookieModule.default);
    registerActiveActiveRouting(frontApp, {
      coordinator: {
        podId: frontPodId,
        resolveLiveOwner: async () => ({ status: 'unowned' }),
        waitForOwnerChange: async () => ({ status: 'unowned' }),
        invalidateOwnerCache: () => {},
        acquireSpace: async () => {
          throw new Error('codexLogin must not claim a space');
        },
        getOwnedSpace: () => undefined,
        enterInFlight: () => false,
        leaveInFlight: () => {},
      },
      mtls: frontMtls,
      secretOverride: secret,
    });
    const localCodexHandler = vi.fn(async () => ({ status: 'idle' }));
    await frontApp.register(async (scope) => {
      scope.addHook('onRequest', session.requireSession);
      scope.get('/api/assistant/settings/providers/codex/login', clusterRoute({ kind: 'codexLogin' }, 'none', true), localCodexHandler);
    });
    await frontApp.ready();

    try {
      const res = await frontApp.inject({
        method: 'GET',
        url: '/api/assistant/settings/providers/codex/login',
        headers: cookieHeader(ownerCookie),
      });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({
        status: 'pending',
        userCode: 'PEER-1234',
        verificationUrl: 'https://auth.example.com/device',
      });
      expect(localCodexHandler).not.toHaveBeenCalled();
    } finally {
      await frontApp.close();
      await peerInternal.close();
      frontMtls.close();
      peerMtls.close();
      await poolQuery('DELETE FROM cluster_codex_logins WHERE user_id = $1', [ownerId]).catch(() => undefined);
      await poolQuery('DELETE FROM cluster_pods WHERE id = ANY($1::text[])', [[frontPodId, peerPodId]]).catch(() => undefined);
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('010-AC4: createTrustedClientIdentityExtractor honors X-Forwarded-* only from trusted proxy CIDRs', () => {
    const extract = createTrustedClientIdentityExtractor(['10.0.0.0/8', '127.0.0.1/32']);

    const makeReq = (remoteAddress: string, headers: Record<string, string>) =>
      ({ socket: { remoteAddress }, headers }) as unknown as IncomingMessage;

    // Trusted proxy hop -> extracts rightmost untrusted client IP, X-Forwarded-Proto, X-Forwarded-Host
    expect(
      extract(
        makeReq('::ffff:10.1.2.3', {
          host: 'internal:4870',
          'x-forwarded-for': '203.0.113.9, 198.51.100.5, 10.2.3.4',
          'x-forwarded-proto': 'https',
          'x-forwarded-host': 'wiki.acme.example',
        }),
      ),
    ).toEqual({
      ip: '198.51.100.5',
      host: 'wiki.acme.example',
      proto: 'https',
    });

    // Untrusted direct peer -> ignores spoofed X-Forwarded-* headers completely
    expect(
      extract(
        makeReq('198.51.100.99', {
          host: 'wiki.acme.example',
          'x-forwarded-for': '1.2.3.4',
          'x-forwarded-proto': 'https',
          'x-forwarded-host': 'evil.example',
        }),
      ),
    ).toEqual({
      ip: '198.51.100.99',
      host: 'wiki.acme.example',
      proto: 'http',
    });
  });

  it('010-AC4: capability routes do NOT rate-limit signed-in cookie users while still rate-limiting anonymous callers', async () => {
    __resetRateLimitBucketForTests('cap-art');
    const localOwned: OwnedSpace = { space: privateSpace, podId: 'pod-cap', term: 1n, generation: 1, state: 'owned', inFlight: 0 };
    const capApp = Fastify();
    configureAppBase(capApp);
    await capApp.register(fastifyCookieModule.default);
    registerActiveActiveRouting(capApp, {
      coordinator: {
        podId: 'pod-cap',
        resolveLiveOwner: async () => ({
          status: 'live',
          podId: 'pod-cap',
          addr: '127.0.0.1:4872',
          certFp: 'fp-cap',
          prevCertFp: null,
          certRotatedAt: null,
          term: 1n,
        }),
        waitForOwnerChange: async () => ({ status: 'unowned' }),
        invalidateOwnerCache: () => {},
        acquireSpace: async () => localOwned,
        getOwnedSpace: (s) => (s === privateSpace ? localOwned : undefined),
        enterInFlight: (s) => {
          if (s !== privateSpace) return false;
          localOwned.inFlight += 1;
          return true;
        },
        leaveInFlight: (s) => {
          if (s === privateSpace) localOwned.inFlight = Math.max(0, localOwned.inFlight - 1);
        },
      },
      mtls: {} as MtlsManager,
      capabilityRateLimit: 2,
      capabilityRateWindowMs: 60_000,
    });
    capApp.get('/files/:space/*', clusterRoute({ kind: 'param', name: 'space' }, 'capability'), async () => ({ ok: true }));
    await capApp.ready();

    try {
      // 5 requests with a valid session cookie on /files/:space/* all succeed (never 429).
      for (let i = 0; i < 5; i += 1) {
        const res = await capApp.inject({
          method: 'GET',
          url: `/files/${privateSpace}/assets/img-${i}.png`,
          remoteAddress: '198.51.100.88',
          headers: cookieHeader(ownerCookie),
        });
        expect(res.statusCode).toBe(200);
      }

      // 3 anonymous requests from the same IP hit 429 on the 3rd request.
      const a1 = await capApp.inject({ method: 'GET', url: `/files/${privateSpace}/assets/anon.png`, remoteAddress: '198.51.100.88' });
      expect(a1.statusCode).toBe(401);
      const a2 = await capApp.inject({ method: 'GET', url: `/files/${privateSpace}/assets/anon.png`, remoteAddress: '198.51.100.88' });
      expect(a2.statusCode).toBe(401);
      const a3 = await capApp.inject({ method: 'GET', url: `/files/${privateSpace}/assets/anon.png`, remoteAddress: '198.51.100.88' });
      expect(a3.statusCode).toBe(429);
    } finally {
      await capApp.close();
      __resetRateLimitBucketForTests('cap-files');
    }
  });

  it('010-AC4: files, artifacts, shares, forms and Teams cards each have their own anonymous budget per address', async () => {
    const budgetApp = Fastify();
    configureAppBase(budgetApp);
    registerActiveActiveRouting(budgetApp, {
      coordinator: {
        podId: 'pod-local',
        resolveLiveOwner: async () => ({ status: 'live', podId: 'pod-local', addr: '', certFp: '', prevCertFp: null, certRotatedAt: null, term: 1n }),
        waitForOwnerChange: async () => ({ status: 'unowned' }),
        invalidateOwnerCache: () => {},
        acquireSpace: async () => ({ space: privateSpace, podId: 'pod-local', term: 1n, generation: 1, state: 'owned', inFlight: 0 }),
        getOwnedSpace: () => ({ space: privateSpace, podId: 'pod-local', term: 1n, generation: 1, state: 'owned', inFlight: 0 }),
        enterInFlight: () => true,
        leaveInFlight: () => {},
      },
      mtls: {} as MtlsManager,
    });
    const ok = async () => ({ ok: true });
    budgetApp.get('/files/:space/*', clusterRoute({ kind: 'param', name: 'space' }, 'capability'), ok);
    budgetApp.get('/art/*', clusterRoute({ kind: 'artWildcard' }, 'capability'), ok);
    budgetApp.get('/api/share/:token', clusterRoute({ kind: 'share', param: 'token' }, 'capability'), ok);
    budgetApp.get('/api/forms/:id', clusterRoute({ kind: 'form', param: 'id' }, 'capability'), ok);
    budgetApp.get('/a/teams-card/*', clusterRoute({ kind: 'teamsCardWildcard' }, 'capability'), ok);
    await budgetApp.ready();

    const get = (url: string) => budgetApp.inject({ method: 'GET', url, remoteAddress: '198.51.100.99' }).then((r) => r.statusCode);
    try {
      const share = await createShareLink(pageInPrivateSpace, ownerId, 'view', 'https://wiki.example.com');
      const statuses: number[] = [];
      for (let i = 0; i < 125; i += 1) statuses.push(await get(`/files/${privateSpace}/assets/img-${i}.png`));
      expect(statuses.filter((c) => c === 429)).toHaveLength(5);

      expect(await get(`/api/share/${share.url.split('/').pop()}`)).toBe(200);
      for (const url of ['/art/bad-token', '/api/forms/no-such-form', '/a/teams-card/bad.png']) expect(await get(url)).toBe(404);
    } finally {
      await budgetApp.close();
      for (const b of ['cap-files', 'cap-art', 'cap-share', 'cap-form', 'cap-teams-card']) __resetRateLimitBucketForTests(b);
    }
  });

  it('010-AC4: parallel requests arriving while a space is acquiring await single-flight acquireSpace and succeed 200', async () => {
    let releaseAcquire!: () => void;
    const acquireGate = new Promise<void>((r) => {
      releaseAcquire = r;
    });
    let ownedState: OwnedSpace = { space: privateSpace, podId: 'pod-acq', term: 3n, generation: 3, state: 'acquiring', inFlight: 0 };
    let acquireCalls = 0;
    const singleFlightAcquire = (async () => {
      await acquireGate;
      ownedState = { ...ownedState, state: 'owned' };
      return ownedState;
    })();

    const acqApp = Fastify();
    configureAppBase(acqApp);
    await acqApp.register(fastifyCookieModule.default);
    registerActiveActiveRouting(acqApp, {
      coordinator: {
        podId: 'pod-acq',
        resolveLiveOwner: async () => ({
          status: 'live',
          podId: 'pod-acq',
          addr: '127.0.0.1:4872',
          certFp: 'fp-acq',
          prevCertFp: null,
          certRotatedAt: null,
          term: 3n,
        }),
        waitForOwnerChange: async () => ({ status: 'unowned' }),
        invalidateOwnerCache: () => {},
        acquireSpace: async () => {
          acquireCalls += 1;
          return singleFlightAcquire;
        },
        getOwnedSpace: (s) => (s === privateSpace ? ownedState : undefined),
        enterInFlight: (s) => {
          if (s !== privateSpace || ownedState.state !== 'owned') return false;
          ownedState.inFlight += 1;
          return true;
        },
        leaveInFlight: (s) => {
          if (s === privateSpace) ownedState.inFlight = Math.max(0, ownedState.inFlight - 1);
        },
      },
      mtls: {} as MtlsManager,
    });
    await acqApp.register(async (scope) => {
      scope.addHook('onRequest', session.requireSession);
      scope.get('/api/acq-test/:space', clusterRoute({ kind: 'param', name: 'space' }, 'member'), async () => {
        const ctx = getActiveSpaceContext();
        return {
          ok: true,
          kind: ctx?.kind ?? null,
          space: ctx?.kind === 'space' ? ctx.space : null,
          term: ctx?.kind === 'space' && ctx.term !== undefined ? ctx.term.toString() : null,
        };
      });
    });
    await acqApp.ready();

    try {
      // Fire 4 parallel requests while space is still in 'acquiring' state.
      const pending = Array.from({ length: 4 }, () =>
        acqApp.inject({
          method: 'GET',
          url: `/api/acq-test/${privateSpace}`,
          headers: cookieHeader(ownerCookie),
        }),
      );
      await new Promise((r) => setTimeout(r, 30));
      releaseAcquire();
      const responses = await Promise.all(pending);

      for (const r of responses) {
        expect(r.statusCode).toBe(200);
        expect(r.json()).toEqual({ ok: true, kind: 'space', space: privateSpace, term: '3' });
      }
      expect(acquireCalls).toBeGreaterThanOrEqual(1);
    } finally {
      await acqApp.close();
    }
  });
});
