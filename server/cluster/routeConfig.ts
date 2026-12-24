/**
 * Typed per-route cluster space declarations, front-pod pre-claim authorization &
 * streaming HTTP relay, and internal mTLS route ownership guard (issue #39, docs/HANDOFF.md).
 */
import { Readable } from 'node:stream';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { runWithAuditContext } from '../audit.js';
import { poolQueryOne } from '../db/pool.js';
import { badRequest, forbidden, HttpError, httpErrorReply, notFound } from '../errors.js';
import { checkClusterRateLimit } from '../rateLimit.js';
import { queryString } from '../validate.js';
import { stripPublicInternalHeaders } from './internalAuth.js';
import { sendMisdirected } from './internalServer.js';
import type { MtlsManager } from './mtls.js';
import type { RelayCoordinator } from './relay.js';
import { runWithSpaceContext, type SpaceContext } from './spaceContext.js';
import type { OwnedSpace } from './spaceOwners.js';

// Lazily loaded on first active-active routing call so route files importing `clusterRoute` never create module cycles.
interface RoutingModules {
  artifactToken: typeof import('../artifact/token.js');
  session: typeof import('../auth/session.js');
  confluenceImport: typeof import('../confluenceImport.js');
  shareScope: typeof import('../export/shareScope.js');
  teamsCardImage: typeof import('../integrations/chat/teamsCardImage.js');
  proposals: typeof import('../proposals.js');
  publicSites: typeof import('../publicSites.js');
  relay: typeof import('./relay.js');
  shares: typeof import('../shares.js');
  storage: typeof import('../storage.js');
  trashService: typeof import('../trash/service.js');
}

let routingModulesPromise: Promise<RoutingModules> | null = null;
function loadRoutingModules(): Promise<RoutingModules> {
  routingModulesPromise ??= Promise.all([
    import('../artifact/token.js'),
    import('../auth/session.js'),
    import('../confluenceImport.js'),
    import('../export/shareScope.js'),
    import('../integrations/chat/teamsCardImage.js'),
    import('../proposals.js'),
    import('../publicSites.js'),
    import('./relay.js'),
    import('../shares.js'),
    import('../storage.js'),
    import('../trash/service.js'),
  ]).then(
    ([
      artifactToken,
      session,
      confluenceImport,
      shareScope,
      teamsCardImage,
      proposals,
      publicSites,
      relay,
      shares,
      storage,
      trashService,
    ]) => ({
      artifactToken,
      session,
      confluenceImport,
      shareScope,
      teamsCardImage,
      proposals,
      publicSites,
      relay,
      shares,
      storage,
      trashService,
    }),
  );
  return routingModulesPromise;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const INTERNAL_RPC_PREFIX = '/internal/rpc/';
const LOCAL_ENTER_RETRY_LIMIT = 3;
export const CAPABILITY_RATE_LIMIT = 120;
export const CAPABILITY_RATE_WINDOW_MS = 60_000;

/** One bucket per anonymous surface: the images of a page must not use up the budget of a share link opened from the same address. */
export function capabilityRateBucket(kind: SpaceDeclaration['kind']): string {
  switch (kind) {
    case 'param':
      return 'cap-files';
    case 'artWildcard':
      return 'cap-art';
    case 'share':
      return 'cap-share';
    case 'form':
      return 'cap-form';
    case 'teamsCardWildcard':
      return 'cap-teams-card';
    case 'queryPageOrShare':
      return 'cap-link-preview';
    default:
      return 'cap-other';
  }
}

export type SpaceDeclaration =
  | { kind: 'none' }
  | { kind: 'param'; name: string }
  | { kind: 'page'; param: string }
  | { kind: 'table'; param: string }
  | { kind: 'share'; param: string }
  | { kind: 'shareId'; param: string }
  | { kind: 'trash'; param: string }
  | { kind: 'proposal'; param: string }
  | { kind: 'form'; param: string }
  | { kind: 'comment'; param: string }
  | { kind: 'thread'; param: string }
  | { kind: 'artWildcard' }
  | { kind: 'teamsCardWildcard' }
  | { kind: 'queryPageOrShare'; pageParam: string; shareParam: string }
  | { kind: 'confluenceImport' }
  | { kind: 'body'; field: string; fallbackPageField?: string; optionalNone?: boolean }
  | { kind: 'creating' }
  | { kind: 'site' }
  | { kind: 'run'; param: string }
  | { kind: 'conversationRun'; param: string }
  | { kind: 'codexLogin' };

export type RouteAuthz =
  | 'member'
  | 'space-admin'
  | 'editor-or-instance-admin'
  | 'editor-or-cookie-instance-admin'
  | 'instance-admin'
  | 'trash-visible'
  | 'public'
  | 'capability'
  | 'none';

export type PublicPgFastPath = 'site-meta' | 'seo';

export interface RouteClusterConfig {
  clusterSpace: SpaceDeclaration;
  authz: RouteAuthz;
  cookieOnly?: boolean;
  pgFastPath?: PublicPgFastPath;
}

declare module 'fastify' {
  interface FastifyContextConfig {
    clusterSpace?: SpaceDeclaration;
    authz?: RouteAuthz;
    cookieOnly?: boolean;
    pgFastPath?: PublicPgFastPath;
  }
}

export interface ClusterRouteOptions {
  cookieOnly?: boolean;
  pgFastPath?: PublicPgFastPath;
}

/** Typed route config helper used by every Fastify route declaration. */
export function clusterRoute(
  clusterSpace: SpaceDeclaration,
  authz: RouteAuthz,
  cookieOnlyOrOpts?: boolean | ClusterRouteOptions,
): { config: RouteClusterConfig } {
  const opts: ClusterRouteOptions =
    typeof cookieOnlyOrOpts === 'boolean' ? { cookieOnly: cookieOnlyOrOpts } : (cookieOnlyOrOpts ?? {});
  return {
    config: {
      clusterSpace,
      authz,
      ...(opts.cookieOnly ? { cookieOnly: true } : {}),
      ...(opts.pgFastPath ? { pgFastPath: opts.pgFastPath } : {}),
    },
  };
}

// ---------------------------------------------------------------------------
// Route Declaration Validation (CI completeness gate: 010-AC4)
// ---------------------------------------------------------------------------

export const VALID_SPACE_DECLARATION_KINDS: ReadonlySet<SpaceDeclaration['kind']> = new Set([
  'none',
  'param',
  'page',
  'table',
  'share',
  'shareId',
  'trash',
  'proposal',
  'form',
  'comment',
  'thread',
  'artWildcard',
  'teamsCardWildcard',
  'queryPageOrShare',
  'confluenceImport',
  'body',
  'creating',
  'site',
  'run',
  'conversationRun',
  'codexLogin',
]);

export const VALID_ROUTE_AUTHZ: ReadonlySet<RouteAuthz> = new Set([
  'member',
  'space-admin',
  'editor-or-instance-admin',
  'editor-or-cookie-instance-admin',
  'instance-admin',
  'trash-visible',
  'public',
  'capability',
  'none',
]);

function extractFastifyParamNames(url: string): Set<string> {
  const names = new Set<string>();
  const re = /:([A-Za-z0-9_]+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(url)) !== null) {
    names.add(m[1]!);
  }
  return names;
}

/** Validates a Fastify route's clusterSpace/authz metadata against its URL pattern. Returns error strings (empty = valid). */
export function validateClusterRouteDeclaration(
  method: string,
  url: string,
  config: Partial<RouteClusterConfig> | undefined,
): string[] {
  const errors: string[] = [];
  const label = `${method} ${url}`;
  if (!config?.clusterSpace) {
    errors.push(`${label}: missing config.clusterSpace`);
    return errors;
  }
  if (!config.authz || !VALID_ROUTE_AUTHZ.has(config.authz)) {
    errors.push(`${label}: missing or invalid config.authz (${String(config.authz)})`);
  }

  const decl = config.clusterSpace;
  if (!VALID_SPACE_DECLARATION_KINDS.has(decl.kind)) {
    errors.push(`${label}: invalid clusterSpace.kind (${String((decl as { kind?: unknown }).kind)})`);
    return errors;
  }

  const urlParams = extractFastifyParamNames(url);

  if (url === '/art/*' && decl.kind !== 'artWildcard') {
    errors.push(`${label}: /art/* must declare clusterSpace.kind = 'artWildcard'`);
  }
  if (url === '/a/teams-card/*' && decl.kind !== 'teamsCardWildcard') {
    errors.push(`${label}: /a/teams-card/* must declare clusterSpace.kind = 'teamsCardWildcard'`);
  }

  switch (decl.kind) {
    case 'param':
      if (!decl.name || !urlParams.has(decl.name)) {
        errors.push(`${label}: param "${decl.name}" does not exist in URL pattern`);
      }
      break;
    case 'page':
    case 'table':
    case 'share':
    case 'shareId':
    case 'trash':
    case 'proposal':
    case 'form':
    case 'comment':
    case 'thread':
    case 'run':
    case 'conversationRun':
      if (!decl.param || !urlParams.has(decl.param)) {
        errors.push(`${label}: ${decl.kind} param "${decl.param}" does not exist in URL pattern`);
      }
      break;
    case 'artWildcard':
    case 'teamsCardWildcard':
      if (!url.includes('*')) {
        errors.push(`${label}: ${decl.kind} requires a wildcard URL pattern`);
      }
      break;
    case 'queryPageOrShare':
      if (!decl.pageParam || !decl.shareParam) {
        errors.push(`${label}: queryPageOrShare requires non-empty pageParam and shareParam`);
      }
      break;
    case 'body':
      if (!decl.field) {
        errors.push(`${label}: body declaration requires non-empty field`);
      }
      break;
    case 'none':
    case 'creating':
    case 'site':
    case 'confluenceImport':
    case 'codexLogin':
      break;
  }

  return errors;
}

// ---------------------------------------------------------------------------
// Shared DB helpers (read-only, PG-only — never touch data/repos)
// ---------------------------------------------------------------------------

async function isSpaceActiveInPg(slug: string): Promise<boolean> {
  if (!slug || slug.includes('/') || slug.includes('\\')) return false;
  const row = await poolQueryOne<{ ok: boolean }>(
    `SELECT true AS ok FROM spaces WHERE slug = $1 AND NOT creating AND NOT deleting`,
    [slug],
  );
  return row?.ok === true;
}

async function hasPublicSiteMeta(slug: string): Promise<boolean> {
  const row = await poolQueryOne<{ ok: boolean }>(
    `SELECT (public_site_meta IS NOT NULL) AS ok FROM spaces WHERE slug = $1 AND visibility = 'public' AND NOT creating AND NOT deleting`,
    [slug],
  );
  return row?.ok === true;
}

async function hasCompleteSeoMeta(slug: string): Promise<boolean> {
  const row = await poolQueryOne<{ ok: boolean }>(
    `SELECT (
       s.public_site_meta IS NOT NULL
       AND NOT EXISTS (
         SELECT 1 FROM pages_index p WHERE p.space_slug = s.slug AND p.seo_unlisted IS NULL
       )
     ) AS ok
       FROM spaces s
      WHERE s.slug = $1 AND s.visibility = 'public' AND NOT s.creating AND NOT s.deleting`,
    [slug],
  );
  return row?.ok === true;
}

async function shouldUsePublicPgFastPath(space: string, fastPath: PublicPgFastPath | undefined): Promise<boolean> {
  if (!fastPath) return false;
  return fastPath === 'seo' ? hasCompleteSeoMeta(space) : hasPublicSiteMeta(space);
}

async function lookupCommentPageId(commentId: string): Promise<string | null> {
  if (!UUID_RE.test(commentId)) return null;
  const row = await poolQueryOne<{ page_id: string }>(
    `SELECT t.page_id
       FROM comments c
       JOIN comment_threads t ON t.id = c.thread_id
      WHERE c.id = $1`,
    [commentId],
  );
  return row?.page_id ?? null;
}

async function lookupThreadPageId(threadId: string): Promise<string | null> {
  if (!UUID_RE.test(threadId)) return null;
  const row = await poolQueryOne<{ page_id: string }>(
    `SELECT page_id FROM comment_threads WHERE id = $1`,
    [threadId],
  );
  return row?.page_id ?? null;
}

// ---------------------------------------------------------------------------
// Public Active-Active Routing (Front-Pod Pre-Claim Authz + Relay)
// ---------------------------------------------------------------------------

export interface ActiveActiveRoutingCoordinator extends RelayCoordinator {
  getOwnedSpace(space: string): OwnedSpace | undefined;
  enterInFlight(space: string): boolean;
  leaveInFlight(space: string): void;
}

export interface ActiveActiveRoutingDeps {
  coordinator: ActiveActiveRoutingCoordinator;
  mtls: MtlsManager;
  handoverTimeoutMs?: number;
  secretOverride?: string;
  /** Optional override for anonymous capability-route per-IP rate limit (tests). */
  capabilityRateLimit?: number;
  capabilityRateWindowMs?: number;
}

type RoutingDecision =
  | { action: 'local-none' }
  | { action: 'local-passthrough' }
  | { action: 'space'; space: string }
  | { action: 'pod'; targetPodId: string };

function isBodyDependentRoute(config: Partial<RouteClusterConfig>): boolean {
  const kind = config.clusterSpace?.kind;
  if (kind === 'body' || kind === 'confluenceImport') return true;
  if (kind === 'form' && config.authz === 'capability') return true;
  return false;
}

function sendHttpError(reply: FastifyReply, err: HttpError): void {
  if (reply.sent || reply.raw.headersSent) return;
  const { headers, body } = httpErrorReply(err);
  void reply.headers(headers).status(err.status).send(body);
}

function checkCookieOnlyPreClaim(request: FastifyRequest, config: Partial<RouteClusterConfig>): void {
  if (!config.cookieOnly) return;
  if (request.tokenScopes !== undefined) {
    throw forbidden('not available via API token');
  }
  const auth = request.headers.authorization;
  if (!request.authUser && typeof auth === 'string' && /^Bearer\s+/i.test(auth.trim())) {
    throw forbidden('not available via API token');
  }
}

async function authorizeSpaceTargetPreClaim(
  request: FastifyRequest,
  space: string,
  config: RouteClusterConfig,
  mods: RoutingModules,
  opts: { fromParam?: boolean } = {},
): Promise<boolean> {
  const { authz } = config;
  const user = request.authUser;
  const { session, publicSites, shareScope } = mods;

  switch (authz) {
    case 'none':
      return isSpaceActiveInPg(space);

    case 'instance-admin': {
      if (!user) throw new HttpError(401, 'authentication required');
      if (!user.isAdmin) throw forbidden('requires instance admin');
      if (!(await isSpaceActiveInPg(space))) throw notFound('space');
      return true;
    }

    case 'space-admin': {
      if (!user) throw new HttpError(401, 'authentication required');
      if (!(await isSpaceActiveInPg(space))) throw notFound('space');
      await session.requireSpaceAdministratorForUser(user, space);
      return true;
    }

    case 'editor-or-instance-admin': {
      if (!user) throw new HttpError(401, 'authentication required');
      if (!(await isSpaceActiveInPg(space))) throw notFound('space');
      if (await session.canAdministerSpace(user, space)) return true;
      const role = await session.effectiveRole(user, space);
      if (!role) throw notFound('space');
      if (!session.roleAtLeast(role, 'editor')) throw forbidden('requires editor+ role in this space');
      return true;
    }

    case 'editor-or-cookie-instance-admin': {
      if (!user) throw new HttpError(401, 'authentication required');
      if (!(await isSpaceActiveInPg(space))) throw notFound('space');
      const adminBypass = request.tokenScopes === undefined && (await session.canAdministerSpace(user, space));
      if (!adminBypass) {
        const role = await session.effectiveRole(user, space);
        if (!role) throw notFound('space');
        if (!session.roleAtLeast(role, 'editor')) throw forbidden('requires editor+ role in this space');
      }
      if (request.tokenScopes !== undefined && !request.tokenScopes.includes('write')) {
        throw forbidden('this action requires a token with write scope');
      }
      return true;
    }

    case 'member': {
      if (!user) throw new HttpError(401, 'authentication required');
      if (!(await isSpaceActiveInPg(space))) throw notFound('space');
      const role = await session.effectiveRole(user, space);
      if (!role) throw notFound('space');
      // Param-scoped cookie-only member routes (export.zip, git/token, scan-settings, appearance, property-types,
      // export-settings, agent-settings, journal-settings) strictly require space admin membership with NO isAdmin bypass.
      if (opts.fromParam && config.cookieOnly && role !== 'admin') {
        throw forbidden('requires admin+ role in this space');
      }
      return true;
    }

    case 'public': {
      const site = await publicSites.getPublicSpace(space);
      if (!site) throw notFound('space');
      if (request.routeOptions.url === '/api/public/spaces/:slug/assistant/runs' && !site.allowAssistant) {
        throw notFound('space');
      }
      return true;
    }

    case 'capability': {
      // GET /files/:space/*: dual auth (share token, session, or public site).
      const shareToken = queryString(request.query, 'share');
      if (shareToken) {
        const scope = await shareScope.resolveShareScope(shareToken);
        if (!scope) throw new HttpError(401, 'invalid or revoked share token');
        if (scope.root.space !== space) throw forbidden('share link does not grant access to this file');
        return isSpaceActiveInPg(space);
      }
      const resolved = await session.resolveAuth(request);
      if (resolved) {
        if (!(await isSpaceActiveInPg(space))) throw notFound('space');
        const role = await session.effectiveRole(resolved.user, space);
        if (!role) throw notFound('space');
        return true;
      }
      if (await publicSites.getPublicSpace(space)) {
        return true;
      }
      throw new HttpError(401, 'authentication required');
    }

    case 'trash-visible':
      return isSpaceActiveInPg(space);
  }
}

async function resolvePublicDecision(
  request: FastifyRequest,
  config: RouteClusterConfig,
  deps: ActiveActiveRoutingDeps,
): Promise<RoutingDecision> {
  // 1. Cookie-only, instance-admin, and anonymous capability IP rate-limit gates run BEFORE any token/DB lookup or claim.
  checkCookieOnlyPreClaim(request, config);
  if (config.authz === 'instance-admin') {
    if (!request.authUser) throw new HttpError(401, 'authentication required');
    if (!request.authUser.isAdmin) throw forbidden('requires instance admin');
  }
  if (config.authz === 'capability' && !request.authUser) {
    const { session } = await loadRoutingModules();
    const authed = await session.resolveAuth(request);
    if (!authed) {
      const rl = await checkClusterRateLimit(
        capabilityRateBucket(config.clusterSpace.kind),
        request.ip || 'unknown',
        deps.capabilityRateLimit ?? CAPABILITY_RATE_LIMIT,
        deps.capabilityRateWindowMs ?? CAPABILITY_RATE_WINDOW_MS,
      );
      if (rl.limited) {
        const err = new HttpError(429, 'too many requests');
        err.retryAfter = rl.retryAfterSeconds;
        throw err;
      }
    }
  }

  const decl = config.clusterSpace;
  const params = (request.params ?? {}) as Record<string, string | undefined>;

  if (decl.kind === 'none') {
    return { action: 'local-none' };
  }
  if (decl.kind === 'creating') {
    return { action: 'local-passthrough' };
  }

  const mods = await loadRoutingModules();
  const {
    artifactToken,
    session,
    confluenceImport,
    shareScope,
    teamsCardImage,
    proposals,
    publicSites,
    shares,
    storage,
    trashService,
  } = mods;

  switch (decl.kind) {
    case 'param': {
      const space = params[decl.name]?.trim() ?? '';
      if (!space) throw badRequest('space is required');
      const active = await authorizeSpaceTargetPreClaim(request, space, config, mods, { fromParam: true });
      if (!active) throw notFound('space');
      if (config.authz === 'public' && (await shouldUsePublicPgFastPath(space, config.pgFastPath))) {
        return { action: 'local-none' };
      }
      return { action: 'space', space };
    }

    case 'page':
    case 'table': {
      const id = params[decl.param]?.trim() ?? '';
      if (!id) throw notFound('page');
      if (id.startsWith('dir:')) throw badRequest('not a page id (synthetic folder node)');
      const entry = await storage.getEntry(id);
      if (!entry) throw notFound('page');
      if (config.authz === 'member') {
        if (!request.authUser) throw new HttpError(401, 'authentication required');
        const role = await session.effectivePageRole(request.authUser, entry);
        if (!role) throw notFound('page');
      } else if (config.authz === 'space-admin') {
        if (!request.authUser) throw new HttpError(401, 'authentication required');
        await session.requireSpaceAdministratorForUser(request.authUser, entry.space);
      }
      if (!(await isSpaceActiveInPg(entry.space))) throw notFound('page');
      return { action: 'space', space: entry.space };
    }

    case 'share': {
      const token = params[decl.param]?.trim() ?? '';
      if (!token) throw notFound('share link');
      const resolved = await shares.resolveShareToken(token);
      if (!resolved) throw notFound('share link');
      const entry = await storage.getEntry(resolved.pageId);
      if (!entry || !(await isSpaceActiveInPg(entry.space))) throw notFound('share link');
      return { action: 'space', space: entry.space };
    }

    case 'shareId': {
      const id = params[decl.param]?.trim() ?? '';
      if (!id || !UUID_RE.test(id)) throw notFound('share link');
      const share = await shares.getShareForRevoke(id);
      if (!share) throw notFound('share link');
      const entry = await storage.getEntry(share.pageId);
      if (!entry || !(await isSpaceActiveInPg(entry.space))) throw notFound('share link');
      if (config.authz === 'member') {
        const user = request.authUser;
        if (!user) throw new HttpError(401, 'authentication required');
        const isCreator = share.createdBy === user.id;
        const role = await session.effectivePageRole(user, entry);
        if (!isCreator && !session.roleAtLeast(role, 'editor')) {
          throw forbidden('only the link creator or a page editor can change it');
        }
      }
      return { action: 'space', space: entry.space };
    }

    case 'trash': {
      const id = params[decl.param]?.trim() ?? '';
      if (!id || !UUID_RE.test(id)) throw notFound('trash item');
      if (config.authz === 'instance-admin') {
        const row = await poolQueryOne<{ kind: string; space_slug: string }>(
          'SELECT kind, space_slug FROM trash_items WHERE id = $1',
          [id],
        );
        if (!row) throw notFound('trash item');
        if (row.kind === 'space') return { action: 'local-passthrough' };
        if (!(await isSpaceActiveInPg(row.space_slug))) return { action: 'local-none' };
        return { action: 'space', space: row.space_slug };
      }
      // authz === 'trash-visible': reuse trash/service.ts requireVisibleRow verbatim BEFORE claiming.
      const user = request.authUser;
      if (!user) throw new HttpError(401, 'authentication required');
      const row = await trashService.requireVisibleRow(user, id, request.tokenScopes !== undefined);
      if (request.tokenScopes !== undefined && !request.tokenScopes.includes('write')) {
        throw forbidden('this action requires a token with write scope');
      }
      if (row.kind === 'space') return { action: 'local-passthrough' };
      if (!(await isSpaceActiveInPg(row.space_slug))) return { action: 'local-none' };
      return { action: 'space', space: row.space_slug };
    }

    case 'proposal': {
      const id = params[decl.param]?.trim() ?? '';
      const user = request.authUser;
      if (!user) throw new HttpError(401, 'authentication required');
      const space = await proposals.resolveAuthorizedProposalSpace(user, id);
      if (!space) throw notFound('proposal');
      if (!(await isSpaceActiveInPg(space))) throw notFound('proposal');
      return { action: 'space', space };
    }

    case 'form': {
      const id = params[decl.param]?.trim() ?? '';
      if (!id || id.startsWith('dir:')) throw notFound('form');
      const entry = await storage.getEntry(id);
      if (!entry || entry.kind !== 'form' || !(await isSpaceActiveInPg(entry.space))) throw notFound('form');
      if (config.authz === 'member') {
        const user = request.authUser;
        if (!user) throw new HttpError(401, 'authentication required');
        const role = await session.effectivePageRole(user, entry);
        if (!role) throw notFound('form');
        return { action: 'space', space: entry.space };
      }
      // Public form submission (authz === 'capability'): session member OR shareToken in body.
      const body = (request.body ?? {}) as { shareToken?: unknown };
      const resolved = await session.resolveAuth(request);
      if (session.teamsCrossOriginRefused(resolved, request)) {
        throw forbidden('cross-origin request refused');
      }
      const authed = resolved?.user ?? null;
      let asMember = false;
      if (authed) {
        asMember = session.roleAtLeast(await session.effectivePageRole(authed, entry), 'viewer');
      }
      if (!asMember) {
        const shareToken = typeof body.shareToken === 'string' ? body.shareToken.trim() : '';
        if (!shareToken) throw notFound('form');
        const share = await shares.resolveShareToken(shareToken);
        if (!share || share.pageId !== id) throw notFound('form');
      }
      return { action: 'space', space: entry.space };
    }

    case 'comment': {
      const id = params[decl.param]?.trim() ?? '';
      const pageId = await lookupCommentPageId(id);
      if (!pageId || pageId.startsWith('dir:')) throw notFound('comment');
      const entry = await storage.getEntry(pageId);
      if (!entry || !(await isSpaceActiveInPg(entry.space))) throw notFound('comment');
      if (config.authz === 'member') {
        if (!request.authUser) throw new HttpError(401, 'authentication required');
        if (!(await session.effectivePageRole(request.authUser, entry))) throw notFound('comment');
      }
      return { action: 'space', space: entry.space };
    }

    case 'thread': {
      const id = params[decl.param]?.trim() ?? '';
      const pageId = await lookupThreadPageId(id);
      if (!pageId || pageId.startsWith('dir:')) throw notFound('comment thread');
      const entry = await storage.getEntry(pageId);
      if (!entry || !(await isSpaceActiveInPg(entry.space))) throw notFound('comment thread');
      if (config.authz === 'member') {
        if (!request.authUser) throw new HttpError(401, 'authentication required');
        if (!(await session.effectivePageRole(request.authUser, entry))) throw notFound('comment thread');
      }
      return { action: 'space', space: entry.space };
    }

    case 'artWildcard': {
      const rawWildcard = params['*'] ?? '';
      const slash = rawWildcard.indexOf('/');
      const token = slash >= 0 ? rawWildcard.slice(0, slash) : rawWildcard;
      const claims = artifactToken.verifyArtifactToken(token);
      if (!claims || claims.pageId.startsWith('dir:')) throw notFound('artifact');
      const entry = await storage.getEntry(claims.pageId);
      if (!entry || entry.kind !== 'artifact' || !(await isSpaceActiveInPg(entry.space))) throw notFound('artifact');
      return { action: 'space', space: entry.space };
    }

    case 'teamsCardWildcard': {
      const filename = params['*'] ?? '';
      const verified = await teamsCardImage.verifyTeamsCardFilename(filename);
      if (!verified || !(await isSpaceActiveInPg(verified.page.space))) throw notFound('card');
      return { action: 'space', space: verified.page.space };
    }

    case 'queryPageOrShare': {
      const q = (request.query ?? {}) as Record<string, unknown>;
      const page = q[decl.pageParam];
      const share = q[decl.shareParam];
      if (typeof page !== 'string' || !page || page.length > 128 || page.startsWith('dir:')) throw notFound('page');
      const entry = await storage.getEntry(page);
      if (!entry || !(await isSpaceActiveInPg(entry.space))) throw notFound('page');
      if (share !== undefined) {
        if (typeof share !== 'string' || share.length > 128) throw notFound('page');
        const scope = await shareScope.resolveShareScope(share);
        if (!scope || !scope.collected.ids.has(entry.id)) throw notFound('page');
      } else if (!(await publicSites.getPublicSpace(entry.space)) || !(await publicSites.isPublicPage(entry))) {
        throw notFound('page');
      }
      return { action: 'space', space: entry.space };
    }

    case 'confluenceImport': {
      const user = request.authUser;
      if (!user) throw new HttpError(401, 'authentication required');
      if (request.tokenScopes !== undefined && !request.tokenScopes.includes('write')) {
        throw forbidden('this action requires a token with write scope');
      }
      const body = request.body as { targetSpace?: unknown; targetSpaceMode?: unknown } | undefined;
      if (!body || typeof body !== 'object') return { action: 'local-passthrough' };
      const targetSpace = typeof body.targetSpace === 'string' ? body.targetSpace.trim() : '';
      const mode = body.targetSpaceMode;
      if (!targetSpace || mode === 'new') {
        return { action: 'local-passthrough' };
      }
      if (mode === 'existing') {
        const slug = (await confluenceImport.findTargetSpace(targetSpace)) ?? targetSpace;
        if (!(await isSpaceActiveInPg(slug))) throw notFound('space');
        const role = await session.effectiveRole(user, slug);
        if (!role) throw notFound('space');
        if (!session.roleAtLeast(role, 'editor')) throw forbidden('requires editor+ role in this space');
        return { action: 'space', space: slug };
      }
      if (mode === undefined) {
        const found = await confluenceImport.findTargetSpace(targetSpace);
        if (found && (await isSpaceActiveInPg(found))) {
          const role = await session.effectiveRole(user, found);
          if (role) {
            if (!session.roleAtLeast(role, 'editor')) throw forbidden('requires editor+ role in this space');
            return { action: 'space', space: found };
          }
        }
        // Unknown or unreadable private slug: fall through to local new-space creation without leaking or claiming.
        return { action: 'local-passthrough' };
      }
      return { action: 'local-passthrough' };
    }

    case 'body': {
      const body = (request.body ?? {}) as Record<string, unknown>;
      let space = typeof body[decl.field] === 'string' ? (body[decl.field] as string).trim() : '';
      if (!space && decl.fallbackPageField) {
        const pageId = typeof body[decl.fallbackPageField] === 'string' ? (body[decl.fallbackPageField] as string).trim() : '';
        if (pageId && !pageId.startsWith('dir:')) {
          const entry = await storage.getEntry(pageId);
          if (entry) {
            if (config.authz === 'member' && request.authUser) {
              const role = await session.effectivePageRole(request.authUser, entry);
              if (!role) throw notFound('page');
            }
            space = entry.space;
          }
        }
      }
      if (!space) {
        return { action: 'local-none' };
      }
      const active = await authorizeSpaceTargetPreClaim(request, space, config, mods, { fromParam: false });
      if (!active) throw notFound('space');
      return { action: 'space', space };
    }

    case 'site': {
      const site = await publicSites.resolvePublicSiteByHost(request.hostname);
      if (!site) {
        // Main host serves /robots.txt and /sitemap.xml from PG; /api/public/site and llms routes return 404 locally.
        return { action: 'local-none' };
      }
      if (await shouldUsePublicPgFastPath(site.slug, config.pgFastPath)) {
        return { action: 'local-none' };
      }
      return { action: 'space', space: site.slug };
    }

    case 'run': {
      const runId = params[decl.param]?.trim() ?? '';
      if (config.authz === 'public') {
        const slug = params.slug?.trim() ?? '';
        const site = await publicSites.getPublicSpace(slug);
        if (!site || !site.allowAssistant) throw notFound('space');
        if (!UUID_RE.test(runId)) throw notFound('assistant run');
        const row = await poolQueryOne<{ pod_id: string | null; status: string }>(
          `SELECT r.pod_id, r.status
             FROM ai_runs r
             JOIN ai_conversations c ON c.id = r.conversation_id
            WHERE r.id = $1 AND c.public_space = $2`,
          [runId, site.slug],
        );
        if (!row) throw notFound('assistant run');
        if (row.status === 'running' && row.pod_id && row.pod_id !== deps.coordinator.podId) {
          const peer = await deps.mtls.getPeerCert(row.pod_id);
          if (peer && peer.live && peer.addr && peer.certFp) {
            return { action: 'pod', targetPodId: row.pod_id };
          }
        }
        return { action: 'local-none' };
      }
      if (config.authz === 'member') {
        const user = request.authUser;
        if (!user) throw new HttpError(401, 'authentication required');
        if (!UUID_RE.test(runId)) return { action: 'local-none' };
        const row = await poolQueryOne<{ pod_id: string | null; status: string; user_id: string }>(
          `SELECT pod_id, status, user_id FROM ai_runs WHERE id = $1`,
          [runId],
        );
        if (!row) return { action: 'local-none' };
        if (row.user_id !== user.id) {
          throw notFound('assistant run');
        }
        if (row.status === 'running' && row.pod_id && row.pod_id !== deps.coordinator.podId) {
          const peer = await deps.mtls.getPeerCert(row.pod_id);
          if (peer && peer.live && peer.addr && peer.certFp) {
            return { action: 'pod', targetPodId: row.pod_id };
          }
        }
        return { action: 'local-none' };
      }
      throw forbidden('forbidden');
    }

    case 'conversationRun': {
      const convId = params[decl.param]?.trim() ?? '';
      const user = request.authUser;
      if (!user) throw new HttpError(401, 'authentication required');
      if (!UUID_RE.test(convId)) return { action: 'local-none' };
      const row = await poolQueryOne<{ pod_id: string | null }>(
        `SELECT r.pod_id
           FROM ai_runs r
           JOIN ai_conversations c ON c.id = r.conversation_id
          WHERE r.conversation_id = $1
            AND r.user_id = $2
            AND c.user_id = $2
            AND r.status = 'running'
          ORDER BY r.started_at DESC
          LIMIT 1`,
        [convId, user.id],
      );
      if (row?.pod_id && row.pod_id !== deps.coordinator.podId) {
        const peer = await deps.mtls.getPeerCert(row.pod_id);
        if (peer && peer.live && peer.addr && peer.certFp) {
          return { action: 'pod', targetPodId: row.pod_id };
        }
      }
      return { action: 'local-none' };
    }

    case 'codexLogin': {
      const user = request.authUser;
      if (!user) throw new HttpError(401, 'authentication required');
      const row = await poolQueryOne<{ pod_id: string }>(
        `SELECT l.pod_id
           FROM cluster_codex_logins l
           JOIN cluster_pods p ON p.id = l.pod_id
          WHERE l.user_id = $1
            AND l.expires_at > now()
            AND p.lease_until > now()
            AND p.fenced_at IS NULL`,
        [user.id],
      );
      if (row && row.pod_id !== deps.coordinator.podId) {
        const peer = await deps.mtls.getPeerCert(row.pod_id);
        if (peer && peer.live && peer.addr && peer.certFp) {
          return { action: 'pod', targetPodId: row.pod_id };
        }
      }
      return { action: 'local-none' };
    }
  }
}

function attachInFlightCleanup(reply: FastifyReply, leave: () => void): void {
  let done = false;
  const once = () => {
    if (done) return;
    done = true;
    leave();
  };
  reply.raw.once('finish', once);
  reply.raw.once('close', once);
}

class LocalSpaceDrainingError extends Error {
  constructor(space: string) {
    super(`Local space "${space}" began draining before enterInFlight`);
    this.name = 'LocalSpaceDrainingError';
  }
}

/**
 * Registers public-listener Active/Active routing hooks on `app`:
 *  - `onRequest`: strips spoofable `x-folio-*` internal headers and enters `auditContextAls`.
 *  - `preParsing`: pre-claim authz + streaming relay / local space context for non-body routes.
 *  - `preHandler`: re-enters `spaceContextAls` (after async parsers) and routes body-dependent endpoints.
 *  - `preClose`: ends this app's relayed streams, which `app.close()` would otherwise wait for.
 */
export function registerActiveActiveRouting(app: FastifyInstance, deps: ActiveActiveRoutingDeps): void {
  const spaceCtxMap = new WeakMap<FastifyRequest, SpaceContext>();

  app.addHook('preClose', async () => {
    // Loaded here if need be: a request admitted earlier may still be on its way to the relay.
    (await loadRoutingModules()).relay.closeAllRelayedHttpStreams(app);
  });

  app.addHook('onRequest', (request, _reply, next) => {
    stripPublicInternalHeaders(request.headers);
    stripPublicInternalHeaders(request.raw.headers);
    runWithAuditContext({ clientIp: request.ip, podId: deps.coordinator.podId }, next);
  });

  const executeRouting = async (
    request: FastifyRequest,
    reply: FastifyReply,
    config: RouteClusterConfig,
  ): Promise<{ continueLocally: boolean; ctx?: SpaceContext; bufferedBody?: Buffer }> => {
    const decision = await resolvePublicDecision(request, config, deps);
    if (decision.action === 'local-none') {
      const ctx: SpaceContext = { kind: 'none' };
      spaceCtxMap.set(request, ctx);
      return { continueLocally: true, ctx };
    }
    if (decision.action === 'local-passthrough') {
      return { continueLocally: true };
    }

    if (decision.action === 'pod') {
      const { relay } = await loadRoutingModules();
      let ranLocal = false;
      let bufferedBody: Buffer | undefined;
      await relay.relayHttpToOwner({
        request,
        reply,
        mtls: deps.mtls,
        coordinator: deps.coordinator,
        targetPodId: decision.targetPodId,
        handoverTimeoutMs: deps.handoverTimeoutMs,
        secretOverride: deps.secretOverride,
        onLocal: (body) => {
          ranLocal = true;
          bufferedBody = body;
        },
      });
      if (!ranLocal) return { continueLocally: false };
      const ctx: SpaceContext = { kind: 'none' };
      spaceCtxMap.set(request, ctx);
      return { continueLocally: true, ctx, bufferedBody };
    }

    // decision.action === 'space'
    const { relay } = await loadRoutingModules();
    const space = decision.space;
    let bufferedBody: Buffer | undefined;
    for (let attempt = 0; attempt < LOCAL_ENTER_RETRY_LIMIT; attempt += 1) {
      let localCtx: SpaceContext | undefined;
      try {
        await relay.relayHttpToOwner({
          request,
          reply,
          mtls: deps.mtls,
          coordinator: deps.coordinator,
          space,
          initialBufferedBody: bufferedBody,
          handoverTimeoutMs: deps.handoverTimeoutMs,
          secretOverride: deps.secretOverride,
          onLocal: async (body) => {
            if (body !== undefined) bufferedBody = body;
            let owned = deps.coordinator.getOwnedSpace(space);
            if (owned?.state === 'acquiring') {
              try {
                owned = await deps.coordinator.acquireSpace(space);
              } catch {
                throw new LocalSpaceDrainingError(space);
              }
            }
            if (!owned || !deps.coordinator.enterInFlight(space)) {
              throw new LocalSpaceDrainingError(space);
            }
            attachInFlightCleanup(reply, () => deps.coordinator.leaveInFlight(space));
            localCtx = { kind: 'space', space, term: owned.term, generation: owned.generation };
          },
        });
      } catch (err) {
        if (err instanceof LocalSpaceDrainingError) {
          deps.coordinator.invalidateOwnerCache(space);
          if (attempt + 1 < LOCAL_ENTER_RETRY_LIMIT) {
            await new Promise<void>((r) => setTimeout(r, 50 * (attempt + 1)).unref?.());
          }
          continue;
        }
        throw err;
      }

      if (localCtx) {
        spaceCtxMap.set(request, localCtx);
        return { continueLocally: true, ctx: localCtx, bufferedBody };
      }
      return { continueLocally: false };
    }

    if (!reply.sent && !reply.raw.headersSent) {
      void reply.status(503).header('Retry-After', '2').send({ error: 'service_unavailable', reason: 'space_draining' });
    }
    return { continueLocally: false };
  };

  app.addHook('preParsing', (request, reply, payload, done) => {
    const rawConfig = request.routeOptions?.config;
    if (!rawConfig?.clusterSpace || !rawConfig.authz) {
      done(null, payload);
      return;
    }
    if (isBodyDependentRoute(rawConfig)) {
      done(null, payload);
      return;
    }
    const config = rawConfig as RouteClusterConfig;
    void executeRouting(request, reply, config).then(
      (res) => {
        if (!res.continueLocally) {
          // Response was already sent or hijacked; never call done() or async onSend hooks let the handler run.
          return;
        }
        const nextPayload = res.bufferedBody ? Readable.from([res.bufferedBody]) : payload;
        if (res.ctx) {
          runWithSpaceContext(res.ctx, () => done(null, nextPayload));
        } else {
          done(null, nextPayload);
        }
      },
      (err) => {
        if (err instanceof HttpError) {
          sendHttpError(reply, err);
          return;
        }
        done(err as Error);
      },
    );
  });

  app.addHook('preHandler', (request, reply, done) => {
    const existingCtx = spaceCtxMap.get(request);
    if (existingCtx) {
      runWithSpaceContext(existingCtx, () => done());
      return;
    }
    const rawConfig = request.routeOptions?.config;
    if (!rawConfig?.clusterSpace || !rawConfig.authz || !isBodyDependentRoute(rawConfig)) {
      done();
      return;
    }
    const config = rawConfig as RouteClusterConfig;
    void executeRouting(request, reply, config).then(
      (res) => {
        if (!res.continueLocally) {
          // Response was already sent or hijacked; never call done().
          return;
        }
        if (res.ctx) {
          runWithSpaceContext(res.ctx, () => done());
        } else {
          done();
        }
      },
      (err) => {
        if (err instanceof HttpError) {
          sendHttpError(reply, err);
          return;
        }
        done(err as Error);
      },
    );
  });
}

// ---------------------------------------------------------------------------
// Internal mTLS Listener Ownership Guard (fails closed with 421 before handler)
// ---------------------------------------------------------------------------

async function resolveInternalTargetSpace(
  request: FastifyRequest,
  decl: SpaceDeclaration,
): Promise<{ kind: 'space'; space: string } | { kind: 'none' } | { kind: 'passthrough' } | { kind: 'not-found' }> {
  const params = (request.params ?? {}) as Record<string, string | undefined>;
  if (decl.kind === 'none' || decl.kind === 'run' || decl.kind === 'conversationRun' || decl.kind === 'codexLogin') {
    return { kind: 'none' };
  }
  if (decl.kind === 'creating') {
    return { kind: 'passthrough' };
  }
  const { artifactToken, confluenceImport, publicSites, shares, storage, teamsCardImage } = await loadRoutingModules();

  switch (decl.kind) {
    case 'param': {
      const space = params[decl.name]?.trim() ?? '';
      return space ? { kind: 'space', space } : { kind: 'not-found' };
    }

    case 'page':
    case 'table':
    case 'form': {
      const id = params[decl.param]?.trim() ?? '';
      if (!id || id.startsWith('dir:')) return { kind: 'not-found' };
      const entry = await storage.getEntry(id);
      return entry ? { kind: 'space', space: entry.space } : { kind: 'not-found' };
    }

    case 'share': {
      const token = params[decl.param]?.trim() ?? '';
      const resolved = token ? await shares.resolveShareToken(token) : undefined;
      const entry = resolved ? await storage.getEntry(resolved.pageId) : undefined;
      return entry ? { kind: 'space', space: entry.space } : { kind: 'not-found' };
    }

    case 'shareId': {
      const id = params[decl.param]?.trim() ?? '';
      if (!id || !UUID_RE.test(id)) return { kind: 'not-found' };
      const share = await shares.getShareForRevoke(id);
      const entry = share ? await storage.getEntry(share.pageId) : undefined;
      return entry ? { kind: 'space', space: entry.space } : { kind: 'not-found' };
    }

    case 'trash': {
      const id = params[decl.param]?.trim() ?? '';
      if (!id || !UUID_RE.test(id)) return { kind: 'not-found' };
      const row = await poolQueryOne<{ kind: string; space_slug: string }>(
        'SELECT kind, space_slug FROM trash_items WHERE id = $1',
        [id],
      );
      if (!row) return { kind: 'not-found' };
      return row.kind === 'space' ? { kind: 'passthrough' } : { kind: 'space', space: row.space_slug };
    }

    case 'proposal': {
      const id = params[decl.param]?.trim() ?? '';
      if (!id || !UUID_RE.test(id)) return { kind: 'not-found' };
      const row = await poolQueryOne<{ space_slug: string }>('SELECT space_slug FROM page_proposals WHERE id = $1', [id]);
      return row ? { kind: 'space', space: row.space_slug } : { kind: 'not-found' };
    }

    case 'comment': {
      const pageId = await lookupCommentPageId(params[decl.param]?.trim() ?? '');
      const entry = pageId && !pageId.startsWith('dir:') ? await storage.getEntry(pageId) : undefined;
      return entry ? { kind: 'space', space: entry.space } : { kind: 'not-found' };
    }

    case 'thread': {
      const pageId = await lookupThreadPageId(params[decl.param]?.trim() ?? '');
      const entry = pageId && !pageId.startsWith('dir:') ? await storage.getEntry(pageId) : undefined;
      return entry ? { kind: 'space', space: entry.space } : { kind: 'not-found' };
    }

    case 'artWildcard': {
      const rawWildcard = params['*'] ?? '';
      const slash = rawWildcard.indexOf('/');
      const token = slash >= 0 ? rawWildcard.slice(0, slash) : rawWildcard;
      const claims = artifactToken.verifyArtifactToken(token);
      if (!claims || claims.pageId.startsWith('dir:')) return { kind: 'not-found' };
      const entry = await storage.getEntry(claims.pageId);
      return entry ? { kind: 'space', space: entry.space } : { kind: 'not-found' };
    }

    case 'teamsCardWildcard': {
      const verified = await teamsCardImage.verifyTeamsCardFilename(params['*'] ?? '');
      return verified ? { kind: 'space', space: verified.page.space } : { kind: 'not-found' };
    }

    case 'queryPageOrShare': {
      const q = (request.query ?? {}) as Record<string, unknown>;
      const page = q[decl.pageParam];
      if (typeof page !== 'string' || !page || page.startsWith('dir:')) return { kind: 'not-found' };
      const entry = await storage.getEntry(page);
      return entry ? { kind: 'space', space: entry.space } : { kind: 'not-found' };
    }

    case 'confluenceImport': {
      const body = request.body as { targetSpace?: unknown; targetSpaceMode?: unknown } | undefined;
      if (!body || typeof body !== 'object') return { kind: 'passthrough' };
      const targetSpace = typeof body.targetSpace === 'string' ? body.targetSpace.trim() : '';
      if (!targetSpace || body.targetSpaceMode === 'new') return { kind: 'passthrough' };
      const found = await confluenceImport.findTargetSpace(targetSpace);
      const slug = found ?? (body.targetSpaceMode === 'existing' ? targetSpace : null);
      return slug ? { kind: 'space', space: slug } : { kind: 'passthrough' };
    }

    case 'body': {
      const body = (request.body ?? {}) as Record<string, unknown>;
      let space = typeof body[decl.field] === 'string' ? (body[decl.field] as string).trim() : '';
      if (!space && decl.fallbackPageField) {
        const pageId = typeof body[decl.fallbackPageField] === 'string' ? (body[decl.fallbackPageField] as string).trim() : '';
        if (pageId && !pageId.startsWith('dir:')) {
          const entry = await storage.getEntry(pageId);
          if (entry) space = entry.space;
        }
      }
      return space ? { kind: 'space', space } : { kind: 'none' };
    }

    case 'site': {
      const site = await publicSites.resolvePublicSiteByHost(request.hostname);
      return site ? { kind: 'space', space: site.slug } : { kind: 'none' };
    }
  }
}

/**
 * Registers the internal mTLS listener ownership guard on `internalApp`.
 * Rejects any non-owned or draining space-targeted request with `421 Misdirected Request`
 * BEFORE executing handler logic, and wraps owned executions in `spaceContextAls` + `enterInFlight`.
 */
export function registerInternalRouteGuard(
  internalApp: FastifyInstance,
  coordinator: Pick<ActiveActiveRoutingCoordinator, 'getOwnedSpace' | 'enterInFlight' | 'leaveInFlight'>,
): void {
  const spaceCtxMap = new WeakMap<FastifyRequest, SpaceContext>();

  const guardRequest = async (
    request: FastifyRequest,
    reply: FastifyReply,
    decl: SpaceDeclaration,
  ): Promise<{ ok: boolean; ctx?: SpaceContext }> => {
    const resolved = await resolveInternalTargetSpace(request, decl);
    if (resolved.kind === 'none') {
      const ctx: SpaceContext = { kind: 'none' };
      spaceCtxMap.set(request, ctx);
      return { ok: true, ctx };
    }
    if (resolved.kind === 'passthrough') {
      return { ok: true };
    }
    if (resolved.kind === 'not-found') {
      // Let the handler produce the exact 404/400 response inside a `none` context (never touching disk).
      const ctx: SpaceContext = { kind: 'none' };
      spaceCtxMap.set(request, ctx);
      return { ok: true, ctx };
    }

    const { space } = resolved;
    const owned = coordinator.getOwnedSpace(space);
    if (!owned || owned.state !== 'owned' || !coordinator.enterInFlight(space)) {
      sendMisdirected(reply, 'not_space_owner');
      return { ok: false };
    }
    attachInFlightCleanup(reply, () => coordinator.leaveInFlight(space));
    const ctx: SpaceContext = { kind: 'space', space, term: owned.term, generation: owned.generation };
    spaceCtxMap.set(request, ctx);
    return { ok: true, ctx };
  };

  internalApp.addHook('preParsing', (request, reply, payload, done) => {
    const pathname = (request.raw.url ?? request.url).split('?')[0] ?? '/';
    if (pathname.startsWith(INTERNAL_RPC_PREFIX)) {
      done(null, payload);
      return;
    }
    const rawConfig = request.routeOptions?.config;
    if (!rawConfig?.clusterSpace) {
      done(null, payload);
      return;
    }
    if (isBodyDependentRoute(rawConfig)) {
      done(null, payload);
      return;
    }
    void guardRequest(request, reply, rawConfig.clusterSpace).then(
      (res) => {
        if (!res.ok) {
          // 421 Misdirected already sent; never call done().
          return;
        }
        if (res.ctx) {
          runWithSpaceContext(res.ctx, () => done(null, payload));
        } else {
          done(null, payload);
        }
      },
      (err) => done(err as Error),
    );
  });

  internalApp.addHook('preHandler', (request, reply, done) => {
    const existingCtx = spaceCtxMap.get(request);
    if (existingCtx) {
      runWithSpaceContext(existingCtx, () => done());
      return;
    }
    const pathname = (request.raw.url ?? request.url).split('?')[0] ?? '/';
    if (pathname.startsWith(INTERNAL_RPC_PREFIX)) {
      done();
      return;
    }
    const rawConfig = request.routeOptions?.config;
    if (!rawConfig?.clusterSpace || !isBodyDependentRoute(rawConfig)) {
      done();
      return;
    }
    void guardRequest(request, reply, rawConfig.clusterSpace).then(
      (res) => {
        if (!res.ok) {
          // 421 Misdirected already sent; never call done().
          return;
        }
        if (res.ctx) {
          runWithSpaceContext(res.ctx, () => done());
        } else {
          done();
        }
      },
      (err) => done(err as Error),
    );
  });
}
