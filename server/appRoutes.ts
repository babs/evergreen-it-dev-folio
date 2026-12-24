/**
 * Shared Fastify application route & plugin registration.
 * Used by the public server (`server/index.ts`), the internal mTLS listener in
 * `active-active` mode, and completeness/integration tests without running boot side effects.
 */
import * as fastifyCookieModule from '@fastify/cookie';
import * as fastifyCorsModule from '@fastify/cors';
import * as fastifyMultipartModule from '@fastify/multipart';
import * as fastifyStaticModule from '@fastify/static';
import type { FastifyInstance } from 'fastify';
import * as fs from 'node:fs';
import path from 'node:path';
import { appShellFramingCsp } from './appFraming.js';
import { registerArtifactServeRoutes } from './artifact/serve.js';
import { registerAssetRoute } from './assetRoute.js';
import { registerCodexRunMcpRoutes } from './assistant/codexRunMcp.js';
import { registerPublicAssistantRoutes } from './assistant/publicRoutes.js';
import { registerGitHubConnectRoutes } from './auth/githubConnect.js';
import { registerOidcRoutes } from './auth/oidc.js';
import { registerPublicAuthRoutes } from './auth/routes.js';
import { registerSamlRoutes } from './auth/saml.js';
import { registerProbesAndGate, type Readiness } from './cluster/httpGate.js';
import { getRedis } from './db/redis.js';
import { demoMaxUploadBytes } from './demo.js';
import { HttpError, httpErrorReply } from './errors.js';
import { registerPublicExportRoutes } from './export/routes.js';
import { registerFileRoutes } from './fileAccess.js';
import { registerPublicFormRoutes } from './forms/routes.js';
import { registerChatIntegrationRoutes } from './integrations/chat/routes.js';
import { registerLinkPreviewImageRoute } from './linkPreviewImage.js';
import { registerMcpRoutes } from './mcpRoutes.js';
import { registerOAuthRoutes } from './oauth/routes.js';
import { renderIndexHtml } from './pageMeta.js';
import { registerProtectedRoutes } from './protectedRoutes.js';
import { registerPublicLlmsRoutes } from './publicLlms.js';
import { registerPublicSeoRoutes } from './publicSeo.js';
import { resolvePublicSiteHead } from './publicSiteMeta.js';
import { registerPublicSiteRoutes } from './publicSiteRoutes.js';
import { publicSiteForShell } from './publicSites.js';
import { publicUrlOrOrigin, requestOrigin as originOf } from './publicUrl.js';
import { registerPwaKillSwitch } from './pwa.js';
import { registerPublicInviteRoutes, registerPublicShareRoutes } from './routes.js';
import { registerScimRoutes } from './scim/routes.js';
import { matchShareRoute, renderShareIndexHtml } from './shareMeta.js';
import { shouldServeSpaFallback, spaStaticOptions } from './spaFallback.js';

const fastifyCors = fastifyCorsModule.default;
const fastifyMultipart = fastifyMultipartModule.default;
const fastifyStatic = fastifyStaticModule.default;
const fastifyCookie = fastifyCookieModule.default;

export interface RegisterAppRoutesOptions {
  skipBootBackfill: boolean;
  includeSpa?: boolean;
  includeProbes?: boolean;
  readiness?: () => Promise<Readiness>;
  clusterState?: () => string;
  isInternal?: boolean;
}

/** Attaches `request.authUser` decoration and Folio's standard HttpError / Fastify error handler. */
export function configureAppBase(app: FastifyInstance): void {
  if (!app.hasRequestDecorator('authUser')) {
    app.decorateRequest('authUser', null);
  }
  app.setErrorHandler((err, request, reply) => {
    if (err instanceof HttpError) {
      const { headers, body } = httpErrorReply(err);
      reply.headers(headers).status(err.status).send(body);
      return;
    }
    const message = err instanceof Error ? err.message : 'invalid request';
    if ((err as { validation?: unknown }).validation) {
      reply.status(400).send({ error: message });
      return;
    }
    const fastifyStatus = (err as { statusCode?: number }).statusCode;
    if (fastifyStatus && fastifyStatus >= 400 && fastifyStatus < 500) {
      reply.status(fastifyStatus).send({ error: message });
      return;
    }
    request.log.error(err);
    reply.status(500).send({ error: 'internal server error' });
  });
}

/** Registers every application plugin and route on `app`. */
export async function registerAppRoutes(app: FastifyInstance, opts: RegisterAppRoutesOptions): Promise<void> {
  const isInternal = opts.isInternal === true;

  if (!isInternal && opts.includeProbes && opts.readiness) {
    registerProbesAndGate(app, opts.readiness, opts.clusterState);
  }

  // Redis is best-effort (transient-only: rate limiting, advisory locks).
  getRedis();

  // Tag @fastify/cors's synthetic `OPTIONS *` preflight route so 100% of registered routes carry cluster metadata.
  app.addHook('onRoute', (routeOptions) => {
    const methods = Array.isArray(routeOptions.method) ? routeOptions.method : [routeOptions.method];
    if (routeOptions.url === '*' && methods.every((m) => m.toUpperCase() === 'OPTIONS') && !routeOptions.config?.clusterSpace) {
      routeOptions.config = { ...routeOptions.config, clusterSpace: { kind: 'none' }, authz: 'none' };
    }
  });
  await app.register(fastifyCors, { origin: true, exposedHeaders: ['WWW-Authenticate'] });
  await app.register(fastifyMultipart, { limits: { fileSize: demoMaxUploadBytes() ?? 50 * 1024 * 1024 } });
  await app.register(fastifyCookie);

  // --- Public routes ---
  registerPublicAuthRoutes(app);
  registerOidcRoutes(app);
  registerSamlRoutes(app);
  registerGitHubConnectRoutes(app);
  registerPublicShareRoutes(app);
  registerPublicInviteRoutes(app);
  registerPublicExportRoutes(app);
  registerPublicFormRoutes(app);
  registerPublicSiteRoutes(app);
  registerLinkPreviewImageRoute(app);
  registerPublicAssistantRoutes(app);
  registerPublicSeoRoutes(app);
  registerPublicLlmsRoutes(app);
  registerAssetRoute(app);
  await app.register(registerFileRoutes);
  registerArtifactServeRoutes(app);
  await registerScimRoutes(app);
  registerMcpRoutes(app);
  if (!isInternal) registerCodexRunMcpRoutes(app);
  await registerOAuthRoutes(app, { serveSpa: (_request, reply) => reply.callNotFound() });
  await registerChatIntegrationRoutes(app);

  // --- Protected scope (session cookie or PAT required) ---
  await app.register(async (protectedScope) => {
    registerProtectedRoutes(protectedScope, { skipBootBackfill: opts.skipBootBackfill });
  });

  if (isInternal) return;

  registerPwaKillSwitch(app);

  let spaFallbackRoot: string | null = null;
  if (opts.includeSpa) {
    const distRoot = path.resolve(import.meta.dirname, '../web/dist');
    app.addHook('onRequest', async (request, reply) => {
      if (request.method !== 'GET' && request.method !== 'HEAD') return;
      const pathname = request.url.split('?')[0];
      if (pathname !== '/' && pathname !== '/index.html') return;
      const origin = originOf(request);
      const head = await resolvePublicSiteHead(request.hostname, '/', origin);
      const siteShell = head ? head.site : await publicSiteForShell(request.hostname, '/');
      const html = renderIndexHtml(fs.readFileSync(path.join(distRoot, 'index.html'), 'utf8'), origin, '/', siteShell);
      const framingCsp = appShellFramingCsp('/', siteShell);
      if (framingCsp) reply.header('Content-Security-Policy', framingCsp);
      return reply.status(head?.status ?? 200).header('Cache-Control', 'no-cache').type('text/html; charset=utf-8').send(html);
    });
    await app.register(fastifyStatic, spaStaticOptions(distRoot));
    spaFallbackRoot = distRoot;
  }

  app.setNotFoundHandler(async (request, reply) => {
    if (!spaFallbackRoot || !shouldServeSpaFallback(request.raw.method, request.url)) {
      reply.status(404).send({ error: 'not found' });
      return;
    }
    const indexPath = path.join(spaFallbackRoot, 'index.html');
    const pathname = request.url.split('?')[0];
    const requestOrigin = originOf(request);
    const head = await resolvePublicSiteHead(request.hostname, pathname, requestOrigin);
    if (head?.redirectTo) {
      const query = request.url.includes('?') ? request.url.slice(request.url.indexOf('?')) : '';
      reply.redirect(`${head.redirectTo}${query}`, 301);
      return;
    }
    const site = head ? head.site : await publicSiteForShell(request.hostname, pathname);
    const indexHtml = renderIndexHtml(fs.readFileSync(indexPath, 'utf8'), requestOrigin, pathname, site);
    const shareMatch = matchShareRoute(pathname);
    const framingCsp = appShellFramingCsp(pathname, site);
    if (framingCsp) reply.header('Content-Security-Policy', framingCsp);
    if (pathname === '/teams' || pathname.startsWith('/teams/')) reply.header('Cache-Control', 'no-store');
    if (!shareMatch) {
      reply.status(head?.status ?? 200).type('text/html').send(indexHtml);
      return;
    }
    reply.header('X-Robots-Tag', 'noindex');
    const origin = publicUrlOrOrigin(requestOrigin);
    const html = await renderShareIndexHtml(indexHtml, pathname, `${origin}${request.url}`);
    reply.type('text/html').send(html);
  });
}
