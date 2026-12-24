import { createHash } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { SignJWT, jwtVerify } from 'jose';
import type { User } from '../../../shared/contracts.js';
import { effectivePageRole } from '../../auth/session.js';
import { clusterRoute } from '../../cluster/routeConfig.js';
import { findUserById } from '../../auth/store.js';
import { loadEnv } from '../../env.js';
import { readRepositoryCover } from '../../fileAccess.js';
import { renderLinkPreviewImage } from '../../linkPreviewImage.js';
import { issuerFor } from '../../oauth/routes.js';
import { deriveSecretKey, SECRET_KEY_LABELS } from '../../secretCrypto.js';
import { getEntry, type PageIndexEntry } from '../../storage.js';
import { isRestricted } from './card.js';

const IMAGE_ROUTE = '/a/teams-card';
const IMAGE_AUDIENCE = 'folio-teams-card-image';

function signingKey(): Buffer {
  return deriveSecretKey(SECRET_KEY_LABELS.teamsCard);
}

/** The key of card URLs signed before HKDF keys. They live 30 days; nothing new is signed with it. */
function legacySigningKey(): Buffer {
  loadEnv();
  const secret = process.env.FOLIO_SECRET;
  if (!secret) throw new Error('FOLIO_SECRET is not set');
  return createHash('sha256').update(`${IMAGE_AUDIENCE}:${secret}`).digest();
}

function imageHash(png: Buffer): string {
  return createHash('sha256').update(png).digest('hex');
}

async function cardImage(page: PageIndexEntry, viewer: User, base: string): Promise<string | Buffer | undefined> {
  const cover = page.cover?.trim();
  let repositoryCover: Buffer | undefined;
  if (cover) {
    const origin = new URL(base).origin;
    const url = URL.canParse(cover, origin) && !cover.startsWith('//') && !cover.includes('\\')
      ? new URL(cover, origin)
      : undefined;
    if (url?.protocol === 'https:' && !url.username && !url.password) {
      if (url.origin !== origin || /^\/a\/[a-f0-9]{64}\/[^/]+$/i.test(url.pathname)) return url.href;
    }
    const reference = url?.origin === origin && url.pathname.startsWith('/files/') ? url.pathname : cover;
    repositoryCover = await readRepositoryCover(page, viewer, reference, 2 * 1024 * 1024).catch(() => undefined);
  }
  return renderLinkPreviewImage(page, 'card', repositoryCover);
}

/** Teams renders this URL without a Folio session. The signature grants one PNG version, not the page. */
export async function teamsCardImageUrl(page: PageIndexEntry, viewer: User, base: string): Promise<string | undefined> {
  const image = await cardImage(page, viewer, base);
  if (!image || typeof image === 'string') return image;
  const token = await new SignJWT({ page: page.id, sha: imageHash(image) })
    .setProtectedHeader({ alg: 'HS256' })
    .setAudience(IMAGE_AUDIENCE)
    .setSubject(viewer.id)
    .setExpirationTime('30d')
    .sign(signingKey());
  return `${base}${IMAGE_ROUTE}/${token}.png`;
}

export async function verifyTeamsCardFilename(
  filename: string,
): Promise<{ page: PageIndexEntry; viewer: User; sha: string } | null> {
  if (!filename || filename.length > 1024 || !/^[\w.-]+\.png$/.test(filename)) return null;
  const token = filename.slice(0, -4);
  try {
    const verify = (key: Buffer) => jwtVerify(token, key, { algorithms: ['HS256'], audience: IMAGE_AUDIENCE, requiredClaims: ['exp', 'sub'] });
    const { payload } = await verify(signingKey()).catch(() => verify(legacySigningKey()));
    if (typeof payload.page !== 'string' || typeof payload.sha !== 'string' || payload.page.startsWith('dir:')) return null;
    const [page, viewer] = await Promise.all([getEntry(payload.page), findUserById(payload.sub!)]);
    if (!page || !viewer || viewer.disabled || !(await effectivePageRole(viewer, page)) || (await isRestricted(page))) return null;
    return { page, viewer, sha: payload.sha };
  } catch {
    return null;
  }
}

export function registerTeamsCardImageRoute(app: FastifyInstance): void {
  app.get<{ Params: { '*': string } }>(
    `${IMAGE_ROUTE}/*`,
    clusterRoute({ kind: 'teamsCardWildcard' }, 'capability'),
    async (request, reply) => {
    const verified = await verifyTeamsCardFilename(request.params['*']);
    if (!verified) return reply.code(404).send();
    try {
      const image = await cardImage(verified.page, verified.viewer, issuerFor(request));
      if (!Buffer.isBuffer(image) || imageHash(image) !== verified.sha) return reply.code(404).send();
      return reply.type('image/png').header('Cache-Control', 'private, max-age=300').send(image);
    } catch {
      return reply.code(404).send();
    }
  });
}
