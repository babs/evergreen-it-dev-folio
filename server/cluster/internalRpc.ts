/**
 * Internal mTLS RPC endpoints, `SerializedRpcActor` wire contract, authoritative PG
 * actor re-verification, and client helpers for Active/Active clustering (issue #39, docs/HANDOFF.md).
 *
 * Mounted exclusively on the internal mTLS listener (`createInternalServer`):
 *  - `POST /internal/rpc/mcp` — MCP tool & prompt execution on the space owner
 *  - `POST /internal/rpc/spaces/:space/copy-payload` — cross-space copy collection on the source owner
 *  - `POST /internal/rpc/spaces/:space/chat-card` — chat link-preview card building on the space owner
 */
import * as path from 'node:path';
import type { FastifyInstance } from 'fastify';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import type { CallToolResult, GetPromptResult } from '@modelcontextprotocol/sdk/types.js';
import { ulid } from 'ulidx';
import type { ApiTokenScope, PageKind, PageMeta, User } from '../../shared/contracts.js';
import { officeFormat } from '../../shared/contracts.js';
import { isFormParseError, parseFormFile, serializeFormFile } from '../../shared/forms/index.js';
import { docExtOf } from '../../shared/mdx.js';
import { isTableParseError, parseTableFile, serializeTableFile } from '../../shared/tables/index.js';
import { restrictionChainSql } from '../access/roleSql.js';
import { AGENT_FOLDER } from '../agentPath.js';
import { ARTIFACT_DIR_SUFFIX, isArtifactDirName } from '../artifact/manifest.js';
import * as session from '../auth/session.js';
import * as authStore from '../auth/store.js';
import { poolQueryOne, query } from '../db/pool.js';
import { withSpaceLock } from '../db/redis.js';
import { badRequest, forbidden, HttpError, notFound } from '../errors.js';
import { matter } from '../../shared/frontMatter.js';
import { mergeFrontmatter } from '../frontmatter.js';
import type { ChatCardResult, FolioTarget } from '../integrations/chat/card.js';
import { MCP_MAX_BODY_BYTES } from '../demoLimits.js';
import type { McpActor } from '../mcp.js';
import type { McpAuthContext } from '../mcpRoutes.js';
import * as propsSidecar from '../propsSidecar.js';
import { assertInsideOwnRepo, isInsideOwnRepo } from '../repoBoundary.js';
import { withSpaceWrite } from '../spaceWrites.js';
import type { CopyScope, PageIndexEntry, PlannedCopy } from '../storage.js';
import { translitSlug } from '../translit.js';
import * as cluster from './index.js';
import { getInternalRequestMeta, sendMisdirected } from './internalServer.js';
import type { MtlsManager } from './mtls.js';
import type { ClientIdentity, RelayCoordinator } from './relay.js';
import { runWithSpaceContext, SpaceOwnershipLostError } from './spaceContext.js';
import * as spaceFs from './spaceFs.js';
import { spaceTx } from './spaceTx.js';

const MAX_ACTOR_HEADER_BYTES = 16 * 1024;
const VALID_SCOPES: ReadonlySet<string> = new Set<ApiTokenScope>(['read', 'write']);

export type McpActorAuthContext =
  | McpAuthContext
  | { authKind: 'assistant'; runId: string }
  | { authKind: 'assistant-public'; runId: string };

/** Discriminated union of all 6 authenticated actor kinds carried in HMAC-signed `x-folio-actor`. */
export type SerializedRpcActor =
  | { authKind: 'session'; userId: string }
  | { authKind: 'pat'; userId: string; tokenId: string }
  | { authKind: 'oauth'; userId: string; grantId: string; tokenHash: string }
  | { authKind: 'external-jwt'; userId: string; tokenId: string; scopes: ApiTokenScope[]; exp: number }
  | { authKind: 'assistant'; userId: string; runId: string; confineSpace?: string }
  | { authKind: 'assistant-public'; publicSpace: string; runId: string };

export const SERIALIZED_RPC_ACTOR_KINDS = [
  'session',
  'pat',
  'oauth',
  'external-jwt',
  'assistant',
  'assistant-public',
] as const satisfies readonly SerializedRpcActor['authKind'][];

export const MCP_ACTOR_KNOWN_KEYS = [
  'user',
  'scopes',
  'tokenId',
  'publicSpace',
  'confineSpace',
  'authContext',
] as const satisfies readonly (keyof McpActor)[];

// Compile-time exhaustive check: fails typecheck if a field is added to McpActor without updating RPC serialization.
type ExpectedMcpActorKeys = (typeof MCP_ACTOR_KNOWN_KEYS)[number];
type AssertExactKeys<A, B> = [Exclude<A, B>, Exclude<B, A>] extends [never, never] ? true : never;
export const _ASSERT_MCP_ACTOR_KEYS_EXHAUSTIVE: AssertExactKeys<keyof McpActor, ExpectedMcpActorKeys> = true;

type ExpectedSerializedActorKinds = (typeof SERIALIZED_RPC_ACTOR_KINDS)[number];
export const _ASSERT_SERIALIZED_ACTOR_KINDS_EXHAUSTIVE: AssertExactKeys<
  SerializedRpcActor['authKind'],
  ExpectedSerializedActorKinds
> = true;

export class InternalRpcAuthError extends HttpError {
  readonly reason: string;

  constructor(reason: string, message?: string) {
    super(401, message ?? `unauthorized (${reason})`, 'rpc_unauthorized');
    this.name = 'InternalRpcAuthError';
    this.reason = reason;
  }
}

export interface InternalRpcTransport {
  mtls: MtlsManager;
  coordinator: RelayCoordinator;
  secretOverride?: string;
  handoverTimeoutMs?: number;
  requestTimeoutMs?: number;
}

let activeTransport: InternalRpcTransport | null = null;

/** Registers the active-active mTLS + coordinator transport used by MCP, cross-space copy, chat cards, and collab relay. */
export function setInternalRpcTransport(transport: InternalRpcTransport | null): void {
  activeTransport = transport;
}

export function getInternalRpcTransport(): InternalRpcTransport | null {
  return activeTransport;
}

export type SpaceExecutionTarget =
  | { kind: 'local'; space: string; term: bigint; generation: number }
  | { kind: 'remote'; space: string; podId: string };

/**
 * Resolves whether `space` should execute locally (claiming it if unowned) or be dispatched
 * over internal mTLS RPC to its current remote owner.
 */
export async function resolveSpaceExecutionTarget(
  space: string,
  transport: InternalRpcTransport,
): Promise<SpaceExecutionTarget> {
  const maxAttempts = 3;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    let owner = await transport.coordinator.resolveLiveOwner(space, { bypassCache: attempt > 0 });
    if (owner.status === 'draining') {
      owner = await transport.coordinator.waitForOwnerChange(space, transport.handoverTimeoutMs);
    }
    if (owner.status === 'unowned') {
      try {
        const owned = await transport.coordinator.acquireSpace(space);
        return { kind: 'local', space, term: owned.term, generation: owned.generation };
      } catch (err) {
        const claimErr = err as { name?: string; reason?: string } | null;
        if (claimErr?.name === 'SpaceClaimLostError' && claimErr.reason === 'owned') {
          transport.coordinator.invalidateOwnerCache(space);
          continue;
        }
        throw err;
      }
    }
    if (owner.status === 'live') {
      if (owner.podId === transport.coordinator.podId) {
        const owned =
          transport.coordinator.getOwnedSpace?.(space) ?? cluster.clusterRuntime()?.getOwnedSpace?.(space);
        if (owned) {
          if (owned.state === 'owned') {
            const lease = cluster.getHeldLease(space);
            if (lease && lease.term === owned.term && lease.generation === owned.generation) {
              return { kind: 'local', space, term: lease.term, generation: lease.generation };
            }
          }
          if (owned.state === 'draining') {
            transport.coordinator.invalidateOwnerCache(space);
            await transport.coordinator.waitForOwnerChange(space, transport.handoverTimeoutMs);
            continue;
          }
          // `acquiring` (or lease mismatch): wait for acquisition to complete before running locally.
          try {
            const readyOwned = await transport.coordinator.acquireSpace(space);
            if (readyOwned.state === 'owned') {
              return { kind: 'local', space, term: readyOwned.term, generation: readyOwned.generation };
            }
            transport.coordinator.invalidateOwnerCache(space);
            continue;
          } catch (err) {
            const claimErr = err as { name?: string; reason?: string } | null;
            if (claimErr?.name === 'SpaceClaimLostError' && claimErr.reason === 'owned') {
              transport.coordinator.invalidateOwnerCache(space);
              continue;
            }
            throw err;
          }
        }
        // Fallback for minimal mock coordinators/runtimes without getOwnedSpace().
        if (!transport.coordinator.getOwnedSpace && !cluster.clusterRuntime()?.getOwnedSpace) {
          const lease = cluster.getHeldLease(space);
          if (lease) {
            return { kind: 'local', space, term: lease.term, generation: lease.generation };
          }
        }
        try {
          const acquired = await transport.coordinator.acquireSpace(space);
          if (acquired.state === 'owned') {
            return { kind: 'local', space, term: acquired.term, generation: acquired.generation };
          }
          transport.coordinator.invalidateOwnerCache(space);
          continue;
        } catch (err) {
          const claimErr = err as { name?: string; reason?: string } | null;
          if (claimErr?.name === 'SpaceClaimLostError' && claimErr.reason === 'owned') {
            transport.coordinator.invalidateOwnerCache(space);
            continue;
          }
          throw err;
        }
      }
      return { kind: 'remote', space, podId: owner.podId };
    }
  }
  throw new SpaceOwnershipLostError(space, `Could not resolve owner for space "${space}"`);
}

// ---------------------------------------------------------------------------
// PostgreSQL single-clock check & actor serialization
// ---------------------------------------------------------------------------

/** Reads PostgreSQL's authoritative Unix epoch seconds (eliminates inter-pod clock skew). */
export async function readPgNowEpoch(): Promise<number> {
  const row = await poolQueryOne<{ now_epoch: string | number }>('SELECT EXTRACT(EPOCH FROM now()) AS now_epoch');
  if (!row) throw new Error('Failed to read PostgreSQL clock');
  return Number(row.now_epoch);
}

/** True iff `exp > pgNow` against PostgreSQL's single clock. */
export async function isExternalJwtLiveInPg(exp: number): Promise<boolean> {
  if (!Number.isFinite(exp)) return false;
  const pgNow = await readPgNowEpoch();
  return exp > pgNow;
}

export function serializeSessionActor(userId: string): SerializedRpcActor {
  if (!userId) throw new Error('Cannot serialize session actor without userId');
  return { authKind: 'session', userId };
}

/**
 * Serializes an `McpActor` into its `SerializedRpcActor` wire representation.
 * Fail-closed: throws when `actor.authContext` is absent so cluster RPC never sends an unverifiable actor.
 */
export function serializeMcpActor(actor: McpActor): SerializedRpcActor {
  const ctx = actor.authContext;
  if (!ctx) {
    throw new Error('Cannot serialize McpActor for cluster RPC without authContext');
  }
  switch (ctx.authKind) {
    case 'pat':
      return { authKind: 'pat', userId: actor.user.id, tokenId: ctx.tokenId };
    case 'oauth':
      return { authKind: 'oauth', userId: actor.user.id, grantId: ctx.grantId, tokenHash: ctx.tokenHash };
    case 'external-jwt':
      return {
        authKind: 'external-jwt',
        userId: actor.user.id,
        tokenId: ctx.tokenId,
        scopes: [...actor.scopes],
        exp: ctx.exp,
      };
    case 'assistant':
      return {
        authKind: 'assistant',
        userId: actor.user.id,
        runId: ctx.runId,
        ...(actor.confineSpace !== undefined ? { confineSpace: actor.confineSpace } : {}),
      };
    case 'assistant-public': {
      const publicSpace = actor.publicSpace?.trim();
      if (!publicSpace) {
        throw new Error('Cannot serialize assistant-public actor without publicSpace');
      }
      return { authKind: 'assistant-public', publicSpace, runId: ctx.runId };
    }
    default: {
      const _exhaustive: never = ctx;
      throw new Error(`Unsupported McpActor authKind: ${String((_exhaustive as { authKind?: unknown }).authKind)}`);
    }
  }
}

export function encodeRpcActorHeader(actor: SerializedRpcActor): string {
  return Buffer.from(JSON.stringify(actor), 'utf8').toString('base64url');
}

function isNonEmptyString(v: unknown): v is string {
  return typeof v === 'string' && v.trim().length > 0;
}

function isValidScopes(v: unknown): v is ApiTokenScope[] {
  return Array.isArray(v) && v.length > 0 && v.every((s) => typeof s === 'string' && VALID_SCOPES.has(s));
}

export function decodeRpcActorHeader(raw: string | undefined): SerializedRpcActor | null {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > MAX_ACTOR_HEADER_BYTES) return null;
  let parsed: unknown;
  try {
    const json = Buffer.from(raw, 'base64url').toString('utf8');
    parsed = JSON.parse(json);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  const obj = parsed as Record<string, unknown>;
  switch (obj.authKind) {
    case 'session':
      return isNonEmptyString(obj.userId) ? { authKind: 'session', userId: obj.userId } : null;
    case 'pat':
      return isNonEmptyString(obj.userId) && isNonEmptyString(obj.tokenId)
        ? { authKind: 'pat', userId: obj.userId, tokenId: obj.tokenId }
        : null;
    case 'oauth':
      return isNonEmptyString(obj.userId) && isNonEmptyString(obj.grantId) && isNonEmptyString(obj.tokenHash)
        ? { authKind: 'oauth', userId: obj.userId, grantId: obj.grantId, tokenHash: obj.tokenHash }
        : null;
    case 'external-jwt':
      return isNonEmptyString(obj.userId) &&
        isNonEmptyString(obj.tokenId) &&
        isValidScopes(obj.scopes) &&
        typeof obj.exp === 'number' &&
        Number.isFinite(obj.exp)
        ? {
            authKind: 'external-jwt',
            userId: obj.userId,
            tokenId: obj.tokenId,
            scopes: [...obj.scopes],
            exp: obj.exp,
          }
        : null;
    case 'assistant': {
      if (!isNonEmptyString(obj.userId) || !isNonEmptyString(obj.runId)) return null;
      if (obj.confineSpace !== undefined && !isNonEmptyString(obj.confineSpace)) return null;
      return {
        authKind: 'assistant',
        userId: obj.userId,
        runId: obj.runId,
        ...(obj.confineSpace !== undefined ? { confineSpace: obj.confineSpace } : {}),
      };
    }
    case 'assistant-public':
      return isNonEmptyString(obj.publicSpace) && isNonEmptyString(obj.runId)
        ? { authKind: 'assistant-public', publicSpace: obj.publicSpace, runId: obj.runId }
        : null;
    default:
      return null;
  }
}

// ---------------------------------------------------------------------------
// Authoritative PG actor re-verification (owner + local symmetric check)
// ---------------------------------------------------------------------------

export type ReconstructedRpcActor =
  | { ok: true; kind: 'session'; user: User }
  | { ok: true; kind: 'mcp'; actor: McpActor }
  | { ok: false; reason: string };

async function loadActivePersonUser(userId: string): Promise<User | null> {
  const user = await authStore.findUserById(userId);
  if (!user || user.disabled || session.isSystemUser(user)) return null;
  return user;
}

/**
 * Re-verifies a `SerializedRpcActor` against PostgreSQL on the owning pod.
 * Every auth variant derives authoritative scopes/confinement from PG (never trusting header claims for mutable state).
 */
export async function reconstructRpcActorFromPg(
  serialized: SerializedRpcActor,
  senderPod: string,
): Promise<ReconstructedRpcActor> {
  switch (serialized.authKind) {
    case 'session': {
      const user = await loadActivePersonUser(serialized.userId);
      if (!user) return { ok: false, reason: 'user_inactive' };
      return { ok: true, kind: 'session', user };
    }
    case 'pat': {
      const user = await loadActivePersonUser(serialized.userId);
      if (!user) return { ok: false, reason: 'user_inactive' };
      const row = await poolQueryOne<{ scopes: ApiTokenScope[] }>(
        `SELECT scopes
           FROM api_tokens
          WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`,
        [serialized.tokenId, serialized.userId],
      );
      if (!row || !isValidScopes(row.scopes)) return { ok: false, reason: 'pat_revoked_or_invalid' };
      return {
        ok: true,
        kind: 'mcp',
        actor: {
          user,
          scopes: [...row.scopes],
          tokenId: serialized.tokenId,
          authContext: { authKind: 'pat', tokenId: serialized.tokenId },
        },
      };
    }
    case 'oauth': {
      const user = await loadActivePersonUser(serialized.userId);
      if (!user) return { ok: false, reason: 'user_inactive' };
      const row = await poolQueryOne<{ scopes: ApiTokenScope[] }>(
        `SELECT g.scopes
           FROM oauth_tokens t
           JOIN oauth_grants g ON g.id = t.grant_id
          WHERE t.token_hash = $1
            AND t.kind = 'access'
            AND t.expires_at > now()
            AND g.id = $2
            AND g.user_id = $3
            AND g.revoked_at IS NULL`,
        [serialized.tokenHash, serialized.grantId, serialized.userId],
      );
      if (!row || !isValidScopes(row.scopes)) return { ok: false, reason: 'oauth_revoked_or_expired' };
      return {
        ok: true,
        kind: 'mcp',
        actor: {
          user,
          scopes: [...row.scopes],
          tokenId: serialized.grantId,
          authContext: { authKind: 'oauth', grantId: serialized.grantId, tokenHash: serialized.tokenHash },
        },
      };
    }
    case 'external-jwt': {
      const user = await loadActivePersonUser(serialized.userId);
      if (!user) return { ok: false, reason: 'user_inactive' };
      if (!(await isExternalJwtLiveInPg(serialized.exp))) {
        return { ok: false, reason: 'external_jwt_expired' };
      }
      if (!isValidScopes(serialized.scopes)) return { ok: false, reason: 'invalid_scopes' };
      return {
        ok: true,
        kind: 'mcp',
        actor: {
          user,
          scopes: [...serialized.scopes],
          tokenId: serialized.tokenId,
          authContext: { authKind: 'external-jwt', tokenId: serialized.tokenId, exp: serialized.exp },
        },
      };
    }
    case 'assistant': {
      const user = await loadActivePersonUser(serialized.userId);
      if (!user) return { ok: false, reason: 'user_inactive' };
      const run = await poolQueryOne<{ run_mode: string; confined_space: string | null }>(
        `SELECT run_mode, confined_space
           FROM ai_runs
          WHERE id = $1 AND user_id = $2 AND pod_id = $3 AND status = 'running'`,
        [serialized.runId, serialized.userId, senderPod],
      );
      if (!run) return { ok: false, reason: 'assistant_run_not_running' };
      // Set once, when the run starts. NULL with a claimed space: the slug was given to a new space meanwhile.
      if (run.confined_space !== (serialized.confineSpace ?? null)) return { ok: false, reason: 'confine_space_mismatch' };
      const scopes: ApiTokenScope[] = run.run_mode === 'agent' ? ['read', 'write'] : ['read'];
      return {
        ok: true,
        kind: 'mcp',
        actor: {
          user,
          scopes,
          tokenId: 'assistant',
          ...(run.confined_space !== null ? { confineSpace: run.confined_space } : {}),
          authContext: { authKind: 'assistant', runId: serialized.runId },
        },
      };
    }
    case 'assistant-public': {
      const spaceOk = await poolQueryOne<{ slug: string }>(
        `SELECT slug
           FROM spaces
          WHERE slug = $1
            AND visibility = 'public'
            AND public_allow_assistant = true
            AND NOT creating
            AND NOT deleting`,
        [serialized.publicSpace],
      );
      if (!spaceOk) return { ok: false, reason: 'public_assistant_unavailable' };
      const run = await poolQueryOne<{ id: string }>(
        `SELECT r.id
           FROM ai_runs r
           JOIN ai_conversations c ON c.id = r.conversation_id
          WHERE r.id = $1
            AND r.pod_id = $2
            AND r.status = 'running'
            AND c.public_space = $3`,
        [serialized.runId, senderPod, serialized.publicSpace],
      );
      if (!run) return { ok: false, reason: 'public_assistant_run_not_running' };
      const visitor = await authStore.findUserById(authStore.PUBLIC_VISITOR_USER_ID);
      if (!visitor || visitor.disabled) return { ok: false, reason: 'public_visitor_unavailable' };
      return {
        ok: true,
        kind: 'mcp',
        actor: {
          user: visitor,
          scopes: ['read'],
          tokenId: 'assistant-public',
          publicSpace: serialized.publicSpace,
          confineSpace: serialized.publicSpace,
          authContext: { authKind: 'assistant-public', runId: serialized.runId },
        },
      };
    }
    default: {
      const _exhaustive: never = serialized;
      return { ok: false, reason: `unsupported_auth_kind:${String((_exhaustive as { authKind?: unknown }).authKind)}` };
    }
  }
}

function scopesSubsetOf(requested: readonly ApiTokenScope[], authoritative: readonly ApiTokenScope[]): boolean {
  if (requested.length === 0) return false;
  return requested.every((s) => authoritative.includes(s));
}

/**
 * Symmetric local PG auth check applied before local tool/prompt execution in `active-active` mode
 * so post-admission PAT/OAuth revocation, scope widening, missing authContext, and `external-jwt`
 * PG-clock expiry reject identically to remote RPC.
 */
export async function verifyLocalMcpActorInPg(
  actor: McpActor,
  localPodId?: string | null,
): Promise<{ ok: true } | { ok: false; reason: string }> {
  const ctx = actor.authContext;
  if (!ctx) return { ok: false, reason: 'missing_auth_context' };
  switch (ctx.authKind) {
    case 'pat':
    case 'oauth': {
      const serialized = serializeMcpActor(actor);
      const res = await reconstructRpcActorFromPg(serialized, localPodId ?? '');
      if (!res.ok || res.kind !== 'mcp') return { ok: false, reason: res.ok ? 'invalid_actor_kind' : res.reason };
      if (!scopesSubsetOf(actor.scopes, res.actor.scopes)) return { ok: false, reason: 'scope_exceeds_pg_grant' };
      return { ok: true };
    }
    case 'external-jwt': {
      const serialized = serializeMcpActor(actor);
      const res = await reconstructRpcActorFromPg(serialized, localPodId ?? '');
      return res.ok ? { ok: true } : { ok: false, reason: res.reason };
    }
    case 'assistant': {
      const user = await loadActivePersonUser(actor.user.id);
      if (!user) return { ok: false, reason: 'user_inactive' };
      const run = localPodId
        ? await poolQueryOne<{ run_mode: string; confined_space: string | null }>(
            `SELECT run_mode, confined_space FROM ai_runs WHERE id = $1 AND user_id = $2 AND pod_id = $3 AND status = 'running'`,
            [ctx.runId, actor.user.id, localPodId],
          )
        : await poolQueryOne<{ run_mode: string; confined_space: string | null }>(
            `SELECT run_mode, confined_space FROM ai_runs WHERE id = $1 AND user_id = $2 AND status = 'running'`,
            [ctx.runId, actor.user.id],
          );
      if (!run) return { ok: false, reason: 'assistant_run_not_running' };
      if (run.confined_space !== (actor.confineSpace ?? null)) return { ok: false, reason: 'confine_space_mismatch' };
      const authoritativeScopes: ApiTokenScope[] = run.run_mode === 'agent' ? ['read', 'write'] : ['read'];
      if (!scopesSubsetOf(actor.scopes, authoritativeScopes)) return { ok: false, reason: 'scope_exceeds_run_mode' };
      return { ok: true };
    }
    case 'assistant-public': {
      const publicSpace = actor.publicSpace?.trim();
      if (!publicSpace) return { ok: false, reason: 'missing_public_space' };
      if (!scopesSubsetOf(actor.scopes, ['read'])) return { ok: false, reason: 'public_assistant_read_only' };
      const serialized = serializeMcpActor(actor);
      if (localPodId) {
        const res = await reconstructRpcActorFromPg(serialized, localPodId);
        return res.ok ? { ok: true } : { ok: false, reason: res.reason };
      }
      const spaceOk = await poolQueryOne<{ slug: string }>(
        `SELECT slug FROM spaces WHERE slug = $1 AND visibility = 'public' AND public_allow_assistant = true AND NOT creating AND NOT deleting`,
        [publicSpace],
      );
      if (!spaceOk) return { ok: false, reason: 'public_assistant_unavailable' };
      const run = await poolQueryOne<{ id: string }>(
        `SELECT r.id FROM ai_runs r JOIN ai_conversations c ON c.id = r.conversation_id WHERE r.id = $1 AND r.status = 'running' AND c.public_space = $2`,
        [ctx.runId, publicSpace],
      );
      return run ? { ok: true } : { ok: false, reason: 'public_assistant_run_not_running' };
    }
    default: {
      const _exhaustive: never = ctx;
      return { ok: false, reason: `unsupported_auth_kind:${String((_exhaustive as { authKind?: unknown }).authKind)}` };
    }
  }
}

// ---------------------------------------------------------------------------
// Cross-space copy payload collection (source owner) & materialization (dest owner)
// ---------------------------------------------------------------------------

export interface CrossSpaceCopyFile {
  /** POSIX path relative to the copied directory root. */
  relPath: string;
  /** Original POSIX path relative to source space content root. */
  sourceRelPath: string;
  /** Original source page ID when this file is a page (or artifact bundle). */
  sourcePageId?: string;
  /** File bytes encoded as base64. */
  contentBase64: string;
  /** Optional `.folio/<sourceRelPath>.props.yaml` sidecar text. */
  sidecarText?: string;
}

export interface CrossSpaceCopyArtifactBundle {
  /** POSIX path of the `.artifact` directory relative to the copied directory root. */
  relPath: string;
  /** Original POSIX path relative to source space content root. */
  sourceRelPath: string;
  sourcePageId?: string;
  files: Array<{ relPath: string; contentBase64: string }>;
}

export interface CrossSpaceCopyPayload {
  sourceSpace: string;
  sourcePageId: string;
  sourceKind: PageIndexEntry['kind'];
  sourceIsIndex: boolean;
  sourceRelPath: string;
  sourceTitle: string;
  sourceExplicitStatus?: PageIndexEntry['explicitStatus'];
  sourceIcon?: string;
  sourceCover?: string;
  liveContent?: string;
  rootSourceRaw?: string;
  rootFileBase64?: string;
  rootSidecarText?: string;
  isSubtreeRoot: boolean;
  files: CrossSpaceCopyFile[];
  artifacts: CrossSpaceCopyArtifactBundle[];
  hasChildDir: boolean;
  childDirFiles: CrossSpaceCopyFile[];
  childDirArtifacts: CrossSpaceCopyArtifactBundle[];
  restrictedSourceIds: string[];
  rootRestrictedByAncestor: boolean;
}

function pageFileKindFromName(name: string): PageKind | null {
  const lower = name.toLowerCase();
  if (lower.endsWith('.excalidraw.svg')) return 'board';
  if (lower.endsWith('.table.md')) return 'table';
  if (lower.endsWith('.form.md')) return 'form';
  if (lower.endsWith('.pdf')) return 'pdf';
  if (lower.endsWith('.canvas')) return 'canvas';
  if (lower.endsWith('.base')) return 'base';
  if (officeFormat(lower)) return 'office';
  if (lower.endsWith('.md') || lower.endsWith('.mdx')) return 'doc';
  return null;
}

function buildCopyExcludedRelPaths(
  sourceEntries: PageIndexEntry[],
  scope: CopyScope,
  relPathStemFn: (relPath: string, kind: PageKind) => string,
): Set<string> {
  const excluded = new Set<string>(scope.privateFiles);
  if (scope.skipAgentFolder) excluded.add(AGENT_FOLDER);
  for (const entry of sourceEntries) {
    if (!scope.hiddenPageIds.has(entry.id)) continue;
    excluded.add(entry.relPath);
    if (entry.isIndex) {
      if (entry.dirPath !== '') excluded.add(entry.dirPath);
    } else {
      const stem = relPathStemFn(entry.relPath, entry.kind);
      excluded.add(entry.dirPath ? `${entry.dirPath}/${stem}` : stem);
    }
  }
  return excluded;
}

async function isRepoDirectory(abs: string): Promise<boolean> {
  try {
    // lstat: a link to a directory is not copied.
    return (await spaceFs.lstat(abs)).isDirectory() && (await isInsideOwnRepo(abs));
  } catch (err) {
    if (err instanceof SpaceOwnershipLostError) throw err;
    return false;
  }
}

async function collectBundleFiles(dirAbs: string, prefix = ''): Promise<Array<{ relPath: string; contentBase64: string }>> {
  await assertInsideOwnRepo(dirAbs);
  const out: Array<{ relPath: string; contentBase64: string }> = [];
  const items = await spaceFs.readdir(dirAbs, { withFileTypes: true });
  for (const item of items) {
    if (item.name.startsWith('.') || item.isSymbolicLink()) continue;
    const abs = path.join(dirAbs, item.name);
    const rel = prefix ? `${prefix}/${item.name}` : item.name;
    if (item.isDirectory()) {
      out.push(...(await collectBundleFiles(abs, rel)));
    } else if (item.isFile()) {
      const bytes = await spaceFs.readFile(abs);
      out.push({ relPath: rel, contentBase64: bytes.toString('base64') });
    }
  }
  return out;
}

async function collectFilteredSubtree(opts: {
  sourceRootAbs: string;
  srcDirAbs: string;
  excludedRelPaths: ReadonlySet<string>;
  skipAgentFolder: boolean;
  entryIdByRelPath: ReadonlyMap<string, string>;
}): Promise<{ files: CrossSpaceCopyFile[]; artifacts: CrossSpaceCopyArtifactBundle[]; collectedSourceIds: string[] }> {
  const files: CrossSpaceCopyFile[] = [];
  const artifacts: CrossSpaceCopyArtifactBundle[] = [];
  const collectedSourceIds: string[] = [];

  async function walk(dirAbs: string, relToCopyRoot: string): Promise<void> {
    await assertInsideOwnRepo(dirAbs);
    const items = await spaceFs.readdir(dirAbs, { withFileTypes: true });
    for (const item of items) {
      if (item.isSymbolicLink()) continue;
      const abs = path.join(dirAbs, item.name);
      const sourceRel = path.relative(opts.sourceRootAbs, abs).split(path.sep).join('/');
      if (item.name.startsWith('.') && !(sourceRel === AGENT_FOLDER && !opts.skipAgentFolder)) continue;
      if (opts.excludedRelPaths.has(sourceRel)) continue;

      const copyRel = relToCopyRoot ? `${relToCopyRoot}/${item.name}` : item.name;
      if (item.isDirectory() && isArtifactDirName(item.name)) {
        const sourcePageId = opts.entryIdByRelPath.get(sourceRel);
        if (sourcePageId) collectedSourceIds.push(sourcePageId);
        const bundleFiles = await collectBundleFiles(abs);
        artifacts.push({ relPath: copyRel, sourceRelPath: sourceRel, sourcePageId, files: bundleFiles });
        continue;
      }
      if (item.isDirectory()) {
        await walk(abs, copyRel);
        continue;
      }
      if (!item.isFile()) continue;

      const bytes = await spaceFs.readFile(abs);
      const sourcePageId = opts.entryIdByRelPath.get(sourceRel);
      if (sourcePageId) collectedSourceIds.push(sourcePageId);
      const kind = pageFileKindFromName(item.name);
      const sidecarText =
        kind && propsSidecar.usesSidecar(kind)
          ? ((await propsSidecar.readSidecarText(opts.sourceRootAbs, sourceRel)) ?? undefined)
          : undefined;
      files.push({
        relPath: copyRel,
        sourceRelPath: sourceRel,
        sourcePageId,
        contentBase64: bytes.toString('base64'),
        ...(sidecarText !== undefined ? { sidecarText } : {}),
      });
    }
  }

  await (await import('../storage.js')).assertRealFolder(opts.sourceRootAbs, opts.srcDirAbs);
  await walk(opts.srcDirAbs, '');
  return { files, artifacts, collectedSourceIds };
}

/**
 * Runs exclusively on the SOURCE space owner inside `spaceContextAls` for `source.space`.
 * Filters out every page/file hidden from `user` via `resolveCopyScope` before serializing bytes.
 */
export async function collectCrossSpaceCopyPayload(
  source: PageIndexEntry,
  user: User,
  includeChildren: boolean,
): Promise<CrossSpaceCopyPayload> {
  return withSpaceWrite(source.space, async () => {
    const [storage, { liveCopyContent, resolveCopyScope }] = await Promise.all([
      import('../storage.js'),
      import('../copyScope.js'),
    ]);
    const scope = await resolveCopyScope(user, source, includeChildren);
    if (scope.hiddenPageIds.has(source.id)) throw forbidden('this page is not available to you');

    const sourceEntries = await storage.listEntryMetadata(source.space);
    const entryIdByRelPath = new Map(sourceEntries.map((e) => [e.relPath, e.id]));
    const excludedRelPaths = buildCopyExcludedRelPaths(sourceEntries, scope, storage.relPathStem);
    const sourceRootAbs = storage.getSpaceDir(source.space);
    const liveContent = await liveCopyContent(source);

    const collectedSourceIds = new Set<string>([source.id]);
    let files: CrossSpaceCopyFile[] = [];
    let artifacts: CrossSpaceCopyArtifactBundle[] = [];
    let hasChildDir = false;
    let childDirFiles: CrossSpaceCopyFile[] = [];
    let childDirArtifacts: CrossSpaceCopyArtifactBundle[] = [];
    let rootSourceRaw: string | undefined;
    let rootFileBase64: string | undefined;
    let rootSidecarText: string | undefined;
    const isSubtreeRoot = source.isIndex && includeChildren;

    if (isSubtreeRoot) {
      const srcDirAbs = path.dirname(source.absPath);
      const sub = await collectFilteredSubtree({
        sourceRootAbs,
        srcDirAbs,
        excludedRelPaths,
        skipAgentFolder: scope.skipAgentFolder,
        entryIdByRelPath,
      });
      files = sub.files;
      artifacts = sub.artifacts;
      for (const id of sub.collectedSourceIds) collectedSourceIds.add(id);
    } else {
      if (source.kind === 'doc') {
        rootSourceRaw = await spaceFs.readTextFileOptional(source.absPath);
      } else if (source.kind === 'artifact') {
        const bundleFiles = await collectBundleFiles(source.absPath);
        artifacts = [{ relPath: '', sourceRelPath: source.relPath, sourcePageId: source.id, files: bundleFiles }];
      } else {
        const bytes = await spaceFs.readFile(source.absPath);
        rootFileBase64 = bytes.toString('base64');
      }
      if (propsSidecar.usesSidecar(source.kind)) {
        rootSidecarText = (await propsSidecar.readSidecarText(sourceRootAbs, source.relPath)) ?? undefined;
      }
      if (includeChildren && !source.isIndex) {
        const childStem = storage.relPathStem(source.relPath, source.kind);
        const childSrcDirAbs = path.join(path.dirname(source.absPath), childStem);
        if (await isRepoDirectory(childSrcDirAbs)) {
          hasChildDir = true;
          const sub = await collectFilteredSubtree({
            sourceRootAbs,
            srcDirAbs: childSrcDirAbs,
            excludedRelPaths,
            skipAgentFolder: scope.skipAgentFolder,
            entryIdByRelPath,
          });
          childDirFiles = sub.files;
          childDirArtifacts = sub.artifacts;
          for (const id of sub.collectedSourceIds) collectedSourceIds.add(id);
        }
      }
    }

    const idsArr = [...collectedSourceIds];
    const restrictedRows =
      idsArr.length > 0
        ? await query<{ page_id: string }>('SELECT page_id FROM page_access WHERE page_id = ANY($1::text[])', [idsArr])
        : [];
    const restrictedSourceIds = restrictedRows.map((r) => r.page_id);

    const ancestorRestriction = await poolQueryOne<{ page_id: string }>(
      `SELECT page_id FROM (${restrictionChainSql('$1')}) r WHERE r.page_id <> $1 LIMIT 1`,
      [source.id],
    );

    return {
      sourceSpace: source.space,
      sourcePageId: source.id,
      sourceKind: source.kind,
      sourceIsIndex: source.isIndex,
      sourceRelPath: source.relPath,
      sourceTitle: source.title,
      ...(source.explicitStatus ? { sourceExplicitStatus: source.explicitStatus } : {}),
      ...(source.icon ? { sourceIcon: source.icon } : {}),
      ...(source.cover ? { sourceCover: source.cover } : {}),
      ...(liveContent !== undefined ? { liveContent } : {}),
      ...(rootSourceRaw !== undefined ? { rootSourceRaw } : {}),
      ...(rootFileBase64 !== undefined ? { rootFileBase64 } : {}),
      ...(rootSidecarText !== undefined ? { rootSidecarText } : {}),
      isSubtreeRoot,
      files,
      artifacts,
      hasChildDir,
      childDirFiles,
      childDirArtifacts,
      restrictedSourceIds,
      rootRestrictedByAncestor: ancestorRestriction !== undefined,
    };
  });
}

function copyStemForPayload(payload: CrossSpaceCopyPayload): string {
  if (payload.sourceKind === 'pdf' || payload.sourceKind === 'office') {
    const base = path.posix.basename(payload.sourceRelPath);
    const dot = base.lastIndexOf('.');
    return dot > 0 ? base.slice(0, dot) : base;
  }
  return payload.sourceTitle;
}

function extensionForPayload(payload: CrossSpaceCopyPayload): string {
  switch (payload.sourceKind) {
    case 'board':
      return '.excalidraw.svg';
    case 'table':
      return '.table.md';
    case 'form':
      return '.form.md';
    case 'pdf':
      return '.pdf';
    case 'office':
      return `.${officeFormat(payload.sourceRelPath)}`;
    case 'canvas':
      return '.canvas';
    case 'base':
      return '.base';
    case 'artifact':
      return ARTIFACT_DIR_SUFFIX;
    default:
      return docExtOf(payload.sourceRelPath) || '.md';
  }
}

function numericOrder(raw: unknown): number | undefined {
  return typeof raw === 'number' && Number.isFinite(raw) ? raw : undefined;
}

function validStringField(raw: unknown): string | undefined {
  return typeof raw === 'string' && raw.trim() ? raw.trim() : undefined;
}

async function writeRewrittenPageBytes(opts: {
  storage: typeof import('../storage.js');
  toSpace: string;
  destAbs: string;
  kind: PageKind;
  newId: string;
  bytes: Buffer;
  keepOrder: boolean;
  overrideContent?: string;
}): Promise<void> {
  const { storage, toSpace, destAbs, kind, newId, bytes, keepOrder, overrideContent } = opts;
  if (kind === 'doc') {
    const raw = bytes.toString('utf8');
    const parsed = matter(raw);
    const light = storage.isLightFootprintSpace(toSpace);
    if (light) await storage.claimPageId(destAbs, newId);
    const out = mergeFrontmatter(
      raw,
      {
        id: light ? null : newId,
        order: keepOrder ? numericOrder(parsed.data.order) : undefined,
        status: validStringField(parsed.data.status),
        icon: validStringField(parsed.data.icon),
        cover: validStringField(parsed.data.cover),
      },
      overrideContent ?? parsed.content,
    );
    await spaceFs.writeFileAtomic(destAbs, out);
  } else if (kind === 'table') {
    const raw = overrideContent ?? bytes.toString('utf8');
    const parsedFm = matter(raw);
    const parsed = parseTableFile(raw);
    if (isTableParseError(parsed)) throw badRequest(`cannot copy an invalid data table: ${parsed.message}`);
    const out = storage.withTablePageFields(
      serializeTableFile({ ...parsed, meta: { ...parsed.meta, id: newId } }),
      keepOrder ? numericOrder(parsedFm.data.order) : undefined,
      validStringField(parsedFm.data.icon),
      raw,
    );
    await spaceFs.writeFileAtomic(destAbs, out);
  } else if (kind === 'form') {
    const raw = overrideContent ?? bytes.toString('utf8');
    const parsedFm = matter(raw);
    const parsed = parseFormFile(raw);
    if (isFormParseError(parsed)) throw badRequest(`cannot copy an invalid form: ${parsed.message}`);
    const out = storage.withTablePageFields(
      serializeFormFile({ ...parsed, meta: { ...parsed.meta, id: newId } }),
      keepOrder ? numericOrder(parsedFm.data.order) : undefined,
      validStringField(parsedFm.data.icon),
      raw,
    );
    await spaceFs.writeFileAtomic(destAbs, out);
  } else if (kind === 'pdf' || kind === 'office' || kind === 'canvas' || kind === 'base' || kind === 'artifact') {
    await storage.claimPageId(destAbs, newId);
    await spaceFs.writeFileAtomic(destAbs, bytes);
  } else {
    const raw = bytes.toString('utf8');
    const out = keepOrder
      ? storage.withBoardId(raw, newId)
      : storage.withBoardHeader(raw, newId, undefined, undefined, undefined);
    await spaceFs.writeFileAtomic(destAbs, out);
  }
}

const FORBIDDEN_COPY_SEGMENTS = new Set(['.git', '.folio', '.agent']);

/**
 * Validates that a relative path carried in a cross-space copy payload stays strictly inside
 * `baseDir` and never writes into `.git`, `.folio`, `.agent`, or traverses parent directories.
 * `allowAgentRoot`: a copied space home page brings the `.agent` folder next to it along (only for those who may read
 * it, see collectFilteredSubtree), into the copy's own new directory.
 */
export function assertSafeCopyRelPath(rel: string, baseDir: string, opts: { allowAgentRoot?: boolean } = {}): string {
  if (!rel || rel.includes('\0') || rel.includes('\\') || rel.startsWith('/')) {
    throw badRequest(`invalid copy relative path: "${rel}"`);
  }
  const segments = rel.split('/');
  for (const [i, seg] of segments.entries()) {
    if (opts.allowAgentRoot && i === 0 && seg === AGENT_FOLDER && segments.length > 1) continue;
    if (!seg || seg === '.' || seg === '..' || FORBIDDEN_COPY_SEGMENTS.has(seg.toLowerCase())) {
      throw badRequest(`invalid copy path segment in "${rel}"`);
    }
  }
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(resolvedBase, ...segments);
  if (!resolvedTarget.startsWith(resolvedBase + path.sep)) {
    throw badRequest(`copy path escapes destination root: "${rel}"`);
  }
  return resolvedTarget;
}

async function writeSidecarIfPresent(toSpaceRoot: string, pageRelPath: string, sidecarText: string | undefined): Promise<void> {
  if (sidecarText === undefined) return;
  await propsSidecar.putSidecarText(toSpaceRoot, pageRelPath, sidecarText);
}

/** The pages of a payload folder that goes to `destDirRel`, each with a fresh id. Every path is checked: a refused payload leaves nothing behind. */
function planSubtreePayload(files: CrossSpaceCopyFile[], artifacts: CrossSpaceCopyArtifactBundle[], destDirRel: string, destDirAbs: string, opts: { allowAgentRoot?: boolean } = {}): PlannedCopy[] {
  for (const { relPath } of [...files, ...artifacts]) if (relPath) assertSafeCopyRelPath(relPath, destDirAbs, opts);
  const pages = [...files.filter((file) => pageFileKindFromName(path.posix.basename(file.relPath))), ...artifacts];
  return pages.map((page) => ({ sourceId: page.sourcePageId, copyId: ulid(), path: page.relPath ? `${destDirRel}/${page.relPath}` : destDirRel }));
}

async function writeSubtreePayload(opts: {
  storage: typeof import('../storage.js');
  toSpace: string;
  destDirAbs: string;
  destDirRel: string;
  /** planSubtreePayload */
  pages: PlannedCopy[];
  files: CrossSpaceCopyFile[];
  artifacts: CrossSpaceCopyArtifactBundle[];
  rootSourceRelPath?: string;
  rootOverrideContent?: string;
  allowAgentRoot?: boolean;
}): Promise<void> {
  const { storage } = opts;
  const toSpaceRoot = storage.getSpaceDir(opts.toSpace);
  const safePath = (rel: string): string => assertSafeCopyRelPath(rel, opts.destDirAbs, { allowAgentRoot: opts.allowAgentRoot });
  await spaceFs.mkdir(opts.destDirAbs, { recursive: true });
  const idAt = new Map(opts.pages.map((page) => [page.path, page.copyId]));
  const destRelOf = (relPath: string): string => (relPath ? `${opts.destDirRel}/${relPath}` : opts.destDirRel);

  // The pages first: an attachment never lies there before the pages that close it.
  for (const file of [...opts.files].sort((a, b) => Number(idAt.has(destRelOf(b.relPath))) - Number(idAt.has(destRelOf(a.relPath))))) {
    const destAbs = safePath(file.relPath);
    await spaceFs.mkdir(path.dirname(destAbs), { recursive: true });
    const bytes = Buffer.from(file.contentBase64, 'base64');
    const kind = pageFileKindFromName(path.posix.basename(file.relPath));
    if (kind) {
      const destRel = destRelOf(file.relPath);
      const isRootFile = opts.rootSourceRelPath !== undefined && file.sourceRelPath === opts.rootSourceRelPath;
      await writeRewrittenPageBytes({
        storage,
        toSpace: opts.toSpace,
        destAbs,
        kind,
        newId: idAt.get(destRel)!,
        bytes,
        keepOrder: !isRootFile,
        overrideContent: isRootFile ? opts.rootOverrideContent : undefined,
      });
      await writeSidecarIfPresent(toSpaceRoot, destRel, file.sidecarText);
    } else {
      await spaceFs.writeFileAtomic(destAbs, bytes);
    }
  }

  for (const bundle of opts.artifacts) {
    const bundleDirAbs = bundle.relPath ? safePath(bundle.relPath) : opts.destDirAbs;
    await spaceFs.mkdir(bundleDirAbs, { recursive: true });
    await storage.claimPageId(bundleDirAbs, idAt.get(destRelOf(bundle.relPath))!);
    for (const f of bundle.files) {
      const targetAbs = assertSafeCopyRelPath(f.relPath, bundleDirAbs);
      await spaceFs.mkdir(path.dirname(targetAbs), { recursive: true });
      await spaceFs.writeFileAtomic(targetAbs, Buffer.from(f.contentBase64, 'base64'));
    }
  }
}

/**
 * Materializes a `CrossSpaceCopyPayload` on the DESTINATION space owner.
 * Touches ONLY `toSpace` via `spaceFs` (zero reads of `payload.sourceSpace` on disk).
 */
export async function materializeCrossSpaceCopy(
  payload: CrossSpaceCopyPayload,
  toSpace: string,
  toParentPathRaw: string,
  actorId: string,
): Promise<PageMeta> {
  const storage = await import('../storage.js');
  if (!(await storage.spaceExists(toSpace))) throw notFound('space');
  const restrictedSet = new Set(payload.restrictedSourceIds);

  return withSpaceLock(toSpace, async () => {
    await storage.requireSettled(toSpace);
    const toParentPath = await storage.copyParentDir(toSpace, toParentPathRaw);
    const toSpaceRoot = storage.getSpaceDir(toSpace);

    return storage.removedOnFailure(toSpace, toParentPath, async (created, ruled) => {
    let copiedRootId = '';
    let pages: PlannedCopy[];
    const closeFirst = () =>
      storage.closeCopiesFirst(
        {
          fromSpace: payload.sourceSpace,
          toSpace,
          actorId,
          rootSourceId: payload.sourcePageId,
          pages,
          known: [...restrictedSet, ...(payload.rootRestrictedByAncestor ? [payload.sourcePageId] : [])],
        },
        ruled,
      );

    if (payload.isSubtreeRoot) {
      const stem = translitSlug(copyStemForPayload(payload));
      const uniqueDirRel = await storage.uniqueRelPath(toSpace, toParentPath, stem, '');
      const destDirAbs = path.join(toSpaceRoot, uniqueDirRel);
      pages = planSubtreePayload(payload.files, payload.artifacts, uniqueDirRel, destDirAbs, { allowAgentRoot: true });
      const rootAt = payload.files.find((file) => file.sourceRelPath === payload.sourceRelPath)?.relPath;
      const root = pages.find((page) => page.path === `${uniqueDirRel}/${rootAt}`);
      if (!root) throw badRequest('the copied page is missing from the copy');
      copiedRootId = root.copyId;
      await closeFirst();
      await storage.makeCopyDir(toSpace, uniqueDirRel, created);
      await writeSubtreePayload({
        storage,
        toSpace,
        destDirAbs,
        destDirRel: uniqueDirRel,
        pages,
        files: payload.files,
        artifacts: payload.artifacts,
        rootSourceRelPath: payload.sourceRelPath,
        rootOverrideContent: payload.liveContent,
        allowAgentRoot: true,
      });
      await storage.scanPaths(toSpace, { dirs: [uniqueDirRel] });
      if (!(await storage.getEntry(copiedRootId))) await storage.scanSpace(toSpace);
    } else {
      copiedRootId = ulid();
      const stem = translitSlug(copyStemForPayload(payload));
      const ext = extensionForPayload(payload);
      const relPath = await storage.uniqueRelPath(toSpace, toParentPath, stem, ext, payload.hasChildDir);
      const destAbs = path.join(toSpaceRoot, relPath);
      const copiedChildDirRel = payload.hasChildDir ? path.posix.join(path.posix.dirname(relPath), storage.relPathStem(relPath, payload.sourceKind)) : undefined;
      const destChildDirAbs = copiedChildDirRel ? path.join(toSpaceRoot, copiedChildDirRel) : '';
      const children = copiedChildDirRel ? planSubtreePayload(payload.childDirFiles, payload.childDirArtifacts, copiedChildDirRel, destChildDirAbs) : [];
      pages = [{ sourceId: payload.sourcePageId, copyId: copiedRootId, path: relPath }, ...children];
      await closeFirst();
      if (payload.sourceKind === 'artifact') await storage.makeCopyDir(toSpace, relPath, created);
      else created.push(relPath);

      if (payload.sourceKind === 'doc') {
        const body = payload.liveContent ?? '';
        const light = storage.isLightFootprintSpace(toSpace);
        if (light) await storage.claimPageId(destAbs, copiedRootId);
        const out = mergeFrontmatter(
          payload.rootSourceRaw,
          {
            id: light ? null : copiedRootId,
            status: payload.sourceExplicitStatus,
            icon: payload.sourceIcon,
            cover: payload.sourceCover,
          },
          body,
        );
        await spaceFs.writeFileAtomic(destAbs, out);
      } else if (payload.sourceKind === 'artifact') {
        await storage.claimPageId(destAbs, copiedRootId);
        const rootBundle = payload.artifacts[0];
        if (rootBundle) {
          for (const f of rootBundle.files) {
            const targetAbs = assertSafeCopyRelPath(f.relPath, destAbs);
            await spaceFs.mkdir(path.dirname(targetAbs), { recursive: true });
            await spaceFs.writeFileAtomic(targetAbs, Buffer.from(f.contentBase64, 'base64'));
          }
        }
      } else if (payload.sourceKind === 'board') {
        const raw = Buffer.from(payload.rootFileBase64 ?? '', 'base64').toString('utf8');
        await spaceFs.writeFileAtomic(
          destAbs,
          storage.withBoardHeader(raw, copiedRootId, undefined, payload.sourceTitle, payload.sourceIcon),
        );
      } else {
        const bytes = Buffer.from(payload.rootFileBase64 ?? '', 'base64');
        await writeRewrittenPageBytes({
          storage,
          toSpace,
          destAbs,
          kind: payload.sourceKind,
          newId: copiedRootId,
          bytes,
          keepOrder: false,
          overrideContent: payload.liveContent,
        });
      }

      await writeSidecarIfPresent(toSpaceRoot, relPath, payload.rootSidecarText);

      if (copiedChildDirRel) {
        await storage.makeCopyDir(toSpace, copiedChildDirRel, created);
        await writeSubtreePayload({
          storage,
          toSpace,
          destDirAbs: destChildDirAbs,
          destDirRel: copiedChildDirRel,
          pages: children,
          files: payload.childDirFiles,
          artifacts: payload.childDirArtifacts,
        });
      }

      await storage.scanPaths(toSpace, { files: [relPath], dirs: copiedChildDirRel ? [copiedChildDirRel] : [] });
      if (!(await storage.getEntry(copiedRootId))) await storage.scanSpace(toSpace);
    }

    // Preserve page restrictions on the destination copies (owned solely by actorId, zero inherited grants), in place of
    // the rules that closed them while they were written.
    const restrictIds = new Set<string>();
    if (payload.rootRestrictedByAncestor) restrictIds.add(copiedRootId);
    for (const page of pages) {
      if (page.sourceId && restrictedSet.has(page.sourceId)) restrictIds.add(page.copyId);
    }
    if (ruled.length > 0 || restrictIds.size > 0) {
      await spaceTx(toSpace, async () => {
        await storage.dropCopyRules(ruled);
        await query(
          `INSERT INTO page_access (page_id, owner_id)
           SELECT c.id, $2::uuid
             FROM pages_index c
            WHERE c.id = ANY($1::text[])
           ON CONFLICT (page_id) DO NOTHING`,
          [[...restrictIds], actorId],
        );
      });
    }

    return storage.toPageMeta(await storage.requireEntry(copiedRootId));
    });
  });
}

// ---------------------------------------------------------------------------
// Internal RPC Route Registration (mounted ONLY on internal mTLS server)
// ---------------------------------------------------------------------------

export interface OwnedSpaceLeaseInfo {
  term: bigint;
  generation: number;
}

export interface InternalRpcRouteDeps {
  /**
   * Returns `{ term, generation }` iff this pod currently owns `space` in `'owned'` state
   * (NOT `'draining'` and NOT unowned). Returning `null` responds with `421 Misdirected Request`.
   */
  getOwnedSpaceLease: (space: string) => OwnedSpaceLeaseInfo | null;
  enterInFlight?: (space: string) => boolean;
  leaveInFlight?: (space: string) => void;
}

async function runInsideOwnedSpace<T>(
  deps: InternalRpcRouteDeps,
  space: string,
  fn: () => Promise<T>,
): Promise<{ ok: true; value: T } | { ok: false; misdirected: true }> {
  const lease = deps.getOwnedSpaceLease(space);
  if (!lease) return { ok: false, misdirected: true };
  if (deps.enterInFlight && !deps.enterInFlight(space)) {
    return { ok: false, misdirected: true };
  }
  try {
    const value = await runWithSpaceContext({ kind: 'space', space, term: lease.term, generation: lease.generation }, fn);
    return { ok: true, value };
  } finally {
    deps.leaveInFlight?.(space);
  }
}

export function registerInternalRpcRoutes(internalApp: FastifyInstance, deps: InternalRpcRouteDeps): void {
  // 1. POST /internal/rpc/mcp (headroom above MCP_MAX_BODY_BYTES for RPC wrapper envelope)
  internalApp.post('/internal/rpc/mcp', { bodyLimit: MCP_MAX_BODY_BYTES + 1024 * 1024 }, async (request, reply) => {
    const meta = getInternalRequestMeta(request);
    if (!meta) return reply.status(401).send({ error: 'unauthorized', reason: 'missing_internal_meta' });

    const body = (request.body ?? {}) as {
      kind?: 'tool' | 'prompt';
      space?: unknown;
      tool?: unknown;
      args?: unknown;
      name?: unknown;
      origin?: unknown;
    };
    if (typeof body.space !== 'string' || !body.space.trim()) {
      return reply.status(400).send({ error: 'bad_request', reason: 'missing_space' });
    }
    const space = body.space.trim();
    const kind = body.kind === 'prompt' ? 'prompt' : 'tool';

    if (kind === 'tool' && (typeof body.tool !== 'string' || !body.tool.trim())) {
      return reply.status(400).send({ error: 'bad_request', reason: 'missing_tool' });
    }
    if (kind === 'prompt' && (typeof body.name !== 'string' || !body.name.trim())) {
      return reply.status(400).send({ error: 'bad_request', reason: 'missing_prompt_name' });
    }

    // Ownership check FIRST (returns 421 before touching actor state if misdirected).
    if (!deps.getOwnedSpaceLease(space)) {
      return sendMisdirected(reply);
    }

    const rawActor = typeof request.headers['x-folio-actor'] === 'string' ? request.headers['x-folio-actor'] : undefined;
    const serialized = decodeRpcActorHeader(rawActor);
    if (!serialized) {
      return reply.status(401).send({ error: 'unauthorized', reason: 'invalid_actor_header' });
    }
    const reconstructed = await reconstructRpcActorFromPg(serialized, meta.senderPod);
    if (!reconstructed.ok) {
      return reply.status(401).send({ error: 'unauthorized', reason: reconstructed.reason });
    }
    if (reconstructed.kind !== 'mcp') {
      // MCP never accepts session cookies (AGENTS.md invariant).
      return reply.status(401).send({ error: 'unauthorized', reason: 'session_not_allowed_on_mcp' });
    }

    const origin = typeof body.origin === 'string' ? body.origin : undefined;
    const toolArgs = (body.args && typeof body.args === 'object' ? body.args : {}) as Record<string, unknown>;
    const mcpMod = await import('../mcp.js');
    const isMutatingTool = kind === 'tool' && mcpMod.MCP_WRITE_TOOL_NAMES.has(body.tool as string);

    // Verify space-scoped resolver and bind target argument's authoritative space to `body.space` before execution.
    if (kind === 'tool') {
      const toolName = body.tool as string;
      const spec = Object.hasOwn(mcpMod.MCP_TOOL_SPACE_RESOLVERS, toolName)
        ? mcpMod.MCP_TOOL_SPACE_RESOLVERS[toolName]
        : undefined;
      if (!spec || spec.kind === 'none' || spec.kind === 'creating') {
        return reply.status(400).send({ error: 'bad_request', reason: 'tool_not_space_scoped' });
      }
      if (spec.kind === 'space') {
        const argSpace = typeof toolArgs[spec.arg] === 'string' ? (toolArgs[spec.arg] as string).trim() : '';
        if (argSpace && argSpace !== space) return sendMisdirected(reply, 'target_space_mismatch');
      } else if (spec.kind === 'page') {
        const pageId = typeof toolArgs[spec.arg] === 'string' ? (toolArgs[spec.arg] as string).trim() : '';
        if (pageId.startsWith('dir:')) {
          return reply.status(400).send({ error: 'bad_request', reason: 'invalid_page_id' });
        }
        if (pageId) {
          const storage = await import('../storage.js');
          const entry = await storage.getEntry(pageId);
          if (entry && entry.space !== space) return sendMisdirected(reply, 'target_space_mismatch');
        }
      } else if (spec.kind === 'thread') {
        const threadId = typeof toolArgs[spec.arg] === 'string' ? (toolArgs[spec.arg] as string).trim() : '';
        if (threadId) {
          const [commentStore, storage] = await Promise.all([import('../comments.js'), import('../storage.js')]);
          const thread = await commentStore.getThread(threadId);
          const entry = thread && !thread.pageId.startsWith('dir:') ? await storage.getEntry(thread.pageId) : undefined;
          if (entry && entry.space !== space) return sendMisdirected(reply, 'target_space_mismatch');
        }
      } else if (spec.kind === 'skill') {
        const ref = typeof toolArgs[spec.arg] === 'string' ? (toolArgs[spec.arg] as string).trim() : '';
        if (ref && reconstructed.actor.publicSpace === undefined) {
          const { findSkill, listTeamSkills } = await import('../mcpSkills.js');
          const allSkills = await listTeamSkills(reconstructed.actor.user);
          const confined = reconstructed.actor.confineSpace !== undefined
            ? allSkills.filter((s) => s.space === reconstructed.actor.confineSpace)
            : allSkills;
          const found = findSkill(confined, ref);
          if (!('error' in found) && found.skill.space !== space) {
            return sendMisdirected(reply, 'target_space_mismatch');
          }
        }
      }
    } else if (reconstructed.actor.publicSpace === undefined) {
      const { findSkill, listTeamSkills } = await import('../mcpSkills.js');
      const allSkills = await listTeamSkills(reconstructed.actor.user);
      const confined = reconstructed.actor.confineSpace !== undefined
        ? allSkills.filter((s) => s.space === reconstructed.actor.confineSpace)
        : allSkills;
      const found = findSkill(confined, body.name as string);
      if (!('error' in found) && found.skill.space !== space) {
        return sendMisdirected(reply, 'target_space_mismatch');
      }
    }

    let executionStarted = false;
    try {
      const outcome = await runInsideOwnedSpace(deps, space, async () => {
        let ownershipLostErr: SpaceOwnershipLostError | null = null;
        const mcpServer = mcpMod.buildFolioMcpServer(reconstructed.actor, {
          origin,
          isInternalRpc: true,
          onOwnershipLost: (err) => {
            ownershipLostErr = err;
          },
        });
        const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
        const client = new Client({ name: 'folio-internal-rpc', version: '1.0.0' });
        await Promise.all([client.connect(clientTransport), mcpServer.connect(serverTransport)]);
        try {
          executionStarted = true;
          if (kind === 'prompt') {
            const result = await client.getPrompt({ name: body.name as string });
            if (ownershipLostErr) throw ownershipLostErr;
            return { kind: 'prompt' as const, result };
          }
          const result = await client.callTool({
            name: body.tool as string,
            arguments: toolArgs,
          });
          if (ownershipLostErr) throw ownershipLostErr;
          return { kind: 'tool' as const, result };
        } finally {
          await client.close().catch(() => undefined);
          await mcpServer.close().catch(() => undefined);
        }
      });

      if (!outcome.ok) return sendMisdirected(reply);
      return reply.status(200).send({ ok: true, result: outcome.value.result });
    } catch (err) {
      if (err instanceof SpaceOwnershipLostError) {
        // Once a mutating tool started executing, never return 421 (which callers retry).
        if (isMutatingTool && executionStarted) {
          return reply
            .status(503)
            .header('Retry-After', '2')
            .send({ ok: false, error: 'service_unavailable', reason: 'space_ownership_lost' });
        }
        return sendMisdirected(reply, 'space_ownership_lost');
      }
      if (err instanceof HttpError) {
        return reply.status(err.status).send({ ok: false, error: err.message });
      }
      const message = err instanceof Error ? err.message : 'mcp tool execution failed';
      return reply.status(200).send({ ok: false, error: message });
    }
  });

  // 2. POST /internal/rpc/spaces/:space/copy-payload
  internalApp.post('/internal/rpc/spaces/:space/copy-payload', async (request, reply) => {
    const meta = getInternalRequestMeta(request);
    if (!meta) return reply.status(401).send({ error: 'unauthorized', reason: 'missing_internal_meta' });

    const { space } = request.params as { space: string };
    const body = (request.body ?? {}) as { pageId?: unknown; includeChildren?: unknown };
    if (typeof body.pageId !== 'string' || !body.pageId.trim()) {
      return reply.status(400).send({ error: 'bad_request', reason: 'missing_page_id' });
    }
    const pageId = body.pageId.trim();
    if (pageId.startsWith('dir:')) {
      return reply.status(400).send({ error: 'bad_request', reason: 'invalid_page_id' });
    }
    const includeChildren = body.includeChildren !== false;

    if (!deps.getOwnedSpaceLease(space)) {
      return sendMisdirected(reply);
    }

    const rawActor = typeof request.headers['x-folio-actor'] === 'string' ? request.headers['x-folio-actor'] : undefined;
    const serialized = decodeRpcActorHeader(rawActor);
    if (!serialized) {
      return reply.status(401).send({ error: 'unauthorized', reason: 'invalid_actor_header' });
    }
    // /api/pages/:id/copy accepts only cookie sessions or PATs — never OAuth, external-jwt, or assistant actors.
    if (serialized.authKind !== 'session' && serialized.authKind !== 'pat') {
      return reply.status(401).send({ error: 'unauthorized', reason: 'auth_kind_not_allowed_on_copy_payload' });
    }
    const reconstructed = await reconstructRpcActorFromPg(serialized, meta.senderPod);
    if (!reconstructed.ok) {
      return reply.status(401).send({ error: 'unauthorized', reason: reconstructed.reason });
    }
    if (reconstructed.kind === 'mcp' && !reconstructed.actor.scopes.includes('read')) {
      return reply.status(401).send({ error: 'unauthorized', reason: 'pat_missing_read_scope' });
    }
    const user = reconstructed.kind === 'session' ? reconstructed.user : reconstructed.actor.user;

    try {
      const outcome = await runInsideOwnedSpace(deps, space, async () => {
        const storage = await import('../storage.js');
        const entry = await storage.getEntry(pageId);
        if (!entry || entry.space !== space) throw notFound('page');
        const role = await session.effectivePageRole(user, entry);
        if (!session.roleAtLeast(role, 'viewer')) throw notFound('page');
        return collectCrossSpaceCopyPayload(entry, user, includeChildren);
      });

      if (!outcome.ok) return sendMisdirected(reply);
      return reply.status(200).send({ ok: true, payload: outcome.value });
    } catch (err) {
      if (err instanceof SpaceOwnershipLostError) return sendMisdirected(reply, 'space_ownership_lost');
      if (err instanceof HttpError) {
        return reply.status(err.status).send({
          ok: false,
          error: err.message,
          ...(err.code ? { code: err.code } : {}),
          ...(err.retryAfter !== undefined ? { retryAfter: err.retryAfter } : {}),
        });
      }
      throw err;
    }
  });

  // 3. POST /internal/rpc/spaces/:space/chat-card
  internalApp.post('/internal/rpc/spaces/:space/chat-card', async (request, reply) => {
    const meta = getInternalRequestMeta(request);
    if (!meta) return reply.status(401).send({ error: 'unauthorized', reason: 'missing_internal_meta' });

    const { space } = request.params as { space: string };
    const body = (request.body ?? {}) as { rawUrl?: unknown; target?: unknown };
    if (typeof body.rawUrl !== 'string' || !body.target || typeof body.target !== 'object' || Array.isArray(body.target)) {
      return reply.status(400).send({ error: 'bad_request', reason: 'invalid_chat_card_request' });
    }
    const rawTarget = body.target as Record<string, unknown>;
    const targetType = rawTarget.type;
    if (targetType !== 'page' && targetType !== 'space' && targetType !== 'share' && targetType !== 'public') {
      return reply.status(400).send({ error: 'bad_request', reason: 'invalid_target_type' });
    }

    if (!deps.getOwnedSpaceLease(space)) {
      return sendMisdirected(reply);
    }

    // chat-card accepts ONLY `session` actors (or anonymous for share/public), rejecting all other authKinds.
    let viewer: User | null = null;
    const rawActor = typeof request.headers['x-folio-actor'] === 'string' ? request.headers['x-folio-actor'] : undefined;
    if (targetType === 'page' || targetType === 'space' || rawActor !== undefined) {
      const serialized = decodeRpcActorHeader(rawActor);
      if (!serialized) {
        return reply.status(401).send({ error: 'unauthorized', reason: 'invalid_actor_header' });
      }
      if (serialized.authKind !== 'session') {
        return reply.status(401).send({ error: 'unauthorized', reason: 'auth_kind_not_allowed_on_chat_card' });
      }
      const reconstructed = await reconstructRpcActorFromPg(serialized, meta.senderPod);
      if (!reconstructed.ok || reconstructed.kind !== 'session') {
        return reply.status(401).send({ error: 'unauthorized', reason: reconstructed.ok ? 'invalid_actor_kind' : reconstructed.reason });
      }
      viewer = reconstructed.user;
    }

    // Validate full target shape and bind target's authoritative PG space to `:space`.
    let validatedTarget: FolioTarget;
    if (targetType === 'space') {
      if (!isNonEmptyString(rawTarget.space)) {
        return reply.status(400).send({ error: 'bad_request', reason: 'invalid_space_target' });
      }
      if (rawTarget.space !== space) {
        return sendMisdirected(reply, 'target_space_mismatch');
      }
      validatedTarget = { type: 'space', space };
    } else if (targetType === 'page') {
      if (!isNonEmptyString(rawTarget.pageId) || !isNonEmptyString(rawTarget.space) || rawTarget.pageId.startsWith('dir:')) {
        return reply.status(400).send({ error: 'bad_request', reason: 'invalid_page_target' });
      }
      const storage = await import('../storage.js');
      const entry = await storage.getEntry(rawTarget.pageId);
      if (!entry) {
        return reply.status(200).send({ ok: true, card: { status: 'noaccess', url: body.rawUrl } });
      }
      if (entry.space !== space) {
        return sendMisdirected(reply, 'target_space_mismatch');
      }
      validatedTarget = { type: 'page', space, pageId: rawTarget.pageId };
    } else if (targetType === 'share') {
      if (!isNonEmptyString(rawTarget.token)) {
        return reply.status(400).send({ error: 'bad_request', reason: 'invalid_share_target' });
      }
      if (rawTarget.pageId !== undefined && !isNonEmptyString(rawTarget.pageId)) {
        return reply.status(400).send({ error: 'bad_request', reason: 'invalid_share_page_id' });
      }
      const { resolveShareScope } = await import('../export/shareScope.js');
      const scope = await resolveShareScope(rawTarget.token).catch(() => undefined);
      if (!scope) {
        return reply.status(200).send({ ok: true, card: { status: 'noaccess', url: body.rawUrl } });
      }
      if (scope.root.space !== space) {
        return sendMisdirected(reply, 'target_space_mismatch');
      }
      validatedTarget = {
        type: 'share',
        token: rawTarget.token,
        ...(rawTarget.pageId !== undefined ? { pageId: rawTarget.pageId } : {}),
      };
    } else {
      if (typeof rawTarget.hostMode !== 'boolean') {
        return reply.status(400).send({ error: 'bad_request', reason: 'invalid_public_target' });
      }
      if (rawTarget.pageId !== undefined && !isNonEmptyString(rawTarget.pageId)) {
        return reply.status(400).send({ error: 'bad_request', reason: 'invalid_public_page_id' });
      }
      const { getPublicSpace } = await import('../publicSites.js');
      const freshSite = await getPublicSpace(space);
      if (!freshSite) {
        return reply.status(200).send({ ok: true, card: { status: 'noaccess', url: body.rawUrl } });
      }
      validatedTarget = {
        type: 'public',
        site: freshSite,
        hostMode: rawTarget.hostMode,
        ...(rawTarget.pageId !== undefined ? { pageId: rawTarget.pageId } : {}),
      };
    }

    try {
      const outcome = await runInsideOwnedSpace(deps, space, async () => {
        const { buildCardForTarget } = await import('../integrations/chat/card.js');
        return buildCardForTarget(body.rawUrl as string, validatedTarget, viewer, { isInternalRpc: true });
      });

      if (!outcome.ok) return sendMisdirected(reply);
      return reply.status(200).send({ ok: true, card: outcome.value });
    } catch (err) {
      if (err instanceof SpaceOwnershipLostError) return sendMisdirected(reply, 'space_ownership_lost');
      if (err instanceof HttpError) {
        return reply.status(err.status).send({
          ok: false,
          error: err.message,
          ...(err.code ? { code: err.code } : {}),
          ...(err.retryAfter !== undefined ? { retryAfter: err.retryAfter } : {}),
        });
      }
      throw err;
    }
  });
}

// ---------------------------------------------------------------------------
// Internal RPC Client Helpers
// ---------------------------------------------------------------------------

export interface CallInternalMcpRpcOptions {
  space: string;
  tool: string;
  args: Record<string, unknown>;
  actor: McpActor;
  origin?: string;
  transport?: InternalRpcTransport;
  clientIdentity?: ClientIdentity;
}

export async function callInternalMcpRpc(opts: CallInternalMcpRpcOptions): Promise<CallToolResult> {
  const transport = opts.transport ?? activeTransport;
  if (!transport) {
    throw new Error('Internal RPC transport is not configured');
  }
  const serialized = serializeMcpActor(opts.actor);
  const actorHeader = encodeRpcActorHeader(serialized);
  const { MCP_WRITE_TOOL_NAMES } = await import('../mcp.js');
  const { callInternalRpcJson } = await import('./relay.js');
  const isMutating = MCP_WRITE_TOOL_NAMES.has(opts.tool);

  const res = await callInternalRpcJson<{ ok: boolean; result?: CallToolResult; error?: string; reason?: string }>({
    mtls: transport.mtls,
    coordinator: transport.coordinator,
    space: opts.space,
    path: '/internal/rpc/mcp',
    body: {
      kind: 'tool',
      space: opts.space,
      tool: opts.tool,
      args: opts.args,
      ...(opts.origin !== undefined ? { origin: opts.origin } : {}),
    },
    actorHeader,
    clientIdentity: opts.clientIdentity,
    idempotent: !isMutating,
    handoverTimeoutMs: transport.handoverTimeoutMs,
    requestTimeoutMs: transport.requestTimeoutMs,
    secretOverride: transport.secretOverride,
  });

  if (res.statusCode === 401) {
    throw new InternalRpcAuthError(res.data?.reason ?? 'unauthorized', `unauthorized (401): ${res.data?.reason ?? 'rejected by owner'}`);
  }
  if (res.statusCode === 503) {
    const { InternalRpcUnavailableError } = await import('./relay.js');
    throw new InternalRpcUnavailableError(res.data?.reason ?? 'owner_unavailable');
  }
  if (res.statusCode !== 200 || !res.data?.ok || !res.data.result) {
    const msg = res.data?.error ?? `internal MCP RPC failed (HTTP ${res.statusCode})`;
    return { content: [{ type: 'text', text: msg }], isError: true };
  }
  return res.data.result;
}

export interface CallInternalMcpPromptRpcOptions {
  space: string;
  name: string;
  actor: McpActor;
  origin?: string;
  transport?: InternalRpcTransport;
  clientIdentity?: ClientIdentity;
}

export async function callInternalMcpPromptRpc(opts: CallInternalMcpPromptRpcOptions): Promise<GetPromptResult> {
  const transport = opts.transport ?? activeTransport;
  if (!transport) {
    throw new Error('Internal RPC transport is not configured');
  }
  const serialized = serializeMcpActor(opts.actor);
  const actorHeader = encodeRpcActorHeader(serialized);
  const { callInternalRpcJson } = await import('./relay.js');

  const res = await callInternalRpcJson<{ ok: boolean; result?: GetPromptResult; error?: string; reason?: string }>({
    mtls: transport.mtls,
    coordinator: transport.coordinator,
    space: opts.space,
    path: '/internal/rpc/mcp',
    body: {
      kind: 'prompt',
      space: opts.space,
      name: opts.name,
      ...(opts.origin !== undefined ? { origin: opts.origin } : {}),
    },
    actorHeader,
    clientIdentity: opts.clientIdentity,
    idempotent: true,
    handoverTimeoutMs: transport.handoverTimeoutMs,
    requestTimeoutMs: transport.requestTimeoutMs,
    secretOverride: transport.secretOverride,
  });

  if (res.statusCode === 401) {
    throw new InternalRpcAuthError(res.data?.reason ?? 'unauthorized', `unauthorized (401): ${res.data?.reason ?? 'rejected by owner'}`);
  }
  if (res.statusCode !== 200 || !res.data?.ok || !res.data.result) {
    throw new Error(res.data?.error ?? `internal MCP prompt RPC failed (HTTP ${res.statusCode})`);
  }
  return res.data.result;
}

export interface FetchCrossSpaceCopyPayloadOptions {
  sourceSpace: string;
  pageId: string;
  includeChildren: boolean;
  actor: SerializedRpcActor;
  transport?: InternalRpcTransport;
  clientIdentity?: ClientIdentity;
}

export async function fetchCrossSpaceCopyPayload(opts: FetchCrossSpaceCopyPayloadOptions): Promise<CrossSpaceCopyPayload> {
  const transport = opts.transport ?? activeTransport;
  if (!transport) {
    throw new Error('Internal RPC transport is not configured');
  }
  const actorHeader = encodeRpcActorHeader(opts.actor);
  const { callInternalRpcJson } = await import('./relay.js');
  const res = await callInternalRpcJson<{
    ok: boolean;
    payload?: CrossSpaceCopyPayload;
    error?: string;
    code?: string;
    retryAfter?: number;
    reason?: string;
  }>({
    mtls: transport.mtls,
    coordinator: transport.coordinator,
    space: opts.sourceSpace,
    path: `/internal/rpc/spaces/${encodeURIComponent(opts.sourceSpace)}/copy-payload`,
    body: { pageId: opts.pageId, includeChildren: opts.includeChildren },
    actorHeader,
    clientIdentity: opts.clientIdentity,
    idempotent: true,
    handoverTimeoutMs: transport.handoverTimeoutMs,
    requestTimeoutMs: transport.requestTimeoutMs,
    secretOverride: transport.secretOverride,
  });

  if (res.statusCode === 401) {
    throw new InternalRpcAuthError(res.data?.reason ?? 'unauthorized');
  }
  if (res.statusCode === 404) {
    throw notFound('page');
  }
  if (res.statusCode === 403) {
    throw forbidden(res.data?.error ?? 'forbidden');
  }
  if (res.statusCode !== 200 || !res.data?.ok || !res.data.payload) {
    const err = new HttpError(res.statusCode >= 400 ? res.statusCode : 502, res.data?.error ?? 'cross-space copy RPC failed', res.data?.code);
    if (res.data?.retryAfter !== undefined) err.retryAfter = res.data.retryAfter;
    throw err;
  }
  return res.data.payload;
}

export interface FetchRemoteChatCardOptions {
  space: string;
  rawUrl: string;
  target: FolioTarget;
  viewer: User | null;
  transport?: InternalRpcTransport;
  clientIdentity?: ClientIdentity;
}

export async function fetchRemoteChatCard(opts: FetchRemoteChatCardOptions): Promise<ChatCardResult> {
  const transport = opts.transport ?? activeTransport;
  if (!transport) {
    throw new Error('Internal RPC transport is not configured');
  }
  const actorHeader = opts.viewer ? encodeRpcActorHeader(serializeSessionActor(opts.viewer.id)) : undefined;
  const { callInternalRpcJson } = await import('./relay.js');
  const res = await callInternalRpcJson<{
    ok: boolean;
    card?: ChatCardResult;
    error?: string;
    code?: string;
    retryAfter?: number;
    reason?: string;
  }>({
    mtls: transport.mtls,
    coordinator: transport.coordinator,
    space: opts.space,
    path: `/internal/rpc/spaces/${encodeURIComponent(opts.space)}/chat-card`,
    body: { rawUrl: opts.rawUrl, target: opts.target },
    actorHeader,
    clientIdentity: opts.clientIdentity,
    idempotent: true,
    handoverTimeoutMs: transport.handoverTimeoutMs,
    requestTimeoutMs: transport.requestTimeoutMs,
    secretOverride: transport.secretOverride,
  });

  if (res.statusCode === 401) {
    throw new InternalRpcAuthError(res.data?.reason ?? 'unauthorized');
  }
  if (res.statusCode !== 200 || !res.data?.ok || !res.data.card) {
    const err = new HttpError(res.statusCode >= 400 ? res.statusCode : 502, res.data?.error ?? 'remote chat card RPC failed', res.data?.code);
    if (res.data?.retryAfter !== undefined) err.retryAfter = res.data.retryAfter;
    throw err;
  }
  return res.data.card;
}
