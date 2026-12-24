/**
 * Spec 010 §§5.3, 6.3 / 010-AC7 & 010-AC11 — Internal RPC (`/internal/rpc/mcp`,
 * `/internal/rpc/spaces/:space/copy-payload`, `/internal/rpc/spaces/:space/chat-card`),
 * complete `McpAuth`/`McpActorAuthContext`/`SerializedRpcActor` fidelity across all 6 variants,
 * symmetric local/remote PG-clock `external-jwt` expiry & post-admission revocation,
 * assistant `run_mode` / `assistant-public` / `confineSpace` enforcement on the owner.
 */
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import * as fsp from 'node:fs/promises';
import type { AddressInfo } from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';
import { exportJWK, generateKeyPair, SignJWT, type JWK } from 'jose';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { User } from '../../shared/contracts.js';
import * as roles from '../access/roles.js';
import { restrictedPlanFor } from '../gitRestricted.js';
import * as providers from '../auth/providers.js';
import * as session from '../auth/session.js';
import * as authStore from '../auth/store.js';
import { poolQuery, query } from '../db/pool.js';
import { deleteTestSpace, setUpTestSchema } from '../db/testSchema.js';
import { buildCardForTarget, type ChatCard } from '../integrations/chat/card.js';
import {
  buildFolioMcpServer,
  MCP_PROMPT_SPACE_RESOLVER,
  MCP_TOOL_SPACE_RESOLVERS,
  type McpActor,
} from '../mcp.js';
import { __resetMcpJwtCacheForTests, __setMcpJwtFetchForTests, resolveExternalMcpJwt } from '../mcpJwt.js';
import { registerMcpRoutes, resolveMcpAuthOutcome } from '../mcpRoutes.js';
import * as oauthStore from '../oauth/store.js';
import * as pageAccess from '../pageAccess.js';
import * as propsSidecar from '../propsSidecar.js';
import { registerRoutes } from '../routes.js';
import * as storage from '../storage.js';
import type { ClusterConfig } from './config.js';
import * as cluster from './index.js';
import type { ClusterRuntime, HeldLease } from './index.js';
import {
  _ASSERT_MCP_ACTOR_KEYS_EXHAUSTIVE,
  _ASSERT_SERIALIZED_ACTOR_KINDS_EXHAUSTIVE,
  assertSafeCopyRelPath,
  collectCrossSpaceCopyPayload,
  verifyLocalMcpActorInPg,
  decodeRpcActorHeader,
  encodeRpcActorHeader,
  fetchCrossSpaceCopyPayload,
  fetchRemoteChatCard,
  materializeCrossSpaceCopy,
  MCP_ACTOR_KNOWN_KEYS,
  readPgNowEpoch,
  registerInternalRpcRoutes,
  resolveSpaceExecutionTarget,
  SERIALIZED_RPC_ACTOR_KINDS,
  serializeMcpActor,
  serializeSessionActor,
  setInternalRpcTransport,
  type CrossSpaceCopyPayload,
  type OwnedSpaceLeaseInfo,
  type SerializedRpcActor,
} from './internalRpc.js';
import { createInternalServer, sendMisdirected, type InternalServerHandle } from './internalServer.js';
import { loadAndValidateMtlsMaterial, MtlsManager } from './mtls.js';
import { callInternalRpcJson, InternalRpcUnavailableError, type RelayCoordinator } from './relay.js';
import { HttpError } from '../errors.js';
import { runWithSpaceContext } from './spaceContext.js';
import * as spaceFs from './spaceFs.js';
import type { LiveOwnerResult, OwnedSpace } from './spaceOwners.js';

const SECRET = 'test-secret-for-vitest-at-least-32-bytes';
const ISSUER = 'https://idp.acme.example/realms/cluster';
const JWKS_URL = `${ISSUER}/protocol/openid-connect/certs`;
const AUDIENCE = 'folio-mcp-cluster';

interface IssuedLeaf {
  certPath: string;
  keyPath: string;
  certFp: string;
}

interface CertAuthorityFixture {
  dir: string;
  caPath: string;
  issueLeaf(name: string): IssuedLeaf;
}

function createCertAuthorityFixture(): CertAuthorityFixture {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'folio-rpc-mtls-'));
  const openssl = (args: string[]) => execFileSync('openssl', args, { stdio: 'pipe' });

  const caKeyPath = path.join(dir, 'ca.key');
  const caPath = path.join(dir, 'ca.crt');
  openssl([
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
    '-keyout', caKeyPath, '-out', caPath, '-days', '10', '-subj', '/CN=Folio RPC Test CA',
  ]);

  const extFile = path.join(dir, 'leaf-ext.cnf');
  writeFileSync(extFile, 'basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,clientAuth\n');

  const issueLeaf = (name: string): IssuedLeaf => {
    const keyPath = path.join(dir, `${name}.key`);
    const csrPath = path.join(dir, `${name}.csr`);
    const certPath = path.join(dir, `${name}.crt`);
    openssl([
      'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
      '-keyout', keyPath, '-out', csrPath, '-subj', `/CN=${name}.acme.example`,
    ]);
    openssl([
      'x509', '-req', '-in', csrPath, '-CA', caPath, '-CAkey', caKeyPath, '-CAcreateserial',
      '-out', certPath, '-days', '10', '-extfile', extFile,
    ]);
    const mat = loadAndValidateMtlsMaterial({ caPath, certPath, keyPath });
    return { certPath, keyPath, certFp: mat.certFp };
  };

  return { dir, caPath, issueLeaf };
}

function makeActiveActiveConfig(): ClusterConfig {
  return {
    mode: 'active-active',
    leaseTtlMs: 10_000,
    renewIntervalMs: 3_000,
    leaseMarginMs: 1_500,
    handoverTimeoutMs: 15_000,
    mountCheck: 'warn',
    codeVersion: '0.4.14',
    secretFingerprint: 'test-fp',
    internalPort: 4872,
    internalBind: '127.0.0.1',
    advertiseAddr: '127.0.0.1:4872',
    publicUrl: 'http://127.0.0.1:4870',
    trustProxyCidrs: ['127.0.0.1/32'],
    allowGitSsh: false,
    trustOperatorProxyDns: false,
    pdfMaxConcurrent: 2,
    internalAllowlist: [],
    mtls: null,
  };
}

async function upsertClusterPod(id: string, addr: string, certFp: string): Promise<void> {
  await poolQuery(
    `INSERT INTO cluster_pods (
       id, code_version, migration_count, max_migration, lease_until,
       cluster_mode, outdated, draining, fenced_at, addr, cert_fp
     )
     VALUES ($1, '0.4.14', 84, '085_cluster_active_active.sql', now() + interval '5 minutes',
             'active-active', false, false, NULL, $2, $3)
     ON CONFLICT (id) DO UPDATE SET
       lease_until = EXCLUDED.lease_until,
       fenced_at = NULL,
       draining = false,
       outdated = false,
       addr = EXCLUDED.addr,
       cert_fp = EXCLUDED.cert_fp`,
    [id, addr, certFp],
  );
}

async function upsertSpaceOwner(space: string, podId: string, term: bigint): Promise<void> {
  await poolQuery(
    `INSERT INTO space_owners (space_slug, pod_id, term, claimed_at, released_at)
     VALUES ($1, $2, $3, now(), NULL)
     ON CONFLICT (space_slug) DO UPDATE SET
       pod_id = EXCLUDED.pod_id,
       term = EXCLUDED.term,
       claimed_at = now(),
       released_at = NULL`,
    [space, podId, term.toString()],
  );
}

async function callInMemoryTool(actor: McpActor, name: string, args: Record<string, unknown>) {
  const server = buildFolioMcpServer(actor);
  const [ct, st] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'test-inmem', version: '1.0.0' });
  await Promise.all([client.connect(ct), server.connect(st)]);
  try {
    return await client.callTool({ name, arguments: args });
  } finally {
    await client.close().catch(() => undefined);
    await server.close().catch(() => undefined);
  }
}

function firstText(res: Awaited<ReturnType<Client['callTool']>>): string {
  const blocks = res.content as Array<{ type: string; text?: string }>;
  return blocks.find((b) => b.type === 'text')?.text ?? '';
}

describe('server/cluster/internalRpc.ts — 010-AC7 & 010-AC11', () => {
  let teardownSchema: () => Promise<void>;
  let ca: CertAuthorityFixture;

  const podA = 'pod-front-a';
  const podB = 'pod-owner-b';
  let mtlsA: MtlsManager;
  let mtlsB: MtlsManager;
  let internalB: InternalServerHandle;
  let publicAppA: FastifyInstance;
  let publicBaseA: string;
  let addrB: string;
  let leafB: IssuedLeaf;

  const createdSpaces: string[] = [];
  let spaceLocal: string;
  let spaceRemote: string;
  let spacePublic: string;
  let spaceUnowned: string;
  let spaceStaleTerm: string;

  let alice: User;
  let bob: User;
  let disabledUser: User;
  let aliceCookie: string;

  let localPageId: string;
  let remotePageId: string;
  let remoteTableId: string;
  let remoteFolderRootId: string;
  let remoteOpenChildId: string;
  let remoteSecretChildId: string;
  let remoteAliceRestrictedId: string;
  let publicPageId: string;
  let publicRestrictedId: string;

  const localTerm = 11n;
  const remoteTerm = 22n;
  const publicTerm = 33n;
  const localGen = 1;
  const remoteGen = 2;
  const publicGen = 3;

  let rsaPrivateKey: Awaited<ReturnType<typeof generateKeyPair>>['privateKey'];
  let rsaPublicJwk: JWK;
  let coordinatorA: RelayCoordinator;

  const savedEnv = new Map<string, string | undefined>();
  const ENV_KEYS = [
    'FOLIO_SECRET',
    'PUBLIC_URL',
    'FOLIO_MCP_JWT_ISSUER',
    'FOLIO_MCP_JWT_AUDIENCE',
    'FOLIO_MCP_JWT_JWKS_URI',
  ] as const;

  const ownedByPodB = new Map<string, OwnedSpaceLeaseInfo>();
  const ownedByPodA = new Map<string, OwnedSpaceLeaseInfo>();
  let mutating421Hits = 0;

  function buildMultiplexClusterRuntime(): ClusterRuntime {
    // Both podA (spaceLocal) and podB (spaceRemote, spacePublic) live in this test process;
    // spaceContextAls pins each operation to its exact space & generation.
    return {
      state: 'ready',
      podId: podA,
      isServing: () => true,
      getHeldLease: () => ({ podId: podA, term: 1n, generation: 1 }),
      getHeldPodLease: () => ({ podId: podA, term: 1n, generation: 1 }),
      getHeldSpaceLease: (space: string): HeldLease | null => {
        const a = ownedByPodA.get(space);
        if (a) return { podId: podA, term: a.term, generation: a.generation };
        const b = ownedByPodB.get(space);
        if (b) return { podId: podB, term: b.term, generation: b.generation };
        return null;
      },
      isSpaceOwned: (space: string) => ownedByPodA.has(space) || ownedByPodB.has(space),
      fencePod: () => undefined,
    };
  }

  async function signExternalJwt(exp: number, claims: Record<string, unknown> = {}): Promise<string> {
    return new SignJWT({ sub: 'alice-ext-sub', ...claims })
      .setProtectedHeader({ alg: 'RS256', kid: 'rpc-rsa-1', typ: 'at+jwt' })
      .setIssuer(ISSUER)
      .setAudience(AUDIENCE)
      .setIssuedAt()
      .setExpirationTime(exp)
      .sign(rsaPrivateKey);
  }

  beforeAll(async () => {
    for (const k of ENV_KEYS) savedEnv.set(k, process.env[k]);
    process.env.FOLIO_SECRET = SECRET;

    teardownSchema = await setUpTestSchema();
    ca = createCertAuthorityFixture();

    const leafA = ca.issueLeaf('pod-front-a');
    leafB = ca.issueLeaf('pod-owner-b');

    mtlsA = new MtlsManager({
      podId: podA,
      mtls: { caPath: ca.caPath, certPath: leafA.certPath, keyPath: leafA.keyPath },
      leaseMarginMs: 1_500,
    });
    mtlsB = new MtlsManager({
      podId: podB,
      mtls: { caPath: ca.caPath, certPath: leafB.certPath, keyPath: leafB.keyPath },
      leaseMarginMs: 1_500,
    });

    internalB = createInternalServer({
      mtls: mtlsB,
      podId: podB,
      secretOverride: SECRET,
    });
    registerInternalRpcRoutes(internalB.app, {
      getOwnedSpaceLease: (space) => ownedByPodB.get(space) ?? null,
    });
    internalB.app.post('/internal/rpc/test-mutating-421', async (_req, reply) => {
      mutating421Hits += 1;
      return sendMisdirected(reply, 'space_ownership_lost');
    });
    await internalB.listen(0, '127.0.0.1');
    const bAddr = internalB.address()!;
    addrB = `127.0.0.1:${bAddr.port}`;

    await upsertClusterPod(podA, '127.0.0.1:49991', leafA.certFp);
    await upsertClusterPod(podB, addrB, leafB.certFp);

    // Create users and spaces while still in off mode so fixtures seed cleanly.
    const stamp = Date.now();
    alice = await authStore.createUser({
      email: `alice-rpc-${stamp}@acme.example`,
      name: 'Alice Example',
      passwordHash: 'x',
      isAdmin: false,
    });
    bob = await authStore.createUser({
      email: `bob-rpc-${stamp}@acme.example`,
      name: 'Bob Example',
      passwordHash: 'x',
      isAdmin: false,
    });
    disabledUser = await authStore.createUser({
      email: `disabled-rpc-${stamp}@acme.example`,
      name: 'Disabled Example',
      passwordHash: 'x',
      isAdmin: false,
    });
    await poolQuery('UPDATE users SET disabled = true WHERE id = $1', [disabledUser.id]);

    const sLocal = await storage.createSpace(`RPC Local ${stamp}`, alice.id);
    const sRemote = await storage.createSpace(`RPC Remote ${stamp}`, alice.id);
    const sPublic = await storage.createSpace(`RPC Public ${stamp}`, alice.id);
    const sUnowned = await storage.createSpace(`RPC Unowned ${stamp}`, bob.id);
    const sStale = await storage.createSpace(`RPC Stale ${stamp}`, alice.id);
    spaceLocal = sLocal.slug;
    spaceRemote = sRemote.slug;
    spacePublic = sPublic.slug;
    spaceUnowned = sUnowned.slug;
    spaceStaleTerm = sStale.slug;
    createdSpaces.push(spaceLocal, spaceRemote, spacePublic, spaceUnowned, spaceStaleTerm);

    await authStore.setMembership(spaceLocal, alice.id, 'admin');
    await authStore.setMembership(spaceRemote, alice.id, 'admin');
    await authStore.setMembership(spaceRemote, bob.id, 'admin');
    await authStore.setMembership(spacePublic, alice.id, 'admin');
    await authStore.setMembership(spaceUnowned, alice.id, 'viewer');
    await authStore.setMembership(spaceStaleTerm, alice.id, 'admin');
    await poolQuery(`UPDATE spaces SET visibility = 'public', public_allow_assistant = true WHERE slug = $1`, [spacePublic]);

    const localPage = await storage.createPage({ space: spaceLocal, parentPath: '', title: 'Local Note', kind: 'doc' });
    await storage.writeDocBody(localPage.id, '# Local Note\n\nContent owned by pod A.');
    localPageId = localPage.id;

    const remotePage = await storage.createPage({ space: spaceRemote, parentPath: '', title: 'Remote Note', kind: 'doc' });
    await storage.writeDocBody(remotePage.id, '# Remote Note\n\nContent owned by pod B.');
    remotePageId = remotePage.id;

    const remoteTable = await storage.createPage({
      space: spaceRemote,
      parentPath: '',
      title: 'Remote Roadmap',
      kind: 'table',
      columns: [
        { id: 'item', name: 'Item', type: 'text' },
        { id: 'owner', name: 'Owner', type: 'text' },
      ],
    });
    remoteTableId = remoteTable.id;

    // Folder subtree in spaceRemote for cross-space copy test: readable child + restricted child unreadable by Alice.
    const folderRoot = await storage.createPage({ space: spaceRemote, parentPath: '', title: 'Handbook', kind: 'doc' });
    await storage.writeDocBody(folderRoot.id, '# Handbook\n\nShared handbook root.');
    remoteFolderRootId = folderRoot.id;
    const folderRootEntry = await storage.requireEntry(remoteFolderRootId);
    const folderDir = storage.relPathStem(folderRootEntry.relPath, folderRootEntry.kind);

    const openChild = await storage.createPage({ space: spaceRemote, parentPath: folderDir, title: 'Open Guide', kind: 'doc' });
    await storage.writeDocBody(openChild.id, '# Open Guide\n\nVisible to Alice.');
    remoteOpenChildId = openChild.id;

    const secretChild = await storage.createPage({ space: spaceRemote, parentPath: folderDir, title: 'Bob Secret', kind: 'doc' });
    await storage.writeDocBody(secretChild.id, '# Bob Secret\n\nConfidential text Alice must never copy.');
    remoteSecretChildId = secretChild.id;
    // Restrict secretChild to Bob alone (note: Alice is admin of spaceRemote, wait — space admin can read restricted pages? Check pageAccess!).
    // Make Alice an editor on spaceRemote so pageAccess hides Bob's private page from Alice!
    await authStore.setMembership(spaceRemote, alice.id, 'editor');
    await pageAccess.setAccess(bob, await storage.requireEntry(remoteSecretChildId), 'restricted', []);

    const aliceRestricted = await storage.createPage({ space: spaceRemote, parentPath: '', title: 'Alice Private', kind: 'doc' });
    await storage.writeDocBody(aliceRestricted.id, '# Alice Private\n\nRestricted to Alice.');
    remoteAliceRestrictedId = aliceRestricted.id;
    await pageAccess.setAccess(alice, await storage.requireEntry(remoteAliceRestrictedId), 'restricted', []);

    const pubDoc = await storage.createPage({ space: spacePublic, parentPath: '', title: 'Public Welcome', kind: 'doc' });
    await storage.writeDocBody(pubDoc.id, '# Public Welcome\n\nOpen to anonymous readers.');
    publicPageId = pubDoc.id;

    const pubSecret = await storage.createPage({ space: spacePublic, parentPath: '', title: 'Internal Draft', kind: 'doc' });
    await storage.writeDocBody(pubSecret.id, '# Internal Draft\n\nNot public.');
    publicRestrictedId = pubSecret.id;
    await pageAccess.setAccess(alice, await storage.requireEntry(publicRestrictedId), 'restricted', []);

    // Setup external OIDC JWT provider + identity for Alice.
    const pair = await generateKeyPair('RS256');
    rsaPrivateKey = pair.privateKey;
    rsaPublicJwk = { ...(await exportJWK(pair.publicKey)), kid: 'rpc-rsa-1', use: 'sig', alg: 'RS256' };
    __setMcpJwtFetchForTests(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === JWKS_URL) {
        return new Response(JSON.stringify({ keys: [rsaPublicJwk] }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response('not found', { status: 404 });
    });
    process.env.FOLIO_MCP_JWT_ISSUER = ISSUER;
    process.env.FOLIO_MCP_JWT_AUDIENCE = AUDIENCE;
    process.env.FOLIO_MCP_JWT_JWKS_URI = JWKS_URL;

    const oidcProvider = await providers.createProvider({
      slug: `oidc-rpc-${stamp}`,
      displayName: 'Acme IdP',
      kind: 'oidc',
      issuer: ISSUER,
      clientId: 'folio-client',
      clientSecret: 'client-secret',
      allowedDomains: ['acme.example'],
      enabled: true,
    });
    await providers.createFirstIdentityForIssuer({
      userId: alice.id,
      providerId: oidcProvider.id,
      issuer: ISSUER,
      subject: 'alice-ext-sub',
      email: alice.email,
    });

    // Ownership map: podA owns spaceLocal, podB owns spaceRemote & spacePublic.
    ownedByPodA.set(spaceLocal, { term: localTerm, generation: localGen });
    ownedByPodB.set(spaceRemote, { term: remoteTerm, generation: remoteGen });
    ownedByPodB.set(spacePublic, { term: publicTerm, generation: publicGen });
    // spaceStaleTerm: podB holds local term 99, while PG space_owners already moved to term 100 -> spaceTx throws SpaceOwnershipLostError mid-execution!
    ownedByPodB.set(spaceStaleTerm, { term: 99n, generation: 99 });
    await upsertSpaceOwner(spaceLocal, podA, localTerm);
    await upsertSpaceOwner(spaceRemote, podB, remoteTerm);
    await upsertSpaceOwner(spacePublic, podB, publicTerm);
    await upsertSpaceOwner(spaceStaleTerm, podB, 100n);

    coordinatorA = {
      podId: podA,
      async resolveLiveOwner(space: string): Promise<LiveOwnerResult> {
        if (ownedByPodA.has(space)) {
          return {
            status: 'live',
            podId: podA,
            addr: '127.0.0.1:49991',
            certFp: leafA.certFp,
            prevCertFp: null,
            certRotatedAt: null,
            term: ownedByPodA.get(space)!.term,
          };
        }
        if (ownedByPodB.has(space)) {
          return {
            status: 'live',
            podId: podB,
            addr: addrB,
            certFp: leafB.certFp,
            prevCertFp: null,
            certRotatedAt: null,
            term: ownedByPodB.get(space)!.term,
          };
        }
        return { status: 'unowned' };
      },
      async waitForOwnerChange(space: string): Promise<LiveOwnerResult> {
        return this.resolveLiveOwner(space, { bypassCache: true });
      },
      invalidateOwnerCache(): void {},
      async acquireSpace(space: string): Promise<OwnedSpace> {
        throw new Error(`unexpected acquireSpace(${space}) in fixed-owner test`);
      },
    };

    // Start front-pod A Fastify server with /mcp and /api routes (with session.requireSession on /api).
    publicAppA = Fastify();
    const fastifyCookie = (await import('@fastify/cookie')).default;
    await publicAppA.register(fastifyCookie);
    registerMcpRoutes(publicAppA);
    await publicAppA.register(async (apiApp) => {
      // Simulate Phase 4's route-level space context entry on the destination space owner (podA -> spaceLocal).
      apiApp.addHook('onRequest', (_request, _reply, done) => {
        runWithSpaceContext({ kind: 'space', space: spaceLocal, term: localTerm, generation: localGen }, () => done());
      });
      apiApp.addHook('preHandler', session.requireSession);
      registerRoutes(apiApp);
    });
    await publicAppA.listen({ port: 0, host: '127.0.0.1' });
    const aAddr = publicAppA.addresses()[0] as AddressInfo;
    publicBaseA = `http://127.0.0.1:${aAddr.port}`;
    process.env.PUBLIC_URL = publicBaseA;

    const sessionToken = (await authStore.createSession(alice.id)).token;
    aliceCookie = `${session.SESSION_COOKIE_NAME}=${sessionToken}`;

    // Activate active-active cluster mode + transport for all tests below.
    cluster.configureCluster(makeActiveActiveConfig());
    cluster.setClusterRuntime(buildMultiplexClusterRuntime());
    setInternalRpcTransport({
      mtls: mtlsA,
      coordinator: coordinatorA,
      secretOverride: SECRET,
    });
  });

  afterAll(async () => {
    setInternalRpcTransport(null);
    cluster.setClusterRuntime(null);
    cluster.configureCluster(null);
    __setMcpJwtFetchForTests(null);
    __resetMcpJwtCacheForTests();
    for (const k of ENV_KEYS) {
      const prev = savedEnv.get(k);
      if (prev === undefined) delete process.env[k];
      else process.env[k] = prev;
    }
    await publicAppA?.close().catch(() => undefined);
    await internalB?.close().catch(() => undefined);
    mtlsA?.close();
    mtlsB?.close();
    for (const s of createdSpaces) {
      await deleteTestSpace(s).catch(() => undefined);
    }
    await teardownSchema?.().catch(() => undefined);
    if (ca?.dir) rmSync(ca.dir, { recursive: true, force: true });
  });

  it('010-AC7: exhaustive compile-time & runtime SerializedRpcActor (6 variants), keyof McpActor, and 59-tool resolver map', async () => {
    expect(_ASSERT_MCP_ACTOR_KEYS_EXHAUSTIVE).toBe(true);
    expect(_ASSERT_SERIALIZED_ACTOR_KINDS_EXHAUSTIVE).toBe(true);
    expect(SERIALIZED_RPC_ACTOR_KINDS).toHaveLength(6);
    expect(MCP_ACTOR_KNOWN_KEYS).toEqual(['user', 'scopes', 'tokenId', 'publicSpace', 'confineSpace', 'authContext']);

    const samples: SerializedRpcActor[] = [
      { authKind: 'session', userId: alice.id },
      { authKind: 'pat', userId: alice.id, tokenId: randomUUID() },
      { authKind: 'oauth', userId: alice.id, grantId: randomUUID(), tokenHash: 'a'.repeat(64) },
      { authKind: 'external-jwt', userId: alice.id, tokenId: 'ext:deadbeef', scopes: ['read', 'write'], exp: 2_000_000_000 },
      { authKind: 'assistant', userId: alice.id, runId: randomUUID(), confineSpace: spaceLocal },
      { authKind: 'assistant-public', publicSpace: spacePublic, runId: randomUUID() },
    ];
    for (const sample of samples) {
      const encoded = encodeRpcActorHeader(sample);
      expect(decodeRpcActorHeader(encoded)).toEqual(sample);
    }

    // Fail-closed when McpActor.authContext is omitted.
    expect(() => serializeMcpActor({ user: alice, scopes: ['read'], tokenId: 'pat-1' })).toThrow(/authContext/);

    // Reject malformed actor headers.
    expect(decodeRpcActorHeader(undefined)).toBeNull();
    expect(decodeRpcActorHeader('not-valid-json')).toBeNull();
    expect(decodeRpcActorHeader(Buffer.from(JSON.stringify({ authKind: 'unknown' })).toString('base64url'))).toBeNull();
    expect(
      decodeRpcActorHeader(
        Buffer.from(JSON.stringify({ authKind: 'external-jwt', userId: alice.id, tokenId: 'ext:1', scopes: ['admin'], exp: 123 })).toString('base64url'),
      ),
    ).toBeNull();

    // Verify all 59 registered MCP tools + prompts/get are covered by MCP_TOOL_SPACE_RESOLVERS.
    const server = buildFolioMcpServer({ user: alice, scopes: ['read'], tokenId: 't' });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'resolver-check', version: '1.0.0' });
    await Promise.all([client.connect(ct), server.connect(st)]);
    try {
      const { tools } = await client.listTools();
      expect(tools).toHaveLength(59);
      const registered = new Set(tools.map((t) => t.name));
      const declared = new Set(Object.keys(MCP_TOOL_SPACE_RESOLVERS));
      expect(declared).toEqual(registered);
      expect(MCP_PROMPT_SPACE_RESOLVER).toEqual({ kind: 'skill', arg: 'name' });
    } finally {
      await client.close();
      await server.close();
    }
  });

  it('010-AC7: end-to-end /mcp -> remote owner over real mTLS for PAT, OAuth access token, and external-jwt', async () => {
    // 1. PAT end-to-end through POST /mcp on podA -> mTLS /internal/rpc/mcp on podB
    const pat = await authStore.createApiToken(alice.id, 'rpc-pat', ['read', 'write']);
    const patClient = new Client({ name: 'pat-mcp', version: '1.0.0' });
    await patClient.connect(
      new StreamableHTTPClientTransport(new URL(`${publicBaseA}/mcp`), {
        requestInit: { headers: { authorization: `Bearer ${pat.token}` } },
      }),
    );
    try {
      const res = await patClient.callTool({ name: 'read_page', arguments: { id: remotePageId } });
      expect(res.isError).not.toBe(true);
      expect(firstText(res)).toContain('Content owned by pod B.');
    } finally {
      await patClient.close();
    }

    // 2. OAuth 2.1 access token end-to-end through POST /mcp on podA -> mTLS /internal/rpc/mcp on podB
    const dcr = await oauthStore.createDcrClient({
      clientName: 'RPC OAuth Client',
      redirectUris: ['https://client.acme.example/cb'],
      clientUri: null,
    });
    const grantId = await oauthStore.createGrant({
      userId: alice.id,
      clientId: dcr.clientId,
      scopes: ['read'],
      resource: `${publicBaseA}/mcp`,
    });
    const issued = await oauthStore.issueFirstTokens(grantId);
    const resolvedOAuth = await oauthStore.resolveAccessToken(issued.accessToken);
    expect(resolvedOAuth?.tokenHash).toBe(oauthStore.hashSecret(issued.accessToken));

    const oauthClient = new Client({ name: 'oauth-mcp', version: '1.0.0' });
    await oauthClient.connect(
      new StreamableHTTPClientTransport(new URL(`${publicBaseA}/mcp`), {
        requestInit: { headers: { authorization: `Bearer ${issued.accessToken}` } },
      }),
    );
    try {
      const res = await oauthClient.callTool({ name: 'read_page', arguments: { id: remotePageId } });
      expect(res.isError).not.toBe(true);
      expect(firstText(res)).toContain('Content owned by pod B.');
    } finally {
      await oauthClient.close();
    }

    // Direct owner RPC rejects refresh token hash, expired access token, and revoked OAuth grant with 401.
    const refreshHashActor = encodeRpcActorHeader({
      authKind: 'oauth',
      userId: alice.id,
      grantId,
      tokenHash: oauthStore.hashSecret(issued.refreshToken),
    });
    const refreshRes = await callInternalRpcJson<{ error?: string; reason?: string }>({
      mtls: mtlsA,
      coordinator: coordinatorA,
      space: spaceRemote,
      path: '/internal/rpc/mcp',
      body: { kind: 'tool', space: spaceRemote, tool: 'read_page', args: { id: remotePageId } },
      actorHeader: refreshHashActor,
      secretOverride: SECRET,
    });
    expect(refreshRes.statusCode).toBe(401);

    await poolQuery(`UPDATE oauth_tokens SET expires_at = now() - interval '1 minute' WHERE token_hash = $1`, [
      oauthStore.hashSecret(issued.accessToken),
    ]);
    const expiredRes = await callInternalRpcJson<{ error?: string }>({
      mtls: mtlsA,
      coordinator: coordinatorA,
      space: spaceRemote,
      path: '/internal/rpc/mcp',
      body: { kind: 'tool', space: spaceRemote, tool: 'read_page', args: { id: remotePageId } },
      actorHeader: encodeRpcActorHeader({
        authKind: 'oauth',
        userId: alice.id,
        grantId,
        tokenHash: oauthStore.hashSecret(issued.accessToken),
      }),
      secretOverride: SECRET,
    });
    expect(expiredRes.statusCode).toBe(401);

    // 3. External OIDC JWT end-to-end through POST /mcp on podA -> mTLS /internal/rpc/mcp on podB
    const pgNow = await readPgNowEpoch();
    const jwt = await signExternalJwt(Math.floor(pgNow) + 300, { scope: 'folio:read' });
    const jwtClient = new Client({ name: 'jwt-mcp', version: '1.0.0' });
    await jwtClient.connect(
      new StreamableHTTPClientTransport(new URL(`${publicBaseA}/mcp`), {
        requestInit: { headers: { authorization: `Bearer ${jwt}` } },
      }),
    );
    try {
      const res = await jwtClient.callTool({ name: 'read_page', arguments: { id: remotePageId } });
      expect(res.isError).not.toBe(true);
      expect(firstText(res)).toContain('Content owned by pod B.');
    } finally {
      await jwtClient.close();
    }
  });

  it('010-AC7 & 010-AC11: post-admission PAT/OAuth revocation & symmetric PG-clock external-jwt expiry reject identically for local and remote execution', async () => {
    // 1. PAT admitted, then revoked in PG -> both local (spaceLocal) and remote (spaceRemote) reject with 401.
    const pat = await authStore.createApiToken(alice.id, 'revoke-pat', ['read']);
    const patActor: McpActor = {
      user: alice,
      scopes: ['read'],
      tokenId: pat.id,
      authContext: { authKind: 'pat', tokenId: pat.id },
    };
    expect((await callInMemoryTool(patActor, 'read_page', { id: localPageId })).isError).not.toBe(true);
    expect((await callInMemoryTool(patActor, 'read_page', { id: remotePageId })).isError).not.toBe(true);

    await authStore.revokeApiToken(alice.id, pat.id);
    const localAfterPatRevoke = await callInMemoryTool(patActor, 'read_page', { id: localPageId });
    const remoteAfterPatRevoke = await callInMemoryTool(patActor, 'read_page', { id: remotePageId });
    expect(localAfterPatRevoke.isError).toBe(true);
    expect(remoteAfterPatRevoke.isError).toBe(true);
    expect(firstText(localAfterPatRevoke)).toContain('401');
    expect(firstText(remoteAfterPatRevoke)).toContain('401');

    // 2. OAuth grant admitted, then revoked in PG -> both local and remote reject with 401.
    const dcr = await oauthStore.createDcrClient({
      clientName: 'Revoke OAuth Client',
      redirectUris: ['https://revoke.acme.example/cb'],
      clientUri: null,
    });
    const grantId = await oauthStore.createGrant({
      userId: alice.id,
      clientId: dcr.clientId,
      scopes: ['read'],
      resource: `${publicBaseA}/mcp`,
    });
    const tokens = await oauthStore.issueFirstTokens(grantId);
    const oauthActor: McpActor = {
      user: alice,
      scopes: ['read'],
      tokenId: grantId,
      authContext: { authKind: 'oauth', grantId, tokenHash: oauthStore.hashSecret(tokens.accessToken) },
    };
    expect((await callInMemoryTool(oauthActor, 'read_page', { id: localPageId })).isError).not.toBe(true);
    expect((await callInMemoryTool(oauthActor, 'read_page', { id: remotePageId })).isError).not.toBe(true);

    await oauthStore.revokeGrant(grantId);
    const localAfterOAuthRevoke = await callInMemoryTool(oauthActor, 'read_page', { id: localPageId });
    const remoteAfterOAuthRevoke = await callInMemoryTool(oauthActor, 'read_page', { id: remotePageId });
    expect(localAfterOAuthRevoke.isError).toBe(true);
    expect(remoteAfterOAuthRevoke.isError).toBe(true);
    expect(firstText(localAfterOAuthRevoke)).toContain('401');
    expect(firstText(remoteAfterOAuthRevoke)).toContain('401');

    // 3. external-jwt expired against PG clock (exp = pgNow - 10, inside 60 s local clock tolerance / 30 s skew):
    //    - In active-active: rejected identically for BOTH local AND remote execution, AND on POST /mcp with HTTP 401!
    const pgNow = await readPgNowEpoch();
    const recentlyExpiredExp = Math.floor(pgNow) - 10;
    const recentlyExpiredJwt = await signExternalJwt(recentlyExpiredExp, { scope: 'folio:read' });

    const mcpHttpRes = await publicAppA.inject({
      method: 'POST',
      url: '/mcp',
      headers: {
        authorization: `Bearer ${recentlyExpiredJwt}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      payload: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'read_page', arguments: { id: localPageId } } },
    });
    expect(mcpHttpRes.statusCode).toBe(401);

    const expiredJwtActor: McpActor = {
      user: alice,
      scopes: ['read'],
      tokenId: 'ext:expired-test',
      authContext: { authKind: 'external-jwt', tokenId: 'ext:expired-test', exp: recentlyExpiredExp },
    };
    const localExpiredJwt = await callInMemoryTool(expiredJwtActor, 'read_page', { id: localPageId });
    const remoteExpiredJwt = await callInMemoryTool(expiredJwtActor, 'read_page', { id: remotePageId });
    expect(localExpiredJwt.isError).toBe(true);
    expect(remoteExpiredJwt.isError).toBe(true);
    expect(firstText(localExpiredJwt)).toContain('401');
    expect(firstText(remoteExpiredJwt)).toContain('401');

    // 010-AC11: In off mode, resolveExternalMcpJwt keeps the existing 60 s clock tolerance unchanged.
    const prevCfg = cluster.clusterConfig();
    cluster.configureCluster(null);
    try {
      const offOutcome = await resolveExternalMcpJwt(recentlyExpiredJwt);
      expect(offOutcome.status).toBe('ok');
      const fakeReq = { headers: { authorization: `Bearer ${recentlyExpiredJwt}` }, log: { warn: () => undefined } } as never;
      const routeOutcome = await resolveMcpAuthOutcome(fakeReq);
      expect(routeOutcome.status).toBe('ok');
    } finally {
      cluster.configureCluster(prevCfg);
    }
  });

  it('010-AC7: assistant agent/ask run_mode, assistant-public, disabled user, confineSpace & 421 misdirected on owner', async () => {
    // Seed real ai_conversations + ai_runs rows in PG for podA.
    const [convAgent] = await poolQuery<{ id: string }>(
      `INSERT INTO ai_conversations (user_id, title, cursor_agent_id) VALUES ($1, 'Agent run', $2) RETURNING id`,
      [alice.id, `agent-${randomUUID()}`],
    );
    const [agentRun] = await poolQuery<{ id: string }>(
      `INSERT INTO ai_runs (conversation_id, user_id, run_mode, status, pod_id)
       VALUES ($1, $2, 'agent', 'running', $3) RETURNING id`,
      [convAgent!.id, alice.id, podA],
    );

    // 1. assistant with run_mode = 'agent' can WRITE on remote spaceRemote over mTLS.
    const agentActor: McpActor = {
      user: alice,
      scopes: ['read', 'write'],
      tokenId: 'assistant',
      authContext: { authKind: 'assistant', runId: agentRun!.id },
    };
    const writeRes = await callInMemoryTool(agentActor, 'create_page', {
      space: spaceRemote,
      parentPath: '',
      title: 'Agent Created Remote',
      markdown: 'Written via /internal/rpc/mcp',
    });
    expect(writeRes.isError).not.toBe(true);
    expect(firstText(writeRes)).toContain('Agent Created Remote');

    // 2. assistant with run_mode = 'ask': owner derives scopes = ['read'] authoritatively from ai_runs.run_mode,
    //    rejecting writes even if the caller tries to call a write tool directly via /internal/rpc/mcp!
    const [convAsk] = await poolQuery<{ id: string }>(
      `INSERT INTO ai_conversations (user_id, title, cursor_agent_id) VALUES ($1, 'Ask run', $2) RETURNING id`,
      [alice.id, `ask-${randomUUID()}`],
    );
    const [askRun] = await poolQuery<{ id: string }>(
      `INSERT INTO ai_runs (conversation_id, user_id, run_mode, status, pod_id)
       VALUES ($1, $2, 'ask', 'running', $3) RETURNING id`,
      [convAsk!.id, alice.id, podA],
    );
    const askWriteRpc = await callInternalRpcJson<{ ok: boolean; result?: { isError?: boolean; content?: Array<{ text?: string }> } }>({
      mtls: mtlsA,
      coordinator: coordinatorA,
      space: spaceRemote,
      path: '/internal/rpc/mcp',
      body: {
        kind: 'tool',
        space: spaceRemote,
        tool: 'create_page',
        args: { space: spaceRemote, parentPath: '', title: 'Should Fail', markdown: 'nope' },
      },
      actorHeader: encodeRpcActorHeader({ authKind: 'assistant', userId: alice.id, runId: askRun!.id }),
      secretOverride: SECRET,
    });
    expect(askWriteRpc.statusCode).toBe(200);
    expect(askWriteRpc.data.result?.isError).toBe(true);
    expect(askWriteRpc.data.result?.content?.[0]?.text).toContain('write scope');

    // 3. assistant-public verified via ai_conversations.public_space: read allowed on public page, write rejected, restricted page rejected.
    const [convPub] = await poolQuery<{ id: string }>(
      `INSERT INTO ai_conversations (user_id, title, cursor_agent_id, public_space) VALUES ($1, 'Public chat', $2, $3) RETURNING id`,
      [authStore.PUBLIC_VISITOR_USER_ID, `pub-${randomUUID()}`, spacePublic],
    );
    const [pubRun] = await poolQuery<{ id: string }>(
      `INSERT INTO ai_runs (conversation_id, user_id, run_mode, status, pod_id)
       VALUES ($1, $2, 'ask', 'running', $3) RETURNING id`,
      [convPub!.id, authStore.PUBLIC_VISITOR_USER_ID, podA],
    );
    const publicVisitor = (await authStore.findUserById(authStore.PUBLIC_VISITOR_USER_ID))!;
    const pubActor: McpActor = {
      user: publicVisitor,
      scopes: ['read'],
      tokenId: 'assistant-public',
      publicSpace: spacePublic,
      authContext: { authKind: 'assistant-public', runId: pubRun!.id },
    };
    const pubReadRes = await callInMemoryTool(pubActor, 'read_page', { id: publicPageId });
    expect(pubReadRes.isError).not.toBe(true);
    expect(firstText(pubReadRes)).toContain('Open to anonymous readers.');

    const pubSecretRes = await callInMemoryTool(pubActor, 'read_page', { id: publicRestrictedId });
    expect(pubSecretRes.isError).toBe(true);

    const pubWriteRpc = await callInternalRpcJson<{ ok: boolean; result?: { isError?: boolean; content?: Array<{ text?: string }> } }>({
      mtls: mtlsA,
      coordinator: coordinatorA,
      space: spacePublic,
      path: '/internal/rpc/mcp',
      body: {
        kind: 'tool',
        space: spacePublic,
        tool: 'create_page',
        args: { space: spacePublic, parentPath: '', title: 'Public Write Attempt', markdown: 'denied' },
      },
      actorHeader: encodeRpcActorHeader({ authKind: 'assistant-public', publicSpace: spacePublic, runId: pubRun!.id }),
      secretOverride: SECRET,
    });
    expect(pubWriteRpc.statusCode).toBe(200);
    expect(pubWriteRpc.data.result?.isError).toBe(true);

    // 4. Disabled user rejected with 401 on owner.
    const disabledRpc = await callInternalRpcJson<{ error?: string }>({
      mtls: mtlsA,
      coordinator: coordinatorA,
      space: spaceRemote,
      path: '/internal/rpc/mcp',
      body: { kind: 'tool', space: spaceRemote, tool: 'read_page', args: { id: remotePageId } },
      actorHeader: encodeRpcActorHeader({
        authKind: 'external-jwt',
        userId: disabledUser.id,
        tokenId: 'ext:disabled',
        scopes: ['read'],
        exp: Math.floor(await readPgNowEpoch()) + 300,
      }),
      secretOverride: SECRET,
    });
    expect(disabledRpc.statusCode).toBe(401);

    // 5. ai_runs.confined_space enforced on owner even when Alice personally has access to spaceRemote!
    const [convConfined] = await poolQuery<{ id: string }>(
      `INSERT INTO ai_conversations (user_id, title, cursor_agent_id) VALUES ($1, 'Confined run', $2) RETURNING id`,
      [alice.id, `confined-${randomUUID()}`],
    );
    const [confinedRun] = await poolQuery<{ id: string }>(
      `INSERT INTO ai_runs (conversation_id, user_id, run_mode, status, pod_id, confined_space)
       VALUES ($1, $2, 'agent', 'running', $3, $4) RETURNING id`,
      [convConfined!.id, alice.id, podA, spaceLocal],
    );
    const confinedRpc = await callInternalRpcJson<{ ok: boolean; result?: { isError?: boolean; content?: Array<{ text?: string }> } }>({
      mtls: mtlsA,
      coordinator: coordinatorA,
      space: spaceRemote,
      path: '/internal/rpc/mcp',
      body: { kind: 'tool', space: spaceRemote, tool: 'read_page', args: { id: remotePageId } },
      actorHeader: encodeRpcActorHeader({
        authKind: 'assistant',
        userId: alice.id,
        runId: confinedRun!.id,
        confineSpace: spaceLocal,
      }),
      secretOverride: SECRET,
    });
    expect(confinedRpc.statusCode).toBe(200);
    expect(confinedRpc.data.result?.isError).toBe(true);
    expect(confinedRpc.data.result?.content?.[0]?.text).toContain('not found');

    // The header cannot leave the confinement out, name another space, or claim one the run does not have.
    for (const [runId, confineSpace] of [
      [confinedRun!.id, undefined],
      [confinedRun!.id, spaceRemote],
      [agentRun!.id, spaceRemote],
    ] as const) {
      const tampered = await callInternalRpcJson<{ reason?: string }>({
        mtls: mtlsA,
        coordinator: coordinatorA,
        space: spaceRemote,
        path: '/internal/rpc/mcp',
        body: { kind: 'tool', space: spaceRemote, tool: 'read_page', args: { id: remotePageId } },
        actorHeader: encodeRpcActorHeader({ authKind: 'assistant', userId: alice.id, runId, ...(confineSpace ? { confineSpace } : {}) }),
        secretOverride: SECRET,
      });
      expect(tampered.statusCode).toBe(401);
      expect(tampered.data.reason).toBe('confine_space_mismatch');

      const actor: McpActor = { user: alice, scopes: ['read'], tokenId: 'assistant', ...(confineSpace ? { confineSpace } : {}), authContext: { authKind: 'assistant', runId } };
      expect(await verifyLocalMcpActorInPg(actor, podA)).toEqual({ ok: false, reason: 'confine_space_mismatch' });
      expect(await verifyLocalMcpActorInPg(actor)).toEqual({ ok: false, reason: 'confine_space_mismatch' });
    }
    const confinedActor: McpActor = { user: alice, scopes: ['read', 'write'], tokenId: 'assistant', confineSpace: spaceLocal, authContext: { authKind: 'assistant', runId: confinedRun!.id } };
    expect(await verifyLocalMcpActorInPg(confinedActor, podA)).toEqual({ ok: true });

    // 6. Calling podB for a space owned by podA (not podB) returns 421 Misdirected Request.
    const misdirected = await callInternalRpcJson<{ error?: string }>({
      mtls: mtlsA,
      coordinator: coordinatorA,
      targetPodId: podB,
      path: '/internal/rpc/mcp',
      body: { kind: 'tool', space: spaceLocal, tool: 'read_page', args: { id: localPageId } },
      actorHeader: encodeRpcActorHeader({ authKind: 'assistant', userId: alice.id, runId: agentRun!.id }),
      maxAttempts: 1,
      secretOverride: SECRET,
    }).catch((err) => err);
    // callInternalRpcJson treats 421 as misdirected retry; with maxAttempts=1 it throws InternalRpcUnavailableError('rpc_retries_exhausted').
    expect(misdirected).toBeInstanceOf(Error);
  });

  it('010-AC7: cross-space copy-payload and chat-card RPCs succeed over mTLS while hiding restricted pages', async () => {
    // 1. Cross-space copy of Handbook folder (spaceRemote on podB -> spaceLocal on podA):
    //    Open Guide is copied, Bob Secret (unreadable by Alice) is excluded from payload & destination!
    const payload = await fetchCrossSpaceCopyPayload({
      sourceSpace: spaceRemote,
      pageId: remoteFolderRootId,
      includeChildren: true,
      actor: serializeSessionActor(alice.id),
    });
    const copiedRelPaths = [...payload.files, ...payload.childDirFiles].map((f) => f.sourceRelPath);
    expect(copiedRelPaths.some((p) => p.includes('open-guide'))).toBe(true);
    expect(copiedRelPaths.some((p) => p.includes('bob-secret'))).toBe(false);

    // Materialize strictly inside spaceLocal context (never touches REPOS_DIR/<spaceRemote>).
    const copiedMeta = await runWithSpaceContext(
      { kind: 'space', space: spaceLocal, term: localTerm, generation: localGen },
      () => materializeCrossSpaceCopy(payload, spaceLocal, '', alice.id),
    );
    expect(copiedMeta.space).toBe(spaceLocal);
    const localEntries = await storage.listEntries(spaceLocal);
    expect(localEntries.some((e) => e.title === 'Open Guide')).toBe(true);
    expect(localEntries.some((e) => e.title === 'Bob Secret')).toBe(false);

    // Also exercise POST /api/pages/:id/copy route end-to-end on podA for Alice's own restricted page
    // in spaceRemote -> spaceLocal, verifying page_access is preserved in destination!
    const routeCopyRes = await publicAppA.inject({
      method: 'POST',
      url: `/api/pages/${remoteAliceRestrictedId}/copy`,
      headers: { cookie: aliceCookie, 'content-type': 'application/json' },
      payload: { toSpace: spaceLocal, toParentPath: '', includeChildren: false },
    });
    expect(routeCopyRes.statusCode, routeCopyRes.body).toBe(201);
    const copiedRestricted = routeCopyRes.json() as { id: string; space: string };
    expect(copiedRestricted.space).toBe(spaceLocal);
    const [accessRow] = await query<{ owner_id: string }>('SELECT owner_id FROM page_access WHERE page_id = $1', [
      copiedRestricted.id,
    ]);
    expect(accessRow?.owner_id).toBe(alice.id);

    // 2. Chat link-preview card RPC (buildCardForTarget on non-owner podA -> podB over mTLS):
    //    Ensure podA is in 'none' space context (cannot touch data/repos/<spaceRemote> directly!).
    const tableCard = await runWithSpaceContext({ kind: 'none' }, () =>
      buildCardForTarget(
        `${publicBaseA}/s/${spaceRemote}/p/${remoteTableId}`,
        { type: 'page', space: spaceRemote, pageId: remoteTableId },
        alice,
      ),
    );
    expect(tableCard.status).toBe('ok');
    expect((tableCard as ChatCard).title).toBe('Remote Roadmap');
    expect((tableCard as ChatCard).table?.columns).toEqual(['Item', 'Owner']);

    // Unreadable restricted page returns noaccess without touching remote owner.
    const secretCard = await runWithSpaceContext({ kind: 'none' }, () =>
      buildCardForTarget(
        `${publicBaseA}/s/${spaceRemote}/p/${remoteSecretChildId}`,
        { type: 'page', space: spaceRemote, pageId: remoteSecretChildId },
        alice,
      ),
    );
    expect(secretCard.status).toBe('noaccess');

    // Readable restricted page returns ok + limited: true over mTLS.
    const limitedCard = await runWithSpaceContext({ kind: 'none' }, () =>
      buildCardForTarget(
        `${publicBaseA}/s/${spaceRemote}/p/${remoteAliceRestrictedId}`,
        { type: 'page', space: spaceRemote, pageId: remoteAliceRestrictedId },
        alice,
      ),
    );
    expect(limitedCard.status).toBe('ok');
    expect((limitedCard as ChatCard).limited).toBe(true);
  });

  it('010-AC7: a space admin copies a space home page with its .agent folder; a refused or failed payload leaves no directory', async () => {
    const inRemote = <T>(fn: () => Promise<T>) => runWithSpaceContext({ kind: 'space', space: spaceRemote, term: remoteTerm, generation: remoteGen }, fn);
    const inLocal = <T>(fn: () => Promise<T>) => runWithSpaceContext({ kind: 'space', space: spaceLocal, term: localTerm, generation: localGen }, fn);
    const remoteRoot = storage.getSpaceDir(spaceRemote);
    const localRoot = storage.getSpaceDir(spaceLocal);
    await fsp.mkdir(path.join(remoteRoot, '.agent', 'skills'), { recursive: true });
    await fsp.writeFile(path.join(remoteRoot, '.agent', 'skills', 'review.md'), '# Review\n');
    const home = (await inRemote(() => storage.listEntries(spaceRemote))).find((e) => e.isIndex && e.dirPath === '')!;

    await authStore.setMembership(spaceRemote, alice.id, 'admin');
    let payload: CrossSpaceCopyPayload;
    try {
      payload = await inRemote(() => collectCrossSpaceCopyPayload(home, alice, true));
    } finally {
      await authStore.setMembership(spaceRemote, alice.id, 'editor');
    }
    expect(payload.files.map((f) => f.relPath)).toContain('.agent/skills/review.md');

    const before = await fsp.readdir(localRoot);
    const meta = await inLocal(() => materializeCrossSpaceCopy(payload, spaceLocal, '', alice.id));
    const [dir] = (await fsp.readdir(localRoot)).filter((n) => !before.includes(n));
    expect(path.posix.dirname(meta.path)).toBe(dir);
    expect(await fsp.readFile(path.join(localRoot, dir!, '.agent', 'skills', 'review.md'), 'utf8')).toContain('# Review');

    // An editor does not get the folder in the first place.
    expect((await inRemote(() => collectCrossSpaceCopyPayload(home, alice, true))).files.some((f) => f.relPath.startsWith('.agent'))).toBe(false);

    // Refused after valid files (nested .agent, .git), or failing while writing: no directory stays.
    const after = await fsp.readdir(localRoot);
    const b64 = (text: string) => Buffer.from(text).toString('base64');
    for (const relPath of ['sub/.agent/x.md', '.git/config', '.agent', 'broken.table.md']) {
      const bad = { ...payload, files: [...payload.files, { relPath, sourceRelPath: relPath, contentBase64: b64('not a table') }] };
      await expect(inLocal(() => materializeCrossSpaceCopy(bad, spaceLocal, '', alice.id))).rejects.toThrow(/invalid/);
      expect(await fsp.readdir(localRoot)).toEqual(after);
    }

    // The folder `dir` exists, but the lookup of a free name does not see it: a volume error, or a stale "not found".
    const sentinel = path.join(localRoot, dir!, 'sentinel.md');
    await fsp.writeFile(sentinel, 'keep me\n');
    const kept = await fsp.readdir(path.join(localRoot, dir!), { recursive: true });
    for (const [code, expected] of [['EIO', { code: 'EIO' }], ['EACCES', { code: 'EACCES' }], ['ENOENT', { status: 409 }]] as const) {
      const realLstat = spaceFs.lstat;
      const lstat = vi.spyOn(spaceFs, 'lstat').mockImplementation(async (abs) => {
        if (abs === path.join(localRoot, dir!)) throw Object.assign(new Error(`${code}: forced`), { code });
        return realLstat(abs);
      });
      try {
        await expect(inLocal(() => materializeCrossSpaceCopy(payload, spaceLocal, '', alice.id))).rejects.toMatchObject(expected);
        expect(lstat).toHaveBeenCalledWith(path.join(localRoot, dir!));
      } finally {
        lstat.mockRestore();
      }
      expect(await fsp.readFile(sentinel, 'utf8')).toBe('keep me\n');
      expect(await fsp.readdir(path.join(localRoot, dir!), { recursive: true })).toEqual(kept);
      expect(await fsp.readdir(localRoot)).toEqual(after);
    }
  });

  it('010-AC7: a copy into another space never merges into a folder of its name, and a failed one leaves nothing', async () => {
    const inRemote = <T>(fn: () => Promise<T>) => runWithSpaceContext({ kind: 'space', space: spaceRemote, term: remoteTerm, generation: remoteGen }, fn);
    const inLocal = <T>(fn: () => Promise<T>) => runWithSpaceContext({ kind: 'space', space: spaceLocal, term: localTerm, generation: localGen }, fn);
    const localRoot = storage.getSpaceDir(spaceLocal);
    const payloadOf = async (id: string) => inRemote(async () => collectCrossSpaceCopyPayload(await storage.requireEntry(id), alice, true));
    const restrict = (id: string) => query('INSERT INTO page_access (page_id, owner_id) VALUES ($1, $2)', [id, alice.id]);
    const made = await inRemote(async () => {
      const board = await storage.createPage({ space: spaceRemote, parentPath: '', title: 'Ledger', kind: 'board' });
      const kid = await storage.createPage({ space: spaceRemote, parentPath: 'ledger', title: 'Drawing', kind: 'board' });
      const folder = await storage.createPage({ space: spaceRemote, parentPath: 'binder', title: 'Binder', kind: 'doc', fileStem: 'index' });
      const inside = await storage.createPage({ space: spaceRemote, parentPath: 'binder', title: 'Sketch', kind: 'board' });
      for (const page of [board, kid, inside]) await propsSidecar.putSidecarText(storage.getSpaceDir(spaceRemote), page.path, 'owner: someone\n');
      return { board, folder };
    });
    await restrict(made.board.id);
    await restrict(made.folder.id);
    // Folders of the names the copies would take first, one of them a link that leads nowhere.
    await inLocal(() => storage.createPage({ space: spaceLocal, parentPath: 'ledger', title: 'Already there', kind: 'doc' }));
    await fsp.symlink('not-there', path.join(localRoot, 'ledger-2'));
    try {
      const state = async () => [
        (await fsp.readdir(localRoot, { recursive: true })).filter((rel) => rel !== '.git' && !rel.startsWith('.git/')).sort(),
        (await query<{ path: string }>('SELECT path FROM pages_index WHERE space_slug = $1 ORDER BY path', [spaceLocal])).map((row) => row.path),
      ];
      const payloads = [await payloadOf(made.board.id), await payloadOf(made.folder.id)];
      expect(payloads.map((payload) => [payload.isSubtreeRoot, payload.hasChildDir])).toEqual([[false, true], [true, false]]);

      // The first sidecar makes `.folio/`, which stays.
      await fsp.mkdir(path.join(localRoot, '.folio'), { recursive: true });
      await inLocal(() => storage.scanSpace(spaceLocal));
      const before = await state();
      for (const payload of payloads) {
        // While the rules are written: everything is on the disk and indexed by then.
        await query(`CREATE FUNCTION refuse_rule() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF EXISTS (SELECT 1 FROM pages_index WHERE id = NEW.page_id) THEN RAISE EXCEPTION 'rule refused'; END IF; RETURN NEW; END $$`);
        await query('CREATE TRIGGER refuse_rule BEFORE INSERT ON page_access FOR EACH ROW EXECUTE FUNCTION refuse_rule()');
        try {
          await expect(inLocal(() => materializeCrossSpaceCopy(payload, spaceLocal, 'new/folder', alice.id))).rejects.toThrow('rule refused');
          expect(await state()).toEqual(before);
          await expect(inLocal(() => materializeCrossSpaceCopy(payload, spaceLocal, '', alice.id))).rejects.toThrow('rule refused');
          expect(await state()).toEqual(before);
        } finally {
          await query('DROP FUNCTION refuse_rule CASCADE');
        }
        // Before that, in the middle of the files.
        const broken = { relPath: 'broken.table.md', sourceRelPath: 'broken.table.md', contentBase64: Buffer.from('not a table').toString('base64') };
        const bad = payload.hasChildDir ? { ...payload, childDirFiles: [...payload.childDirFiles, broken] } : { ...payload, files: [...payload.files, broken] };
        await expect(inLocal(() => materializeCrossSpaceCopy(bad, spaceLocal, '', alice.id))).rejects.toThrow(/invalid data table/);
        expect(await state()).toEqual(before);
      }

      const copy = await inLocal(() => materializeCrossSpaceCopy(payloads[0]!, spaceLocal, '', alice.id));
      expect(copy.path).toBe('ledger-3.excalidraw.svg');
      expect(await fsp.readdir(path.join(localRoot, 'ledger'))).toEqual(['already-there.md']);
      expect(await fsp.readdir(path.join(localRoot, 'ledger-3'))).toEqual(['drawing.excalidraw.svg']);
      expect(await query('SELECT owner_id FROM page_access WHERE page_id = $1', [copy.id])).toEqual([{ owner_id: alice.id }]);
    } finally {
      await fsp.rm(path.join(localRoot, 'ledger-2'));
    }
  });

  it.each([
    { shape: 'a folder page', root: true },
    { shape: 'a page with children', root: true },
    { shape: 'a folder page', root: false },
    { shape: 'a page with children', root: false },
  ] as const)('010-AC7: a pod that loses the space in the middle of a copy leaves no page of it open that was closed: $shape, restricted itself: $root', async ({ shape, root }) => {
    const inRemote = <T>(fn: () => Promise<T>) => runWithSpaceContext({ kind: 'space', space: spaceRemote, term: remoteTerm, generation: remoteGen }, fn);
    const localRoot = storage.getSpaceDir(spaceLocal);
    const folderPage = shape === 'a folder page';
    const name = `lost-${folderPage ? 'folder' : 'leaf'}-${root ? 'closed' : 'open'}`;
    const restrict = (id: string) => query('INSERT INTO page_access (page_id, owner_id) VALUES ($1, $2)', [id, alice.id]);
    const payload = await inRemote(async () => {
      const page = await storage.createPage({ space: spaceRemote, parentPath: folderPage ? name : '', title: name, kind: 'doc', ...(folderPage ? { fileStem: 'index' } : {}) });
      const secret = await storage.createPage({ space: spaceRemote, parentPath: name, title: 'Secret', kind: 'doc' });
      for (const kind of ['doc', 'board', 'table'] as const) await storage.createPage({ space: spaceRemote, parentPath: `${name}/secret`, title: `Below ${kind}`, kind });
      await storage.createPage({ space: spaceRemote, parentPath: name, title: 'Open', kind: 'doc' });
      const below = path.join(storage.getSpaceDir(spaceRemote), name, 'secret');
      await fsp.writeFile(path.join(below, 'paper.pdf'), '%PDF-1.4\n');
      await fsp.mkdir(path.join(below, 'app.artifact'));
      await fsp.writeFile(path.join(below, 'app.artifact', 'index.html'), '<p>app</p>\n');
      await fsp.writeFile(path.join(below, 'notes.txt'), 'plain\n');
      // Restricted itself, with nothing above to close it and no id in the file.
      await fsp.writeFile(path.join(below, '..', 'own.pdf'), '%PDF-1.4\n%own\n');
      await storage.scanSpace(spaceRemote);
      await restrict(secret.id);
      await restrict((await storage.getEntryIdByExactPath(spaceRemote, `${name}/own.pdf`))!);
      if (root) await restrict(page.id);
      return collectCrossSpaceCopyPayload(await storage.requireEntry(page.id), alice, true);
    });
    const indexedCopies = async () =>
      (await query<{ path: string; id: string }>('SELECT path, id FROM pages_index WHERE space_slug = $1 ORDER BY path', [spaceLocal])).filter((row) => row.path.startsWith(name));
    const wantClosed = (rel: string) => root || /\/(own\.pdf$|secret(\.md$|\/))/.test(rel);

    let term = localTerm;
    let lost = 0;
    try {
      for (const at of ['write', 'scan'] as const) {
        for (let stop = 1, done = false; !done; stop++) {
          const lose = () => ownedByPodA.delete(spaceLocal);
          let writes = 0;
          const [realWrite, realScan] = [spaceFs.writeFileAtomic, storage.scanPaths];
          const write = vi.spyOn(spaceFs, 'writeFileAtomic').mockImplementation(async (...args) => {
            await realWrite(...args);
            if (at === 'write' && ++writes === stop) lose();
          });
          const scan = vi.spyOn(storage, 'scanPaths').mockImplementation(async (...args) => {
            if (at === 'scan') lose();
            return realScan(...args);
          });
          const quiet = vi.spyOn(console, 'error').mockImplementation(() => undefined);
          const result = await runWithSpaceContext({ kind: 'space', space: spaceLocal, term, generation: localGen }, () => materializeCrossSpaceCopy(payload, spaceLocal, '', alice.id)).then(
            () => undefined,
            (err: unknown) => err,
          );
          for (const spy of [write, scan, quiet]) spy.mockRestore();
          done = result === undefined || at === 'scan';
          if (result !== undefined) {
            // Refused by a file step, or by the tracked write it was in the middle of.
            expect(result).toBeInstanceOf(Error);
            expect(['SpaceOwnershipLostError', 'HttpError']).toContain((result as Error).name);
            lost += 1;
            // The old owner could remove nothing.
            expect((await fsp.readdir(localRoot)).some((rel) => rel.startsWith(name))).toBe(true);
          }

          // The next owner, as it takes over: a higher term, and no id claimed by the pod before.
          term += 1n;
          await upsertSpaceOwner(spaceLocal, podA, term);
          ownedByPodA.set(spaceLocal, { term, generation: localGen });
          await query('DELETE FROM page_id_claims WHERE space_slug = $1', [spaceLocal]);
          const inNext = <T>(fn: () => Promise<T>) => runWithSpaceContext({ kind: 'space', space: spaceLocal, term, generation: localGen }, fn);
          await inNext(() => storage.scanSpace(spaceLocal));
          const copies = await indexedCopies();
          expect(copies.length).toBeGreaterThan(0);
          if (at === 'scan') expect(copies).toHaveLength(9);
          for (const copy of copies) {
            const roleOf = async (user: User) => roles.resolvePageRole(user.id, 'editor', await roles.loadPageRoleSources(user.id, copy.id));
            expect([at, stop, copy.path, await roleOf(alice), await roleOf(bob)]).toEqual([at, stop, copy.path, 'editor', wantClosed(copy.path) ? undefined : 'editor']);
          }
          for (const rel of await fsp.readdir(localRoot)) if (rel.startsWith(name)) await inNext(() => spaceFs.rm(path.join(localRoot, rel)));
          await inNext(() => storage.scanSpace(spaceLocal));
          await query('DELETE FROM page_access WHERE space_slug = $1 AND starts_with(last_path, $2)', [spaceLocal, name]);
        }
      }
      expect(lost).toBeGreaterThan(8);
    } finally {
      await upsertSpaceOwner(spaceLocal, podA, localTerm);
      ownedByPodA.set(spaceLocal, { term: localTerm, generation: localGen });
    }
  });

  it('010-AC7: a copy into another space keeps the pages below one the scan could not index closed, gives attachments no rule and follows a link in the target', async () => {
    const inRemote = <T>(fn: () => Promise<T>) => runWithSpaceContext({ kind: 'space', space: spaceRemote, term: remoteTerm, generation: remoteGen }, fn);
    const inLocal = <T>(fn: () => Promise<T>) => runWithSpaceContext({ kind: 'space', space: spaceLocal, term: localTerm, generation: localGen }, fn);
    const localRoot = storage.getSpaceDir(spaceLocal);
    const payload = await inRemote(async () => {
      const page = await storage.createPage({ space: spaceRemote, parentPath: '', title: 'Unread', kind: 'doc' });
      const secret = await storage.createPage({ space: spaceRemote, parentPath: 'unread', title: 'Secret', kind: 'doc' });
      await storage.createPage({ space: spaceRemote, parentPath: 'unread/secret', title: 'Below', kind: 'doc' });
      await fsp.mkdir(path.join(storage.getSpaceDir(spaceRemote), 'unread', 'assets'));
      await fsp.writeFile(path.join(storage.getSpaceDir(spaceRemote), 'unread', 'assets', 'spec.pdf'), '%PDF-1.4\n');
      await query('INSERT INTO page_access (page_id, owner_id) VALUES ($1, $2)', [secret.id, alice.id]);
      return collectCrossSpaceCopyPayload(await storage.requireEntry(page.id), alice, true);
    });
    const rules = async (under: string) =>
      (await query<{ last_path: string }>('SELECT last_path FROM page_access WHERE space_slug = $1 AND starts_with(last_path, $2) ORDER BY last_path', [spaceLocal, under])).map((row) => row.last_path);

    const realRead = spaceFs.readTextFile;
    const read = vi.spyOn(spaceFs, 'readTextFile').mockImplementation(async (abs) => {
      if (abs === path.join(localRoot, 'unread', 'secret.md')) throw new Error('unreadable for a moment');
      return realRead(abs);
    });
    try {
      expect((await inLocal(() => materializeCrossSpaceCopy(payload, spaceLocal, '', alice.id))).path).toBe('unread.md');
    } finally {
      read.mockRestore();
    }
    expect(await storage.getEntryIdByExactPath(spaceLocal, 'unread/secret.md')).toBeFalsy();
    const below = (await storage.getEntryIdByExactPath(spaceLocal, 'unread/secret/below.md'))!;
    const roleOf = async (user: User) => roles.resolvePageRole(user.id, 'editor', await roles.loadPageRoleSources(user.id, below));
    expect([await roleOf(alice), await roleOf(bob)]).toEqual(['editor', undefined]);
    expect(await rules('unread')).toEqual(['unread/secret.md', 'unread/secret/below.md']);

    await fsp.mkdir(path.join(localRoot, 'real-target'));
    await fsp.symlink('real-target', path.join(localRoot, 'link-target'));
    try {
      expect((await inLocal(() => materializeCrossSpaceCopy(payload, spaceLocal, 'link-target', alice.id))).path).toBe('real-target/unread.md');
      expect(await rules('real-target')).toEqual(['real-target/unread/secret.md']);
      expect(await rules('link-target')).toEqual([]);
    } finally {
      await fsp.rm(path.join(localRoot, 'link-target'));
    }
  });

  it.each(['a folder page', 'a page with children'] as const)('010-AC7: a copy into another space never goes where the scan skips it, nor by a link into .agent or an artifact: %s titled "Assets"', async (shape) => {
    const inRemote = <T>(fn: () => Promise<T>) => runWithSpaceContext({ kind: 'space', space: spaceRemote, term: remoteTerm, generation: remoteGen }, fn);
    const inLocal = <T>(fn: () => Promise<T>) => runWithSpaceContext({ kind: 'space', space: spaceLocal, term: localTerm, generation: localGen }, fn);
    const localRoot = storage.getSpaceDir(spaceLocal);
    const folderPage = shape === 'a folder page';
    const [name, parent] = folderPage ? ['files-folder', 'named-folder'] : ['files-leaf', 'named-leaf'];
    const payload = await inRemote(async () => {
      const page = await storage.createPage({ space: spaceRemote, parentPath: folderPage ? name : '', title: 'Assets', kind: 'doc', fileStem: folderPage ? 'index' : name });
      const below = path.join(storage.getSpaceDir(spaceRemote), name);
      await fsp.mkdir(path.join(below, 'assets'), { recursive: true });
      for (const rel of ['child.pdf', 'assets/spec.pdf']) await fsp.writeFile(path.join(below, rel), '%PDF-1.4\n');
      await storage.scanSpace(spaceRemote);
      for (const id of [page.id, (await storage.getEntryIdByExactPath(spaceRemote, `${name}/child.pdf`))!]) await query('INSERT INTO page_access (page_id, owner_id) VALUES ($1, $2)', [id, alice.id]);
      return collectCrossSpaceCopyPayload(await storage.requireEntry(page.id), alice, true);
    });
    const root = `${parent}/${folderPage ? 'assets-2/index.md' : 'assets-2.md'}`;
    expect((await inLocal(() => materializeCrossSpaceCopy(payload, spaceLocal, parent, alice.id))).path).toBe(root);
    await fsp.access(path.join(localRoot, parent, 'assets-2', 'assets', 'spec.pdf'));
    const wanted = [root, `${parent}/assets-2/child.pdf`].sort();
    const rules = await query<{ last_path: string }>('SELECT a.last_path FROM page_access a JOIN pages_index p ON p.id = a.page_id WHERE a.space_slug = $1 AND a.owner_id = $2 AND starts_with(p.path, $3)', [spaceLocal, alice.id, `${parent}/`]);
    expect(rules.map((row) => row.last_path).sort()).toEqual(wanted);
    expect([...(await inLocal(() => restrictedPlanFor(spaceLocal))).ruledPages.values()].filter((rel) => rel.startsWith(`${parent}/`)).sort()).toEqual(wanted);

    const dirs = path.join(localRoot, parent);
    for (const dir of ['x/assets', 'box.artifact/sub']) await fsp.mkdir(path.join(dirs, dir), { recursive: true });
    await fsp.mkdir(path.join(localRoot, '.agent'), { recursive: true });
    const links = [['to-assets', 'x/assets'], ['to-agent', '../.agent'], ['to-box', 'box.artifact'], ['to-sub', 'box.artifact/sub']] as const;
    for (const [link, target] of links) await fsp.symlink(target, path.join(dirs, link));
    try {
      const state = async () => (await fsp.readdir(localRoot, { recursive: true })).filter((rel) => rel !== '.git' && !rel.startsWith('.git/')).sort();
      const before = await state();
      for (const [target, message] of [
        ['x/assets', /assets folder/],
        ['to-assets', /assets folder/],
        ['to-agent', /into \.agent/],
        ['to-box', /inside an artifact/],
        ['to-sub', /inside an artifact/],
      ] as const) {
        await expect(inLocal(() => materializeCrossSpaceCopy(payload, spaceLocal, `${parent}/${target}`, alice.id)), target).rejects.toMatchObject({ status: 400, message: expect.stringMatching(message) });
        expect(await state()).toEqual(before);
      }
    } finally {
      for (const [link] of links) await fsp.rm(path.join(dirs, link));
    }
  });

  it('010-AC7: a copy payload takes nothing from behind a link that leads out of the source space', async () => {
    const inRemote = <T>(fn: () => Promise<T>) => runWithSpaceContext({ kind: 'space', space: spaceRemote, term: remoteTerm, generation: remoteGen }, fn);
    const remoteRoot = storage.getSpaceDir(spaceRemote);
    const outside = path.join(storage.getSpaceDir(spaceLocal), 'outside.artifact');
    await fsp.mkdir(outside);
    await fsp.writeFile(path.join(outside, 'private.md'), 'PRIVATE');
    await fsp.mkdir(path.join(outside, 'empty'));
    const page = await inRemote(async () => storage.requireEntry((await storage.createPage({ space: spaceRemote, parentPath: '', title: 'Linked children', kind: 'doc' })).id));
    const link = path.join(remoteRoot, storage.relPathStem(page.relPath, page.kind));
    await fsp.symlink(outside, link);
    try {
      const payload = await inRemote(() => collectCrossSpaceCopyPayload(page, alice, true));
      expect(payload).toMatchObject({ hasChildDir: false, childDirFiles: [], childDirArtifacts: [] });

      // Indexed as a folder or an artifact before a folder above became a link; refused on entry, not at the first file.
      const refused = { status: 400, message: 'this path is a symbolic link that leads out of the space' };
      await expect(inRemote(() => collectCrossSpaceCopyPayload({ ...page, isIndex: true, absPath: path.join(link, 'empty', 'index.md') }, alice, true))).rejects.toMatchObject(refused);
      await expect(inRemote(() => collectCrossSpaceCopyPayload({ ...page, kind: 'artifact', absPath: path.join(link, 'empty') }, alice, false))).rejects.toMatchObject(refused);

      // Inside the space, a page indexed through a link: those next to it are hidden by their real paths only.
      await fsp.mkdir(path.join(remoteRoot, 'linked-vault'));
      await fsp.symlink('linked-vault', path.join(remoteRoot, 'linked-alias'));
      try {
        const through = await inRemote(async () => storage.requireEntry((await storage.createPage({ space: spaceRemote, parentPath: 'linked-alias/deep', title: 'Through', kind: 'doc', fileStem: 'index' })).id));
        await expect(inRemote(() => collectCrossSpaceCopyPayload(through, alice, true))).rejects.toMatchObject({ status: 404 });
      } finally {
        await fsp.rm(path.join(remoteRoot, 'linked-alias'));
      }
    } finally {
      await fsp.rm(link);
      await fsp.rm(outside, { recursive: true });
    }
  });

  it('010-AC7: security hardening regressions — authKind scoping (#5), space/target binding (#4,#6), copy traversal (#3), mid-flight mutating 503 (#2,#10), and local fail-closed scopes/claims (#7,#8)', async () => {
    const [convSec] = await poolQuery<{ id: string }>(
      `INSERT INTO ai_conversations (user_id, title, cursor_agent_id) VALUES ($1, 'Sec run', $2) RETURNING id`,
      [alice.id, `sec-${randomUUID()}`],
    );
    const [secRun] = await poolQuery<{ id: string }>(
      `INSERT INTO ai_runs (conversation_id, user_id, run_mode, status, pod_id)
       VALUES ($1, $2, 'ask', 'running', $3) RETURNING id`,
      [convSec!.id, alice.id, podA],
    );
    const confinedAssistantHeader = encodeRpcActorHeader({
      authKind: 'assistant',
      userId: alice.id,
      runId: secRun!.id,
      confineSpace: spaceLocal,
    });

    // High #5: Confined assistant actor is rejected with 401 on BOTH copy-payload and chat-card.
    const copyAsAssistant = await callInternalRpcJson<{ error?: string; reason?: string }>({
      mtls: mtlsA,
      coordinator: coordinatorA,
      space: spaceRemote,
      path: `/internal/rpc/spaces/${encodeURIComponent(spaceRemote)}/copy-payload`,
      body: { pageId: remotePageId, includeChildren: false },
      actorHeader: confinedAssistantHeader,
      secretOverride: SECRET,
    });
    expect(copyAsAssistant.statusCode).toBe(401);
    expect(copyAsAssistant.data.reason).toBe('auth_kind_not_allowed_on_copy_payload');

    const cardAsAssistant = await callInternalRpcJson<{ error?: string; reason?: string }>({
      mtls: mtlsA,
      coordinator: coordinatorA,
      space: spaceRemote,
      path: `/internal/rpc/spaces/${encodeURIComponent(spaceRemote)}/chat-card`,
      body: {
        rawUrl: `${publicBaseA}/s/${spaceRemote}/p/${remotePageId}`,
        target: { type: 'page', space: spaceRemote, pageId: remotePageId },
      },
      actorHeader: confinedAssistantHeader,
      secretOverride: SECRET,
    });
    expect(cardAsAssistant.statusCode).toBe(401);
    expect(cardAsAssistant.data.reason).toBe('auth_kind_not_allowed_on_chat_card');

    // High #5: PAT is also rejected on chat-card (session-only).
    const readPat = await authStore.createApiToken(alice.id, 'chat-card-reject-pat', ['read']);
    const cardAsPat = await callInternalRpcJson<{ error?: string; reason?: string }>({
      mtls: mtlsA,
      coordinator: coordinatorA,
      space: spaceRemote,
      path: `/internal/rpc/spaces/${encodeURIComponent(spaceRemote)}/chat-card`,
      body: {
        rawUrl: `${publicBaseA}/s/${spaceRemote}/p/${remotePageId}`,
        target: { type: 'page', space: spaceRemote, pageId: remotePageId },
      },
      actorHeader: encodeRpcActorHeader({ authKind: 'pat', userId: alice.id, tokenId: readPat.id }),
      secretOverride: SECRET,
    });
    expect(cardAsPat.statusCode).toBe(401);

    // High #6: Mismatched body.space (spaceRemote) vs args.id (localPageId in spaceLocal) returns 421.
    let mcpMismatchErr: unknown;
    try {
      await callInternalRpcJson({
        mtls: mtlsA,
        coordinator: coordinatorA,
        targetPodId: podB,
        path: '/internal/rpc/mcp',
        body: { kind: 'tool', space: spaceRemote, tool: 'read_page', args: { id: localPageId } },
        actorHeader: encodeRpcActorHeader({ authKind: 'pat', userId: alice.id, tokenId: readPat.id }),
        maxAttempts: 1,
        secretOverride: SECRET,
      });
    } catch (err) {
      mcpMismatchErr = err;
    }
    expect(mcpMismatchErr).toBeInstanceOf(InternalRpcUnavailableError);
    expect(mcpMismatchErr).toBeInstanceOf(HttpError);
    expect((mcpMismatchErr as HttpError).status).toBe(503);
    expect((mcpMismatchErr as HttpError).retryAfter).toBe(2);

    // High #6: Non-space-scoped (`none`) tool rejected with 400 on /internal/rpc/mcp.
    const noneToolRes = await callInternalRpcJson<{ error?: string; reason?: string }>({
      mtls: mtlsA,
      coordinator: coordinatorA,
      targetPodId: podB,
      path: '/internal/rpc/mcp',
      body: { kind: 'tool', space: spaceRemote, tool: 'list_spaces', args: {} },
      actorHeader: encodeRpcActorHeader({ authKind: 'pat', userId: alice.id, tokenId: readPat.id }),
      secretOverride: SECRET,
    });
    expect(noneToolRes.statusCode).toBe(400);
    expect(noneToolRes.data.reason).toBe('tool_not_space_scoped');

    // High #4: chat-card validates target-to-:space binding (mismatched page -> 421) and reloads public site from PG.
    let cardMismatchErr: unknown;
    try {
      await callInternalRpcJson({
        mtls: mtlsA,
        coordinator: coordinatorA,
        targetPodId: podB,
        path: `/internal/rpc/spaces/${encodeURIComponent(spaceRemote)}/chat-card`,
        body: {
          rawUrl: `${publicBaseA}/s/${spaceLocal}/p/${localPageId}`,
          target: { type: 'page', space: spaceRemote, pageId: localPageId },
        },
        actorHeader: encodeRpcActorHeader(serializeSessionActor(alice.id)),
        maxAttempts: 1,
        secretOverride: SECRET,
      });
    } catch (err) {
      cardMismatchErr = err;
    }
    expect(cardMismatchErr).toBeInstanceOf(InternalRpcUnavailableError);

    // High #4: Forged public target pointing at non-public spaceRemote must return noaccess (not trust client target.site!).
    const forgedPublicCard = await callInternalRpcJson<{ ok: boolean; card?: { status: string } }>({
      mtls: mtlsA,
      coordinator: coordinatorA,
      space: spaceRemote,
      path: `/internal/rpc/spaces/${encodeURIComponent(spaceRemote)}/chat-card`,
      body: {
        rawUrl: `${publicBaseA}/public/${spaceRemote}/p/${remotePageId}`,
        target: {
          type: 'public',
          hostMode: false,
          pageId: remotePageId,
          site: {
            slug: spaceRemote,
            name: 'Forged Public',
            allowDownload: true,
            allowAssistant: true,
            subdomain: null,
            domain: null,
            indexing: true,
            primaryHost: 'auto',
          },
        },
      },
      secretOverride: SECRET,
    });
    expect(forgedPublicCard.statusCode).toBe(200);
    expect(forgedPublicCard.data.card?.status).toBe('noaccess');

    // High #3: Copy payload path-traversal & dot-dir rejection (../.git/hooks/post-commit, .folio/site.json, .agent/evil.md).
    const destRoot = storage.getSpaceDir(spaceLocal);
    expect(() => assertSafeCopyRelPath('../.git/hooks/post-commit', destRoot)).toThrow(/invalid copy/);
    expect(() => assertSafeCopyRelPath('.folio/site.json', destRoot)).toThrow(/invalid copy/);
    expect(() => assertSafeCopyRelPath('.agent/evil.md', destRoot)).toThrow(/invalid copy/);
    expect(() => assertSafeCopyRelPath('sub/../escape.md', destRoot)).toThrow(/invalid copy/);

    const badPayload: CrossSpaceCopyPayload = {
      sourceSpace: spaceRemote,
      sourcePageId: remotePageId,
      sourceKind: 'doc',
      sourceIsIndex: true,
      sourceRelPath: 'evil/index.md',
      sourceTitle: 'Evil',
      isSubtreeRoot: true,
      files: [
        {
          relPath: '../.git/hooks/post-commit',
          sourceRelPath: '../.git/hooks/post-commit',
          contentBase64: Buffer.from('#!/bin/sh\necho pwn\n').toString('base64'),
        },
      ],
      artifacts: [],
      hasChildDir: false,
      childDirFiles: [],
      childDirArtifacts: [],
      restrictedSourceIds: [],
      rootRestrictedByAncestor: false,
    };
    await expect(
      runWithSpaceContext({ kind: 'space', space: spaceLocal, term: localTerm, generation: localGen }, () =>
        materializeCrossSpaceCopy(badPayload, spaceLocal, '', alice.id),
      ),
    ).rejects.toThrow(/invalid copy/);

    const folioPayload: CrossSpaceCopyPayload = {
      ...badPayload,
      files: [
        {
          relPath: '.folio/site.json',
          sourceRelPath: '.folio/site.json',
          contentBase64: Buffer.from('{}').toString('base64'),
        },
      ],
    };
    await expect(
      runWithSpaceContext({ kind: 'space', space: spaceLocal, term: localTerm, generation: localGen }, () =>
        materializeCrossSpaceCopy(folioPayload, spaceLocal, '', alice.id),
      ),
    ).rejects.toThrow(/invalid copy/);

    // High #2 (end-to-end on POST /internal/rpc/mcp): SpaceOwnershipLostError thrown during a mutating tool
    // returns HTTP 503 with Retry-After: 2 (NEVER 421, so caller never replays a partial mutation)!
    const staleWritePat = await authStore.createApiToken(alice.id, 'stale-term-write-pat', ['read', 'write']);
    const staleMutatingRes = await callInternalRpcJson<{ ok: boolean; reason?: string }>({
      mtls: mtlsA,
      coordinator: coordinatorA,
      space: spaceStaleTerm,
      path: '/internal/rpc/mcp',
      body: {
        kind: 'tool',
        space: spaceStaleTerm,
        tool: 'create_page',
        args: { space: spaceStaleTerm, parentPath: '', title: 'Midflight Loss', markdown: 'should 503' },
      },
      actorHeader: encodeRpcActorHeader({ authKind: 'pat', userId: alice.id, tokenId: staleWritePat.id }),
      idempotent: false,
      secretOverride: SECRET,
    });
    expect(staleMutatingRes.statusCode).toBe(503);
    expect(staleMutatingRes.headers['retry-after']).toBe('2');
    expect(staleMutatingRes.data.reason).toBe('space_ownership_lost');

    // High #2: callInternalRpcJson NEVER retries a mutating RPC on 421 with reason 'space_ownership_lost'.
    mutating421Hits = 0;
    await expect(
      callInternalRpcJson({
        mtls: mtlsA,
        coordinator: coordinatorA,
        targetPodId: podB,
        path: '/internal/rpc/test-mutating-421',
        body: { op: 'write' },
        idempotent: false,
        maxAttempts: 3,
        secretOverride: SECRET,
      }),
    ).rejects.toMatchObject({ name: 'InternalRpcUnavailableError', status: 503, retryAfter: 2, reason: 'rpc_mutating_ownership_lost' });
    expect(mutating421Hits).toBe(1);

    // Medium #7: Local active-active MCP fails closed when authContext is missing OR scopes exceed PG grant/run_mode.
    const noCtxRes = await callInMemoryTool(
      { user: alice, scopes: ['read'], tokenId: 'missing-ctx' },
      'read_page',
      { id: localPageId },
    );
    expect(noCtxRes.isError).toBe(true);
    expect(firstText(noCtxRes)).toContain('missing_auth_context');

    const inflatedAskRes = await callInMemoryTool(
      {
        user: alice,
        scopes: ['read', 'write'],
        tokenId: 'assistant',
        authContext: { authKind: 'assistant', runId: secRun!.id },
      },
      'read_page',
      { id: localPageId },
    );
    expect(inflatedAskRes.isError).toBe(true);
    expect(firstText(inflatedAskRes)).toContain('scope_exceeds_run_mode');

    const inflatedPatRes = await callInMemoryTool(
      {
        user: alice,
        scopes: ['read', 'write'],
        tokenId: readPat.id,
        authContext: { authKind: 'pat', tokenId: readPat.id },
      },
      'read_page',
      { id: localPageId },
    );
    expect(inflatedPatRes.isError).toBe(true);
    expect(firstText(inflatedPatRes)).toContain('scope_exceeds_pg_grant');

    // Viewer with a write-scoped PAT calling an editor-write tool on an unowned space must NOT trigger acquireSpace.
    const writePat = await authStore.createApiToken(alice.id, 'viewer-write-pat', ['read', 'write']);
    const viewerWriteRes = await callInMemoryTool(
      {
        user: alice,
        scopes: ['read', 'write'],
        tokenId: writePat.id,
        authContext: { authKind: 'pat', tokenId: writePat.id },
      },
      'create_page',
      { space: spaceUnowned, parentPath: '', title: 'Should Not Claim', markdown: 'no' },
    );
    // coordinatorA.acquireSpace throws if ever called; getting a normal role error proves zero claim happened!
    expect(viewerWriteRes.isError).toBe(true);
    expect(firstText(viewerWriteRes)).not.toContain('unexpected acquireSpace');
  });

  it('010-AC7: POST /internal/rpc/mcp accepts > 1 MiB payloads (headroom above MCP_MAX_BODY_BYTES, never 413)', async () => {
    const bigPat = await authStore.createApiToken(alice.id, 'big-mcp-rpc-pat', ['read', 'write']);
    const largeMarkdown = `# Large Payload\n\n${'x'.repeat(1_500_000)}\n`;

    const res = await callInternalRpcJson<{ ok: boolean; result?: { isError?: boolean; content?: Array<{ type: string; text?: string }> } }>({
      mtls: mtlsA,
      coordinator: coordinatorA,
      space: spaceRemote,
      path: '/internal/rpc/mcp',
      body: {
        kind: 'tool',
        space: spaceRemote,
        tool: 'create_page',
        args: {
          space: spaceRemote,
          parentPath: '',
          title: 'Large Relayed Page',
          markdown: largeMarkdown,
        },
      },
      actorHeader: encodeRpcActorHeader({ authKind: 'pat', userId: alice.id, tokenId: bigPat.id }),
      idempotent: false,
      secretOverride: SECRET,
    });

    expect(res.statusCode).toBe(200);
    expect(res.data.ok).toBe(true);
    expect(res.data.result?.isError).not.toBe(true);
  });

  it('Case #13: resolveSpaceExecutionTarget waits for acquiring -> owned, never runs during acquiring/draining, and local MCP update_page blocks drainSpace until edit completes', async () => {
    // Part A: space is in `acquiring` state -> resolveSpaceExecutionTarget MUST await acquireSpace until `owned`.
    const acqSpace = `acq-${randomUUID().slice(0, 8)}`;
    const acqOwned: OwnedSpace = {
      space: acqSpace,
      podId: podA,
      term: 42n,
      generation: 7,
      state: 'acquiring',
      inFlight: 0,
    };
    let finishAcquire!: () => void;
    const acquireGate = new Promise<void>((r) => (finishAcquire = r));
    let acquireCalls = 0;

    const acqCoordinator: RelayCoordinator = {
      podId: podA,
      async resolveLiveOwner() {
        return {
          status: 'live',
          podId: podA,
          addr: '127.0.0.1:49991',
          certFp: 'fp-a',
          prevCertFp: null,
          certRotatedAt: null,
          term: 42n,
        };
      },
      async waitForOwnerChange() {
        return {
          status: 'live',
          podId: podB,
          addr: addrB,
          certFp: leafB.certFp,
          prevCertFp: null,
          certRotatedAt: null,
          term: 43n,
        };
      },
      invalidateOwnerCache() {},
      getOwnedSpace(space) {
        return space === acqSpace ? acqOwned : undefined;
      },
      async acquireSpace(space) {
        expect(space).toBe(acqSpace);
        acquireCalls += 1;
        await acquireGate;
        acqOwned.state = 'owned';
        return acqOwned;
      },
    };

    // Even if getHeldLease(acqSpace) returns non-null (as during acquiring), resolveSpaceExecutionTarget must wait!
    ownedByPodA.set(acqSpace, { term: 42n, generation: 7 });
    try {
      let resolvedEarly = false;
      const targetPromise = resolveSpaceExecutionTarget(acqSpace, {
        mtls: mtlsA,
        coordinator: acqCoordinator,
        secretOverride: SECRET,
      }).then((t) => {
        resolvedEarly = true;
        return t;
      });

      await new Promise((r) => setTimeout(r, 80));
      expect(resolvedEarly).toBe(false);
      expect(acquireCalls).toBe(1);

      finishAcquire();
      const target = await targetPromise;
      expect(target).toEqual({ kind: 'local', space: acqSpace, term: 42n, generation: 7 });

      // When space is in `draining` state, resolveSpaceExecutionTarget must NOT run locally; it waits for handover.
      acqOwned.state = 'draining';
      let drainSwitchedToRemote = false;
      const drainingCoord: RelayCoordinator = {
        ...acqCoordinator,
        async resolveLiveOwner() {
          if (drainSwitchedToRemote) {
            return {
              status: 'live',
              podId: podB,
              addr: addrB,
              certFp: leafB.certFp,
              prevCertFp: null,
              certRotatedAt: null,
              term: 43n,
            };
          }
          return {
            status: 'live',
            podId: podA,
            addr: '127.0.0.1:49991',
            certFp: 'fp-a',
            prevCertFp: null,
            certRotatedAt: null,
            term: 42n,
          };
        },
        async waitForOwnerChange() {
          drainSwitchedToRemote = true;
          return {
            status: 'live',
            podId: podB,
            addr: addrB,
            certFp: leafB.certFp,
            prevCertFp: null,
            certRotatedAt: null,
            term: 43n,
          };
        },
      };
      const drainedTarget = await resolveSpaceExecutionTarget(acqSpace, {
        mtls: mtlsA,
        coordinator: drainingCoord,
        secretOverride: SECRET,
      });
      expect(drainedTarget).toEqual({ kind: 'remote', space: acqSpace, podId: podB });
    } finally {
      ownedByPodA.delete(acqSpace);
    }

    // Part B: Paused local MCP `update_page` blocks drainSpace (inFlight accounting) until the edit finishes.
    const prevStall = process.env.FOLIO_CLUSTER_TEST_STALL_WRITE;
    const prevAllow = process.env.FOLIO_CLUSTER_ALLOW_TEST_FAILPOINTS;
    const prevRuntime = cluster.clusterRuntime();
    const prevTransport = {
      mtls: mtlsA,
      coordinator: coordinatorA,
      secretOverride: SECRET,
    };

    const { ActiveActiveCoordinator } = await import('./spaceOwners.js');
    const { getLocalSchemaVersion } = await import('../../db/migrate.js');
    const localVer = await getLocalSchemaVersion();
    const realCoord = new ActiveActiveCoordinator({
      config: makeActiveActiveConfig(),
      me: { ...localVer, codeVersion: '0.4.14' },
      addr: '127.0.0.1:49992',
      certFp: 'fp-mcp-drain',
      hooks: {
        acquireSpace: async () => undefined,
        drainSpaceWork: async () => undefined,
        fenceLocal: () => undefined,
        evictSpaceCaches: () => undefined,
      },
      log: () => undefined,
    });

    process.env.FOLIO_CLUSTER_ALLOW_TEST_FAILPOINTS = '1';
    process.env.FOLIO_CLUSTER_TEST_STALL_WRITE = 'mcp-pause-marker=350';
    const { installRepoWriteHook } = await import('./lateWrite.js');
    installRepoWriteHook();

    try {
      await realCoord.registerPod();
      await realCoord.start('ready');
      // Release spaceLocal from podA so realCoord can own it cleanly in PG.
      await poolQuery('UPDATE space_owners SET pod_id = NULL WHERE space_slug = $1', [spaceLocal]);
      const realOwned = await realCoord.acquireSpace(spaceLocal);
      expect(realOwned.state).toBe('owned');

      cluster.setClusterRuntime(realCoord);
      setInternalRpcTransport({
        mtls: mtlsA,
        coordinator: realCoord,
        secretOverride: SECRET,
      });

      const writePat = await authStore.createApiToken(alice.id, 'mcp-drain-pat', ['read', 'write']);
      const mcpActor: McpActor = {
        user: alice,
        scopes: ['read', 'write'],
        tokenId: writePat.id,
        authContext: { authKind: 'pat', tokenId: writePat.id },
      };

      // Start local MCP `update_page` which stalls inside lateWrite for 350 ms.
      const updatePromise = callInMemoryTool(mcpActor, 'update_page', {
        id: localPageId,
        markdown: '# Local Note\n\nUpdated with mcp-pause-marker during drain.',
      });

      // Wait until the local MCP call has entered in-flight accounting (inFlight === 1).
      const waitDeadline = Date.now() + 3_000;
      while ((realCoord.getOwnedSpace(spaceLocal)?.inFlight ?? 0) === 0 && Date.now() < waitDeadline) {
        await new Promise((r) => setTimeout(r, 15));
      }
      expect(realCoord.getOwnedSpace(spaceLocal)?.inFlight).toBe(1);

      // Start drainSpace(spaceLocal) while update_page is paused mid-write.
      let drainFinished = false;
      const drainPromise = realCoord.drainSpace(spaceLocal).then(() => {
        drainFinished = true;
      });

      // While update_page is still running, drainSpace MUST stay blocked and space_owners MUST stay held.
      await new Promise((r) => setTimeout(r, 120));
      expect(drainFinished).toBe(false);
      expect(realCoord.getOwnedSpace(spaceLocal)?.state).toBe('draining');

      // Once update_page finishes, drain completes cleanly and the edit landed on disk.
      const updateRes = await updatePromise;
      expect(updateRes.isError).not.toBe(true);
      await drainPromise;
      expect(drainFinished).toBe(true);
      expect(realCoord.getOwnedSpace(spaceLocal)).toBeUndefined();
    } finally {
      if (prevStall === undefined) delete process.env.FOLIO_CLUSTER_TEST_STALL_WRITE;
      else process.env.FOLIO_CLUSTER_TEST_STALL_WRITE = prevStall;
      if (prevAllow === undefined) delete process.env.FOLIO_CLUSTER_ALLOW_TEST_FAILPOINTS;
      else process.env.FOLIO_CLUSTER_ALLOW_TEST_FAILPOINTS = prevAllow;
      await realCoord.kill();
      await upsertSpaceOwner(spaceLocal, podA, localTerm);
      cluster.setClusterRuntime(prevRuntime);
      setInternalRpcTransport(prevTransport);
    }
  }, 20_000);

  // The stuck case keeps the ratio of a 14 s tool under a 10 s budget, at a quarter of the time.
  it.each([
    { name: 'a 3 s update_page under a 10 s budget ends before a clean shutdown', stallMs: 3_000, handoverTimeoutMs: 10_000, clean: true },
    { name: 'an update_page longer than the budget makes the shutdown unclean', stallMs: 3_500, handoverTimeoutMs: 2_500, clean: false },
  ])('local MCP at shutdown: $name', async ({ stallMs, handoverTimeoutMs, clean }) => {
    const prevStall = process.env.FOLIO_CLUSTER_TEST_STALL_WRITE;
    const prevRuntime = cluster.clusterRuntime();
    const marker = `shutdown-marker-${stallMs}`;
    const { ActiveActiveCoordinator } = await import('./spaceOwners.js');
    const { getLocalSchemaVersion } = await import('../../db/migrate.js');
    const { installRepoWriteHook } = await import('./lateWrite.js');
    installRepoWriteHook();
    const pageAbs = (await storage.getEntry(localPageId))!.absPath;
    let editSeenByCommit = false;
    const coord = new ActiveActiveCoordinator({
      config: { ...makeActiveActiveConfig(), handoverTimeoutMs },
      me: { ...(await getLocalSchemaVersion()), codeVersion: '0.4.14' },
      addr: '127.0.0.1:49993',
      certFp: `fp-mcp-shutdown-${stallMs}`,
      hooks: {
        acquireSpace: async () => undefined,
        drainSpaceWork: async () => {
          editSeenByCommit = (await fsp.readFile(pageAbs, 'utf8')).includes(marker);
        },
        fenceLocal: () => undefined,
        evictSpaceCaches: () => undefined,
      },
      log: () => undefined,
    });
    process.env.FOLIO_CLUSTER_TEST_STALL_WRITE = `${marker}=${stallMs}`;
    let update: Promise<unknown> | undefined;
    try {
      await coord.registerPod();
      await coord.start('ready');
      await poolQuery('UPDATE space_owners SET pod_id = NULL WHERE space_slug = $1', [spaceLocal]);
      await coord.acquireSpace(spaceLocal);
      cluster.setClusterRuntime(coord);
      setInternalRpcTransport({ mtls: mtlsA, coordinator: coord, secretOverride: SECRET });
      const pat = await authStore.createApiToken(alice.id, `mcp-shutdown-${stallMs}`, ['read', 'write']);
      const actor: McpActor = { user: alice, scopes: ['read', 'write'], tokenId: pat.id, authContext: { authKind: 'pat', tokenId: pat.id } };

      let toolEnded = false;
      const tool = callInMemoryTool(actor, 'update_page', { id: localPageId, markdown: `# Local Note\n\n${marker}` }).finally(() => {
        toolEnded = true;
      });
      update = tool.catch(() => undefined);
      await vi.waitFor(() => expect(coord.getOwnedSpace(spaceLocal)?.inFlight).toBe(1), { timeout: 3_000, interval: 10 });

      const res = await coord.shutdown();
      expect(res).toEqual({ clean });
      expect(toolEnded).toBe(clean);
      expect(editSeenByCommit).toBe(clean);
      if (clean) expect((await tool).isError).not.toBe(true);
    } finally {
      await update;
      if (prevStall === undefined) delete process.env.FOLIO_CLUSTER_TEST_STALL_WRITE;
      else process.env.FOLIO_CLUSTER_TEST_STALL_WRITE = prevStall;
      await coord.kill();
      await upsertSpaceOwner(spaceLocal, podA, localTerm);
      cluster.setClusterRuntime(prevRuntime);
      setInternalRpcTransport({ mtls: mtlsA, coordinator: coordinatorA, secretOverride: SECRET });
    }
  }, 20_000);

  it('v0.4.16: cross-space copy settles .git/folio-held before resolveCopyScope and preserves space_settling code/retryAfter over RPC', async () => {
    // Seed a folder in spaceRemote with an open root page, a restricted child parked in .git/folio-held, and an exclusive attachment.
    const repoDir = storage.getRepoDir(spaceRemote);
    const spaceRoot = storage.getSpaceDir(spaceRemote);
    const folder = `held-copy-${Date.now()}`;
    const prevCfg = cluster.clusterConfig();
    let rootPage!: { idx: Awaited<ReturnType<typeof storage.createPage>>; secret: Awaited<ReturnType<typeof storage.createPage>> };
    cluster.configureCluster(null);
    try {
      const idx = await storage.createPage({ space: spaceRemote, parentPath: folder, title: 'Overview', kind: 'folder' });
      const secret = await storage.createPage({
        space: spaceRemote,
        parentPath: `${folder}/overview`,
        title: 'Secret',
        kind: 'doc',
      });
      await fsp.writeFile(path.join(spaceRoot, secret.path), '# Secret\n\n<video poster="assets/only-secret.png"></video>\n', 'utf8');
      await storage.scanSpace(spaceRemote);
      await pageAccess.setAccess(bob, await storage.requireEntry(secret.id), 'restricted', []);
      rootPage = { idx, secret };
    } finally {
      cluster.configureCluster(prevCfg);
    }

    const assetAbs = path.join(spaceRoot, folder, 'overview', 'assets', 'only-secret.png');
    const secretAbs = path.join(spaceRoot, rootPage.secret.path);
    const heldRoot = path.join(repoDir, '.git', 'folio-held');
    const heldSecretAbs = path.join(heldRoot, rootPage.secret.path);

    try {
      await fsp.mkdir(path.dirname(assetAbs), { recursive: true });
      await fsp.writeFile(assetAbs, 'PRIVATE-IMAGE', 'utf8');
      await fsp.mkdir(path.dirname(heldSecretAbs), { recursive: true });
      await fsp.rename(secretAbs, heldSecretAbs);

      // 1. Alice (editor without access to Bob's secret page) copies the folder across spaces:
      //    podB must settle .git/folio-held BEFORE resolveCopyScope, so `only-secret.png` is excluded from payload.
      const payload = await fetchCrossSpaceCopyPayload({
        sourceSpace: spaceRemote,
        pageId: rootPage.idx.id,
        includeChildren: true,
        actor: serializeSessionActor(alice.id),
        transport: { mtls: mtlsA, coordinator: coordinatorA, secretOverride: SECRET },
      });
      const copiedRelPaths = payload.files.map((f) => f.sourceRelPath);
      expect(copiedRelPaths.some((p) => p.endsWith('only-secret.png'))).toBe(false);

      // 2. When requireSettled rejects with spaceSettling (503), the RPC error preserves code 'space_settling' and retryAfter = 5.
      const spy = vi.spyOn(storage, 'requireSettled').mockRejectedValueOnce((await import('../errors.js')).spaceSettling());
      try {
        let caught: unknown;
        try {
          await fetchCrossSpaceCopyPayload({
            sourceSpace: spaceRemote,
            pageId: rootPage.idx.id,
            includeChildren: true,
            actor: serializeSessionActor(alice.id),
            transport: { mtls: mtlsA, coordinator: coordinatorA, secretOverride: SECRET },
          });
        } catch (err) {
          caught = err;
        }
        expect(caught).toBeInstanceOf(HttpError);
        expect((caught as HttpError).status).toBe(503);
        expect((caught as HttpError).code).toBe('space_settling');
        expect((caught as HttpError).retryAfter).toBe(5);
      } finally {
        spy.mockRestore();
      }

      // 3. Concurrent sync pause (withSpaceSavesPaused / pauseSpaceWrites) rejects copy payload with 503 page_saving
      //    instead of racing holdRestricted and leaking an exclusive attachment.
      const { pauseSpaceWrites, resumeSpaceWrites } = await import('../spaceWrites.js');
      await pauseSpaceWrites(spaceRemote);
      try {
        let pausedErr: unknown;
        try {
          await fetchCrossSpaceCopyPayload({
            sourceSpace: spaceRemote,
            pageId: rootPage.idx.id,
            includeChildren: true,
            actor: serializeSessionActor(alice.id),
            transport: { mtls: mtlsA, coordinator: coordinatorA, secretOverride: SECRET },
          });
        } catch (err) {
          pausedErr = err;
        }
        expect(pausedErr).toBeInstanceOf(HttpError);
        expect((pausedErr as HttpError).status).toBe(503);
        expect((pausedErr as HttpError).code).toBe('page_saving');
        expect((pausedErr as HttpError).retryAfter).toBe(5);
      } finally {
        resumeSpaceWrites(spaceRemote);
      }

      // 4. fetchRemoteChatCard preserves HttpError code and retryAfter over RPC.
      const cardMod = await import('../integrations/chat/card.js');
      const cardSpy = vi.spyOn(cardMod, 'buildCardForTarget').mockRejectedValueOnce((await import('../errors.js')).spaceSettling());
      try {
        let cardErr: unknown;
        try {
          await fetchRemoteChatCard({
            space: spaceRemote,
            rawUrl: `https://wiki.example.com/s/${spaceRemote}`,
            target: { type: 'space', space: spaceRemote },
            viewer: alice,
            transport: { mtls: mtlsA, coordinator: coordinatorA, secretOverride: SECRET },
          });
        } catch (err) {
          cardErr = err;
        }
        expect(cardErr).toBeInstanceOf(HttpError);
        expect((cardErr as HttpError).status).toBe(503);
        expect((cardErr as HttpError).code).toBe('space_settling');
        expect((cardErr as HttpError).retryAfter).toBe(5);
      } finally {
        cardSpy.mockRestore();
      }
    } finally {
      await fsp.rm(path.join(spaceRoot, folder), { recursive: true, force: true });
      await fsp.rm(heldRoot, { recursive: true, force: true });
      cluster.configureCluster(null);
      try {
        await storage.scanSpace(spaceRemote);
      } finally {
        cluster.configureCluster(prevCfg);
      }
    }
  }, 20_000);
});
