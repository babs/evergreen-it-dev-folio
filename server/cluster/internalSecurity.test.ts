/**
 * Spec 010 §5.1 / 010-AC3 — Internal mTLS, cert-fp pinning, zero-restart cert rotation,
 * canonical HMAC signing/replay/header validation, public header stripping, and client identity injection.
 */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import * as os from 'node:os';
import * as path from 'node:path';
import * as tls from 'node:tls';
import Fastify from 'fastify';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { auditContextAls } from '../audit.js';
import * as dbPool from '../db/pool.js';
import { poolQuery } from '../db/pool.js';
import { setUpTestSchema } from '../db/testSchema.js';
import type { ClusterConfig } from './config.js';
import { ActiveActiveCoordinator } from './spaceOwners.js';
import {
  filterForwardHeaders,
  HTTP_CANONICAL_SIGNED_HEADERS,
  InternalHeaderError,
  NonceCache,
  registerPublicHeaderStripper,
  signInternalRequest,
  stripPublicInternalHeaders,
  verifyInternalRequest,
  WS_CANONICAL_SIGNED_HEADERS,
} from './internalAuth.js';
import { createInternalServer, getInternalRequestMeta, validateHostHeader } from './internalServer.js';
import {
  CERT_ROTATION_GRACE_MS,
  isCertFpAllowedForPeer,
  loadAndValidateMtlsMaterial,
  MtlsManager,
} from './mtls.js';

const SECRET = 'test-secret-for-vitest-at-least-32-bytes';

interface IssuedLeaf {
  certPath: string;
  keyPath: string;
  certFp: string;
}

interface CertAuthorityFixture {
  dir: string;
  caPath: string;
  caKeyPath: string;
  otherCaPath: string;
  otherCaKeyPath: string;
  issueLeaf(name: string, opts?: { caPath?: string; caKeyPath?: string }): IssuedLeaf;
}

function createCertAuthorityFixture(): CertAuthorityFixture {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'folio-sec-mtls-'));
  const openssl = (args: string[]) => execFileSync('openssl', args, { stdio: 'pipe' });

  const caKeyPath = path.join(dir, 'ca.key');
  const caPath = path.join(dir, 'ca.crt');
  openssl([
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
    '-keyout', caKeyPath, '-out', caPath, '-days', '10', '-subj', '/CN=Folio Cluster Test CA',
  ]);

  const otherCaKeyPath = path.join(dir, 'other-ca.key');
  const otherCaPath = path.join(dir, 'other-ca.crt');
  openssl([
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
    '-keyout', otherCaKeyPath, '-out', otherCaPath, '-days', '10', '-subj', '/CN=Untrusted External CA',
  ]);

  const extFile = path.join(dir, 'leaf-ext.cnf');
  writeFileSync(extFile, 'basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,clientAuth\n');

  const issueLeaf = (name: string, opts?: { caPath?: string; caKeyPath?: string }): IssuedLeaf => {
    const keyPath = path.join(dir, `${name}.key`);
    const csrPath = path.join(dir, `${name}.csr`);
    const certPath = path.join(dir, `${name}.crt`);
    const signerCa = opts?.caPath ?? caPath;
    const signerKey = opts?.caKeyPath ?? caKeyPath;
    openssl([
      'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
      '-keyout', keyPath, '-out', csrPath, '-subj', `/CN=${name}.acme.example`,
    ]);
    openssl([
      'x509', '-req', '-in', csrPath, '-CA', signerCa, '-CAkey', signerKey, '-CAcreateserial',
      '-out', certPath, '-days', '10', '-extfile', extFile,
    ]);
    const mat = loadAndValidateMtlsMaterial({ caPath: signerCa, certPath, keyPath });
    return { certPath, keyPath, certFp: mat.certFp };
  };

  return { dir, caPath, caKeyPath, otherCaPath, otherCaKeyPath, issueLeaf };
}

async function insertPodRow(opts: {
  id: string;
  addr: string;
  certFp: string;
  prevCertFp?: string | null;
  certRotatedAtSql?: string;
  live?: boolean;
  fenced?: boolean;
}): Promise<void> {
  const leaseExpr = opts.live === false ? "now() - interval '10 seconds'" : "now() + interval '5 minutes'";
  const fencedExpr = opts.fenced ? 'now()' : 'NULL';
  const rotatedExpr = opts.certRotatedAtSql ?? 'NULL';
  await poolQuery(
    `INSERT INTO cluster_pods (
       id, code_version, migration_count, max_migration, lease_until,
       cluster_mode, outdated, draining, fenced_at, addr, cert_fp, prev_cert_fp, cert_rotated_at
     )
     VALUES ($1, '0.4.14', 84, '085_cluster_active_active.sql', ${leaseExpr},
             'active-active', false, false, ${fencedExpr}, $2, $3, $4, ${rotatedExpr})
     ON CONFLICT (id) DO UPDATE SET
       lease_until = EXCLUDED.lease_until,
       fenced_at = EXCLUDED.fenced_at,
       addr = EXCLUDED.addr,
       cert_fp = EXCLUDED.cert_fp,
       prev_cert_fp = EXCLUDED.prev_cert_fp,
       cert_rotated_at = EXCLUDED.cert_rotated_at`,
    [opts.id, opts.addr, opts.certFp, opts.prevCertFp ?? null],
  );
}

function httpsSignedRequest(opts: {
  port: number;
  method?: string;
  pathAndQuery: string;
  headers?: Record<string, string>;
  body?: string;
  agent: https.Agent;
}): Promise<{ statusCode: number; body: string; headers: http.IncomingHttpHeaders; reusedSocket: boolean }> {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: '127.0.0.1',
        port: opts.port,
        method: opts.method ?? 'GET',
        path: opts.pathAndQuery,
        headers: opts.headers ?? {},
        agent: opts.agent,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString('utf8'),
            headers: res.headers,
            reusedSocket: req.reusedSocket,
          });
        });
      },
    );
    req.on('error', reject);
    if (opts.body !== undefined) req.end(opts.body);
    else req.end();
  });
}

let teardownDb: () => Promise<void>;
let ca: CertAuthorityFixture;

beforeAll(async () => {
  process.env.FOLIO_SECRET = SECRET;
  teardownDb = await setUpTestSchema();
  ca = createCertAuthorityFixture();
});

afterAll(async () => {
  if (ca?.dir) rmSync(ca.dir, { recursive: true, force: true });
  await teardownDb?.();
});

describe('Internal mTLS & Security Fabric (010-AC3)', () => {
  it('010-AC3: rejects plain HTTP, missing client cert, and untrusted CA cert on the internal mTLS listener, with zero unsigned routes', async () => {
    const leafB = ca.issueLeaf('pod-b-reject');
    const leafUntrusted = ca.issueLeaf('untrusted', { caPath: ca.otherCaPath, caKeyPath: ca.otherCaKeyPath });

    const mtlsB = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafB.certPath, keyPath: leafB.keyPath },
      podId: 'pod-b-reject',
    });
    const server = createInternalServer({ mtls: mtlsB, podId: 'pod-b-reject', secretOverride: SECRET });
    server.app.get('/api/ping', async () => ({ ok: true }));
    await server.listen(0, '127.0.0.1');
    const port = server.address()!.port;

    try {
      // 1. Plain HTTP to mTLS port fails.
      await expect(
        new Promise<number>((resolve, reject) => {
          const req = http.request({ hostname: '127.0.0.1', port, path: '/healthz', method: 'GET' }, (res) => {
            res.resume();
            resolve(res.statusCode ?? 0);
          });
          req.on('error', reject);
          req.end();
        }),
      ).rejects.toThrow();

      // 2. HTTPS with valid server CA but NO client certificate fails TLS handshake.
      await expect(
        new Promise<number>((resolve, reject) => {
          const req = https.request(
            {
              hostname: '127.0.0.1',
              port,
              path: '/api/ping',
              ca: mtlsB.material.ca,
              checkServerIdentity: () => undefined,
              agent: false,
            },
            (res) => {
              res.resume();
              resolve(res.statusCode ?? 0);
            },
          );
          req.on('error', reject);
          req.end();
        }),
      ).rejects.toThrow();

      // 3. HTTPS with client cert signed by an untrusted CA fails TLS handshake.
      const untrustedMat = loadAndValidateMtlsMaterial({
        caPath: ca.otherCaPath,
        certPath: leafUntrusted.certPath,
        keyPath: leafUntrusted.keyPath,
      });
      await expect(
        new Promise<number>((resolve, reject) => {
          const req = https.request(
            {
              hostname: '127.0.0.1',
              port,
              path: '/api/ping',
              ca: mtlsB.material.ca,
              cert: untrustedMat.cert,
              key: untrustedMat.key,
              checkServerIdentity: () => undefined,
              agent: false,
            },
            (res) => {
              res.resume();
              resolve(res.statusCode ?? 0);
            },
          );
          req.on('error', reject);
          req.end();
        }),
      ).rejects.toThrow();

      // 4. Even with valid mTLS cert, unsigned /healthz and /metrics return 401 (zero unsigned routes).
      const rawAgent = new https.Agent({
        ca: mtlsB.material.ca,
        cert: mtlsB.material.cert,
        key: mtlsB.material.key,
        checkServerIdentity: () => undefined,
        maxCachedSessions: 0,
      });
      try {
        const healthz = await httpsSignedRequest({ port, pathAndQuery: '/healthz', agent: rawAgent });
        expect(healthz.statusCode).toBe(401);
        const metrics = await httpsSignedRequest({ port, pathAndQuery: '/metrics', agent: rawAgent });
        expect(metrics.statusCode).toBe(401);
      } finally {
        rawAgent.destroy();
      }
    } finally {
      await server.close();
      mtlsB.close();
    }
  });

  it('010-AC3: wrong peer cert_fp is rejected in checkServerIdentity BEFORE any cookies, Authorization, or body bytes hit the peer socket', async () => {
    const leafA = ca.issueLeaf('pod-a-fp');
    const leafRogue = ca.issueLeaf('pod-rogue-fp');
    const leafExpected = ca.issueLeaf('pod-expected-fp');

    const mtlsA = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafA.certPath, keyPath: leafA.keyPath },
      podId: 'pod-a-fp',
    });

    let bytesReceivedByRogue = 0;
    const rogueMat = loadAndValidateMtlsMaterial({
      caPath: ca.caPath,
      certPath: leafRogue.certPath,
      keyPath: leafRogue.keyPath,
    });

    const rogueServer = tls.createServer(
      {
        ca: rogueMat.ca,
        cert: rogueMat.cert,
        key: rogueMat.key,
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.2',
      },
      (sock) => {
        sock.on('data', (chunk: Buffer) => {
          bytesReceivedByRogue += chunk.length;
        });
      },
    );

    await new Promise<void>((resolve) => rogueServer.listen(0, '127.0.0.1', resolve));
    const roguePort = (rogueServer.address() as { port: number }).port;

    try {
      const peer = {
        podId: 'pod-expected-fp',
        addr: `127.0.0.1:${roguePort}`,
        certFp: leafExpected.certFp,
      };
      const agent = mtlsA.getShortAgent(peer);

      await expect(
        httpsSignedRequest({
          port: roguePort,
          method: 'POST',
          pathAndQuery: '/api/secret',
          headers: {
            cookie: 'folio_session=super-secret-cookie-value',
            authorization: 'Bearer super-secret-pat-token',
            'content-type': 'application/json',
            'content-length': '29',
          },
          body: '{"secret":"must-never-leak"}',
          agent,
        }),
      ).rejects.toThrow(/fingerprint mismatch/i);

      // Give the rogue server a tick to flush any buffered bytes if any had leaked.
      await new Promise((r) => setTimeout(r, 50));
      expect(bytesReceivedByRogue).toBe(0);
    } finally {
      await new Promise<void>((resolve) => rogueServer.close(() => resolve()));
      mtlsA.close();
    }
  });

  it('010-AC3: zero-restart cert rotation across open keep-alive pools (maxCachedSessions: 0) succeeds during and after 5-min prev_cert_fp grace', async () => {
    const podA = 'pod-rot-a';
    const podB = 'pod-rot-b';
    const leafA1 = ca.issueLeaf('rot-a1');
    const leafA2 = ca.issueLeaf('rot-a2');
    const leafB1 = ca.issueLeaf('rot-b1');
    const leafB2 = ca.issueLeaf('rot-b2');

    // Dedicated mutable paths so checkAndRotate() detects in-place file replacement (cert-manager style).
    const aCertPath = path.join(ca.dir, 'live-a.crt');
    const aKeyPath = path.join(ca.dir, 'live-a.key');
    const bCertPath = path.join(ca.dir, 'live-b.crt');
    const bKeyPath = path.join(ca.dir, 'live-b.key');
    const copyPair = (src: IssuedLeaf, dstCert: string, dstKey: string) => {
      const mat = loadAndValidateMtlsMaterial({ caPath: ca.caPath, certPath: src.certPath, keyPath: src.keyPath });
      writeFileSync(dstCert, mat.cert);
      writeFileSync(dstKey, mat.key);
    };
    copyPair(leafA1, aCertPath, aKeyPath);
    copyPair(leafB1, bCertPath, bKeyPath);

    let fakeNowMs = Date.now();
    const mtlsA = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: aCertPath, keyPath: aKeyPath },
      podId: podA,
      now: () => fakeNowMs,
      agentDrainTimeoutMs: 500,
    });
    const mtlsB = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: bCertPath, keyPath: bKeyPath },
      podId: podB,
      now: () => fakeNowMs,
      agentDrainTimeoutMs: 500,
    });

    const serverB = createInternalServer({
      mtls: mtlsB,
      podId: podB,
      secretOverride: SECRET,
      now: () => fakeNowMs,
    });
    serverB.app.get('/api/hello', async (req) => ({
      ok: true,
      sender: getInternalRequestMeta(req)?.senderPod,
      presentedFp: getInternalRequestMeta(req)?.certFp,
    }));
    await serverB.listen(0, '127.0.0.1');
    const portB = serverB.address()!.port;

    await insertPodRow({ id: podA, addr: '127.0.0.1:19001', certFp: leafA1.certFp });
    await insertPodRow({ id: podB, addr: `127.0.0.1:${portB}`, certFp: leafB1.certFp });

    const callB = async (agent: https.Agent) => {
      const baseHeaders: Record<string, string> = {
        host: 'wiki.example.com',
        'x-folio-client-ip': '203.0.113.10',
        'x-folio-client-host': 'wiki.example.com',
        'x-folio-client-proto': 'https',
      };
      const auth = signInternalRequest({
        method: 'GET',
        pathAndQuery: '/api/hello',
        headers: baseHeaders,
        headerSet: HTTP_CANONICAL_SIGNED_HEADERS,
        senderPod: podA,
        targetPod: podB,
        ts: Math.floor(fakeNowMs / 1000),
        secretOverride: SECRET,
      });
      return httpsSignedRequest({ port: portB, pathAndQuery: '/api/hello', headers: { ...baseHeaders, ...auth }, agent });
    };

    try {
      // Verify maxCachedSessions: 0 on both short and long pools.
      const peerB1 = { podId: podB, addr: `127.0.0.1:${portB}`, certFp: leafB1.certFp };
      const shortAgent1 = mtlsA.getShortAgent(peerB1);
      const longAgent1 = mtlsA.getLongAgent(peerB1);
      expect(shortAgent1.options.maxCachedSessions).toBe(0);
      expect(longAgent1.options.maxCachedSessions).toBe(0);

      // Establish and reuse an open keep-alive socket before rotation.
      const r1 = await callB(shortAgent1);
      expect(r1.statusCode).toBe(200);
      expect(JSON.parse(r1.body)).toMatchObject({ ok: true, sender: podA, presentedFp: leafA1.certFp });

      const r2 = await callB(shortAgent1);
      expect(r2.statusCode).toBe(200);
      expect(r2.reusedSocket).toBe(true);

      // 1. Rotate server Pod B's leaf cert (PG published FIRST, then setSecureContext, then agent recycle).
      copyPair(leafB2, bCertPath, bKeyPath);
      const rotB = await mtlsB.checkAndRotate();
      expect(rotB).toEqual({ rotated: true, oldCertFp: leafB1.certFp, newCertFp: leafB2.certFp });

      const peerBRec = await mtlsA.getPeerCert(podB, { bypassCache: true });
      expect(peerBRec?.certFp).toBe(leafB2.certFp);
      expect(peerBRec?.prevCertFp).toBe(leafB1.certFp);
      expect(peerBRec?.certRotatedAtMs).not.toBeNull();

      // Fresh connection via longAgent validates B's new cert_fp seamlessly.
      const peerB2 = {
        podId: podB,
        addr: `127.0.0.1:${portB}`,
        certFp: leafB2.certFp,
        prevCertFp: leafB1.certFp,
        certRotatedAt: peerBRec?.certRotatedAtMs,
      };
      const rAfterBRot = await callB(mtlsA.getLongAgent(peerB2));
      expect(rAfterBRot.statusCode).toBe(200);

      // 2. Rotate client Pod A's leaf cert: recycles Pod A's keep-alive pool so new calls present leafA2.
      copyPair(leafA2, aCertPath, aKeyPath);
      const rotA = await mtlsA.checkAndRotate();
      expect(rotA).toEqual({ rotated: true, oldCertFp: leafA1.certFp, newCertFp: leafA2.certFp });

      const shortAgent2 = mtlsA.getShortAgent(peerB2);
      expect(shortAgent2).not.toBe(shortAgent1);
      const rAfterARot = await callB(shortAgent2);
      expect(rAfterARot.statusCode).toBe(200);
      expect(JSON.parse(rAfterARot.body)).toMatchObject({ ok: true, sender: podA, presentedFp: leafA2.certFp });

      // 3. During the 5-minute grace window, a socket still presenting leafA1 is accepted by Pod B.
      const oldClientMat = loadAndValidateMtlsMaterial({ caPath: ca.caPath, certPath: leafA1.certPath, keyPath: leafA1.keyPath });
      const oldClientAgent = new https.Agent({
        ca: oldClientMat.ca,
        cert: oldClientMat.cert,
        key: oldClientMat.key,
        rejectUnauthorized: true,
        maxCachedSessions: 0,
        checkServerIdentity: () => undefined,
      });
      try {
        const rGrace = await callB(oldClientAgent);
        expect(rGrace.statusCode).toBe(200);
        expect(JSON.parse(rGrace.body)).toMatchObject({ presentedFp: leafA1.certFp });

        // 4. Advance past 5-minute grace window: leafA1 is rejected (401), leafA2 still succeeds (200).
        fakeNowMs += CERT_ROTATION_GRACE_MS + 10_000;
        mtlsB.invalidatePeerCert(podA);

        const rExpiredGrace = await callB(oldClientAgent);
        expect(rExpiredGrace.statusCode).toBe(401);
        expect(JSON.parse(rExpiredGrace.body)).toMatchObject({ reason: 'peer_cert_mismatch' });

        const rStillGood = await callB(mtlsA.getShortAgent(peerB2));
        expect(rStillGood.statusCode).toBe(200);
        expect(JSON.parse(rStillGood.body)).toMatchObject({ presentedFp: leafA2.certFp });
      } finally {
        oldClientAgent.destroy();
      }

      // 5. Fenced or expired sender pod is rejected with 401 even with matching cert_fp.
      await insertPodRow({ id: podA, addr: '127.0.0.1:19001', certFp: leafA2.certFp, fenced: true });
      mtlsB.invalidatePeerCert(podA);
      const rFenced = await callB(mtlsA.getShortAgent(peerB2));
      expect(rFenced.statusCode).toBe(401);

      expect(
        isCertFpAllowedForPeer(
          { podId: podA, addr: null, certFp: leafA2.certFp, prevCertFp: leafA1.certFp, certRotatedAtMs: fakeNowMs, live: false },
          leafA2.certFp,
          fakeNowMs,
        ),
      ).toBe(false);
    } finally {
      await serverB.close();
      mtlsA.close();
      mtlsB.close();
    }
  });

  it('010-AC3: rejects tampered method/path/query/signed headers, stale timestamp (> 30 s), wrong target, replayed nonce (401) and CR/LF header (400)', async () => {
    const podA = 'pod-hmac-a';
    const podB = 'pod-hmac-b';
    const leafA = ca.issueLeaf('hmac-a');
    const leafB = ca.issueLeaf('hmac-b');

    const mtlsA = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafA.certPath, keyPath: leafA.keyPath },
      podId: podA,
    });
    const mtlsB = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafB.certPath, keyPath: leafB.keyPath },
      podId: podB,
    });

    const serverB = createInternalServer({ mtls: mtlsB, podId: podB, secretOverride: SECRET });
    serverB.app.all('/api/*', async () => ({ ok: true }));
    await serverB.listen(0, '127.0.0.1');
    const portB = serverB.address()!.port;

    await insertPodRow({ id: podA, addr: '127.0.0.1:19101', certFp: leafA.certFp });
    await insertPodRow({ id: podB, addr: `127.0.0.1:${portB}`, certFp: leafB.certFp });

    const agent = mtlsA.getShortAgent({ podId: podB, addr: `127.0.0.1:${portB}`, certFp: leafB.certFp });

    const signBase = (overrides: {
      method?: string;
      pathAndQuery?: string;
      headers?: Record<string, string>;
      targetPod?: string;
      ts?: number;
      nonce?: string;
    } = {}) => {
      const baseHeaders: Record<string, string> = {
        host: 'docs.example.com',
        cookie: 'folio_session=tok-1',
        'x-folio-actor': 'eyJhdXRoS2luZCI6InNlc3Npb24iLCJ1c2VySWQiOiJ1MSJ9',
        'x-folio-client-ip': '198.51.100.7',
        'x-folio-client-host': 'docs.example.com',
        'x-folio-client-proto': 'https',
        ...overrides.headers,
      };
      const auth = signInternalRequest({
        method: overrides.method ?? 'GET',
        pathAndQuery: overrides.pathAndQuery ?? '/api/docs?page=1',
        headers: baseHeaders,
        headerSet: HTTP_CANONICAL_SIGNED_HEADERS,
        senderPod: podA,
        targetPod: overrides.targetPod ?? podB,
        ts: overrides.ts,
        nonce: overrides.nonce,
        secretOverride: SECRET,
      });
      return { ...baseHeaders, ...auth } as Record<string, string>;
    };

    try {
      // Valid baseline succeeds.
      const validHeaders = signBase();
      const okRes = await httpsSignedRequest({ port: portB, pathAndQuery: '/api/docs?page=1', headers: validHeaders, agent });
      expect(okRes.statusCode).toBe(200);

      // Replayed exact same nonce -> 401.
      const replayRes = await httpsSignedRequest({ port: portB, pathAndQuery: '/api/docs?page=1', headers: validHeaders, agent });
      expect(replayRes.statusCode).toBe(401);
      expect(JSON.parse(replayRes.body)).toMatchObject({ reason: 'replayed_nonce' });

      // Tampered method -> 401.
      const tamperedMethod = await httpsSignedRequest({
        port: portB,
        method: 'POST',
        pathAndQuery: '/api/docs?page=1',
        headers: signBase({ method: 'GET' }),
        agent,
      });
      expect(tamperedMethod.statusCode).toBe(401);

      // Tampered path -> 401.
      const tamperedPath = await httpsSignedRequest({
        port: portB,
        pathAndQuery: '/api/other?page=1',
        headers: signBase({ pathAndQuery: '/api/docs?page=1' }),
        agent,
      });
      expect(tamperedPath.statusCode).toBe(401);

      // Tampered query -> 401.
      const tamperedQuery = await httpsSignedRequest({
        port: portB,
        pathAndQuery: '/api/docs?page=2',
        headers: signBase({ pathAndQuery: '/api/docs?page=1' }),
        agent,
      });
      expect(tamperedQuery.statusCode).toBe(401);

      // Tampered signed headers: cookie, x-folio-actor, x-folio-client-ip -> 401.
      for (const [hdr, tamperedVal] of [
        ['cookie', 'folio_session=hijacked'],
        ['x-folio-actor', 'eyJhdXRoS2luZCI6InNlc3Npb24iLCJ1c2VySWQiOiJhZG1pbiJ9'],
        ['x-folio-client-ip', '203.0.113.99'],
      ] as const) {
        const signed = signBase();
        signed[hdr] = tamperedVal;
        const r = await httpsSignedRequest({ port: portB, pathAndQuery: '/api/docs?page=1', headers: signed, agent });
        expect(r.statusCode, `tampered ${hdr}`).toBe(401);
      }

      // Stale timestamp (> 30 s skew, both past and future) -> 401; boundary 30 s -> 200.
      const nowSec = Math.floor(Date.now() / 1000);
      const stalePast = await httpsSignedRequest({
        port: portB,
        pathAndQuery: '/api/docs?page=1',
        headers: signBase({ ts: nowSec - 31 }),
        agent,
      });
      expect(stalePast.statusCode).toBe(401);
      expect(JSON.parse(stalePast.body)).toMatchObject({ reason: 'timestamp_skew' });

      const staleFuture = await httpsSignedRequest({
        port: portB,
        pathAndQuery: '/api/docs?page=1',
        headers: signBase({ ts: nowSec + 31 }),
        agent,
      });
      expect(staleFuture.statusCode).toBe(401);

      const boundaryOk = await httpsSignedRequest({
        port: portB,
        pathAndQuery: '/api/docs?page=1',
        headers: signBase({ ts: nowSec - 29 }),
        agent,
      });
      expect(boundaryOk.statusCode).toBe(200);

      // Wrong target pod -> 401.
      const wrongTarget = await httpsSignedRequest({
        port: portB,
        pathAndQuery: '/api/docs?page=1',
        headers: signBase({ targetPod: 'pod-other' }),
        agent,
      });
      expect(wrongTarget.statusCode).toBe(401);
      expect(JSON.parse(wrongTarget.body)).toMatchObject({ reason: 'target_mismatch' });

      // CR/LF in header value -> 400 InternalHeaderError on sign & verify.
      expect(() =>
        signInternalRequest({
          method: 'GET',
          pathAndQuery: '/api/docs',
          headers: { cookie: 'a=1\r\nx-injected: evil' },
          headerSet: HTTP_CANONICAL_SIGNED_HEADERS,
          senderPod: podA,
          targetPod: podB,
          secretOverride: SECRET,
        }),
      ).toThrow(InternalHeaderError);

      const crlfVerify = verifyInternalRequest({
        method: 'GET',
        pathAndQuery: '/api/docs',
        headers: { cookie: 'a=1\nforged' },
        headerSet: HTTP_CANONICAL_SIGNED_HEADERS,
        expectedTargetPod: podB,
        nonceCache: new NonceCache(),
        secretOverride: SECRET,
      });
      expect(crlfVerify).toEqual({ ok: false, statusCode: 400, reason: 'invalid_header_crlf' });

      // WS upgrade signature covers sec-websocket-key and rejects tampering.
      const wsHeaders = {
        host: 'docs.example.com',
        connection: 'Upgrade',
        upgrade: 'websocket',
        'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==',
        'sec-websocket-version': '13',
        cookie: 'folio_session=ws-tok',
        'x-folio-client-ip': '198.51.100.7',
        'x-folio-client-host': 'docs.example.com',
        'x-folio-client-proto': 'https',
      };
      const wsSigned = {
        ...wsHeaders,
        ...signInternalRequest({
          method: 'GET',
          pathAndQuery: '/collab/page-1',
          headers: wsHeaders,
          headerSet: WS_CANONICAL_SIGNED_HEADERS,
          senderPod: podA,
          targetPod: podB,
          secretOverride: SECRET,
        }),
      };
      const wsNonceCache = new NonceCache();
      expect(
        verifyInternalRequest({
          method: 'GET',
          pathAndQuery: '/collab/page-1',
          headers: { ...wsSigned, 'sec-websocket-key': 'dGFtcGVyZWQta2V5PT09PQ==' },
          headerSet: WS_CANONICAL_SIGNED_HEADERS,
          expectedTargetPod: podB,
          nonceCache: wsNonceCache,
          secretOverride: SECRET,
        }),
      ).toEqual({ ok: false, statusCode: 401, reason: 'signature_mismatch' });
      expect(
        verifyInternalRequest({
          method: 'GET',
          pathAndQuery: '/collab/page-1',
          headers: wsSigned,
          headerSet: WS_CANONICAL_SIGNED_HEADERS,
          expectedTargetPod: podB,
          nonceCache: wsNonceCache,
          secretOverride: SECRET,
        }),
      ).toMatchObject({ ok: true, senderPod: podA, targetPod: podB });
    } finally {
      await serverB.close();
      mtlsA.close();
      mtlsB.close();
    }
  });

  it('010-AC3: public header stripper deletes x-folio-{client,actor,rpc,relay} on HTTP & WS while keeping visitor/offline headers, and /internal/* returns 404 on public app', async () => {
    const publicApp = Fastify({ trustProxy: false });
    registerPublicHeaderStripper(publicApp);
    publicApp.get('/api/echo-headers', async (req) => ({ headers: req.headers }));
    await publicApp.ready();

    try {
      const res = await publicApp.inject({
        method: 'GET',
        url: '/api/echo-headers',
        headers: {
          'x-folio-actor': 'spoofed-actor',
          'x-folio-actor-role': 'admin',
          'x-folio-client-ip': '127.0.0.1',
          'x-folio-client-host': 'spoofed.example.com',
          'x-folio-client-proto': 'https',
          'x-folio-rpc-v': '1',
          'x-folio-rpc-sig': 'forged',
          'x-folio-relay-hop': '1',
          'x-folio-visitor': 'visitor-uuid-123',
          'x-folio-offline-account': 'acct-456',
        },
      });
      expect(res.statusCode).toBe(200);
      const { headers } = res.json() as { headers: Record<string, string> };
      expect(headers['x-folio-actor']).toBeUndefined();
      expect(headers['x-folio-actor-role']).toBeUndefined();
      expect(headers['x-folio-client-ip']).toBeUndefined();
      expect(headers['x-folio-client-host']).toBeUndefined();
      expect(headers['x-folio-client-proto']).toBeUndefined();
      expect(headers['x-folio-rpc-v']).toBeUndefined();
      expect(headers['x-folio-rpc-sig']).toBeUndefined();
      expect(headers['x-folio-relay-hop']).toBeUndefined();
      expect(headers['x-folio-visitor']).toBe('visitor-uuid-123');
      expect(headers['x-folio-offline-account']).toBe('acct-456');

      // /internal/* does not exist on the public app.
      const internalProbe = await publicApp.inject({ method: 'POST', url: '/internal/rpc/mcp' });
      expect(internalProbe.statusCode).toBe(404);

      // Raw WS upgrade header object stripping behaves identically.
      const wsHeaders: Record<string, string> = {
        'x-folio-actor': 'spoof',
        'x-folio-client-ip': '10.0.0.1',
        'x-folio-rpc-sig': 'sig',
        'x-folio-relay-id': 'r1',
        'x-folio-visitor': 'v1',
        'x-folio-offline-account': 'o1',
      };
      stripPublicInternalHeaders(wsHeaders);
      expect(wsHeaders).toEqual({ 'x-folio-visitor': 'v1', 'x-folio-offline-account': 'o1' });

      // filterForwardHeaders strips hop-by-hop + non-protected Connection-nominated + x-forwarded-* + PUBLIC_STRIP_HEADER_RE,
      // while NEVER allowing Connection:<hdr> to strip protected end-to-end security/framing headers.
      const filtered = filterForwardHeaders({
        Connection: 'keep-alive, x-custom-hop, origin, cookie, authorization, host, content-type, content-length, if-match, if-none-match, x-folio-visitor, x-folio-offline-account, sec-websocket-key',
        'x-custom-hop': 'drop-me',
        'keep-alive': 'timeout=5',
        'transfer-encoding': 'chunked',
        'x-forwarded-for': '1.2.3.4',
        'x-forwarded-proto': 'http',
        forwarded: 'for=1.2.3.4',
        'x-folio-actor': 'drop',
        'x-folio-client-ip': 'drop',
        'x-folio-visitor': 'keep-visitor',
        'x-folio-offline-account': 'keep-offline',
        'accept-language': 'en-US',
        range: 'bytes=0-1023',
        cookie: 'folio_session=abc',
        authorization: 'Bearer pat-123',
        origin: 'https://wiki.acme.example',
        host: 'wiki.acme.example',
        'content-type': 'application/json',
        'content-length': '42',
        'if-match': '"etag-1"',
        'if-none-match': '"etag-2"',
        'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==',
      } as http.IncomingHttpHeaders);
      expect(filtered).toEqual({
        'x-folio-visitor': 'keep-visitor',
        'x-folio-offline-account': 'keep-offline',
        'accept-language': 'en-US',
        range: 'bytes=0-1023',
        cookie: 'folio_session=abc',
        authorization: 'Bearer pat-123',
        origin: 'https://wiki.acme.example',
        host: 'wiki.acme.example',
        'content-type': 'application/json',
        'content-length': '42',
        'if-match': '"etag-1"',
        'if-none-match': '"etag-2"',
        'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==',
      });
    } finally {
      await publicApp.close();
    }
  });

  it('010-AC3: internal server injects external request.ip/hostname/host/protocol/headers.host and auditContextAls.clientIp while ignoring X-Forwarded-For', async () => {
    const podA = 'pod-id-a';
    const podB = 'pod-id-b';
    const leafA = ca.issueLeaf('id-a');
    const leafB = ca.issueLeaf('id-b');

    const mtlsA = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafA.certPath, keyPath: leafA.keyPath },
      podId: podA,
    });
    const mtlsB = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafB.certPath, keyPath: leafB.keyPath },
      podId: podB,
    });

    const serverB = createInternalServer({ mtls: mtlsB, podId: podB, secretOverride: SECRET });
    serverB.app.get('/api/whoami', async (req) => ({
      ip: req.ip,
      host: req.host,
      hostname: req.hostname,
      protocol: req.protocol,
      headerHost: req.headers.host,
      auditClientIp: auditContextAls.getStore()?.clientIp ?? null,
      senderPod: getInternalRequestMeta(req)?.senderPod ?? null,
    }));
    await serverB.listen(0, '127.0.0.1');
    const portB = serverB.address()!.port;

    await insertPodRow({ id: podA, addr: '127.0.0.1:19201', certFp: leafA.certFp });
    await insertPodRow({ id: podB, addr: `127.0.0.1:${portB}`, certFp: leafB.certFp });

    const agent = mtlsA.getShortAgent({ podId: podB, addr: `127.0.0.1:${portB}`, certFp: leafB.certFp });

    try {
      const headers: Record<string, string> = {
        host: 'wiki.acme.example:8443',
        'x-folio-client-ip': '203.0.113.42',
        'x-folio-client-host': 'wiki.acme.example:8443',
        'x-folio-client-proto': 'https',
        // Spoofed proxy headers must be ignored (trustProxy: false on internal listener).
        'x-forwarded-for': '198.51.100.99',
        'x-forwarded-host': 'evil.example.com',
        'x-forwarded-proto': 'http',
      };
      const auth = signInternalRequest({
        method: 'GET',
        pathAndQuery: '/api/whoami',
        headers,
        headerSet: HTTP_CANONICAL_SIGNED_HEADERS,
        senderPod: podA,
        targetPod: podB,
        secretOverride: SECRET,
      });
      const res = await httpsSignedRequest({ port: portB, pathAndQuery: '/api/whoami', headers: { ...headers, ...auth }, agent });
      expect(res.statusCode).toBe(200);
      expect(JSON.parse(res.body)).toEqual({
        ip: '203.0.113.42',
        host: 'wiki.acme.example:8443',
        hostname: 'wiki.acme.example',
        protocol: 'https',
        headerHost: 'wiki.acme.example:8443',
        auditClientIp: '203.0.113.42',
        senderPod: podA,
      });

      // Missing client identity headers on a non-/internal/rpc/ relayed route -> 400.
      const missingHeaders: Record<string, string> = { host: 'wiki.acme.example' };
      const missingAuth = signInternalRequest({
        method: 'GET',
        pathAndQuery: '/api/whoami',
        headers: missingHeaders,
        headerSet: HTTP_CANONICAL_SIGNED_HEADERS,
        senderPod: podA,
        targetPod: podB,
        secretOverride: SECRET,
      });
      const missingRes = await httpsSignedRequest({
        port: portB,
        pathAndQuery: '/api/whoami',
        headers: { ...missingHeaders, ...missingAuth },
        agent,
      });
      expect(missingRes.statusCode).toBe(400);
      expect(JSON.parse(missingRes.body)).toMatchObject({ reason: 'missing_client_identity' });

      // Invalid Host characters (/, ?, #, @, \) are rejected with 400.
      for (const badHost of ['evil.example.com/path', 'evil.example.com?q=1', 'evil.example.com#frag', 'user@evil.example.com', 'evil\\host', '-bad.example.com']) {
        expect(validateHostHeader(badHost), `badHost=${badHost}`).toBe(false);
      }
      for (const goodHost of ['wiki.acme.example', 'wiki.acme.example:8443', '203.0.113.10:443', '[2001:db8::1]:8443']) {
        expect(validateHostHeader(goodHost), `goodHost=${goodHost}`).toBe(true);
      }
      const badHostHeaders: Record<string, string> = {
        host: 'wiki.acme.example/inject',
        'x-folio-client-ip': '203.0.113.42',
        'x-folio-client-host': 'wiki.acme.example/inject',
        'x-folio-client-proto': 'https',
      };
      const badHostAuth = signInternalRequest({
        method: 'GET',
        pathAndQuery: '/api/whoami',
        headers: badHostHeaders,
        headerSet: HTTP_CANONICAL_SIGNED_HEADERS,
        senderPod: podA,
        targetPod: podB,
        secretOverride: SECRET,
      });
      const badHostRes = await httpsSignedRequest({
        port: portB,
        pathAndQuery: '/api/whoami',
        headers: { ...badHostHeaders, ...badHostAuth },
        agent,
      });
      expect(badHostRes.statusCode).toBe(400);
      expect(JSON.parse(badHostRes.body)).toMatchObject({ reason: 'invalid_client_host' });
    } finally {
      await serverB.close();
      mtlsA.close();
      mtlsB.close();
    }
  });

  it('010-AC3: rejected peer_cert_mismatch does NOT consume claimed sender nonce; NonceCache fails closed per sender without evicting unexpired nonces', async () => {
    // 1. Unit check: per-sender partitioned NonceCache fails closed at cap without evicting unexpired nonces.
    const cache = new NonceCache(60_000, 2, 2);
    const t0 = 1_700_000_000_000;
    expect(cache.checkAndRecord('sender-a', 'n1', t0)).toBe(true);
    expect(cache.checkAndRecord('sender-a', 'n2', t0)).toBe(true);
    // Cap reached for sender-a -> fail closed (false), and n1 is STILL protected from replay!
    expect(cache.checkAndRecord('sender-a', 'n3', t0)).toBe(false);
    expect(cache.checkAndRecord('sender-a', 'n1', t0)).toBe(false);
    // sender-b is completely isolated from sender-a's saturation.
    expect(cache.checkAndRecord('sender-b', 'n1', t0)).toBe(true);
    // Non-canonical base64url signature (padded or non-base64url) and CR/LF in method/path rejected.
    const validSigHeaders = signInternalRequest({
      method: 'GET',
      pathAndQuery: '/api/ping',
      headers: { host: 'wiki.acme.example' },
      headerSet: HTTP_CANONICAL_SIGNED_HEADERS,
      senderPod: 'sender-a',
      targetPod: 'target-b',
      nowMs: t0,
      ts: Math.floor(t0 / 1000),
      secretOverride: SECRET,
    } as Parameters<typeof signInternalRequest>[0]);
    expect(
      verifyInternalRequest({
        method: 'GET',
        pathAndQuery: '/api/ping',
        headers: { host: 'wiki.acme.example', ...validSigHeaders, 'x-folio-rpc-sig': `${validSigHeaders['x-folio-rpc-sig']}=` },
        headerSet: HTTP_CANONICAL_SIGNED_HEADERS,
        expectedTargetPod: 'target-b',
        nonceCache: new NonceCache(),
        nowMs: t0,
        secretOverride: SECRET,
      }),
    ).toEqual({ ok: false, statusCode: 401, reason: 'missing_signature' });
    expect(
      verifyInternalRequest({
        method: 'GET\r\nX-Bad: 1',
        pathAndQuery: '/api/ping',
        headers: { host: 'wiki.acme.example', ...validSigHeaders },
        headerSet: HTTP_CANONICAL_SIGNED_HEADERS,
        expectedTargetPod: 'target-b',
        nonceCache: new NonceCache(),
        nowMs: t0,
        secretOverride: SECRET,
      }),
    ).toEqual({ ok: false, statusCode: 400, reason: 'invalid_header_crlf' });

    // 2. End-to-end mTLS check: rogue pod claiming senderPod=podA with valid HMAC fails peer_cert_mismatch
    //    and MUST NOT consume podA's nonce.
    const podA = 'pod-nonce-a';
    const podRogue = 'pod-nonce-rogue';
    const podB = 'pod-nonce-b';
    const leafA = ca.issueLeaf('nonce-a');
    const leafRogue = ca.issueLeaf('nonce-rogue');
    const leafB = ca.issueLeaf('nonce-b');

    const mtlsA = new MtlsManager({ mtls: { caPath: ca.caPath, certPath: leafA.certPath, keyPath: leafA.keyPath }, podId: podA });
    const mtlsRogue = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafRogue.certPath, keyPath: leafRogue.keyPath },
      podId: podRogue,
    });
    const mtlsB = new MtlsManager({ mtls: { caPath: ca.caPath, certPath: leafB.certPath, keyPath: leafB.keyPath }, podId: podB });

    const serverB = createInternalServer({ mtls: mtlsB, podId: podB, secretOverride: SECRET });
    serverB.app.get('/api/ping', async () => ({ ok: true }));
    await serverB.listen(0, '127.0.0.1');
    const portB = serverB.address()!.port;

    await insertPodRow({ id: podA, addr: '127.0.0.1:19801', certFp: leafA.certFp });
    await insertPodRow({ id: podB, addr: `127.0.0.1:${portB}`, certFp: leafB.certFp });

    try {
      const sharedNonce = 'shared-nonce-victim-1';
      const baseHeaders: Record<string, string> = {
        host: 'wiki.acme.example',
        'x-folio-client-ip': '203.0.113.11',
        'x-folio-client-host': 'wiki.acme.example',
        'x-folio-client-proto': 'https',
      };
      const auth = signInternalRequest({
        method: 'GET',
        pathAndQuery: '/api/ping',
        headers: baseHeaders,
        headerSet: HTTP_CANONICAL_SIGNED_HEADERS,
        senderPod: podA,
        targetPod: podB,
        nonce: sharedNonce,
        secretOverride: SECRET,
      });

      const peerB = { podId: podB, addr: `127.0.0.1:${portB}`, certFp: leafB.certFp };
      const rogueRes = await httpsSignedRequest({
        port: portB,
        pathAndQuery: '/api/ping',
        headers: { ...baseHeaders, ...auth },
        agent: mtlsRogue.getShortAgent(peerB),
      });
      expect(rogueRes.statusCode).toBe(401);
      expect(JSON.parse(rogueRes.body)).toMatchObject({ reason: 'peer_cert_mismatch' });
      expect(serverB.nonceCache.sizeForSender(podA)).toBe(0);

      // Genuine podA using the exact same nonce succeeds immediately!
      const genuineRes = await httpsSignedRequest({
        port: portB,
        pathAndQuery: '/api/ping',
        headers: { ...baseHeaders, ...auth },
        agent: mtlsA.getShortAgent(peerB),
      });
      expect(genuineRes.statusCode).toBe(200);
      expect(serverB.nonceCache.sizeForSender(podA)).toBe(1);
    } finally {
      await serverB.close();
      mtlsA.close();
      mtlsRogue.close();
      mtlsB.close();
    }
  });

  it('010-AC3: long-lived stream survives cert rotation past short-agent drain timeout while new streams use new cert, and fenced pod refuses rotation', async () => {
    const podA = 'pod-long-a';
    const podB = 'pod-long-b';
    const leafA1 = ca.issueLeaf('long-a1');
    const leafA2 = ca.issueLeaf('long-a2');
    const leafB = ca.issueLeaf('long-b');

    const aCertPath = path.join(ca.dir, 'live-long-a.crt');
    const aKeyPath = path.join(ca.dir, 'live-long-a.key');
    const copyPair = (src: IssuedLeaf, dstCert: string, dstKey: string) => {
      const mat = loadAndValidateMtlsMaterial({ caPath: ca.caPath, certPath: src.certPath, keyPath: src.keyPath });
      writeFileSync(dstCert, mat.cert);
      writeFileSync(dstKey, mat.key);
    };
    copyPair(leafA1, aCertPath, aKeyPath);

    const mtlsA = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: aCertPath, keyPath: aKeyPath },
      podId: podA,
      agentDrainTimeoutMs: 60,
    });
    const mtlsB = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafB.certPath, keyPath: leafB.keyPath },
      podId: podB,
    });

    let releaseSlowStream!: () => void;
    let streamReachedServer!: () => void;
    const reachedPromise = new Promise<void>((r) => {
      streamReachedServer = r;
    });
    const releasePromise = new Promise<void>((r) => {
      releaseSlowStream = r;
    });

    const serverB = createInternalServer({ mtls: mtlsB, podId: podB, secretOverride: SECRET });
    serverB.app.get('/api/slow-stream', async (req) => {
      streamReachedServer();
      await releasePromise;
      return { ok: true, fp: getInternalRequestMeta(req)?.certFp };
    });
    serverB.app.get('/api/quick', async (req) => ({ ok: true, fp: getInternalRequestMeta(req)?.certFp }));
    await serverB.listen(0, '127.0.0.1');
    const portB = serverB.address()!.port;

    await insertPodRow({ id: podA, addr: '127.0.0.1:19901', certFp: leafA1.certFp });
    await insertPodRow({ id: podB, addr: `127.0.0.1:${portB}`, certFp: leafB.certFp });

    const makeHeaders = (pathAndQuery: string) => {
      const base: Record<string, string> = {
        host: 'wiki.acme.example',
        'x-folio-client-ip': '203.0.113.20',
        'x-folio-client-host': 'wiki.acme.example',
        'x-folio-client-proto': 'https',
      };
      return {
        ...base,
        ...signInternalRequest({
          method: 'GET',
          pathAndQuery,
          headers: base,
          headerSet: HTTP_CANONICAL_SIGNED_HEADERS,
          senderPod: podA,
          targetPod: podB,
          secretOverride: SECRET,
        }),
      };
    };

    try {
      const peerB = { podId: podB, addr: `127.0.0.1:${portB}`, certFp: leafB.certFp };
      // Start an active long-lived request over getLongAgent BEFORE cert rotation.
      const slowReqPromise = httpsSignedRequest({
        port: portB,
        pathAndQuery: '/api/slow-stream',
        headers: makeHeaders('/api/slow-stream'),
        agent: mtlsA.getLongAgent(peerB),
      });
      await reachedPromise;

      // Rotate podA's cert AND wait longer than agentDrainTimeoutMs (60 ms).
      copyPair(leafA2, aCertPath, aKeyPath);
      const rot = await mtlsA.checkAndRotate();
      expect(rot.rotated).toBe(true);
      await new Promise((r) => setTimeout(r, 140));

      // New request on fresh longAgent presents leafA2.
      const quickRes = await httpsSignedRequest({
        port: portB,
        pathAndQuery: '/api/quick',
        headers: makeHeaders('/api/quick'),
        agent: mtlsA.getLongAgent(peerB),
      });
      expect(quickRes.statusCode).toBe(200);
      expect(JSON.parse(quickRes.body)).toEqual({ ok: true, fp: leafA2.certFp });

      // Release slow stream started before rotation -> MUST still finish cleanly with 200!
      releaseSlowStream();
      const slowRes = await slowReqPromise;
      expect(slowRes.statusCode).toBe(200);
      expect(JSON.parse(slowRes.body)).toEqual({ ok: true, fp: leafA1.certFp });

      // Fenced pod refuses PG cert publication and keeps existing material unchanged.
      await insertPodRow({ id: podA, addr: '127.0.0.1:19901', certFp: leafA2.certFp, fenced: true });
      copyPair(leafA1, aCertPath, aKeyPath);
      await expect(mtlsA.checkAndRotate()).rejects.toThrow(/missing or fenced/i);
      expect(mtlsA.certFp).toBe(leafA2.certFp);
    } finally {
      await serverB.close();
      mtlsA.close();
      mtlsB.close();
    }
  });

  it('010-AC3: ActiveActiveCoordinator.publishCertRotation aborts on 0-row (fenced) or PG error without mutating certFp or switching MtlsManager', async () => {
    const leaf1 = ca.issueLeaf('aa-pub-1');
    const leaf2 = ca.issueLeaf('aa-pub-2');
    const certPath = path.join(ca.dir, 'aa-pub-live.crt');
    const keyPath = path.join(ca.dir, 'aa-pub-live.key');
    const copyLeaf = (leaf: IssuedLeaf) => {
      const mat = loadAndValidateMtlsMaterial({ caPath: ca.caPath, certPath: leaf.certPath, keyPath: leaf.keyPath });
      writeFileSync(certPath, mat.cert);
      writeFileSync(keyPath, mat.key);
    };
    copyLeaf(leaf1);

    const aaCfg: ClusterConfig = {
      mode: 'active-active',
      leaseTtlMs: 5_000,
      renewIntervalMs: 1_000,
      leaseMarginMs: 1_000,
      handoverTimeoutMs: 5_000,
      mountCheck: 'off',
      codeVersion: '0.4.14',
      secretFingerprint: 'fp-cert-pub-test',
      internalPort: 4872,
      internalBind: '127.0.0.1',
      advertiseAddr: '127.0.0.1:4872',
      mtls: { caPath: ca.caPath, certPath, keyPath },
      publicUrl: 'https://wiki.acme.example',
      trustProxyCidrs: ['127.0.0.1/32'],
      internalAllowlist: [],
      allowGitSsh: false,
      trustOperatorProxyDns: false,
      pdfMaxConcurrent: 2,
    };

    const coord = new ActiveActiveCoordinator({
      config: aaCfg,
      me: { codeVersion: '0.4.14', migrationCount: 84, maxMigration: '085_cluster_active_active.sql' },
      addr: '127.0.0.1:4872',
      certFp: leaf1.certFp,
      log: () => undefined,
    });
    const mtls = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath, keyPath },
      podId: () => coord.podId,
      publishRotation: (_podId, newFp) => coord.publishCertRotation(newFp),
      log: () => undefined,
    });

    try {
      // 1. Fenced pod row (0 rows updated): publishCertRotation throws, certFp & MtlsManager stay on leaf1.
      await insertPodRow({ id: coord.podId, addr: '127.0.0.1:4872', certFp: leaf1.certFp, fenced: true });
      copyLeaf(leaf2);
      await expect(mtls.checkAndRotate()).rejects.toThrow(/missing or fenced/i);
      expect(mtls.certFp).toBe(leaf1.certFp);
      expect((coord as unknown as { certFp: string }).certFp).toBe(leaf1.certFp);

      // 2. Live pod row but PG UPDATE throws: certFp & MtlsManager still stay on leaf1.
      await insertPodRow({ id: coord.podId, addr: '127.0.0.1:4872', certFp: leaf1.certFp, fenced: false });
      const poolQuerySpy = vi.spyOn(dbPool, 'poolQuery').mockRejectedValueOnce(new Error('pg connection reset'));
      try {
        await expect(mtls.checkAndRotate()).rejects.toThrow(/pg connection reset/);
      } finally {
        poolQuerySpy.mockRestore();
      }
      expect(mtls.certFp).toBe(leaf1.certFp);
      expect((coord as unknown as { certFp: string }).certFp).toBe(leaf1.certFp);

      // 3. Once PG recovers on a live pod, rotation publishes cleanly and updates both PG and MtlsManager.
      const okRot = await mtls.checkAndRotate();
      expect(okRot).toEqual({ rotated: true, oldCertFp: leaf1.certFp, newCertFp: leaf2.certFp });
      expect(mtls.certFp).toBe(leaf2.certFp);
      expect((coord as unknown as { certFp: string }).certFp).toBe(leaf2.certFp);
    } finally {
      mtls.close();
      await coord.kill();
    }
  });
});
