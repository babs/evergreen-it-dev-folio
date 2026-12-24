/**
 * Spec 010 §5.2 / 010-AC5 & 010-AC9 — Streaming mTLS HTTP relay (50 MB multipart & 72 MB binary),
 * zero-duplicate mutation retry policy, 421/draining failover, pooled mTLS latency budget (p95 <= 10 ms),
 * and real `/collab/<pageId>` WebSocket relay over mTLS.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import * as http from 'node:http';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { Readable } from 'node:stream';
import Fastify from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { WebSocket, WebSocketServer } from 'ws';
import { poolQuery } from '../db/pool.js';
import { setUpTestSchema } from '../db/testSchema.js';
import {
  createInternalServer,
  getInternalUpgradeMeta,
  INTERNAL_AUTH_ERROR_HEADER,
  sendMisdirected,
  writeUpgradeRejection,
} from './internalServer.js';
import { loadAndValidateMtlsMaterial, MtlsManager } from './mtls.js';
import {
  agentWaitersForTests,
  callInternalRpcJson,
  closeAllRelayedHttpStreams,
  InternalRpcUnavailableError,
  relayCollabUpgrade,
  relayHttpToOwner,
  type RelayCoordinator,
} from './relay.js';
import { clusterRoute, registerActiveActiveRouting } from './routeConfig.js';
import type { LiveOwnerResult, OwnedSpace } from './spaceOwners.js';

const SECRET = 'test-secret-for-vitest-at-least-32-bytes';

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
  const dir = mkdtempSync(path.join(os.tmpdir(), 'folio-relay-mtls-'));
  const openssl = (args: string[]) => execFileSync('openssl', args, { stdio: 'pipe' });

  const caKeyPath = path.join(dir, 'ca.key');
  const caPath = path.join(dir, 'ca.crt');
  openssl([
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
    '-keyout', caKeyPath, '-out', caPath, '-days', '10', '-subj', '/CN=Folio Relay Test CA',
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

async function registerPodInDb(id: string, addr: string, certFp: string): Promise<void> {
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
       addr = EXCLUDED.addr,
       cert_fp = EXCLUDED.cert_fp`,
    [id, addr, certFp],
  );
}

function makeStubCoordinator(opts: {
  podId: string;
  resolve: (space: string, bypassCache: boolean) => Promise<LiveOwnerResult> | LiveOwnerResult;
  waitChange?: (space: string, maxWaitMs?: number) => Promise<LiveOwnerResult>;
  onInvalidate?: (space?: string) => void;
  acquire?: (space: string) => Promise<OwnedSpace>;
}): RelayCoordinator {
  return {
    podId: opts.podId,
    async resolveLiveOwner(space, ropts) {
      return opts.resolve(space, ropts?.bypassCache === true);
    },
    async waitForOwnerChange(space, maxWaitMs) {
      if (opts.waitChange) return opts.waitChange(space, maxWaitMs);
      return opts.resolve(space, true);
    },
    invalidateOwnerCache(space) {
      opts.onInvalidate?.(space);
    },
    async acquireSpace(space) {
      if (opts.acquire) return opts.acquire(space);
      throw new Error(`unexpected acquireSpace(${space})`);
    },
  };
}

function httpRequest(opts: {
  port: number;
  method?: string;
  path: string;
  headers?: Record<string, string>;
  body?: Buffer | string;
  agent?: http.Agent;
}): Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: opts.port,
        method: opts.method ?? 'GET',
        path: opts.path,
        headers: opts.headers ?? {},
        agent: opts.agent,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          resolve({ statusCode: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') });
        });
      },
    );
    req.on('error', reject);
    if (opts.body !== undefined) req.end(opts.body);
    else req.end();
  });
}

function streamUploadAndHash(opts: {
  port: number;
  path: string;
  contentType: string;
  totalBytes: number;
  chunkSize?: number;
  prefix?: Buffer;
  suffix?: Buffer;
}): Promise<{ statusCode: number; body: string; expectedSha256: string; peakHeapDeltaBytes: number }> {
  const chunkSize = opts.chunkSize ?? 64 * 1024;
  const prefix = opts.prefix ?? Buffer.alloc(0);
  const suffix = opts.suffix ?? Buffer.alloc(0);
  const fillBytes = opts.totalBytes - prefix.length - suffix.length;
  const patternChunk = Buffer.alloc(chunkSize);
  for (let i = 0; i < patternChunk.length; i += 1) {
    patternChunk[i] = (i * 31 + 17) & 0xff;
  }

  const hash = createHash('sha256');
  const baselineHeap = process.memoryUsage().heapUsed;
  let peakHeapDeltaBytes = 0;

  const sampleHeap = () => {
    const delta = process.memoryUsage().heapUsed - baselineHeap;
    if (delta > peakHeapDeltaBytes) peakHeapDeltaBytes = delta;
  };

  let stage: 'prefix' | 'fill' | 'suffix' | 'done' = prefix.length > 0 ? 'prefix' : 'fill';
  let remaining = fillBytes;
  let chunkIndex = 0;

  const source = new Readable({
    read() {
      if (stage === 'prefix') {
        stage = 'fill';
        hash.update(prefix);
        this.push(prefix);
        return;
      }
      if (stage === 'fill') {
        if (remaining <= 0) {
          stage = suffix.length > 0 ? 'suffix' : 'done';
        } else {
          const len = Math.min(remaining, patternChunk.length);
          const slice = len === patternChunk.length ? patternChunk : patternChunk.subarray(0, len);
          remaining -= len;
          chunkIndex += 1;
          if (chunkIndex % 64 === 0) sampleHeap();
          hash.update(slice);
          this.push(slice);
          return;
        }
      }
      if (stage === 'suffix') {
        stage = 'done';
        hash.update(suffix);
        this.push(suffix);
        return;
      }
      this.push(null);
    },
  });

  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: opts.port,
        method: 'POST',
        path: opts.path,
        headers: {
          'content-type': opts.contentType,
          'content-length': String(opts.totalBytes),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          sampleHeap();
          resolve({
            statusCode: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString('utf8'),
            expectedSha256: hash.digest('hex'),
            peakHeapDeltaBytes,
          });
        });
      },
    );
    req.on('error', reject);
    source.pipe(req);
  });
}

function percentile(values: number[], p: number): number {
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[Math.max(0, idx)]!;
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

describe('mTLS HTTP & WebSocket Relay (010-AC5, 010-AC9)', () => {
  it('010-AC5: streams 50 MB multipart and 72 MB binary uploads end-to-end over mTLS without full-body buffering', async () => {
    const podFront = 'pod-stream-front';
    const podOwner = 'pod-stream-owner';
    const leafFront = ca.issueLeaf('stream-front');
    const leafOwner = ca.issueLeaf('stream-owner');

    const mtlsFront = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafFront.certPath, keyPath: leafFront.keyPath },
      podId: podFront,
    });
    const mtlsOwner = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafOwner.certPath, keyPath: leafOwner.keyPath },
      podId: podOwner,
    });

    const ownerServer = createInternalServer({ mtls: mtlsOwner, podId: podOwner, secretOverride: SECRET });
    // Pass raw streams through on owner without buffering in Fastify's body parser.
    ownerServer.app.addContentTypeParser('*', (_req, payload, done) => done(null, payload));
    ownerServer.app.post('/api/spaces/docs/upload', async (req) => {
      const h = createHash('sha256');
      let totalBytes = 0;
      for await (const chunk of req.raw) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as string);
        totalBytes += buf.length;
        h.update(buf);
      }
      return { totalBytes, sha256: h.digest('hex') };
    });
    await ownerServer.listen(0, '127.0.0.1');
    const ownerPort = ownerServer.address()!.port;

    await registerPodInDb(podFront, '127.0.0.1:19301', leafFront.certFp);
    await registerPodInDb(podOwner, `127.0.0.1:${ownerPort}`, leafOwner.certFp);

    const coordinator = makeStubCoordinator({
      podId: podFront,
      resolve: () => ({
        status: 'live',
        podId: podOwner,
        addr: `127.0.0.1:${ownerPort}`,
        certFp: leafOwner.certFp,
        prevCertFp: null,
        certRotatedAt: null,
        term: 1n,
      }),
    });

    const frontApp = Fastify({ trustProxy: false });
    frontApp.addContentTypeParser('*', (_req, payload, done) => done(null, payload));
    frontApp.post('/api/spaces/docs/upload', async (request, reply) => {
      await relayHttpToOwner({
        request,
        reply,
        mtls: mtlsFront,
        coordinator,
        space: 'docs',
        onLocal: () => {
          throw new Error('should relay');
        },
        secretOverride: SECRET,
      });
    });
    await frontApp.listen({ port: 0, host: '127.0.0.1' });
    const frontPort = (frontApp.server.address() as { port: number }).port;

    try {
      // 1. 50 MB multipart/form-data upload.
      const boundary = '----FolioRelayBoundary50MB';
      const prefix = Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="archive.bin"\r\nContent-Type: application/octet-stream\r\n\r\n`,
      );
      const suffix = Buffer.from(`\r\n--${boundary}--\r\n`);
      const fiftyMb = 50 * 1024 * 1024;
      const mp = await streamUploadAndHash({
        port: frontPort,
        path: '/api/spaces/docs/upload',
        contentType: `multipart/form-data; boundary=${boundary}`,
        totalBytes: fiftyMb,
        prefix,
        suffix,
      });
      expect(mp.statusCode).toBe(200);
      expect(JSON.parse(mp.body)).toEqual({ totalBytes: fiftyMb, sha256: mp.expectedSha256 });
      expect(mp.peakHeapDeltaBytes).toBeLessThan(35 * 1024 * 1024);

      // 2. 72 MB application/octet-stream artifact upload.
      const seventyTwoMb = 72 * 1024 * 1024;
      const bin = await streamUploadAndHash({
        port: frontPort,
        path: '/api/spaces/docs/upload',
        contentType: 'application/octet-stream',
        totalBytes: seventyTwoMb,
      });
      expect(bin.statusCode).toBe(200);
      expect(JSON.parse(bin.body)).toEqual({ totalBytes: seventyTwoMb, sha256: bin.expectedSha256 });
      expect(bin.peakHeapDeltaBytes).toBeLessThan(40 * 1024 * 1024);
    } finally {
      await frontApp.close();
      await ownerServer.close();
      mtlsFront.close();
      mtlsOwner.close();
    }
  }, 30_000);

  it('010-AC5: mid-flight socket drop after sending POST mutation returns 503 Retry-After: 2 with zero duplicate, while GET retries cleanly', async () => {
    const podFront = 'pod-drop-front';
    const podOwner = 'pod-drop-owner';
    const leafFront = ca.issueLeaf('drop-front');
    const leafOwner = ca.issueLeaf('drop-owner');

    const mtlsFront = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafFront.certPath, keyPath: leafFront.keyPath },
      podId: podFront,
    });
    const mtlsOwner = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafOwner.certPath, keyPath: leafOwner.keyPath },
      podId: podOwner,
    });

    let postExecutions = 0;
    let getAttempts = 0;
    let rpcMutatingExecutions = 0;

    const ownerServer = createInternalServer({ mtls: mtlsOwner, podId: podOwner, secretOverride: SECRET });
    ownerServer.app.post('/api/pages', async (req) => {
      postExecutions += 1;
      req.raw.socket.destroy();
      await new Promise((r) => setTimeout(r, 100));
      return { ok: true };
    });
    ownerServer.app.get('/api/pages/p1', async (req) => {
      getAttempts += 1;
      if (getAttempts === 1) {
        req.raw.socket.destroy();
        await new Promise((r) => setTimeout(r, 100));
        return { ok: false };
      }
      return { ok: true, attempt: getAttempts };
    });
    ownerServer.app.post('/internal/rpc/mcp', async (req) => {
      rpcMutatingExecutions += 1;
      req.raw.socket.destroy();
      await new Promise((r) => setTimeout(r, 100));
      return { ok: true };
    });
    await ownerServer.listen(0, '127.0.0.1');
    const ownerPort = ownerServer.address()!.port;

    await registerPodInDb(podFront, '127.0.0.1:19401', leafFront.certFp);
    await registerPodInDb(podOwner, `127.0.0.1:${ownerPort}`, leafOwner.certFp);

    const coordinator = makeStubCoordinator({
      podId: podFront,
      resolve: () => ({
        status: 'live',
        podId: podOwner,
        addr: `127.0.0.1:${ownerPort}`,
        certFp: leafOwner.certFp,
        prevCertFp: null,
        certRotatedAt: null,
        term: 1n,
      }),
    });

    const frontApp = Fastify({ trustProxy: false });
    frontApp.all('/api/*', async (request, reply) => {
      await relayHttpToOwner({
        request,
        reply,
        mtls: mtlsFront,
        coordinator,
        space: 'docs',
        onLocal: () => {
          throw new Error('should relay');
        },
        secretOverride: SECRET,
      });
    });
    await frontApp.listen({ port: 0, host: '127.0.0.1' });
    const frontPort = (frontApp.server.address() as { port: number }).port;

    try {
      // Mutating POST drops mid-flight -> 503 Retry-After: 2 and executed strictly ONCE.
      const postBody = JSON.stringify({ space: 'docs', title: 'New Page' });
      const postRes = await httpRequest({
        port: frontPort,
        method: 'POST',
        path: '/api/pages',
        headers: { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(postBody)) },
        body: postBody,
      });
      expect(postRes.statusCode).toBe(503);
      expect(postRes.headers['retry-after']).toBe('2');
      expect(postExecutions).toBe(1);

      // Safe GET drops mid-flight on attempt 1 -> retries cleanly and succeeds on attempt 2.
      const getRes = await httpRequest({ port: frontPort, method: 'GET', path: '/api/pages/p1' });
      expect(getRes.statusCode).toBe(200);
      expect(JSON.parse(getRes.body)).toEqual({ ok: true, attempt: 2 });
      expect(getAttempts).toBe(2);

      // Mutating internal RPC drops mid-flight -> throws InternalRpcUnavailableError and executes strictly ONCE.
      await expect(
        callInternalRpcJson({
          mtls: mtlsFront,
          coordinator,
          space: 'docs',
          path: '/internal/rpc/mcp',
          body: { tool: 'create_page' },
          idempotent: false,
          secretOverride: SECRET,
        }),
      ).rejects.toBeInstanceOf(InternalRpcUnavailableError);
      expect(rpcMutatingExecutions).toBe(1);
    } finally {
      await frontApp.close();
      await ownerServer.close();
      mtlsFront.close();
      mtlsOwner.close();
    }
  });

  it('010-AC5: 421 Misdirected Request invalidates cache and retries on new owner without leaking 421; draining owner waits cleanly', async () => {
    const podFront = 'pod-421-front';
    const podOld = 'pod-421-old';
    const podNew = 'pod-421-new';
    const leafFront = ca.issueLeaf('m421-front');
    const leafOld = ca.issueLeaf('m421-old');
    const leafNew = ca.issueLeaf('m421-new');

    const mtlsFront = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafFront.certPath, keyPath: leafFront.keyPath },
      podId: podFront,
    });
    const mtlsOld = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafOld.certPath, keyPath: leafOld.keyPath },
      podId: podOld,
    });
    const mtlsNew = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafNew.certPath, keyPath: leafNew.keyPath },
      podId: podNew,
    });

    let oldHits = 0;
    const serverOld = createInternalServer({ mtls: mtlsOld, podId: podOld, secretOverride: SECRET });
    serverOld.app.all('/api/*', async (_req, reply) => {
      oldHits += 1;
      return sendMisdirected(reply);
    });
    await serverOld.listen(0, '127.0.0.1');
    const oldPort = serverOld.address()!.port;

    const serverNew = createInternalServer({ mtls: mtlsNew, podId: podNew, secretOverride: SECRET });
    serverNew.app.post('/api/items', async (req) => ({ servedBy: podNew, body: req.body }));
    serverNew.app.post('/api/spaces/docs/sync', async () => ({ servedBy: podNew, synced: true }));
    serverNew.app.get('/api/items', async () => ({ servedBy: podNew }));
    await serverNew.listen(0, '127.0.0.1');
    const newPort = serverNew.address()!.port;

    await registerPodInDb(podFront, '127.0.0.1:19501', leafFront.certFp);
    await registerPodInDb(podOld, `127.0.0.1:${oldPort}`, leafOld.certFp);
    await registerPodInDb(podNew, `127.0.0.1:${newPort}`, leafNew.certFp);

    const oldOwner: LiveOwnerResult = {
      status: 'live',
      podId: podOld,
      addr: `127.0.0.1:${oldPort}`,
      certFp: leafOld.certFp,
      prevCertFp: null,
      certRotatedAt: null,
      term: 1n,
    };
    const newOwner: LiveOwnerResult = {
      status: 'live',
      podId: podNew,
      addr: `127.0.0.1:${newPort}`,
      certFp: leafNew.certFp,
      prevCertFp: null,
      certRotatedAt: null,
      term: 2n,
    };

    let mode: 'failover' | 'always421' | 'draining' = 'failover';
    let invalidated = 0;
    let drainWaits = 0;

    const coordinator = makeStubCoordinator({
      podId: podFront,
      resolve: (_space, bypassCache) => {
        if (mode === 'always421') return oldOwner;
        if (mode === 'draining') return { status: 'draining', podId: podOld };
        return bypassCache ? newOwner : oldOwner;
      },
      waitChange: async () => {
        drainWaits += 1;
        await new Promise((r) => setTimeout(r, 40));
        return newOwner;
      },
      onInvalidate: () => {
        invalidated += 1;
      },
    });

    const frontApp = Fastify({ trustProxy: false });
    frontApp.all('/api/*', async (request, reply) => {
      await relayHttpToOwner({
        request,
        reply,
        mtls: mtlsFront,
        coordinator,
        space: 'docs',
        onLocal: () => {
          throw new Error('should relay');
        },
        secretOverride: SECRET,
      });
    });
    await frontApp.listen({ port: 0, host: '127.0.0.1' });
    const frontPort = (frontApp.server.address() as { port: number }).port;

    try {
      // 1. Replayable POST <= 1 MiB hits 421 on old owner, invalidates cache, succeeds on new owner.
      const body = JSON.stringify({ title: 'Moved Space' });
      const r1 = await httpRequest({
        port: frontPort,
        method: 'POST',
        path: '/api/items',
        headers: { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(body)) },
        body,
      });
      expect(r1.statusCode).toBe(200);
      expect(JSON.parse(r1.body)).toEqual({ servedBy: podNew, body: { title: 'Moved Space' } });
      expect(oldHits).toBe(1);
      expect(invalidated).toBe(1);

      // 2. Exhausted 421s translate to external 503 Retry-After: 2 (never leaking 421).
      mode = 'always421';
      const r2 = await httpRequest({ port: frontPort, method: 'GET', path: '/api/items' });
      expect(r2.statusCode).toBe(503);
      expect(r2.headers['retry-after']).toBe('2');

      // 3. Draining owner waits once via waitForOwnerChange (zero spin) and completes on new owner.
      mode = 'draining';
      const r3 = await httpRequest({ port: frontPort, method: 'GET', path: '/api/items' });
      expect(r3.statusCode).toBe(200);
      expect(JSON.parse(r3.body)).toEqual({ servedBy: podNew });
      expect(drainWaits).toBe(1);

      // 4. Bodyless POST (no Content-Length, no Transfer-Encoding: chunked) retries cleanly on 421.
      mode = 'failover';
      const r4 = await new Promise<{ statusCode: number; body: string }>((resolve, reject) => {
        const req = http.request(
          { hostname: '127.0.0.1', port: frontPort, method: 'POST', path: '/api/spaces/docs/sync', headers: {} },
          (res) => {
            const chunks: Buffer[] = [];
            res.on('data', (c: Buffer) => chunks.push(c));
            res.on('end', () => resolve({ statusCode: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }));
          },
        );
        // Remove Node's default Transfer-Encoding so the request arrives truly bodyless without Content-Length.
        req.removeHeader('transfer-encoding');
        req.on('error', reject);
        req.end();
      });
      expect(r4.statusCode).toBe(200);
      expect(JSON.parse(r4.body)).toEqual({ servedBy: podNew, synced: true });
    } finally {
      await frontApp.close();
      await serverOld.close();
      await serverNew.close();
      mtlsFront.close();
      mtlsOld.close();
      mtlsNew.close();
    }
  });

  it('010-AC5: onLocal() receives untouched request.raw on POST, and parsed form-urlencoded bodies are not JSON-corrupted', async () => {
    const podFront = 'pod-local-front';
    const podOwner = 'pod-local-owner';
    const leafFront = ca.issueLeaf('local-front');
    const leafOwner = ca.issueLeaf('local-owner');

    const mtlsFront = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafFront.certPath, keyPath: leafFront.keyPath },
      podId: podFront,
    });
    const mtlsOwner = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafOwner.certPath, keyPath: leafOwner.keyPath },
      podId: podOwner,
    });

    const ownerServer = createInternalServer({ mtls: mtlsOwner, podId: podOwner, secretOverride: SECRET });
    ownerServer.app.addContentTypeParser('application/x-www-form-urlencoded', { parseAs: 'string' }, (_req, body, done) => {
      done(null, body);
    });
    ownerServer.app.post('/api/form', async (req) => ({ rawForm: req.body }));
    await ownerServer.listen(0, '127.0.0.1');
    const ownerPort = ownerServer.address()!.port;

    await registerPodInDb(podFront, '127.0.0.1:19551', leafFront.certFp);
    await registerPodInDb(podOwner, `127.0.0.1:${ownerPort}`, leafOwner.certFp);

    const coordinator = makeStubCoordinator({
      podId: podFront,
      resolve: (space) =>
        space === 'local-space'
          ? {
              status: 'live',
              podId: podFront,
              addr: '127.0.0.1:19551',
              certFp: leafFront.certFp,
              prevCertFp: null,
              certRotatedAt: null,
              term: 1n,
            }
          : {
              status: 'live',
              podId: podOwner,
              addr: `127.0.0.1:${ownerPort}`,
              certFp: leafOwner.certFp,
              prevCertFp: null,
              certRotatedAt: null,
              term: 1n,
            },
    });

    let localRawReadableEndedBeforeRead: boolean | null = null;
    const frontApp = Fastify({ trustProxy: false });
    frontApp.addContentTypeParser('application/json', (_req, payload, done) => done(null, payload));
    frontApp.addContentTypeParser('application/x-www-form-urlencoded', { parseAs: 'string' }, (_req, body, done) => {
      const parsed = Object.fromEntries(new URLSearchParams(body as string).entries());
      done(null, parsed);
    });
    frontApp.post('/api/local-post', async (request, reply) => {
      await relayHttpToOwner({
        request,
        reply,
        mtls: mtlsFront,
        coordinator,
        space: 'local-space',
        onLocal: async () => {
          localRawReadableEndedBeforeRead = request.raw.readableEnded;
          const chunks: Buffer[] = [];
          for await (const c of request.raw) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c as string));
          await reply.send({ local: true, body: JSON.parse(Buffer.concat(chunks).toString('utf8')) });
        },
        secretOverride: SECRET,
      });
    });
    frontApp.post('/api/form', async (request, reply) => {
      await relayHttpToOwner({
        request,
        reply,
        mtls: mtlsFront,
        coordinator,
        space: 'remote-space',
        onLocal: () => {
          throw new Error('should relay');
        },
        secretOverride: SECRET,
      });
    });
    await frontApp.listen({ port: 0, host: '127.0.0.1' });
    const frontPort = (frontApp.server.address() as { port: number }).port;

    try {
      const payload = JSON.stringify({ title: 'Stay Local' });
      const localRes = await httpRequest({
        port: frontPort,
        method: 'POST',
        path: '/api/local-post',
        headers: { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(payload)) },
        body: payload,
      });
      expect(localRes.statusCode).toBe(200);
      expect(localRawReadableEndedBeforeRead).toBe(false);
      expect(JSON.parse(localRes.body)).toEqual({ local: true, body: { title: 'Stay Local' } });

      // Parsed application/x-www-form-urlencoded body re-serializes via URLSearchParams, never JSON.stringify.
      const formPayload = 'name=Alice+Smith&role=editor';
      const formRes = await httpRequest({
        port: frontPort,
        method: 'POST',
        path: '/api/form',
        headers: { 'content-type': 'application/x-www-form-urlencoded', 'content-length': String(Buffer.byteLength(formPayload)) },
        body: formPayload,
      });
      expect(formRes.statusCode).toBe(200);
      expect(JSON.parse(formRes.body)).toEqual({ rawForm: 'name=Alice+Smith&role=editor' });
    } finally {
      await frontApp.close();
      await ownerServer.close();
      mtlsFront.close();
      mtlsOwner.close();
    }
  });

  it('010-AC9: pooled mTLS HTTP relay added latency stays within p95 <= 10 ms over 120 warm requests', async () => {
    const podFront = 'pod-lat-front';
    const podOwner = 'pod-lat-owner';
    const leafFront = ca.issueLeaf('lat-front');
    const leafOwner = ca.issueLeaf('lat-owner');

    const mtlsFront = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafFront.certPath, keyPath: leafFront.keyPath },
      podId: podFront,
    });
    const mtlsOwner = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafOwner.certPath, keyPath: leafOwner.keyPath },
      podId: podOwner,
    });

    const ownerServer = createInternalServer({ mtls: mtlsOwner, podId: podOwner, secretOverride: SECRET });
    ownerServer.app.get('/api/fast', async () => ({ ok: true }));
    await ownerServer.listen(0, '127.0.0.1');
    const ownerPort = ownerServer.address()!.port;

    await registerPodInDb(podFront, '127.0.0.1:19601', leafFront.certFp);
    await registerPodInDb(podOwner, `127.0.0.1:${ownerPort}`, leafOwner.certFp);

    const coordinator = makeStubCoordinator({
      podId: podFront,
      resolve: () => ({
        status: 'live',
        podId: podOwner,
        addr: `127.0.0.1:${ownerPort}`,
        certFp: leafOwner.certFp,
        prevCertFp: null,
        certRotatedAt: null,
        term: 1n,
      }),
    });

    const frontApp = Fastify({ trustProxy: false });
    frontApp.get('/api/local', async () => ({ ok: true }));
    frontApp.get('/api/fast', async (request, reply) => {
      await relayHttpToOwner({
        request,
        reply,
        mtls: mtlsFront,
        coordinator,
        space: 'docs',
        onLocal: () => {
          throw new Error('should relay');
        },
        secretOverride: SECRET,
      });
    });
    await frontApp.listen({ port: 0, host: '127.0.0.1' });
    const frontPort = (frontApp.server.address() as { port: number }).port;

    const clientAgent = new http.Agent({ keepAlive: true, maxSockets: 4 });
    try {
      // Warm up both local and pooled mTLS relay paths.
      for (let i = 0; i < 20; i += 1) {
        expect((await httpRequest({ port: frontPort, path: '/api/local', agent: clientAgent })).statusCode).toBe(200);
        expect((await httpRequest({ port: frontPort, path: '/api/fast', agent: clientAgent })).statusCode).toBe(200);
      }

      const localLatencies: number[] = [];
      const relayLatencies: number[] = [];
      for (let i = 0; i < 120; i += 1) {
        const t0 = performance.now();
        const lr = await httpRequest({ port: frontPort, path: '/api/local', agent: clientAgent });
        localLatencies.push(performance.now() - t0);
        expect(lr.statusCode).toBe(200);

        const t1 = performance.now();
        const rr = await httpRequest({ port: frontPort, path: '/api/fast', agent: clientAgent });
        relayLatencies.push(performance.now() - t1);
        expect(rr.statusCode).toBe(200);
      }

      const localP95 = percentile(localLatencies, 95);
      const relayP95 = percentile(relayLatencies, 95);
      const addedP95 = Math.max(0, relayP95 - localP95);
      expect(addedP95).toBeLessThanOrEqual(10);
    } finally {
      clientAgent.destroy();
      await frontApp.close();
      await ownerServer.close();
      mtlsFront.close();
      mtlsOwner.close();
    }
  });

  it('010-AC5 / 010-AC9: relays /collab/<pageId> WebSocket frames over mTLS with 421 failover retry and clean teardown', async () => {
    const podFront = 'pod-ws-front';
    const podStale = 'pod-ws-stale';
    const podOwner = 'pod-ws-owner';
    const leafFront = ca.issueLeaf('ws-front');
    const leafStale = ca.issueLeaf('ws-stale');
    const leafOwner = ca.issueLeaf('ws-owner');

    const mtlsFront = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafFront.certPath, keyPath: leafFront.keyPath },
      podId: podFront,
    });
    const mtlsStale = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafStale.certPath, keyPath: leafStale.keyPath },
      podId: podStale,
    });
    const mtlsOwner = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafOwner.certPath, keyPath: leafOwner.keyPath },
      podId: podOwner,
    });

    let staleUpgrades = 0;
    const staleServer = createInternalServer({
      mtls: mtlsStale,
      podId: podStale,
      secretOverride: SECRET,
      onCollabUpgrade: (_req, socket) => {
        staleUpgrades += 1;
        writeUpgradeRejection(socket, 421, 'Misdirected Request');
      },
    });
    await staleServer.listen(0, '127.0.0.1');
    const stalePort = staleServer.address()!.port;

    const wss = new WebSocketServer({ noServer: true });
    let ownerObserved: { senderPod?: string; clientIp?: string | null; cookie?: string; url?: string } = {};
    let ownerSocketClosed = false;

    const ownerServer = createInternalServer({
      mtls: mtlsOwner,
      podId: podOwner,
      secretOverride: SECRET,
      onCollabUpgrade: (req, socket, head) => {
        const meta = getInternalUpgradeMeta(req);
        ownerObserved = {
          senderPod: meta?.senderPod,
          clientIp: meta?.clientIp,
          cookie: req.headers.cookie,
          url: req.url,
        };
        wss.handleUpgrade(req, socket, head, (ws) => {
          ws.on('message', (data, isBinary) => {
            ws.send(data, { binary: isBinary });
          });
          ws.on('close', () => {
            ownerSocketClosed = true;
          });
        });
      },
    });
    await ownerServer.listen(0, '127.0.0.1');
    const ownerPort = ownerServer.address()!.port;

    await registerPodInDb(podFront, '127.0.0.1:19701', leafFront.certFp);
    await registerPodInDb(podStale, `127.0.0.1:${stalePort}`, leafStale.certFp);
    await registerPodInDb(podOwner, `127.0.0.1:${ownerPort}`, leafOwner.certFp);

    const coordinator = makeStubCoordinator({
      podId: podFront,
      resolve: (_space, bypassCache) =>
        bypassCache
          ? {
              status: 'live',
              podId: podOwner,
              addr: `127.0.0.1:${ownerPort}`,
              certFp: leafOwner.certFp,
              prevCertFp: null,
              certRotatedAt: null,
              term: 2n,
            }
          : {
              status: 'live',
              podId: podStale,
              addr: `127.0.0.1:${stalePort}`,
              certFp: leafStale.certFp,
              prevCertFp: null,
              certRotatedAt: null,
              term: 1n,
            },
    });

    const frontServer = http.createServer((_req, res) => {
      res.statusCode = 404;
      res.end();
    });
    frontServer.on('upgrade', (req, socket, head) => {
      void relayCollabUpgrade({
        req,
        socket,
        head,
        space: 'docs',
        mtls: mtlsFront,
        coordinator,
        clientIdentity: { ip: '203.0.113.55', host: 'wiki.example.com', proto: 'https' },
        onLocal: () => {
          throw new Error('should relay');
        },
        secretOverride: SECRET,
      });
    });

    await new Promise<void>((resolve) => frontServer.listen(0, '127.0.0.1', resolve));
    const frontPort = (frontServer.address() as { port: number }).port;

    try {
      const ws = new WebSocket(`ws://127.0.0.1:${frontPort}/collab/page-42?share=tok-1`, {
        headers: { cookie: 'folio_session=ws-session-123' },
      });

      await new Promise<void>((resolve, reject) => {
        ws.once('open', () => resolve());
        ws.once('error', reject);
      });

      expect(staleUpgrades).toBe(1);
      expect(ownerObserved).toEqual({
        senderPod: podFront,
        clientIp: '203.0.113.55',
        cookie: 'folio_session=ws-session-123',
        url: '/collab/page-42?share=tok-1',
      });

      // Exchange binary Yjs-like update frame and text frame.
      const binaryFrame = Buffer.from([0x00, 0x01, 0x02, 0xfe, 0xff, 0x42]);
      const receivedBinary = new Promise<Buffer>((resolve) => {
        ws.once('message', (data) => resolve(Buffer.isBuffer(data) ? data : Buffer.from(data as ArrayBuffer)));
      });
      ws.send(binaryFrame);
      expect((await receivedBinary).equals(binaryFrame)).toBe(true);

      const receivedText = new Promise<string>((resolve) => {
        ws.once('message', (data) => resolve(data.toString()));
      });
      ws.send('yjs-sync-step-1');
      expect(await receivedText).toBe('yjs-sync-step-1');

      // Clean close propagates to owner socket.
      const closed = new Promise<number>((resolve) => {
        ws.once('close', (code) => resolve(code));
      });
      ws.close(1000, 'done');
      expect(await closed).toBe(1000);

      await new Promise((r) => setTimeout(r, 50));
      expect(ownerSocketClosed).toBe(true);
    } finally {
      wss.close();
      await new Promise<void>((resolve) => frontServer.close(() => resolve()));
      await staleServer.close();
      await ownerServer.close();
      mtlsFront.close();
      mtlsStale.close();
      mtlsOwner.close();
    }
  });

  it('010-AC5: reconstructs buffered JSON body stream in preParsing on remote -> 421 -> local fallback', async () => {
    const podFront = 'pod-421-local-front';
    const podStale = 'pod-421-local-stale';
    const space = 'reconstruct-body-space';

    await poolQuery(
      `INSERT INTO spaces (slug, name, repo_url, branch, root_path, status, creating, deleting)
       VALUES ($1, 'Reconstruct Body', NULL, 'main', '', 'local', false, false)
       ON CONFLICT (slug) DO UPDATE SET creating = false, deleting = false`,
      [space],
    );

    const leafFront = ca.issueLeaf('reconstruct-front');
    const leafStale = ca.issueLeaf('reconstruct-stale');

    const mtlsFront = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafFront.certPath, keyPath: leafFront.keyPath },
      podId: podFront,
    });
    const mtlsStale = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafStale.certPath, keyPath: leafStale.keyPath },
      podId: podStale,
    });

    let staleHits = 0;
    const staleServer = createInternalServer({ mtls: mtlsStale, podId: podStale, secretOverride: SECRET });
    staleServer.app.post('/api/test-421-local/:space', async (_req, reply) => {
      staleHits += 1;
      return sendMisdirected(reply);
    });
    await staleServer.listen(0, '127.0.0.1');
    const stalePort = staleServer.address()!.port;

    await registerPodInDb(podFront, '127.0.0.1:19801', leafFront.certFp);
    await registerPodInDb(podStale, `127.0.0.1:${stalePort}`, leafStale.certFp);

    let localOwned: OwnedSpace | undefined;
    let resolveCount = 0;
    const frontApp = Fastify();
    registerActiveActiveRouting(frontApp, {
      coordinator: {
        podId: podFront,
        async resolveLiveOwner(_sp, ropts) {
          resolveCount += 1;
          if (!ropts?.bypassCache && resolveCount === 1) {
            return {
              status: 'live',
              podId: podStale,
              addr: `127.0.0.1:${stalePort}`,
              certFp: leafStale.certFp,
              prevCertFp: null,
              certRotatedAt: null,
              term: 1n,
            };
          }
          localOwned = { space, podId: podFront, term: 2n, generation: 2, state: 'owned', inFlight: 0 };
          return {
            status: 'live',
            podId: podFront,
            addr: '127.0.0.1:19801',
            certFp: leafFront.certFp,
            prevCertFp: null,
            certRotatedAt: null,
            term: 2n,
          };
        },
        async waitForOwnerChange() {
          return { status: 'unowned' };
        },
        invalidateOwnerCache() {},
        async acquireSpace() {
          localOwned = { space, podId: podFront, term: 2n, generation: 2, state: 'owned', inFlight: 0 };
          return localOwned;
        },
        getOwnedSpace(sp) {
          return sp === space ? localOwned : undefined;
        },
        enterInFlight(sp) {
          if (sp !== space || !localOwned || localOwned.state !== 'owned') return false;
          localOwned.inFlight += 1;
          return true;
        },
        leaveInFlight(sp) {
          if (sp === space && localOwned) localOwned.inFlight = Math.max(0, localOwned.inFlight - 1);
        },
      },
      mtls: mtlsFront,
      secretOverride: SECRET,
    });

    frontApp.post('/api/test-421-local/:space', clusterRoute({ kind: 'param', name: 'space' }, 'none'), async (request) => ({
      handledLocally: true,
      receivedBody: request.body,
    }));
    await frontApp.listen({ port: 0, host: '127.0.0.1' });
    const frontPort = (frontApp.server.address() as { port: number }).port;

    try {
      const payload = JSON.stringify({ title: 'Survived 421', count: 42 });
      const res = await httpRequest({
        port: frontPort,
        method: 'POST',
        path: `/api/test-421-local/${space}`,
        headers: {
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(payload)),
        },
        body: payload,
      });

      expect(staleHits).toBe(1);
      expect(res.statusCode).toBe(200);
      expect(JSON.parse(res.body)).toEqual({
        handledLocally: true,
        receivedBody: { title: 'Survived 421', count: 42 },
      });
    } finally {
      await frontApp.close();
      await staleServer.close();
      mtlsFront.close();
      mtlsStale.close();
      await poolQuery('DELETE FROM spaces WHERE slug = $1', [space]);
    }
  });

  it('010-AC5: silent/unresponsive peer socket times out cleanly with 503 (HTTP relay) and InternalRpcUnavailableError (RPC)', async () => {
    const podFront = 'pod-silent-front';
    const podSilent = 'pod-silent-peer';
    const leafFront = ca.issueLeaf('silent-front');
    const leafSilent = ca.issueLeaf('silent-peer');

    const mtlsFront = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafFront.certPath, keyPath: leafFront.keyPath },
      podId: podFront,
    });

    // Raw TCP server that accepts connections and never sends TLS handshake bytes (blackholed peer).
    const openSockets = new Set<net.Socket>();
    const blackhole = net.createServer((sock) => {
      openSockets.add(sock);
      sock.once('close', () => openSockets.delete(sock));
    });
    await new Promise<void>((resolve) => blackhole.listen(0, '127.0.0.1', resolve));
    const silentPort = (blackhole.address() as { port: number }).port;

    await registerPodInDb(podFront, '127.0.0.1:19851', leafFront.certFp);
    await registerPodInDb(podSilent, `127.0.0.1:${silentPort}`, leafSilent.certFp);

    const coordinator = makeStubCoordinator({
      podId: podFront,
      resolve: () => ({
        status: 'live',
        podId: podSilent,
        addr: `127.0.0.1:${silentPort}`,
        certFp: leafSilent.certFp,
        prevCertFp: null,
        certRotatedAt: null,
        term: 1n,
      }),
    });

    const frontApp = Fastify();
    frontApp.get('/api/silent', async (request, reply) => {
      await relayHttpToOwner({
        request,
        reply,
        mtls: mtlsFront,
        coordinator,
        space: 'silent-space',
        onLocal: () => {
          throw new Error('must not run locally');
        },
        maxAttempts: 1,
        connectTimeoutMs: 150,
        secretOverride: SECRET,
      });
    });
    await frontApp.listen({ port: 0, host: '127.0.0.1' });
    const frontPort = (frontApp.server.address() as { port: number }).port;

    try {
      const t0 = performance.now();
      const httpRes = await httpRequest({ port: frontPort, method: 'GET', path: '/api/silent' });
      expect(httpRes.statusCode).toBe(503);
      expect(httpRes.headers['retry-after']).toBe('2');
      expect(performance.now() - t0).toBeLessThan(3_000);

      const t1 = performance.now();
      await expect(
        callInternalRpcJson({
          mtls: mtlsFront,
          coordinator,
          space: 'silent-space',
          path: '/internal/rpc/mcp',
          body: { ping: true },
          idempotent: true,
          maxAttempts: 1,
          connectTimeoutMs: 150,
          secretOverride: SECRET,
        }),
      ).rejects.toBeInstanceOf(InternalRpcUnavailableError);
      expect(performance.now() - t1).toBeLessThan(3_000);
    } finally {
      for (const s of openSockets) s.destroy();
      await new Promise<void>((resolve) => blackhole.close(() => resolve()));
      await frontApp.close();
      mtlsFront.close();
    }
  });

  it('010-AC5: slow-but-live owner succeeds without premature header timeout, purged peer aborts in-flight HTTP and RPC, and local requestTimeoutMs never retries GET', async () => {
    const podFront = 'pod-slow-front';
    const podOwner = 'pod-slow-owner';
    const leafFront = ca.issueLeaf('slow-front');
    const leafOwner = ca.issueLeaf('slow-owner');

    const mtlsFront = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafFront.certPath, keyPath: leafFront.keyPath },
      podId: podFront,
    });
    const mtlsOwner = new MtlsManager({
      mtls: { caPath: ca.caPath, certPath: leafOwner.certPath, keyPath: leafOwner.keyPath },
      podId: podOwner,
    });

    let releasePurgedHttp!: () => void;
    let releasePurgedRpc!: () => void;
    const purgedHttpStarted = new Promise<void>((r) => {
      releasePurgedHttp = r;
    });
    const purgedRpcStarted = new Promise<void>((r) => {
      releasePurgedRpc = r;
    });
    let timeoutGetHits = 0;

    const ownerServer = createInternalServer({ mtls: mtlsOwner, podId: podOwner, secretOverride: SECRET });
    ownerServer.app.get('/api/slow-live', async () => {
      await new Promise((r) => setTimeout(r, 180));
      return { slowOk: true };
    });
    ownerServer.app.post('/internal/rpc/slow-live', async () => {
      await new Promise((r) => setTimeout(r, 180));
      return { slowRpcOk: true };
    });
    ownerServer.app.get('/api/wait-purge', async () => {
      releasePurgedHttp();
      await new Promise((r) => setTimeout(r, 10_000));
      return { never: true };
    });
    ownerServer.app.post('/internal/rpc/wait-purge', async () => {
      releasePurgedRpc();
      await new Promise((r) => setTimeout(r, 10_000));
      return { never: true };
    });
    ownerServer.app.get('/api/timeout-once', async () => {
      timeoutGetHits += 1;
      await new Promise((r) => setTimeout(r, 400));
      return { ok: true };
    });
    await ownerServer.listen(0, '127.0.0.1');
    const ownerPort = ownerServer.address()!.port;

    await registerPodInDb(podFront, '127.0.0.1:19871', leafFront.certFp);
    await registerPodInDb(podOwner, `127.0.0.1:${ownerPort}`, leafOwner.certFp);

    let purged = false;
    const coordinator = makeStubCoordinator({
      podId: podFront,
      resolve: () =>
        purged
          ? { status: 'unowned' }
          : {
              status: 'live',
              podId: podOwner,
              addr: `127.0.0.1:${ownerPort}`,
              certFp: leafOwner.certFp,
              prevCertFp: null,
              certRotatedAt: null,
              term: 1n,
            },
    });

    const frontApp = Fastify();
    frontApp.get('/api/slow-live', async (request, reply) => {
      await relayHttpToOwner({
        request,
        reply,
        mtls: mtlsFront,
        coordinator,
        space: 'slow-space',
        onLocal: () => {
          throw new Error('must relay');
        },
        peerLivenessIntervalMs: 50,
        secretOverride: SECRET,
      });
    });
    frontApp.get('/api/wait-purge', async (request, reply) => {
      await relayHttpToOwner({
        request,
        reply,
        mtls: mtlsFront,
        coordinator,
        targetPodId: podOwner,
        onLocal: () => {
          throw new Error('must relay');
        },
        peerLivenessIntervalMs: 50,
        secretOverride: SECRET,
      });
    });
    frontApp.get('/api/timeout-once', async (request, reply) => {
      await relayHttpToOwner({
        request,
        reply,
        mtls: mtlsFront,
        coordinator,
        space: 'slow-space',
        onLocal: () => {
          throw new Error('must relay');
        },
        requestTimeoutMs: 120,
        peerLivenessIntervalMs: 50,
        secretOverride: SECRET,
      });
    });
    await frontApp.listen({ port: 0, host: '127.0.0.1' });
    const frontPort = (frontApp.server.address() as { port: number }).port;

    try {
      // 1. Slow-but-live owner responding after > 2x liveness check interval with no requestTimeoutMs succeeds cleanly.
      const slowHttp = await httpRequest({ port: frontPort, method: 'GET', path: '/api/slow-live' });
      expect(slowHttp.statusCode).toBe(200);
      expect(JSON.parse(slowHttp.body)).toEqual({ slowOk: true });

      const slowRpc = await callInternalRpcJson<{ slowRpcOk: boolean }>({
        mtls: mtlsFront,
        coordinator,
        space: 'slow-space',
        path: '/internal/rpc/slow-live',
        body: {},
        peerLivenessIntervalMs: 50,
        secretOverride: SECRET,
      });
      expect(slowRpc.statusCode).toBe(200);
      expect(slowRpc.data).toEqual({ slowRpcOk: true });

      // 2. Local requestTimeoutMs abort on GET never retries mid-flight (prevents parallel Chromium/ZIP renders).
      const timedOutGet = await httpRequest({ port: frontPort, method: 'GET', path: '/api/timeout-once' });
      expect(timedOutGet.statusCode).toBe(503);
      expect(timeoutGetHits).toBe(1);

      // 3. Purged peer row (mtls.getPeerCert(..., { bypassCache: true }) -> null) aborts in-flight HTTP and RPC cleanly.
      const pendingHttp = httpRequest({ port: frontPort, method: 'GET', path: '/api/wait-purge' });
      await purgedHttpStarted;
      purged = true;
      await poolQuery('DELETE FROM cluster_pods WHERE id = $1', [podOwner]);

      const tHttp = performance.now();
      const abortedHttp = await pendingHttp;
      expect(abortedHttp.statusCode).toBe(503);
      expect(abortedHttp.headers['retry-after']).toBe('2');
      expect(performance.now() - tHttp).toBeLessThan(3_000);

      // Re-register peer, clear cached null peer cert, start in-flight RPC, then purge row -> aborts with InternalRpcUnavailableError.
      purged = false;
      await registerPodInDb(podOwner, `127.0.0.1:${ownerPort}`, leafOwner.certFp);
      mtlsFront.invalidatePeerCert(podOwner);
      const pendingRpc = callInternalRpcJson({
        mtls: mtlsFront,
        coordinator,
        targetPodId: podOwner,
        path: '/internal/rpc/wait-purge',
        body: {},
        idempotent: true,
        peerLivenessIntervalMs: 50,
        secretOverride: SECRET,
      });
      // Prevent unhandled rejection if pendingRpc rejects before purgedRpcStarted resolves.
      pendingRpc.catch(() => undefined);
      await purgedRpcStarted;
      purged = true;
      await poolQuery('DELETE FROM cluster_pods WHERE id = $1', [podOwner]);

      const tRpc = performance.now();
      await expect(pendingRpc).rejects.toBeInstanceOf(InternalRpcUnavailableError);
      expect(performance.now() - tRpc).toBeLessThan(3_000);
    } finally {
      await frontApp.close();
      await ownerServer.close();
      mtlsFront.close();
      mtlsOwner.close();
    }
  }, 15_000);

  it('Case #11: aborting 70 GET requests before upstream headers arrive never leaks or exhausts the 64-socket short relay pool', async () => {
    const podFront = 'pod-case11-front';
    const podOwner = 'pod-case11-owner';
    const leafFront = ca.issueLeaf(podFront);
    const leafOwner = ca.issueLeaf(podOwner);

    const mtlsFront = new MtlsManager({
      podId: podFront,
      mtls: { caPath: ca.caPath, certPath: leafFront.certPath, keyPath: leafFront.keyPath },
      leaseMarginMs: 1_500,
    });
    const mtlsOwner = new MtlsManager({
      podId: podOwner,
      mtls: { caPath: ca.caPath, certPath: leafOwner.certPath, keyPath: leafOwner.keyPath },
      leaseMarginMs: 1_500,
    });

    const releaseStalled: Array<() => void> = [];
    const ownerServer = createInternalServer({ mtls: mtlsOwner, podId: podOwner, secretOverride: SECRET });
    ownerServer.app.get('/api/slow-page', async (_req, reply) => {
      // Hold response headers open until released (simulating slow page load when client navigates away).
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, 15_000);
        timer.unref?.();
        releaseStalled.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
      return reply.status(200).send({ ok: true });
    });
    ownerServer.app.get('/api/fast-page', async () => ({ fast: true }));

    await ownerServer.listen(0, '127.0.0.1');
    const ownerPort = ownerServer.address()!.port;
    await registerPodInDb(podFront, '127.0.0.1:19881', leafFront.certFp);
    await registerPodInDb(podOwner, `127.0.0.1:${ownerPort}`, leafOwner.certFp);

    const coordinator = makeStubCoordinator({
      podId: podFront,
      resolve: () => ({
        status: 'live',
        podId: podOwner,
        addr: `127.0.0.1:${ownerPort}`,
        certFp: leafOwner.certFp,
        prevCertFp: null,
        certRotatedAt: null,
        term: 1n,
      }),
    });

    const frontApp = Fastify();
    for (const routePath of ['/api/slow-page', '/api/fast-page']) {
      frontApp.get(routePath, async (request, reply) => {
        await relayHttpToOwner({
          request,
          reply,
          mtls: mtlsFront,
          coordinator,
          space: 'abort-space',
          onLocal: () => {
            throw new Error('must relay');
          },
          secretOverride: SECRET,
        });
      });
    }
    await frontApp.listen({ port: 0, host: '127.0.0.1' });
    const frontPort = (frontApp.server.address() as { port: number }).port;

    try {
      // Fire 70 (> 64 pool cap) GET requests and abort every client before upstream headers arrive.
      const abortOne = () =>
        new Promise<void>((resolve) => {
          const req = http.request({
            hostname: '127.0.0.1',
            port: frontPort,
            method: 'GET',
            path: '/api/slow-page',
            agent: false,
          });
          req.on('error', () => resolve());
          req.on('close', () => resolve());
          req.on('socket', (sock) => {
            sock.once('connect', () => {
              setTimeout(() => req.destroy(), 20);
            });
          });
          req.end();
        });

      await Promise.all(Array.from({ length: 70 }, () => abortOne()));
      await new Promise((r) => setTimeout(r, 150));

      // Pool must NOT be exhausted: the very next ordinary GET answers 200 immediately.
      const t0 = performance.now();
      const fastRes = await httpRequest({ port: frontPort, method: 'GET', path: '/api/fast-page' });
      expect(fastRes.statusCode).toBe(200);
      expect(JSON.parse(fastRes.body)).toEqual({ fast: true });
      expect(performance.now() - t0).toBeLessThan(2_000);
    } finally {
      for (const fn of releaseStalled) fn();
      await frontApp.close();
      await ownerServer.close();
      mtlsFront.close();
      mtlsOwner.close();
    }
  }, 15_000);

  it('Case #16: internal auth 401 (target_mismatch/peer_cert_mismatch) invalidates caches, retries cleanly or returns 503 (never 401); genuine app 401 still passes through', async () => {
    const podFront = 'pod-case16-front';
    const podStale = 'pod-case16-stale';
    const podRestarted = 'pod-case16-restarted';
    const leafFront = ca.issueLeaf(podFront);
    // Restarted pod reuses the same mounted leaf certificate on the same address (realistic k8s restart).
    const sharedOwnerLeaf = ca.issueLeaf('pod-case16-shared-owner');

    const mtlsFront = new MtlsManager({
      podId: podFront,
      mtls: { caPath: ca.caPath, certPath: leafFront.certPath, keyPath: leafFront.keyPath },
      leaseMarginMs: 1_500,
    });
    const mtlsRestarted = new MtlsManager({
      podId: podRestarted,
      mtls: { caPath: ca.caPath, certPath: sharedOwnerLeaf.certPath, keyPath: sharedOwnerLeaf.keyPath },
      leaseMarginMs: 1_500,
    });

    const ownerServer = createInternalServer({
      mtls: mtlsRestarted,
      podId: podRestarted,
      secretOverride: SECRET,
      onCollabUpgrade: (_req, socket) => {
        socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n');
        socket.end();
      },
    });
    ownerServer.app.get('/api/ok', async () => ({ recovered: true }));
    ownerServer.app.get('/api/app-401', async (_req, reply) => reply.status(401).send({ error: 'authentication required' }));
    ownerServer.app.post('/internal/rpc/ok', async () => ({ ok: true, value: 42 }));
    ownerServer.app.post('/internal/rpc/app-401', async (_req, reply) => reply.status(401).send({ ok: false, reason: 'pat_revoked' }));

    await ownerServer.listen(0, '127.0.0.1');
    const ownerPort = ownerServer.address()!.port;
    const ownerAddr = `127.0.0.1:${ownerPort}`;

    await registerPodInDb(podFront, '127.0.0.1:19891', leafFront.certFp);
    await registerPodInDb(podStale, ownerAddr, sharedOwnerLeaf.certFp);
    await registerPodInDb(podRestarted, ownerAddr, sharedOwnerLeaf.certFp);

    // Scenario A: stale owner cache first returns podStale -> ownerServer rejects with 401 + x-folio-internal-auth-error: target_mismatch
    // -> relay invalidates cache, retries with bypassCache=true -> resolves podRestarted -> returns 200!
    let invalidatedSpaces = 0;
    let alwaysStale = false;
    const coordinator = makeStubCoordinator({
      podId: podFront,
      resolve: (_space, bypassCache) => ({
        status: 'live',
        podId: alwaysStale || !bypassCache ? podStale : podRestarted,
        addr: ownerAddr,
        certFp: sharedOwnerLeaf.certFp,
        prevCertFp: null,
        certRotatedAt: null,
        term: 1n,
      }),
      onInvalidate: () => {
        invalidatedSpaces += 1;
      },
    });

    const frontApp = Fastify();
    for (const p of ['/api/ok', '/api/app-401']) {
      frontApp.get(p, async (request, reply) => {
        await relayHttpToOwner({
          request,
          reply,
          mtls: mtlsFront,
          coordinator,
          space: 'auth-space',
          onLocal: () => {
            throw new Error('must relay');
          },
          secretOverride: SECRET,
        });
      });
    }
    await frontApp.listen({ port: 0, host: '127.0.0.1' });
    const frontPort = (frontApp.server.address() as { port: number }).port;

    try {
      // 1. HTTP relay recovers from target_mismatch 401 -> 200, never leaks internal auth error header.
      const recovered = await httpRequest({ port: frontPort, method: 'GET', path: '/api/ok' });
      expect(recovered.statusCode).toBe(200);
      expect(JSON.parse(recovered.body)).toEqual({ recovered: true });
      expect(recovered.headers[INTERNAL_AUTH_ERROR_HEADER]).toBeUndefined();
      expect(invalidatedSpaces).toBeGreaterThanOrEqual(1);

      // 2. HTTP relay returns 503 (NEVER 401) when internal auth errors exhaust retries.
      alwaysStale = true;
      const exhausted = await httpRequest({ port: frontPort, method: 'GET', path: '/api/ok' });
      expect(exhausted.statusCode).toBe(503);
      expect(exhausted.headers['retry-after']).toBe('2');
      expect(exhausted.headers[INTERNAL_AUTH_ERROR_HEADER]).toBeUndefined();

      // 3. Genuine application 401 (no x-folio-internal-auth-error header) still passes through as 401!
      alwaysStale = false;
      const app401 = await httpRequest({ port: frontPort, method: 'GET', path: '/api/app-401' });
      expect(app401.statusCode).toBe(401);
      expect(JSON.parse(app401.body)).toEqual({ error: 'authentication required' });

      // 4. callInternalRpcJson recovers on target_mismatch, throws 503 on exhaustion, and preserves genuine app 401.
      const rpcRecovered = await callInternalRpcJson<{ ok: boolean; value: number }>({
        mtls: mtlsFront,
        coordinator,
        space: 'auth-space',
        path: '/internal/rpc/ok',
        body: {},
        secretOverride: SECRET,
      });
      expect(rpcRecovered.statusCode).toBe(200);
      expect(rpcRecovered.data).toEqual({ ok: true, value: 42 });

      alwaysStale = true;
      await expect(
        callInternalRpcJson({
          mtls: mtlsFront,
          coordinator,
          space: 'auth-space',
          path: '/internal/rpc/ok',
          body: {},
          maxAttempts: 2,
          secretOverride: SECRET,
        }),
      ).rejects.toBeInstanceOf(InternalRpcUnavailableError);

      alwaysStale = false;
      const rpcApp401 = await callInternalRpcJson<{ ok: boolean; reason: string }>({
        mtls: mtlsFront,
        coordinator,
        space: 'auth-space',
        path: '/internal/rpc/app-401',
        body: {},
        secretOverride: SECRET,
      });
      expect(rpcApp401.statusCode).toBe(401);
      expect(rpcApp401.data.reason).toBe('pat_revoked');
    } finally {
      await frontApp.close();
      await ownerServer.close();
      mtlsFront.close();
      mtlsRestarted.close();
    }
  }, 15_000);

  describe('pools and shutdown with long responses', () => {
    async function startPair(name: string) {
      const leafFront = ca.issueLeaf(`${name}-front`);
      const leafOwner = ca.issueLeaf(`${name}-owner`);
      const manager = (podId: string, leaf: IssuedLeaf) =>
        new MtlsManager({ podId, mtls: { caPath: ca.caPath, certPath: leaf.certPath, keyPath: leaf.keyPath }, leaseMarginMs: 1_500 });
      const mtlsFront = manager(`${name}-front`, leafFront);
      const mtlsOwner = manager(`${name}-owner`, leafOwner);
      const owner = createInternalServer({ mtls: mtlsOwner, podId: `${name}-owner`, secretOverride: SECRET });
      const open: http.ServerResponse[] = [];
      const hold = async (_req: unknown, reply: { hijack(): void; raw: http.ServerResponse }) => {
        reply.hijack();
        open.push(reply.raw);
        reply.raw.writeHead(200, { 'content-type': 'application/x-ndjson' });
        reply.raw.write('{"type":"start"}\n');
      };
      const heldRoutes = ['/api/assistant/runs/:id/events', '/files/:space/*', '/api/pages/:id/file', '/api/pages/:id/export.pdf'];
      for (const url of heldRoutes) owner.app.get(url, hold);
      let stalled = 0;
      owner.app.get('/api/pages/:id', async () => {
        stalled += 1;
        await new Promise((r) => setTimeout(r, 20_000).unref());
        return {};
      });
      owner.app.post('/api/assistant/runs/:id/stop', async () => ({ stopped: true }));
      owner.app.post('/internal/rpc/ping', async () => ({ pong: true }));
      owner.app.post('/internal/rpc/stall', async () => {
        stalled += 1;
        await new Promise((r) => setTimeout(r, 20_000).unref());
        return {};
      });
      await owner.listen(0, '127.0.0.1');
      const addr = `127.0.0.1:${owner.address()!.port}`;
      const peer = { podId: `${name}-owner`, addr, certFp: leafOwner.certFp, prevCertFp: null, certRotatedAt: null };
      await registerPodInDb(`${name}-front`, '127.0.0.1:19901', leafFront.certFp);
      await registerPodInDb(`${name}-owner`, addr, leafOwner.certFp);
      const coordinator = makeStubCoordinator({
        podId: `${name}-front`,
        resolve: () => ({ status: 'live', podId: `${name}-owner`, addr, certFp: leafOwner.certFp, prevCertFp: null, certRotatedAt: null, term: 1n }),
      });
      const front = Fastify();
      front.all('/*', (request, reply) =>
        relayHttpToOwner({
          request,
          reply,
          mtls: mtlsFront,
          coordinator,
          space: 'docs',
          onLocal: () => {
            throw new Error('must relay');
          },
          connectTimeoutMs: 400,
          secretOverride: SECRET,
        }),
      );
      await front.listen({ port: 0, host: '127.0.0.1' });
      const port = (front.server.address() as { port: number }).port;
      const clients: http.ClientRequest[] = [];
      /** Opens a response and resolves at its first chunk, without reading further. */
      const openStream = (path: string, accept = '*/*') =>
        new Promise<http.IncomingMessage>((resolve, reject) => {
          const req = http.get({ hostname: '127.0.0.1', port, path, headers: { accept }, agent: false }, (res) => {
            res.on('error', () => undefined);
            res.once('data', () => resolve(res));
          });
          req.on('error', reject);
          clients.push(req);
        });
      const rpc = (path: string) =>
        callInternalRpcJson<{ pong: boolean }>({ mtls: mtlsFront, coordinator, space: 'docs', path, body: {}, connectTimeoutMs: 400, secretOverride: SECRET });
      const ping = () => rpc('/internal/rpc/ping');
      return {
        front,
        owner,
        coordinator,
        mtlsFront,
        port,
        clients,
        openStream,
        ping,
        rpc,
        shortAgent: () => mtlsFront.getShortAgent(peer),
        rpcAgent: () => mtlsFront.getRpcAgent(peer),
        stalledCount: () => stalled,
        heldCount: () => open.length,
        async close() {
          for (const c of clients) c.on('error', () => undefined).destroy();
          for (const r of open) r.destroy();
          closeAllRelayedHttpStreams();
          await front.close();
          await owner.close();
          mtlsFront.close();
          mtlsOwner.close();
        },
      };
    }

    it('70 open streams and downloads hold back neither a control request nor an RPC', async () => {
      const pair = await startPair('pool');
      try {
        const paths = ['/api/assistant/runs/r1/events?since=0', '/files/docs/big.bin', '/api/pages/p1/file', '/api/pages/p1/export.pdf?landscape=1'];
        await Promise.all(Array.from({ length: 70 }, (_, i) => pair.openStream(paths[i % paths.length]!)));

        const t0 = performance.now();
        const [stop, rpc] = await Promise.all([
          httpRequest({ port: pair.port, method: 'POST', path: '/api/assistant/runs/r1/stop' }),
          pair.ping(),
        ]);
        expect(JSON.parse(stop.body)).toEqual({ stopped: true });
        expect(rpc.data).toEqual({ pong: true });
        expect(performance.now() - t0).toBeLessThan(1_000);
      } finally {
        await pair.close();
      }
    }, 20_000);

    it('a request queued behind a full short pool fails with 503 instead of hanging, while RPCs still pass', async () => {
      const pair = await startPair('queue');
      try {
        const stuck = Array.from({ length: 64 }, () =>
          http.get({ hostname: '127.0.0.1', port: pair.port, path: '/api/pages/p1', agent: false }).on('error', () => undefined),
        );
        pair.clients.push(...stuck);
        const deadline = Date.now() + 5_000;
        while (pair.stalledCount() < 64 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 20));
        expect(pair.stalledCount()).toBe(64);

        const t0 = performance.now();
        const queued = await httpRequest({ port: pair.port, path: '/api/pages/p2' });
        expect(queued.statusCode).toBe(503);
        expect(queued.headers['retry-after']).toBe('2');
        expect(performance.now() - t0).toBeLessThan(3_000);
        expect((await pair.ping()).data).toEqual({ pong: true });
      } finally {
        await pair.close();
      }
    }, 20_000);

    it.each(['http', 'rpc'] as const)('requests that time out behind a full %s pool leave nothing queued, and the pool serves again', async (pool) => {
      const pair = await startPair(`leak-${pool}`);
      const agent = pool === 'http' ? pair.shortAgent() : pair.rpcAgent();
      const queuedInNode = () => Object.values(agent.requests).reduce((n, list) => n + (list?.length ?? 0), 0);
      const until = async (cond: () => boolean) => {
        const deadline = Date.now() + 5_000;
        while (!cond() && Date.now() < deadline) await new Promise((r) => setTimeout(r, 10));
        expect(cond()).toBe(true);
      };
      try {
        const held: Array<Promise<unknown>> = [];
        for (let i = 0; i < 64; i += 1) {
          if (pool === 'rpc') held.push(pair.rpc('/internal/rpc/stall').catch(() => undefined));
          else pair.clients.push(http.get({ hostname: '127.0.0.1', port: pair.port, path: '/api/pages/p1', agent: false }).on('error', () => undefined));
        }
        await until(() => pair.stalledCount() === 64);

        let peakWaiting = 0;
        let peakInNode = 0;
        const sampler = setInterval(() => {
          peakWaiting = Math.max(peakWaiting, agentWaitersForTests(agent));
          peakInNode = Math.max(peakInNode, queuedInNode());
        }, 5);
        const late = Array.from({ length: 10 }, async () => {
          if (pool === 'rpc') await expect(pair.ping()).rejects.toBeInstanceOf(InternalRpcUnavailableError);
          else expect((await httpRequest({ port: pair.port, path: '/api/pages/p2' })).statusCode).toBe(503);
        });
        await Promise.all(late);
        clearInterval(sampler);
        expect(peakWaiting).toBe(10);
        expect(peakInNode).toBe(0);
        expect(agentWaitersForTests(agent)).toBe(0);
        expect(queuedInNode()).toBe(0);

        if (pool === 'http') {
          // A client that leaves while it waits is dropped at once, not at its timeout.
          const leaving = http.get({ hostname: '127.0.0.1', port: pair.port, path: '/api/pages/p3', agent: false }).on('error', () => undefined);
          await until(() => agentWaitersForTests(agent) === 1);
          const t0 = performance.now();
          leaving.destroy();
          await until(() => agentWaitersForTests(agent) === 0);
          expect(performance.now() - t0).toBeLessThan(200);

          // Two held requests end: their sockets serve the next ones.
          for (const c of pair.clients.slice(0, 2)) c.destroy();
          const stops = Array.from({ length: 6 }, () => httpRequest({ port: pair.port, method: 'POST', path: '/api/assistant/runs/r1/stop' }));
          for (const res of await Promise.all(stops)) expect(res.statusCode).toBe(200);
          expect(queuedInNode()).toBe(0);
        }
      } finally {
        await pair.close();
      }
    }, 20_000);

    it('closeAllRelayedHttpStreams lets the front server close at once with a stream open', async () => {
      const pair = await startPair('shutdown');
      try {
        const res = await pair.openStream('/api/assistant/runs/r1/events', 'application/x-ndjson');
        const clientClosed = new Promise<void>((r) => res.once('close', r));
        let closed = false;
        const closing = pair.front.close().then(() => (closed = true));
        await new Promise((r) => setTimeout(r, 300));
        // The open stream alone would keep the server up.
        expect(closed).toBe(false);

        const t0 = performance.now();
        closeAllRelayedHttpStreams();
        await closing;
        await clientClosed;
        expect(performance.now() - t0).toBeLessThan(1_000);
      } finally {
        await pair.close();
      }
    }, 20_000);

    it('app.close() ends the relayed streams of that app at once, and only those', async () => {
      const pair = await startPair('app-close');
      const space = 'app-close-space';
      await poolQuery(
        `INSERT INTO spaces (slug, name, repo_url, branch, root_path, status, creating, deleting)
         VALUES ($1, 'App Close', NULL, 'main', '', 'local', false, false)`,
        [space],
      );
      const makeFront = async () => {
        const app = Fastify();
        registerActiveActiveRouting(app, {
          coordinator: {
            ...pair.coordinator,
            acquireSpace: async () => Promise.reject(new Error('must relay')),
            getOwnedSpace: () => undefined,
            enterInFlight: () => false,
            leaveInFlight: () => undefined,
          },
          mtls: pair.mtlsFront,
          secretOverride: SECRET,
        });
        // In a plugin: requests there carry a child instance of `app`.
        await app.register(async (child) => {
          child.get('/files/:space/*', clusterRoute({ kind: 'param', name: 'space' }, 'none'), async () => 'must relay');
        });
        await app.listen({ port: 0, host: '127.0.0.1' });
        return app;
      };
      const fronts = await Promise.all([makeFront(), makeFront()]);
      const clients: http.ClientRequest[] = [];
      try {
        const [closing, other] = await Promise.all(
          fronts.map(
            (app) =>
              new Promise<http.IncomingMessage>((resolve, reject) => {
                const { port } = app.server.address() as { port: number };
                const req = http.get({ hostname: '127.0.0.1', port, path: `/files/${space}/big.bin`, agent: false }, (res) => {
                  res.on('error', () => undefined);
                  res.once('data', () => resolve(res));
                });
                req.on('error', reject);
                clients.push(req);
              }),
          ),
        );
        const cut = new Promise<void>((r) => closing!.once('close', r));
        const t0 = performance.now();
        await fronts[0]!.close();
        await cut;
        expect(performance.now() - t0).toBeLessThan(2_000);
        await new Promise((r) => setTimeout(r, 100));
        expect(other!.destroyed).toBe(false);
      } finally {
        for (const c of clients) c.on('error', () => undefined).destroy();
        await Promise.all(fronts.map((app) => app.close()));
        await pair.close();
        await poolQuery('DELETE FROM spaces WHERE slug = $1', [space]);
      }
    }, 20_000);

    it.each(['before the relay', 'while its owner is resolved', 'while its body is incomplete'] as const)(
      'app.close() with an admitted request %s: 503, no relayed stream, prompt close',
      async (stage) => {
        const pair = await startPair(`late-${stage.length}`);
        const space = 'late-relay-space';
        await poolQuery(
          `INSERT INTO spaces (slug, name, repo_url, branch, root_path, status, creating, deleting)
           VALUES ($1, 'Late Relay', NULL, 'main', '', 'local', false, false)`,
          [space],
        );
        let reached!: () => void;
        const atStage = new Promise<void>((r) => (reached = r));
        let release!: () => void;
        const gate = new Promise<void>((r) => (release = r));
        const app = Fastify({ requestTimeout: 0 });
        let serverRaw: http.IncomingMessage | undefined;
        app.addHook('onRequest', async (request) => {
          serverRaw = request.raw;
          if (stage !== 'before the relay') return;
          reached();
          await gate;
        });
        registerActiveActiveRouting(app, {
          coordinator: {
            ...pair.coordinator,
            resolveLiveOwner: async (...args) => {
              if (stage === 'while its owner is resolved') {
                reached();
                await gate;
              }
              return pair.coordinator.resolveLiveOwner(...args);
            },
            acquireSpace: async () => Promise.reject(new Error('must relay')),
            getOwnedSpace: () => undefined,
            enterInFlight: () => false,
            leaveInFlight: () => undefined,
          },
          mtls: pair.mtlsFront,
          secretOverride: SECRET,
        });
        app.route({
          method: ['GET', 'POST'],
          url: '/files/:space/*',
          config: clusterRoute({ kind: 'param', name: 'space' }, 'none').config,
          handler: async () => 'must relay',
        });
        await app.listen({ port: 0, host: '127.0.0.1' });
        // Keep-alive: a connection left open after the answer would hold up the close too.
        const agent = new http.Agent({ keepAlive: true });
        try {
          const { port } = app.server.address() as { port: number };
          const sendsBody = stage === 'while its body is incomplete';
          const req = http.request({
            hostname: '127.0.0.1',
            port,
            path: `/files/${space}/big.bin`,
            agent,
            method: sendsBody ? 'POST' : 'GET',
            headers: sendsBody ? { 'content-type': 'application/json', 'content-length': '4' } : {},
          });
          const response = new Promise<http.IncomingMessage>((resolve, reject) => {
            req.once('response', (res) => resolve(res.resume()));
            req.once('error', reject);
          });
          if (sendsBody) {
            req.write('{ ');
            await new Promise((r) => setTimeout(r, 500));
          } else {
            req.end();
            await atStage;
          }

          const t0 = performance.now();
          const closing = app.close();
          // Neither an owner that does not resolve nor a body that never ends may hold up the close.
          if (stage === 'before the relay') await new Promise((r) => setTimeout(r, 100));
          else await closing;
          release();
          const res = await response;
          expect(res.statusCode).toBe(503);
          expect(res.headers.connection).toBe('close');
          await closing;
          expect(performance.now() - t0).toBeLessThan(2_000);
          await new Promise((r) => setTimeout(r, 200));
          if (sendsBody) expect(serverRaw?.destroyed).toBe(true);
          expect(pair.heldCount()).toBe(0);
        } finally {
          release();
          agent.destroy();
          await pair.close();
          await app.close();
          await poolQuery('DELETE FROM spaces WHERE slug = $1', [space]);
        }
      },
      20_000,
    );

    it('app.close() settles relayHttpToOwner when a client stops mid-body', async () => {
      const pair = await startPair('mid-body-settle');
      const app = Fastify({ requestTimeout: 0 });
      app.addHook('preClose', async () => {
        closeAllRelayedHttpStreams(app);
      });
      let relayPromise: Promise<void> | undefined;
      let serverRaw: http.IncomingMessage | undefined;
      app.addHook('preParsing', (request, reply, _payload, _done) => {
        serverRaw = request.raw;
        relayPromise = relayHttpToOwner({
          request,
          reply,
          mtls: pair.mtlsFront,
          coordinator: pair.coordinator,
          space: 'docs',
          secretOverride: SECRET,
          onLocal: async () => undefined,
        });
      });
      app.post('/files/:space/*', async () => 'must relay');
      await app.listen({ port: 0, host: '127.0.0.1' });
      const agent = new http.Agent({ keepAlive: true });
      try {
        const { port } = app.server.address() as { port: number };
        const req = http.request({
          hostname: '127.0.0.1',
          port,
          path: '/files/docs/big.bin',
          agent,
          method: 'POST',
          headers: { 'content-type': 'application/json', 'content-length': '4' },
        });
        const response = new Promise<http.IncomingMessage>((resolve, reject) => {
          req.once('response', (res) => resolve(res.resume()));
          req.once('error', reject);
        });
        req.write('{ ');
        await new Promise((r) => setTimeout(r, 200));

        await app.close();
        const res = await response;
        expect(res.statusCode).toBe(503);
        expect(res.headers.connection).toBe('close');
        expect(relayPromise).toBeDefined();
        const outcome = await Promise.race([
          relayPromise!.then(() => 'settled' as const),
          new Promise<'hung'>((r) => setTimeout(() => r('hung'), 1_000)),
        ]);
        expect(outcome).toBe('settled');
        expect(serverRaw?.destroyed).toBe(true);
        expect(pair.heldCount()).toBe(0);
      } finally {
        agent.destroy();
        await pair.close();
        await app.close();
      }
    }, 20_000);

    it('the owner closes its internal listener at once with a peer still reading a stream', async () => {
      const pair = await startPair('owner-stop');
      try {
        const res = await pair.openStream('/files/docs/big.bin');
        const cut = new Promise<void>((r) => res.once('close', r));
        const t0 = performance.now();
        await pair.owner.close();
        await cut;
        expect(performance.now() - t0).toBeLessThan(1_000);
      } finally {
        await pair.close();
      }
    }, 20_000);
  });
});
