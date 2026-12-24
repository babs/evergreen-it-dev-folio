/**
 * Unified async cluster rate limiter & PG-backed print tickets (Spec 010: 010-AC9, 010-AC11).
 * Runs against real PostgreSQL 17 via an isolated per-file schema.
 */
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import type { ClusterConfig } from './cluster/config.js';
import { configureCluster } from './cluster/index.js';
import { poolQuery } from './db/pool.js';
import { setUpTestSchema } from './db/testSchema.js';
import * as session from './auth/session.js';
import { warmRateLimitAllows, resetWarmRateLimit } from './assistant/warm.js';
import { __clearPrintTicketsForTests, consumePrintTicket, issuePrintTicket } from './export/print.js';
import { __resetFormRateLimitForTests, checkAnonymousSubmitRateLimit } from './forms/rateLimit.js';
import {
  __resetRateLimitBucketForTests,
  __resetRateLimitsForTests,
  checkClusterRateLimit,
  rateLimited,
  retryAfterSeconds,
} from './rateLimit.js';

function activeActiveConfig(): ClusterConfig {
  return {
    mode: 'active-active',
    leaseTtlMs: 10_000,
    renewIntervalMs: 3_000,
    leaseMarginMs: 1_500,
    handoverTimeoutMs: 25_000,
    mountCheck: 'off',
    codeVersion: 'test',
    secretFingerprint: 'a'.repeat(64),
    internalPort: 4872,
    internalBind: '127.0.0.1',
    advertiseAddr: '127.0.0.1:4872',
    mtls: null,
    publicUrl: 'https://wiki.example.com',
    trustProxyCidrs: ['127.0.0.1/32'],
    internalAllowlist: [],
    allowGitSsh: false,
    trustOperatorProxyDns: false,
    pdfMaxConcurrent: 2,
  };
}

describe('cluster rate limiter & print tickets (010-AC9, 010-AC11)', () => {
  let teardownSchema: () => Promise<void>;

  beforeAll(async () => {
    teardownSchema = await setUpTestSchema();
  });

  afterEach(async () => {
    configureCluster(null);
    __resetRateLimitsForTests();
    __clearPrintTicketsForTests();
    session.__resetLoginRateLimitForTests();
    __resetFormRateLimitForTests();
    resetWarmRateLimit();
    await poolQuery('DELETE FROM cluster_rate_limits');
    await poolQuery('DELETE FROM cluster_print_tickets');
  });

  afterAll(async () => {
    configureCluster(null);
    await teardownSchema();
  });

  describe('010-AC9: PG-backed checkClusterRateLimit in active-active mode', () => {
    it('allows hits up to max, rejects max+1 without pushing count above max, and isolates buckets/keys', async () => {
      configureCluster(activeActiveConfig());

      for (let i = 0; i < 3; i++) {
        const res = await checkClusterRateLimit('test-seq', '198.51.100.1', 3, 60_000);
        expect(res).toEqual({ limited: false, retryAfterSeconds: 0 });
      }

      const rejected = await checkClusterRateLimit('test-seq', '198.51.100.1', 3, 60_000);
      expect(rejected.limited).toBe(true);
      expect(rejected.retryAfterSeconds).toBeGreaterThanOrEqual(1);

      // Rejected hit must not increment hits above max in PG.
      const rows = await poolQuery<{ hits: number }>(
        `SELECT hits FROM cluster_rate_limits WHERE bucket = $1 AND key = $2`,
        ['test-seq', '198.51.100.1'],
      );
      expect(rows).toHaveLength(1);
      expect(rows[0]!.hits).toBe(3);

      // Separate key and separate bucket remain unaffected.
      expect((await checkClusterRateLimit('test-seq', '198.51.100.2', 3, 60_000)).limited).toBe(false);
      expect((await checkClusterRateLimit('other-bucket', '198.51.100.1', 3, 60_000)).limited).toBe(false);

      // Legacy retryAfterSeconds reads from PG in cluster mode.
      expect(await retryAfterSeconds('test-seq', '198.51.100.1', 60_000)).toBeGreaterThanOrEqual(1);
    });

    it('enforces exact max under concurrent callers (atomic PG upsert)', async () => {
      configureCluster(activeActiveConfig());

      const results = await Promise.all(
        Array.from({ length: 15 }, () => checkClusterRateLimit('test-burst', '203.0.113.10', 5, 60_000)),
      );
      const allowed = results.filter((r) => !r.limited);
      const denied = results.filter((r) => r.limited);
      expect(allowed).toHaveLength(5);
      expect(denied).toHaveLength(10);
      for (const r of denied) expect(r.retryAfterSeconds).toBeGreaterThanOrEqual(1);

      const rows = await poolQuery<{ hits: number }>(
        `SELECT hits FROM cluster_rate_limits WHERE bucket = $1 AND key = $2`,
        ['test-burst', '203.0.113.10'],
      );
      expect(rows).toHaveLength(1);
      expect(rows[0]!.hits).toBe(5);
    });

    it('enforces all-or-nothing multi-hit cost without consuming budget on rejection', async () => {
      configureCluster(activeActiveConfig());

      expect((await checkClusterRateLimit('test-cost', '192.0.2.5', 4, 60_000, 3)).limited).toBe(false);
      const tooBig = await checkClusterRateLimit('test-cost', '192.0.2.5', 4, 60_000, 2);
      expect(tooBig.limited).toBe(true);
      expect(tooBig.retryAfterSeconds).toBeGreaterThanOrEqual(1);
      // Remaining budget of 1 is still available.
      expect((await checkClusterRateLimit('test-cost', '192.0.2.5', 4, 60_000, 1)).limited).toBe(false);
      expect((await checkClusterRateLimit('test-cost', '192.0.2.5', 4, 60_000, 1)).limited).toBe(true);
    });

    it('routes login, anonymous form submit, and assistant warm limits through PG cluster_rate_limits', async () => {
      configureCluster(activeActiveConfig());

      // Login rate limit (10/min/IP) falls back to PG in cluster mode when Redis is not ready.
      for (let i = 0; i < 10; i++) {
        expect((await session.checkLoginRateLimit('198.51.100.42')).limited).toBe(false);
      }
      const loginBlocked = await session.checkLoginRateLimit('198.51.100.42');
      expect(loginBlocked.limited).toBe(true);
      expect(loginBlocked.retryAfterSeconds).toBeGreaterThanOrEqual(1);

      // Anonymous form submit limit (5/min per shareToken:ip).
      for (let i = 0; i < 5; i++) {
        expect((await checkAnonymousSubmitRateLimit('tok-abc', '198.51.100.43')).limited).toBe(false);
      }
      expect((await checkAnonymousSubmitRateLimit('tok-abc', '198.51.100.43')).limited).toBe(true);

      // Assistant warm limit (1 per 30 s per user+target).
      expect(await warmRateLimitAllows('user-1', ['conv-1', 'docs', null, 'ask'])).toBe(true);
      expect(await warmRateLimitAllows('user-1', ['conv-1', 'docs', null, 'ask'])).toBe(false);

      const buckets = await poolQuery<{ bucket: string }>(`SELECT DISTINCT bucket FROM cluster_rate_limits ORDER BY bucket`);
      expect(buckets.map((r) => r.bucket)).toEqual(['assistant-warm', 'form-submit', 'login']);
    });
  });

  describe('010-AC9: PG-backed cluster_print_tickets in active-active mode', () => {
    it('mints a ticket on pod A, consumes it once on pod B, and rejects reuse or expiration', async () => {
      configureCluster(activeActiveConfig());

      const html = '<!doctype html><html><body>Cluster print test</body></html>';
      const ticket = await issuePrintTicket(html);

      // Clearing process-local state simulates consumption arriving on a different pod.
      __clearPrintTicketsForTests();

      const first = await consumePrintTicket(ticket);
      expect(first).toBe(html);

      const second = await consumePrintTicket(ticket);
      expect(second).toBeUndefined();

      // Expired ticket is never returned.
      const expiredTicket = await issuePrintTicket('<p>expired</p>');
      await poolQuery(`UPDATE cluster_print_tickets SET expires_at = now() - interval '1 second' WHERE ticket = $1`, [expiredTicket]);
      expect(await consumePrintTicket(expiredTicket)).toBeUndefined();
    });

    it('guarantees single-use under concurrent consumption across pods', async () => {
      configureCluster(activeActiveConfig());

      const ticket = await issuePrintTicket('<p>single-use</p>');
      const results = await Promise.all(Array.from({ length: 10 }, () => consumePrintTicket(ticket)));
      const hits = results.filter((r) => r !== undefined);
      expect(hits).toEqual(['<p>single-use</p>']);
    });
  });

  describe('010-AC11: off-mode in-memory fallback has zero regressions and never writes PG', () => {
    it('enforces sliding window and retryAfterSeconds in memory without touching PG', async () => {
      configureCluster(null);

      const t0 = 1_700_000_000_000;
      expect((await checkClusterRateLimit('off-bucket', '192.0.2.1', 2, 10_000, 1, t0)).limited).toBe(false);
      expect((await checkClusterRateLimit('off-bucket', '192.0.2.1', 2, 10_000, 1, t0 + 1_000)).limited).toBe(false);
      const denied = await checkClusterRateLimit('off-bucket', '192.0.2.1', 2, 10_000, 1, t0 + 2_000);
      expect(denied.limited).toBe(true);
      expect(denied.retryAfterSeconds).toBe(8);

      // Once the oldest hit falls out of the sliding window, the next call succeeds.
      expect((await checkClusterRateLimit('off-bucket', '192.0.2.1', 2, 10_000, 1, t0 + 10_001)).limited).toBe(false);

      // Legacy rateLimited + bucket-scoped reset work in off mode.
      expect(await rateLimited('off-legacy', 'k1', 1, 60_000)).toBe(false);
      expect(await rateLimited('off-legacy', 'k1', 1, 60_000)).toBe(true);
      __resetRateLimitBucketForTests('off-legacy');
      expect(await rateLimited('off-legacy', 'k1', 1, 60_000)).toBe(false);

      // Print tickets stay in memory in off mode.
      const ticket = await issuePrintTicket('<p>local</p>');
      expect(await consumePrintTicket(ticket)).toBe('<p>local</p>');
      expect(await consumePrintTicket(ticket)).toBeUndefined();

      // Neither PG table was touched in off mode.
      expect(await poolQuery('SELECT 1 FROM cluster_rate_limits')).toHaveLength(0);
      expect(await poolQuery('SELECT 1 FROM cluster_print_tickets')).toHaveLength(0);
    });
  });
});
