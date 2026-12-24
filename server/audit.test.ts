import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { recordAudit, runWithAuditContext } from './audit.js';
import * as cluster from './cluster/index.js';
import { getActiveTxStore, getPool, poolQuery, poolQueryOne, query, queryOne, SpaceTxClosedError, txClientAls, withTransaction, type TxStore } from './db/pool.js';
import { setUpTestSchema } from './db/testSchema.js';

let teardown: () => Promise<void>;

beforeAll(async () => {
  teardown = await setUpTestSchema();
});

afterEach(async () => {
  cluster.setClusterRuntime(null);
  cluster.configureCluster(null);
  await poolQuery('DELETE FROM audit_log');
});

afterAll(async () => {
  await teardown();
});

async function waitForAuditRow(action: string, timeoutMs = 3_000): Promise<{ action: string; target: string | null; client_ip: string | null; pod_id: string | null; meta: Record<string, unknown> | null }> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const row = await poolQueryOne<{ action: string; target: string | null; client_ip: string | null; pod_id: string | null; meta: Record<string, unknown> | null }>(
      'SELECT action, target, client_ip, pod_id, meta FROM audit_log WHERE action = $1 ORDER BY id DESC LIMIT 1',
      [action],
    );
    if (row) return row;
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error(`timed out waiting for audit_log row "${action}"`);
}

describe('audit_log client_ip/pod_id and pool txClientAls (010-AC3, 010-AC11)', () => {
  it('010-AC3: recordAudit persists client_ip from auditContextAls and pod_id from active cluster runtime', async () => {
    cluster.setClusterRuntime({
      state: 'active',
      podId: 'pod-audit-1',
      isServing: () => true,
      getHeldLease: () => ({ podId: 'pod-audit-1', term: 1n, generation: 1 }),
      fencePod: () => {},
    });

    runWithAuditContext({ clientIp: '203.0.113.42' }, () => {
      recordAudit(null, 'test.audit.context', 'space-a', { ok: true });
    });

    const row = await waitForAuditRow('test.audit.context');
    expect(row).toEqual({
      action: 'test.audit.context',
      target: 'space-a',
      client_ip: '203.0.113.42',
      pod_id: 'pod-audit-1',
      meta: { ok: true },
    });
  });

  it('010-AC11: recordAudit bypasses txClientAls (survives rolled-back or closed spaceTx)', async () => {
    const client = await getPool().connect();
    try {
      await client.query('BEGIN');
      const store: TxStore = { client, closed: false, space: 'docs', depth: 1 };
      await txClientAls.run(store, async () => {
        expect(getActiveTxStore()).toBe(store);
        runWithAuditContext({ clientIp: '198.51.100.7' }, () => {
          recordAudit(null, 'test.audit.rolled_back', 'docs');
        });
        await client.query('ROLLBACK');
        store.closed = true;
        // query() and queryOne() must throw SpaceTxClosedError once store.closed is true.
        await expect(query('SELECT 1')).rejects.toBeInstanceOf(SpaceTxClosedError);
        await expect(queryOne('SELECT 1')).rejects.toBeInstanceOf(SpaceTxClosedError);
        await expect(withTransaction(async () => 'never')).rejects.toBeInstanceOf(SpaceTxClosedError);
        // poolQuery() and recordAudit() bypass txClientAls cleanly even on a closed store.
        expect(await poolQueryOne<{ n: number }>('SELECT 1 AS n')).toEqual({ n: 1 });
        recordAudit(null, 'test.audit.after_close', 'docs');
      });
    } finally {
      client.release();
    }

    const row1 = await waitForAuditRow('test.audit.rolled_back');
    expect(row1.client_ip).toBe('198.51.100.7');
    const row2 = await waitForAuditRow('test.audit.after_close');
    expect(row2.target).toBe('docs');
  });

  it('010-AC11: nested withTransaction inside txClientAls uses SAVEPOINT commit and rollback', async () => {
    const client = await getPool().connect();
    try {
      await client.query('BEGIN');
      const store: TxStore = { client, closed: false, space: 'docs', depth: 1 };
      await txClientAls.run(store, async () => {
        await query(`INSERT INTO audit_log (action, target) VALUES ('sp.outer', 'docs')`);

        await expect(
          withTransaction(async () => {
            expect(getActiveTxStore()?.depth).toBe(2);
            await query(`INSERT INTO audit_log (action, target) VALUES ('sp.rolled_back', 'docs')`);
            throw new Error('abort nested savepoint');
          }),
        ).rejects.toThrow(/abort nested savepoint/);

        await withTransaction(async () => {
          expect(getActiveTxStore()?.depth).toBe(2);
          await query(`INSERT INTO audit_log (action, target) VALUES ('sp.committed', 'docs')`);
        });

        const visible = await query<{ action: string }>(`SELECT action FROM audit_log WHERE action LIKE 'sp.%' ORDER BY action`);
        expect(visible.map((r) => r.action)).toEqual(['sp.committed', 'sp.outer']);
      });
      await client.query('COMMIT');
      store.closed = true;
    } finally {
      client.release();
    }

    const persisted = await poolQuery<{ action: string }>(`SELECT action FROM audit_log WHERE action LIKE 'sp.%' ORDER BY action`);
    expect(persisted.map((r) => r.action)).toEqual(['sp.committed', 'sp.outer']);
  });
});
