/**
 * Choke Point 3 — per-space fenced PostgreSQL transaction (issue #39, docs/HANDOFF.md).
 *
 * Every mutation of a disk-derived table in `active-active` mode runs inside `spaceTx(space, fn)`,
 * taking a row-level `FOR SHARE` lock on `space_owners` for `(space, pod_id, term)` with bounded
 * `lock_timeout` and `idle_in_transaction_session_timeout` so a partitioned former owner cannot
 * outlive its lease or mutate rows after another pod claims `space`.
 */
import { getPool, SpaceTxClosedError, txClientAls, withTransaction, type TxStore } from '../db/pool.js';
import * as cluster from './index.js';
import { assertSpaceContextAllowed, SpaceOwnershipLostError } from './spaceContext.js';

function computeIdleInTxTimeoutMs(leaseTtlMs: number, leaseMarginMs: number): number {
  return Math.max(250, Math.floor(Math.min(leaseTtlMs - leaseMarginMs - 500, 8_000)));
}

export async function spaceTx<T>(space: string, fn: () => Promise<T>): Promise<T> {
  const existing = txClientAls.getStore();
  if (existing) {
    if (existing.closed) throw new SpaceTxClosedError(existing.space);
    if (existing.space !== space) {
      throw new Error(`Cannot nest spaceTx for "${space}" inside active spaceTx for "${existing.space}"`);
    }
    return withTransaction(() => fn());
  }

  const cfg = cluster.clusterConfig();
  if (cfg?.mode !== 'active-active') {
    return withTransaction(async (client) => {
      const store: TxStore = { client, closed: false, space, depth: 1, savepointSeq: 0 };
      try {
        return await txClientAls.run(store, fn);
      } finally {
        store.closed = true;
      }
    });
  }

  assertSpaceContextAllowed(space);
  const rt = cluster.clusterRuntime();
  if (rt?.isSpaceOwned && !rt.isSpaceOwned(space)) {
    throw new SpaceOwnershipLostError(space);
  }
  const lease = cluster.getHeldLease(space);
  if (!lease) {
    throw new SpaceOwnershipLostError(space);
  }

  const idleMs = computeIdleInTxTimeoutMs(cfg.leaseTtlMs, cfg.leaseMarginMs);
  const client = await getPool().connect();
  let lost: Error | undefined;
  const onLost = (e: Error) => {
    lost ??= e;
  };
  client.on('error', onLost);
  let store: TxStore | undefined;
  let begun = false;
  try {
    await client.query('BEGIN');
    begun = true;
    await client.query("SET LOCAL lock_timeout = '2s'");
    await client.query(`SET LOCAL idle_in_transaction_session_timeout = '${idleMs}ms'`);
    const ownerRes = await client.query(
      'SELECT 1 FROM space_owners WHERE space_slug = $1 AND pod_id = $2 AND term = $3 FOR SHARE',
      [space, lease.podId, lease.term.toString()],
    );
    if ((ownerRes.rowCount ?? ownerRes.rows.length) === 0) {
      throw new SpaceOwnershipLostError(space, `space_owners verification failed for "${space}"`);
    }
    if (rt?.isSpaceOwned && !rt.isSpaceOwned(space)) {
      throw new SpaceOwnershipLostError(space, `space ownership lost while awaiting space_owners lock for "${space}"`);
    }
    const postLockLease = cluster.getHeldLease(space);
    if (
      !postLockLease ||
      postLockLease.podId !== lease.podId ||
      postLockLease.term !== lease.term ||
      postLockLease.generation !== lease.generation
    ) {
      throw new SpaceOwnershipLostError(space, `space lease expired or changed while awaiting space_owners lock for "${space}"`);
    }
    store = { client, closed: false, space, depth: 1, savepointSeq: 0 };
    const result = await txClientAls.run(store, fn);
    store.closed = true;
    const commitRes = await client.query('COMMIT');
    begun = false;
    if (commitRes.command !== 'COMMIT') {
      throw new SpaceOwnershipLostError(space, `spaceTx COMMIT did not succeed for "${space}"`);
    }
    return result;
  } catch (err) {
    if (store) store.closed = true;
    if (begun) {
      await client.query('ROLLBACK').catch((e: Error) => onLost(e));
    }
    throw err;
  } finally {
    if (store) store.closed = true;
    client.off('error', onLost);
    client.release(lost);
  }
}
