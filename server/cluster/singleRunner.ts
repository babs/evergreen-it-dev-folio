/**
 * Single-runner periodic job lock (issue #39, docs/HANDOFF.md).
 *
 * Ensures cluster-wide background jobs (sweeper, review reminders, backup pruning,
 * assistant maintenance) run on at most one pod per tick using a 64-bit schema-scoped
 * PostgreSQL session advisory lock on a dedicated PoolClient.
 */
import { getPool } from '../db/pool.js';
import * as cluster from './index.js';

const SINGLE_RUNNER_LOCK_ID_SQL = `hashtextextended('folio-job:' || $1 || ':' || COALESCE(current_schema(), ''), 0)`;

export interface SingleRunnerResult<T> {
  ran: boolean;
  result?: T;
}

export async function runWithSingleRunnerLock<T>(jobName: string, fn: () => Promise<T>): Promise<SingleRunnerResult<T>> {
  if (!cluster.isClusterMode()) {
    const result = await fn();
    return { ran: true, result };
  }

  const client = await getPool().connect();
  let lost: Error | undefined;
  const onError = (err: Error) => {
    lost ??= err;
  };
  client.on('error', onError);
  let acquired = false;
  try {
    const res = await client.query<{ ok: boolean }>(`SELECT pg_try_advisory_lock(${SINGLE_RUNNER_LOCK_ID_SQL}) AS ok`, [jobName]);
    if (res.rows[0]?.ok !== true) {
      return { ran: false };
    }
    acquired = true;
    const result = await fn();
    return { ran: true, result };
  } finally {
    let broken = lost;
    if (acquired && !broken) {
      try {
        await client.query(`SELECT pg_advisory_unlock(${SINGLE_RUNNER_LOCK_ID_SQL})`, [jobName]);
      } catch (err) {
        broken = err as Error;
      }
    }
    client.off('error', onError);
    // Destroy the connection if unlock or socket failed so PG drops the session advisory lock.
    client.release(broken);
  }
}
