/**
 * One process at a time works on a trash item's restore. A PostgreSQL session lock on a connection of its own: it also
 * holds between two processes of a rolling update, without Redis, and is released when the holder dies.
 */
import { newListenClient } from '../db/pool.js';
import { HttpError } from '../errors.js';

/** PostgreSQL released the lock with its session: another process may be working on the item already. */
export class RestoreLockLostError extends HttpError {
  constructor(cause?: Error) {
    super(503, 'the lock on this trash item was lost, try again');
    this.name = 'RestoreLockLostError';
    this.cause = cause;
  }
}

export interface RestoreLock {
  signal: AbortSignal;
  isHeld(): boolean;
  /** Throws RestoreLockLostError once the session is gone. Called before each step that moves or deletes something. */
  assertHeld(): void;
}

export async function withRestoreLock<T>(itemId: string, busy: () => T | Promise<T>, fn: (lock: RestoreLock) => Promise<T>): Promise<T> {
  const client = newListenClient();
  const controller = new AbortController();
  let releasing = false;
  const onLost = (err?: Error) => {
    if (!releasing && !controller.signal.aborted) controller.abort(new RestoreLockLostError(err));
  };
  client.on('error', onLost);
  client.on('end', () => onLost());
  const lock: RestoreLock = {
    signal: controller.signal,
    isHeld: () => !controller.signal.aborted,
    assertHeld: () => controller.signal.throwIfAborted(),
  };
  try {
    await client.connect();
    const { rows } = await client.query<{ ok: boolean }>(
      `SELECT pg_try_advisory_lock(hashtextextended('folio:restore:' || $1::text || ':' || COALESCE(current_schema(), ''), 0)) AS ok`,
      // PostgreSQL compares uuids in any case, the hash does not.
      [itemId.trim().toLowerCase()],
    );
    if (!rows[0]?.ok) return await busy();
    lock.assertHeld();
    const result = await fn(lock);
    lock.assertHeld();
    return result;
  } finally {
    // Closing the session releases the lock.
    releasing = true;
    await client.end().catch(() => undefined);
  }
}
