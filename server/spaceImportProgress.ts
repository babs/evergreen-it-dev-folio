import type { SpaceImportPhase, SpaceImportProgress } from '../shared/contracts.js';
import * as cluster from './cluster/index.js';
import { poolQuery, poolQueryOne } from './db/pool.js';

interface StoredProgress extends SpaceImportProgress {
  userId: string;
  startedAt: number;
  touchedAt: number;
}

interface PgProgressPayload extends SpaceImportProgress {
  startedAt: number;
}

const jobs = new Map<string, StoredProgress>();
const pendingWrites = new Map<string, Promise<void>>();
const RETAIN_MS = 15 * 60_000;

function prune(now = Date.now()): void {
  for (const [id, job] of jobs) if (now - job.touchedAt > RETAIN_MS) jobs.delete(id);
}

/** Test helper: clears process-local cache so a second pod's PG read path can be exercised in-process. */
export function clearLocalSpaceImportCache(): void {
  jobs.clear();
}

function enqueuePgWrite(id: string, userId: string, job: StoredProgress): Promise<void> {
  if (!cluster.isClusterMode()) return Promise.resolve();
  const payload: PgProgressPayload = {
    id: job.id,
    phase: job.phase,
    percent: job.percent,
    processedFiles: job.processedFiles,
    totalFiles: job.totalFiles,
    elapsedMs: job.elapsedMs,
    done: job.done,
    ...(job.error !== undefined ? { error: job.error } : {}),
    startedAt: job.startedAt,
  };
  // Serialize per-id PG writes so fire-and-forget progress ticks never overwrite newer state out of order.
  const prev = pendingWrites.get(id) ?? Promise.resolve();
  const next = prev
    .catch(() => undefined)
    .then(async () => {
      await poolQuery(
        `INSERT INTO cluster_space_import_progress (id, user_id, progress, updated_at, expires_at)
         VALUES ($1, $2, $3::jsonb, now(), now() + ($4 || ' milliseconds')::interval)
         ON CONFLICT (id) DO UPDATE SET
           progress = EXCLUDED.progress,
           updated_at = now(),
           expires_at = EXCLUDED.expires_at
         WHERE cluster_space_import_progress.user_id = EXCLUDED.user_id`,
        [id, userId, JSON.stringify(payload), String(RETAIN_MS)],
      );
    })
    .catch((err) => {
      // eslint-disable-next-line no-console
      console.warn(`[space-import] failed to persist progress for "${id}":`, err instanceof Error ? err.message : err);
    });
  pendingWrites.set(id, next);
  void next.finally(() => {
    if (pendingWrites.get(id) === next) pendingWrites.delete(id);
  });
  return next;
}

export async function startSpaceImport(id: string, userId: string): Promise<void> {
  const now = Date.now();
  prune(now);
  const job: StoredProgress = {
    id,
    userId,
    startedAt: now,
    touchedAt: now,
    phase: 'preparing',
    percent: 1,
    processedFiles: 0,
    totalFiles: 0,
    elapsedMs: 0,
    done: false,
  };
  jobs.set(id, job);
  await enqueuePgWrite(id, userId, job);
}

export async function updateSpaceImport(
  id: string,
  patch: Partial<Pick<SpaceImportProgress, 'phase' | 'percent' | 'processedFiles' | 'totalFiles' | 'done' | 'error'>>,
): Promise<void> {
  const job = jobs.get(id);
  if (!job) return;
  const now = Date.now();
  Object.assign(job, patch, {
    percent: Math.max(job.percent, Math.min(100, Math.round(patch.percent ?? job.percent))),
    touchedAt: now,
    elapsedMs: now - job.startedAt,
  });
  await enqueuePgWrite(id, job.userId, job);
}

export async function phaseSpaceImport(id: string, phase: SpaceImportPhase, percent: number): Promise<void> {
  await updateSpaceImport(id, { phase, percent });
}

export async function getSpaceImport(id: string, userId: string): Promise<SpaceImportProgress | undefined> {
  prune();
  const local = jobs.get(id);
  if (local) {
    if (local.userId !== userId) return undefined;
    const { userId: _userId, startedAt, touchedAt: _touchedAt, ...progress } = local;
    return { ...progress, elapsedMs: Date.now() - startedAt };
  }
  if (!cluster.isClusterMode()) return undefined;
  await pendingWrites.get(id)?.catch(() => undefined);
  const row = await poolQueryOne<{ progress: PgProgressPayload }>(
    `SELECT progress FROM cluster_space_import_progress WHERE id = $1 AND user_id = $2 AND expires_at > now()`,
    [id, userId],
  );
  if (!row?.progress) return undefined;
  const { startedAt, ...progress } = row.progress;
  const elapsedMs = progress.done ? progress.elapsedMs : Math.max(progress.elapsedMs, Date.now() - (startedAt ?? Date.now()));
  return { ...progress, elapsedMs };
}

export async function failSpaceImport(id: string, error: string): Promise<void> {
  await updateSpaceImport(id, { phase: 'error', done: true, error });
}

export async function finishSpaceImport(id: string): Promise<void> {
  await updateSpaceImport(id, { phase: 'done', percent: 100, done: true });
}
