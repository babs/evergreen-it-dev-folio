/**
 * 100% PostgreSQL-only 7-step cluster sweeper (issue #39, docs/HANDOFF.md).
 *
 * NEVER reads or deletes anything under data/repos, and NEVER time-prunes
 * page_inflight_writes (a stalled write may land at any time).
 */
import { poolQuery, query } from '../db/pool.js';
import type { ClusterMode } from './config.js';
import * as cluster from './index.js';
import { runWithSingleRunnerLock, type SingleRunnerResult } from './singleRunner.js';
import { runWithSpaceContext } from './spaceContext.js';
import { spaceTx } from './spaceTx.js';
import type { Queryable } from './version.js';

const DELETE_BATCH_SIZE = 500;

export interface SweeperClaimHooks {
  claimSpaceOnly(space: string): Promise<{ won: boolean; term?: bigint; generation?: number }>;
  releaseSpaceOwnership(space: string, term: bigint): Promise<void>;
}

export interface SweeperOptions {
  mode?: ClusterMode;
  claimHooks?: SweeperClaimHooks;
}

export interface SweeperResult {
  pods: number;
  runs: number;
  spacesReleased: number;
  pageIdClaims: number;
  abandonedCreations: number;
  restoreCreationsDetached: number;
  spacesDeleted: number;
  ephemeralPurged: number;
}

function isPre085Error(err: unknown): boolean {
  const code = (err as { code?: string } | null)?.code;
  return code === '42P01' || code === '42703';
}

/**
 * Deletes all disk-derived PG rows of a deleting space in bounded 500-row batches
 * (preventing statement_timeout and long FOR SHARE holds), then deletes the spaces row.
 * Never touches space_owners so monotonic term is preserved across slug reuse.
 */
export async function deleteSpaceRowsInChunks(
  space: string,
  runBatch: (sql: string, params: unknown[]) => Promise<number>,
): Promise<boolean> {
  // artifact_state, page_text_backups, and page_change_history deliberately carry no FK
  // (migrations 021/035/051) so backups, undo history, and artifact window.storage survive trash + restore.
  const pageScopedTables: ReadonlyArray<{ table: string; col: string }> = [
    { table: 'ydoc_state', col: 'page_id' },
    { table: 'page_links', col: 'source_page_id' },
    { table: 'page_tags', col: 'page_id' },
    { table: 'page_headings', col: 'page_id' },
    { table: 'page_blocks', col: 'page_id' },
  ];

  for (const { table, col } of pageScopedTables) {
    for (;;) {
      const deleted = await runBatch(
        `DELETE FROM ${table}
          WHERE ctid IN (
            SELECT t.ctid FROM ${table} t
              JOIN pages_index p ON p.id = t.${col}
             WHERE p.space_slug = $1
             LIMIT $2
          )
         RETURNING 1`,
        [space, DELETE_BATCH_SIZE],
      );
      if (deleted < DELETE_BATCH_SIZE) break;
    }
  }

  for (const table of ['space_files', 'pages_index'] as const) {
    for (;;) {
      const deleted = await runBatch(
        `DELETE FROM ${table}
          WHERE ctid IN (
            SELECT ctid FROM ${table}
             WHERE space_slug = $1
             LIMIT $2
          )
         RETURNING 1`,
        [space, DELETE_BATCH_SIZE],
      );
      if (deleted < DELETE_BATCH_SIZE) break;
    }
  }

  const deletedSpace = await runBatch(
    `DELETE FROM spaces WHERE slug = $1 AND deleting = true RETURNING slug`,
    [space],
  );
  return deletedSpace > 0;
}

export async function runSweeperOnce(
  db: Queryable,
  currentPodId: string,
  opts: SweeperOptions = {},
): Promise<SweeperResult> {
  const mode: ClusterMode = opts.mode ?? cluster.clusterConfig()?.mode ?? 'hot-standby';
  const result: SweeperResult = {
    pods: 0,
    runs: 0,
    spacesReleased: 0,
    pageIdClaims: 0,
    abandonedCreations: 0,
    restoreCreationsDetached: 0,
    spacesDeleted: 0,
    ephemeralPurged: 0,
  };

  const { rows: dead } = await db.query<{ id: string }>(
    'SELECT id FROM cluster_pods WHERE id <> $1 AND (lease_until <= now() OR fenced_at IS NOT NULL)',
    [currentPodId],
  );

  // Step 1: Mark running ai_runs owned by dead, draining, or pre-cluster (NULL) pods as error.
  const { rows: runs } = await db.query<{ id: string }>(
    `UPDATE ai_runs
        SET status = 'error', error = 'pod lease expired', finished_at = now(), updated_at = now()
      WHERE status = 'running'
        AND (pod_id IS NULL
             OR (pod_id <> $1 AND NOT EXISTS (
               SELECT 1 FROM cluster_pods p
                WHERE p.id = ai_runs.pod_id
                  AND p.lease_until > now()
                  AND p.fenced_at IS NULL
                  AND NOT p.draining
             )))
      RETURNING id`,
    [currentPodId],
  );
  result.runs = runs.length;

  // Step 2: Clear space_owners for dead/orphan pods and emit NOTIFY folio_bus owner hints.
  let has085Schema = true;
  try {
    const { rows: released } = await db.query<{ space_slug: string }>(
      `UPDATE space_owners
          SET pod_id = NULL, released_at = now()
        WHERE pod_id IS NOT NULL
          AND pod_id <> $1
          AND NOT EXISTS (
            SELECT 1 FROM cluster_pods p
             WHERE p.id = space_owners.pod_id
               AND p.lease_until > now()
               AND p.fenced_at IS NULL
          )
        RETURNING space_slug`,
      [currentPodId],
    );
    result.spacesReleased = released.length;
    for (const row of released) {
      await db.query(`SELECT pg_notify('folio_bus', $1)`, [
        JSON.stringify({ type: 'owner', space: row.space_slug, podId: null }),
      ]);
    }
  } catch (err) {
    if (isPre085Error(err)) has085Schema = false;
    else throw err;
  }

  // Step 3: Delete page_id_claims rows for dead/orphan pods.
  if (has085Schema) {
    try {
      const { rows: claims } = await db.query<{ page_id: string }>(
        `DELETE FROM page_id_claims
          WHERE pod_id <> $1
            AND NOT EXISTS (
              SELECT 1 FROM cluster_pods p
               WHERE p.id = page_id_claims.pod_id
                 AND p.lease_until > now()
                 AND p.fenced_at IS NULL
            )
          RETURNING page_id`,
        [currentPodId],
      );
      result.pageIdClaims = claims.length;
    } catch (err) {
      if (!isPre085Error(err)) throw err;
    }
  }

  // Step 4: Detach dead creators WITHOUT deleting spaces rows (creating = true).
  if (has085Schema) {
    try {
      // 4a: The target of an unfinished restore (trash_items.restoring) -> clear creating_pod_id only (stay resumable).
      const { rows: restoreDetached } = await db.query<{ slug: string }>(
        `UPDATE spaces s
            SET creating_pod_id = NULL
          WHERE s.creating = true
            AND s.creating_pod_id IS NOT NULL
            AND s.creating_pod_id <> $1
            AND NOT EXISTS (
              SELECT 1 FROM cluster_pods p
               WHERE p.id = s.creating_pod_id
                 AND p.lease_until > now()
                 AND p.fenced_at IS NULL
            )
            AND EXISTS (
              SELECT 1 FROM trash_items t
               WHERE t.kind = 'space' AND t.restoring->>'space' = s.slug
            )
          RETURNING s.slug`,
        [currentPodId],
      );
      result.restoreCreationsDetached = restoreDetached.length;

      // 4b: All other dead creating = true rows -> mark abandoned for owner-side reconciliation.
      const { rows: abandoned } = await db.query<{ slug: string }>(
        `UPDATE spaces s
            SET creating_pod_id = NULL,
                creating_abandoned_at = COALESCE(s.creating_abandoned_at, now())
          WHERE s.creating = true
            AND s.creating_pod_id IS NOT NULL
            AND s.creating_pod_id <> $1
            AND NOT EXISTS (
              SELECT 1 FROM cluster_pods p
               WHERE p.id = s.creating_pod_id
                 AND p.lease_until > now()
                 AND p.fenced_at IS NULL
            )
            AND NOT EXISTS (
              SELECT 1 FROM trash_items t
               WHERE t.kind = 'space' AND t.restoring->>'space' = s.slug
            )
          RETURNING s.slug`,
        [currentPodId],
      );
      result.abandonedCreations = abandoned.length;
    } catch (err) {
      if (!isPre085Error(err)) throw err;
    }
  }

  // Step 5: Finish orphaned spaces WHERE deleting = true (100% PG-only, 500-row chunks).
  if (has085Schema) {
    try {
      const { rows: deletingSpaces } = await db.query<{ slug: string }>(
        `SELECT s.slug
           FROM spaces s
          WHERE s.deleting = true
            AND NOT EXISTS (
              SELECT 1 FROM space_owners o
                JOIN cluster_pods p ON p.id = o.pod_id
               WHERE o.space_slug = s.slug
                 AND p.lease_until > now()
                 AND p.fenced_at IS NULL
            )`,
      );
      for (const { slug } of deletingSpaces) {
        try {
          if (mode === 'active-active' && opts.claimHooks) {
            const claim = await opts.claimHooks.claimSpaceOnly(slug);
            if (!claim.won || claim.term === undefined) continue;
            try {
              const removed = await runWithSpaceContext(
                { kind: 'space', space: slug, term: claim.term, generation: claim.generation },
                () =>
                  deleteSpaceRowsInChunks(slug, (sql, params) =>
                    spaceTx(slug, async () => {
                      const rows = await query(sql, params);
                      return rows.length;
                    }),
                  ),
              );
              if (removed) result.spacesDeleted += 1;
            } finally {
              await opts.claimHooks.releaseSpaceOwnership(slug, claim.term).catch((err) => {
                // eslint-disable-next-line no-console
                console.warn(`[cluster] sweeper: failed to release space_owners for "${slug}":`, err instanceof Error ? err.message : err);
              });
            }
          } else if (mode !== 'active-active') {
            // hot-standby / off: delete directly under the leader's instance lease without writing space_owners.
            const removed = await deleteSpaceRowsInChunks(slug, async (sql, params) => {
              const r = await db.query(sql, params);
              return r.rows.length;
            });
            if (removed) result.spacesDeleted += 1;
          }
        } catch (err) {
          // Isolate per-space failures so steps 6 and 7 always still run.
          // eslint-disable-next-line no-console
          console.warn(`[cluster] sweeper: failed to finish deleting space "${slug}":`, err instanceof Error ? err.message : err);
        }
      }
    } catch (err) {
      if (!isPre085Error(err)) throw err;
    }
  }

  // Step 6: Purge expired rows from ephemeral cluster tables.
  if (has085Schema) {
    const purges: ReadonlyArray<{ sql: string; params?: unknown[] }> = [
      { sql: `DELETE FROM cluster_rate_limits WHERE window_end < now() - interval '1 minute' RETURNING 1` },
      { sql: `DELETE FROM cluster_print_tickets WHERE expires_at < now() RETURNING 1` },
      { sql: `DELETE FROM cluster_import_jobs WHERE expires_at < now() RETURNING 1` },
      { sql: `DELETE FROM cluster_space_import_progress WHERE expires_at < now() RETURNING 1` },
      {
        sql: `DELETE FROM cluster_codex_logins
               WHERE expires_at < now()
                  OR (pod_id <> $1 AND NOT EXISTS (
                    SELECT 1 FROM cluster_pods p
                     WHERE p.id = cluster_codex_logins.pod_id
                       AND p.lease_until > now()
                       AND p.fenced_at IS NULL
                  ))
               RETURNING 1`,
        params: [currentPodId],
      },
    ];
    for (const { sql, params } of purges) {
      try {
        const { rows } = await db.query(sql, params);
        result.ephemeralPurged += rows.length;
      } catch (err) {
        if (!isPre085Error(err)) throw err;
      }
    }
  }

  // Step 7: Delete dead cluster_pods rows ONLY once zero live references remain across all 4 tables.
  if (dead.length > 0) {
    const deadIds = dead.map((d) => d.id);
    if (has085Schema) {
      try {
        const { rows } = await db.query<{ id: string }>(
          `DELETE FROM cluster_pods cp
            WHERE cp.id = ANY($1::text[])
              AND (cp.lease_until <= now() OR cp.fenced_at IS NOT NULL)
              AND NOT EXISTS (SELECT 1 FROM space_owners o WHERE o.pod_id = cp.id)
              AND NOT EXISTS (SELECT 1 FROM ai_runs r WHERE r.status = 'running' AND r.pod_id = cp.id)
              AND NOT EXISTS (SELECT 1 FROM spaces s WHERE s.creating_pod_id = cp.id)
              AND NOT EXISTS (SELECT 1 FROM page_id_claims c WHERE c.pod_id = cp.id)
            RETURNING cp.id`,
          [deadIds],
        );
        result.pods = rows.length;
      } catch (err) {
        if (!isPre085Error(err)) throw err;
        has085Schema = false;
      }
    }
    if (!has085Schema) {
      const { rows } = await db.query<{ id: string }>(
        `DELETE FROM cluster_pods cp
          WHERE cp.id = ANY($1::text[])
            AND (cp.lease_until <= now() OR cp.fenced_at IS NOT NULL)
            AND NOT EXISTS (SELECT 1 FROM ai_runs r WHERE r.status = 'running' AND r.pod_id = cp.id)
          RETURNING cp.id`,
        [deadIds],
      );
      result.pods = rows.length;
    }
  }

  if (
    result.pods > 0 ||
    result.runs > 0 ||
    result.spacesReleased > 0 ||
    result.spacesDeleted > 0 ||
    result.abandonedCreations > 0
  ) {
    // eslint-disable-next-line no-console
    console.log(
      `[cluster] sweeper: removed ${result.pods} expired pod(s), released ${result.runs} orphaned run(s), ` +
        `cleared ${result.spacesReleased} space owner(s), finished ${result.spacesDeleted} deleting space(s), ` +
        `marked ${result.abandonedCreations} abandoned creation(s)`,
    );
  }
  return result;
}

/** Single-runner wrapper for periodic sweeper ticks. */
export async function runSweeperWithLock(
  db: Queryable = { query: async (text, params) => ({ rows: await poolQuery(text, params) }) },
  currentPodId: string,
  opts: SweeperOptions = {},
): Promise<SingleRunnerResult<SweeperResult>> {
  return runWithSingleRunnerLock('sweeper', () => runSweeperOnce(db, currentPodId, opts));
}
