/**
 * audit_log (round 7's first actual writer — the table has existed since
 * 001_init.sql but nothing wrote to it until PAT create/revoke and MCP
 * writes needed a real audit trail). Deliberately fire-and-forget: an audit
 * write failing must never fail or delay the request it's describing.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import { currentPodId } from './cluster/index.js';
import { poolQuery } from './db/pool.js';

export interface AuditContext {
  clientIp?: string | null;
  podId?: string | null;
}

export const auditContextAls = new AsyncLocalStorage<AuditContext>();

export function runWithAuditContext<T>(ctx: AuditContext, fn: () => T): T {
  return auditContextAls.run(ctx, fn);
}

/** actor_id is null for an unauthenticated actor (round 8: a guest editing through a share link — audit_log.actor_id is nullable exactly for this, never a placeholder/fake uuid, which would either violate the FK or, worse, coincidentally collide with a real user). */
export function recordAudit(actorId: string | null, action: string, target?: string, meta?: Record<string, unknown>): void {
  const ctx = auditContextAls.getStore();
  const clientIp = ctx?.clientIp ?? null;
  const podId = ctx?.podId ?? currentPodId();
  // Always bypass txClientAls so fire-and-forget audit writes never race a closing spaceTx.
  void poolQuery(
    'INSERT INTO audit_log (actor_id, action, target, meta, client_ip, pod_id) VALUES ($1, $2, $3, $4, $5, $6)',
    [actorId, action, target ?? null, meta ? JSON.stringify(meta) : null, clientIp, podId],
  ).catch((err) => {
    // eslint-disable-next-line no-console
    console.error(`[audit] failed to record "${action}" for actor ${actorId ?? '(guest)'}:`, err);
  });
}
