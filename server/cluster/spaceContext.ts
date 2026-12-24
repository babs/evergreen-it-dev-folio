/**
 * Per-space AsyncLocalStorage execution context and ownership error (issue #39, docs/HANDOFF.md).
 *
 * In `active-active` mode, every request or detached task that touches a space's
 * repository enters an explicit SpaceContext so accidental cross-space or unowned
 * repo I/O fails closed immediately.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import { HttpError } from '../errors.js';
import { clusterConfig } from './index.js';

export class SpaceOwnershipLostError extends HttpError {
  readonly space: string;

  constructor(space: string, message?: string) {
    super(503, message ?? `Space ownership lost for "${space}"`, 'space_ownership_lost');
    this.name = 'SpaceOwnershipLostError';
    this.space = space;
    this.retryAfter = 2;
  }
}

export type SpaceContext =
  | { kind: 'none' }
  | { kind: 'space'; space: string; term?: bigint; generation?: number }
  | { kind: 'creating'; space: string; term?: bigint; generation?: number };

export const spaceContextAls = new AsyncLocalStorage<SpaceContext>();

export function runWithSpaceContext<T>(ctx: SpaceContext, fn: () => T): T {
  return spaceContextAls.run(ctx, fn);
}

export function getActiveSpaceContext(): SpaceContext | undefined {
  return spaceContextAls.getStore();
}

/**
 * Enforces that the active AsyncLocalStorage space context permits access to `space`.
 * No-op in `off` and `hot-standby` modes; fails closed in `active-active` mode.
 */
export function assertSpaceContextAllowed(space: string): void {
  if (clusterConfig()?.mode !== 'active-active') return;
  const ctx = spaceContextAls.getStore();
  if (!ctx) {
    throw new SpaceOwnershipLostError(space, `space access denied outside space context for "${space}"`);
  }
  if (ctx.kind === 'none') {
    throw new SpaceOwnershipLostError(space, `space access denied in none context for "${space}"`);
  }
  if (ctx.space !== space) {
    throw new SpaceOwnershipLostError(space, `space context "${ctx.space}" does not allow access to "${space}"`);
  }
}
