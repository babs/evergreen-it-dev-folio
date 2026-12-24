/**
 * The cluster facade the rest of the server asks: are we in cluster mode, may this pod serve, does it hold the lease.
 * No heavy imports here (storage, collab, git): those modules import this one.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import type { PoolClient } from 'pg';
import type { ClusterConfig } from './config.js';
import { spaceContextAls } from './spaceContext.js';

export interface HeldLease {
  podId: string;
  term: bigint;
  generation: number;
}

export interface ClusterRuntime {
  readonly state: string;
  readonly podId: string;
  isServing(): boolean;
  getHeldLease(): HeldLease | null;
  getHeldPodLease?(): HeldLease | null;
  getHeldSpaceLease?(space: string): HeldLease | null;
  isSpaceOwned?(space: string): boolean;
  getOwnedSpace?(space: string): {
    space: string;
    podId: string;
    term: bigint;
    generation: number;
    state: 'acquiring' | 'owned' | 'draining';
    inFlight: number;
  } | undefined;
  enterInFlight?(space: string): boolean;
  leaveInFlight?(space: string): void;
  trackGitProcess?(space: string | null, pid: number): () => void;
  claimSpaceInTx?(
    client: PoolClient,
    space: string,
  ): Promise<
    | { won: true; term: bigint; podGeneration: number; podId: string }
    | { won: false; reason: string; ownerPodId?: string }
  >;
  registerCreatingSpace?(space: string, term: bigint, expectedPodGen?: number, expectedPodId?: string): number | null;
  promoteOwnedSpace?(space: string, term: bigint): void;
  claimSpaceOnly?(space: string): Promise<{ won: boolean; term?: bigint; generation?: number; reason?: string }>;
  releaseSpaceOwnership?(space: string, term: bigint): Promise<void>;
  drainSpace?(space: string, opts?: { forDelete?: boolean; keepOwnership?: boolean; excludeCurrentInFlight?: boolean }): Promise<void>;
  fencePod(reason: string): void;
}

let config: ClusterConfig | null = null;
let runtime: ClusterRuntime | null = null;

export function configureCluster(c: ClusterConfig | null): void {
  config = c;
}

export function clusterConfig(): ClusterConfig | null {
  return config;
}

export function isClusterMode(): boolean {
  return config?.mode === 'hot-standby' || config?.mode === 'active-active';
}

export function setClusterRuntime(rt: ClusterRuntime | null): void {
  runtime = rt;
}

export function clusterRuntime(): ClusterRuntime | null {
  return runtime;
}

export function currentPodId(): string | null {
  return runtime?.podId ?? null;
}

/** Work started under one pod lease generation (HTTP admission, collab room saves): it may never write under a later one. */
const boundGeneration = new AsyncLocalStorage<number | undefined>();

export function withLeaseGeneration<T>(generation: number | undefined, fn: () => T): T {
  return generation === undefined ? fn() : boundGeneration.run(generation, fn);
}

/** Clears any inherited bound pod lease generation (for detached background timers). */
export function runWithoutLeaseGeneration<T>(fn: () => T): T {
  return boundGeneration.run(undefined, fn);
}

/** Pod-level lease (active-active pod heartbeat, or hot-standby singleton instance lease), checked against boundGeneration. */
export function getHeldPodLease(): HeldLease | null {
  const lease = runtime?.getHeldPodLease ? runtime.getHeldPodLease() : (runtime?.getHeldLease() ?? null);
  const bound = boundGeneration.getStore();
  if (lease && bound !== undefined && bound !== lease.generation) return null;
  return lease;
}

/**
 * The lease this pod holds right now (acquiring, active/owned or draining, before its local deadline), else null.
 * When `space` is provided and the active-active runtime implements per-space leases, delegates to getHeldSpaceLease(space)
 * and checks spaceContextAls (kept strictly separate from pod-level boundGeneration).
 */
export function getHeldLease(space?: string): HeldLease | null {
  if (space !== undefined) {
    if (runtime?.getHeldSpaceLease) {
      const lease = runtime.getHeldSpaceLease(space);
      if (!lease) return null;
      const ctx = spaceContextAls.getStore();
      if (ctx) {
        if (ctx.kind === 'none') return null;
        if (ctx.space !== space) return null;
        if (ctx.generation !== undefined && ctx.generation !== lease.generation) return null;
        if (ctx.term !== undefined && ctx.term !== lease.term) return null;
      }
      return lease;
    }
    // Never fall back to the pod lease in active-active mode when a per-space lease was requested.
    if (config?.mode === 'active-active') return null;
  }
  return getHeldPodLease();
}

export function isSpaceOwned(space: string): boolean {
  if (!isClusterMode()) return true;
  if (runtime?.isSpaceOwned) return runtime.isSpaceOwned(space);
  return getHeldLease(space) !== null;
}

/** HTTP and WebSocket gate: always open in single-instance mode, only on serving pods in cluster mode. */
export function acceptsTraffic(): boolean {
  return !isClusterMode() || isServing();
}

/** External traffic gate: only serving pods accept external traffic in cluster mode. */
export function isServing(): boolean {
  return runtime?.isServing() ?? false;
}

export function fencePod(reason: string): void {
  runtime?.fencePod(reason);
}

export function clusterState(): string {
  return runtime?.state ?? 'starting';
}
