/**
 * Every resource a pod holds only while it owns the instance lease (timers, rooms, sockets, runs), keyed by id.
 * fencePod and the handover drain empty it; nothing a fenced pod started may outlive the fence.
 */
export type Disposer = () => void | Promise<void>;

function killProcessGroup(pid: number): void {
  try {
    process.kill(-pid, 'SIGKILL');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ESRCH') return;
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      /* already exited */
    }
  }
}

export class PodRegistry {
  private readonly disposers = new Map<string, Disposer>();
  private readonly spaceDisposers = new Map<string, Map<string, Disposer>>();

  register(id: string, dispose: Disposer): void {
    this.disposers.set(id, dispose);
  }

  unregister(id: string): void {
    this.disposers.delete(id);
  }

  registerForSpace(space: string, id: string, dispose: Disposer): void {
    let map = this.spaceDisposers.get(space);
    if (!map) {
      map = new Map();
      this.spaceDisposers.set(space, map);
    }
    map.set(id, dispose);
  }

  unregisterForSpace(space: string, id: string): void {
    const map = this.spaceDisposers.get(space);
    if (!map) return;
    map.delete(id);
    if (map.size === 0) this.spaceDisposers.delete(space);
  }

  /** Tracks a detached process group (`-pid`) under `space` (or pod-wide when null) so drain/fence sends SIGKILL. */
  trackProcessGroup(space: string | null, pid: number): () => void {
    const id = `pgid:${pid}`;
    const dispose = () => killProcessGroup(pid);
    if (space !== null) {
      this.registerForSpace(space, id, dispose);
      return () => this.unregisterForSpace(space, id);
    }
    this.register(id, dispose);
    return () => this.unregister(id);
  }

  /** Runs and removes one registered disposer immediately (e.g. stopping the sweeper at drain step 2). */
  async dispose(id: string): Promise<void> {
    const fn = this.disposers.get(id);
    if (!fn) return;
    this.disposers.delete(id);
    try {
      await fn();
    } catch (err) {
      // eslint-disable-next-line no-console
      console.error(`[cluster] disposer ${id} failed:`, err);
    }
  }

  has(id: string): boolean {
    return this.disposers.has(id);
  }

  get size(): number {
    let total = this.disposers.size;
    for (const map of this.spaceDisposers.values()) total += map.size;
    return total;
  }

  async drainSpace(space: string, timeoutMs = 5_000, log: (msg: string, err: unknown) => void = (m, e) => console.error(m, e)): Promise<void> {
    const map = this.spaceDisposers.get(space);
    if (!map || map.size === 0) {
      this.spaceDisposers.delete(space);
      return;
    }
    const entries = [...map];
    this.spaceDisposers.delete(space);
    await this.runEntries(entries, timeoutMs, log);
    if (this.spaceDisposers.has(space)) {
      log(`[cluster] space registry for "${space}" not empty after drain:`, [...this.spaceDisposers.get(space)!.keys()]);
      this.spaceDisposers.delete(space);
    }
  }

  private async runEntries(
    entries: ReadonlyArray<readonly [string, Disposer]>,
    timeoutMs: number,
    log: (msg: string, err: unknown) => void,
  ): Promise<void> {
    const pending: Promise<void>[] = [];
    for (const [id, dispose] of entries) {
      try {
        const r = dispose();
        if (r && typeof (r as Promise<void>).then === 'function') pending.push((r as Promise<void>).catch((err) => log(`[cluster] disposer ${id} failed:`, err)));
      } catch (err) {
        log(`[cluster] disposer ${id} failed:`, err);
      }
    }
    if (pending.length > 0) {
      let timer: NodeJS.Timeout | undefined;
      await Promise.race([Promise.all(pending), new Promise<void>((r) => (timer = setTimeout(r, timeoutMs)))]);
      clearTimeout(timer);
    }
  }

  /**
   * Runs every disposer, in registration order, each isolated from the others' failures. Synchronous parts run before
   * the first await, so a fence stops every timer at once; async parts are awaited together, bounded by `timeoutMs`.
   */
  async drainAll(timeoutMs = 5_000, log: (msg: string, err: unknown) => void = (m, e) => console.error(m, e)): Promise<void> {
    const entries: Array<[string, Disposer]> = [...this.disposers];
    this.disposers.clear();
    for (const [space, map] of this.spaceDisposers) {
      for (const [id, dispose] of map) entries.push([`${space}:${id}`, dispose]);
    }
    this.spaceDisposers.clear();
    await this.runEntries(entries, timeoutMs, log);
    // A disposer that registered something new while draining is a bug: drop it rather than leak it past the fence.
    if (this.disposers.size !== 0 || this.spaceDisposers.size !== 0) {
      log('[cluster] registry not empty after drain:', [...this.disposers.keys(), ...this.spaceDisposers.keys()]);
      this.disposers.clear();
      this.spaceDisposers.clear();
    }
  }
}
