type LockTask = (lock: Lock | null) => unknown;

/**
 * Stand-in for the Web Locks API, which jsdom and Node 22 lack: one task at a time per name,
 * a `signal` that gives up waiting but does not stop a task that already runs, and `ifAvailable`,
 * which passes null instead of waiting.
 */
export function createWebLocks(): Pick<LockManager, 'request'> {
  const tails = new Map<string, Promise<unknown>>();
  const pending = new Map<string, number>();
  const request = (
    name: string,
    second: LockOptions | LockTask,
    third?: LockTask
  ): Promise<unknown> => {
    const callback = (third ?? second) as LockTask;
    const { signal, ifAvailable } = (third ? second : {}) as LockOptions;
    if (ifAvailable && pending.get(name)) return Promise.resolve().then(() => callback(null));
    pending.set(name, (pending.get(name) ?? 0) + 1);
    const task = () => callback({ name, mode: 'exclusive' });
    const previous = tails.get(name) ?? Promise.resolve();
    const run = new Promise<unknown>((resolve, reject) => {
      let granted = false;
      const giveUp = () => {
        if (!granted) reject(signal!.reason);
      };
      if (signal?.aborted) return giveUp();
      signal?.addEventListener('abort', giveUp);
      void previous.then(() => {
        if (signal?.aborted) return;
        granted = true;
        void Promise.resolve().then(task).then(resolve, reject);
      });
    });
    const settled = run
      .catch(() => undefined)
      .then(() => void pending.set(name, pending.get(name)! - 1));
    tails.set(name, previous.then(() => settled));
    return run;
  };
  return { request } as unknown as Pick<LockManager, 'request'>;
}

/** Sets or removes `navigator.locks`. */
export function setWebLocks(locks: unknown): void {
  Object.defineProperty(globalThis.navigator, 'locks', { value: locks, configurable: true });
}
