/**
 * Stand-in for the Web Locks API, which jsdom and Node 22 lack: one task at a time per name,
 * a `signal` that gives up waiting but does not stop a task that already runs, and `steal`, which
 * takes the lock from its holder (the holder's task keeps running, as in browsers).
 */
export function createWebLocks(): Pick<LockManager, 'request'> {
  const tails = new Map<string, Promise<unknown>>();
  const request = (
    name: string,
    second: LockOptions | (() => Promise<unknown>),
    third?: () => Promise<unknown>
  ): Promise<unknown> => {
    const task = (third ?? second) as () => Promise<unknown>;
    const { signal, steal } = (third ? second : {}) as LockOptions;
    const previous = (steal ? undefined : tails.get(name)) ?? Promise.resolve();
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
    const settled = run.catch(() => undefined);
    tails.set(name, previous.then(() => settled));
    return run;
  };
  return { request } as unknown as Pick<LockManager, 'request'>;
}

/** Sets or removes `navigator.locks`. */
export function setWebLocks(locks: unknown): void {
  Object.defineProperty(globalThis.navigator, 'locks', { value: locks, configurable: true });
}
