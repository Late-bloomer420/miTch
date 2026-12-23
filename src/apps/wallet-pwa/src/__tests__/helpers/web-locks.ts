/**
 * Stand-in for the Web Locks API, which jsdom and Node 22 lack: one task at a time per name,
 * a `signal` that gives up waiting but does not stop a task that already runs, and `ifAvailable`,
 * which passes null instead of waiting.
 */
export function createWebLocks(): Pick<LockManager, 'request'> {
  const tails = new Map<string, Promise<unknown>>();
  const busy = new Map<string, number>(); // running and waiting tasks per name
  const request = (
    name: string,
    second: LockOptions | ((lock: unknown) => Promise<unknown>),
    third?: (lock: unknown) => Promise<unknown>
  ): Promise<unknown> => {
    const callback = (third ?? second) as (lock: unknown) => Promise<unknown>;
    const task = () => callback({ name });
    const { signal, ifAvailable } = (third ? second : {}) as LockOptions;
    if (ifAvailable && busy.has(name)) return Promise.resolve().then(() => callback(null));
    busy.set(name, (busy.get(name) ?? 0) + 1);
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
    const settled = run.catch(() => undefined);
    void settled.then(() => {
      const left = busy.get(name)! - 1;
      if (left) busy.set(name, left);
      else busy.delete(name);
    });
    tails.set(name, previous.then(() => settled));
    return run;
  };
  return { request } as unknown as Pick<LockManager, 'request'>;
}

/** Sets or removes `navigator.locks`. */
export function setWebLocks(locks: unknown): void {
  Object.defineProperty(globalThis.navigator, 'locks', { value: locks, configurable: true });
}
