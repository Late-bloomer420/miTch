import { afterEach, describe, expect, it, vi } from 'vitest';
import { BrowserIndexedDBAdapter } from '../src/BrowserIndexedDBAdapter';

const entry = {
    id: 'vc-1',
    ciphertext: 'x',
    indexTags: { id: 'vc-1', issuer: 'did:example:i', type: ['T'], claims: [], issuedAt: '2026-01-01' },
};

describe('BrowserIndexedDBAdapter.delete', () => {
    afterEach(() => vi.restoreAllMocks());

    it('rejects when the transaction aborts after the delete request succeeded', async () => {
        const adapter = new BrowserIndexedDBAdapter('delete-commit-test');
        await adapter.save(entry);
        const realDelete = IDBObjectStore.prototype.delete;
        vi.spyOn(IDBObjectStore.prototype, 'delete').mockImplementationOnce(function (
            this: IDBObjectStore,
            key: IDBValidKey | IDBKeyRange
        ) {
            const request = realDelete.call(this, key);
            request.addEventListener('success', () => this.transaction.abort());
            return request;
        });

        await expect(adapter.delete('vc-1')).rejects.toThrow();
        expect(await adapter.has('vc-1')).toBe(true);
        expect(await adapter.delete('vc-1')).toBe(true);
        expect(await adapter.has('vc-1')).toBe(false);
        expect(await adapter.delete('vc-1')).toBe(false);
    });
});

describe('BrowserIndexedDBAdapter.save', () => {
    afterEach(() => vi.restoreAllMocks());

    it('rejects when the transaction aborts after the put request succeeded', async () => {
        const adapter = new BrowserIndexedDBAdapter('save-commit-test');
        const realPut = IDBObjectStore.prototype.put;
        vi.spyOn(IDBObjectStore.prototype, 'put').mockImplementationOnce(function (
            this: IDBObjectStore,
            ...args: Parameters<IDBObjectStore['put']>
        ) {
            const request = realPut.apply(this, args);
            request.addEventListener('success', () => this.transaction.abort());
            return request;
        });

        await expect(adapter.save(entry)).rejects.toThrow();
        expect(await adapter.has('vc-1')).toBe(false);
        await adapter.save(entry);
        expect(await adapter.has('vc-1')).toBe(true);
    });
});

describe('browser closes the database during a write', () => {
    afterEach(() => vi.restoreAllMocks());

    /**
     * Holds the next write open after its request ran, so its transaction gets neither `complete`
     * nor `abort`. Chromium does this when it force-closes the database: only `close` on the
     * connection and usually `error` on the request follow.
     */
    function holdNextWrite(method: 'put' | 'delete') {
        const real = IDBObjectStore.prototype[method] as (...args: unknown[]) => IDBRequest;
        let release = () => {};
        const held = new Promise<(type: 'close' | 'error') => void>((resolve) => {
            vi.spyOn(IDBObjectStore.prototype, method).mockImplementationOnce(function (
                this: IDBObjectStore,
                ...args: unknown[]
            ) {
                const { transaction } = this;
                const request = real.apply(this, args);
                let open = true;
                const keepOpen = () => {
                    if (open) this.get('keep-open').onsuccess = keepOpen;
                    else transaction.abort();
                };
                release = () => (open = false);
                request.addEventListener('success', (success) => {
                    keepOpen();
                    // fake-indexeddb only dispatches events of its own class.
                    const FakeEvent = success.constructor as typeof Event;
                    resolve((type) => {
                        const event = new FakeEvent(type, { bubbles: type === 'error' });
                        const target = type === 'close' ? transaction.db : request;
                        const eventPath = type === 'close' ? [] : [transaction.db, transaction];
                        Object.assign(event, { eventPath });
                        Object.assign(request, { error: new DOMException('closing', 'AbortError') });
                        target.dispatchEvent(event);
                    });
                });
                return request;
            } as never);
        });
        return { held, release: () => release() };
    }

    for (const operation of ['save', 'delete'] as const) {
        for (const event of ['error', 'close'] as const) {
            it(`${operation} fails instead of hanging when only "${event}" arrives`, async () => {
                const adapter = new BrowserIndexedDBAdapter(`forced-close-${operation}-${event}`);
                if (operation === 'delete') await adapter.save(entry);
                const { held, release } = holdNextWrite(operation === 'save' ? 'put' : 'delete');
                const result = (
                    operation === 'save' ? adapter.save(entry) : adapter.delete('vc-1')
                ).then(
                    () => 'reported success',
                    () => 'failed'
                );
                (await held)(event);
                const outcome = await Promise.race([
                    result,
                    new Promise((resolve) => setTimeout(() => resolve('hangs'), 300)),
                ]);
                release();
                expect(outcome).toBe('failed');
                // The write did not commit, and the next one works.
                expect(await adapter.has('vc-1')).toBe(operation === 'delete');
                await adapter.save(entry);
                expect(await adapter.delete('vc-1')).toBe(true);
            });
        }
    }
});
