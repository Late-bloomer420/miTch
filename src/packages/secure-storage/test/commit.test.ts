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
