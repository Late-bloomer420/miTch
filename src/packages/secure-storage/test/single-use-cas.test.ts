import { afterEach, describe, expect, it, vi } from 'vitest';
import { BrowserIndexedDBAdapter, InMemoryStorageAdapter, SecureStorage } from '../src/index';
import type { EncryptedDocument } from '../src/IStorageAdapter';

const initial: EncryptedDocument = {
  id: 'synthetic', ciphertext: 'encrypted-revision-a',
  indexTags: {
    id: 'synthetic', issuer: 'synthetic', type: ['T'], claims: [],
    issuedAt: '2026-01-01', singleUse: true, format: 'sd-jwt-vc',
  },
};
const spent: EncryptedDocument = {
  ...initial, ciphertext: 'encrypted-tombstone',
  indexTags: { ...initial.indexTags, consumedAt: '2026-01-02', status: 'dispensed' },
};
afterEach(() => vi.restoreAllMocks());

describe('single-use conditional replacement', () => {
  it('only one transaction wins across two independent IndexedDB adapters', async () => {
    const a = new BrowserIndexedDBAdapter('cas-race');
    const b = new BrowserIndexedDBAdapter('cas-race');
    await a.save(initial);
    const outcomes = await Promise.all([
      a.replaceUnconsumed(initial.ciphertext, spent),
      b.replaceUnconsumed(initial.ciphertext, spent),
    ]);
    expect(outcomes.filter(Boolean)).toHaveLength(1);
    expect((await b.load(initial.id))?.indexTags.consumedAt).toBeTruthy();
  });

  it('does not replace changed records or recreate deleted ones', async () => {
    const a = new BrowserIndexedDBAdapter('cas-changed');
    await a.save(initial);
    await a.save({...initial, ciphertext: 'replacement-revision'});
    expect(await a.replaceUnconsumed(initial.ciphertext, spent)).toBe(false);
    expect((await a.load(initial.id))?.ciphertext === 'replacement-revision').toBe(true);
    await a.delete(initial.id);
    expect(await a.replaceUnconsumed(initial.ciphertext, spent)).toBe(false);
    expect(await a.has(initial.id)).toBe(false);
  });

  it('never reports consumption for a put followed by transaction abort', async () => {
    const a = new BrowserIndexedDBAdapter('cas-abort');
    await a.save(initial);
    const put = IDBObjectStore.prototype.put;
    vi.spyOn(IDBObjectStore.prototype, 'put').mockImplementationOnce(function (
      this: IDBObjectStore, ...args: Parameters<IDBObjectStore['put']>
    ) {
      const request = put.apply(this, args);
      request.addEventListener('success', () => this.transaction.abort());
      return request;
    });
    await expect(a.replaceUnconsumed(initial.ciphertext, spent)).rejects.toThrow();
    expect((await a.load(initial.id))?.indexTags.consumedAt).toBeUndefined();
    expect(await a.replaceUnconsumed(initial.ciphertext, spent)).toBe(true);
  });

  it('an adapter without conditional replacement fails closed', async () => {
    const adapter = new InMemoryStorageAdapter();
    Object.defineProperty(adapter, 'replaceUnconsumed', { value: undefined });
    const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    const storage = await SecureStorage.init(key, adapter);
    await storage.save(initial.id, { synthetic: true }, initial.indexTags);
    const snapshot = await storage.loadForPresentation(initial.id, 'sd-jwt-vc');
    expect(snapshot).not.toBeNull();
    expect(await storage.consumeForPresentation(snapshot!.metadata, snapshot!.revision)).toBe(false);
    expect((await storage.getAllMetadata())[0].consumedAt).toBeUndefined();
  });

  it('does not decrypt a wrong-format or consumed record for presentation', async () => {
    const adapter = new InMemoryStorageAdapter();
    const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    const storage = await SecureStorage.init(key, adapter);
    // Ciphertext intentionally undecipherable: the format/consumed precondition must win first.
    await adapter.save({ ...initial, indexTags: { ...initial.indexTags, format: 'mso_mdoc' } });
    expect(await storage.loadForPresentation(initial.id, 'sd-jwt-vc')).toBeNull();
    await adapter.save(spent);
    expect(await storage.loadForPresentation(initial.id, 'sd-jwt-vc')).toBeNull();
  });
});
