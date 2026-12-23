import type { IStorageAdapter, EncryptedDocument } from './IStorageAdapter';
import type { StoredCredentialMetadata } from '@askmi/shared-types';

const DB_NAME = 'mitch_wallet_v1';
const STORE_NAME = 'credentials';

/**
 * Browser-native storage using IndexedDB.
 */
export class BrowserIndexedDBAdapter implements IStorageAdapter {
    private dbPromise: Promise<IDBDatabase>;

    constructor(private readonly databaseName: string = DB_NAME) {
        this.dbPromise = new Promise<IDBDatabase>((resolve, reject) => {
            if (typeof indexedDB === 'undefined') {
                reject(new Error('IndexedDB is not available in this environment.'));
                return;
            }

            const request = indexedDB.open(this.databaseName, 1);

            request.onupgradeneeded = (event) => {
                const db = (event.target as IDBOpenDBRequest).result;
                if (!db.objectStoreNames.contains(STORE_NAME)) {
                    const store = db.createObjectStore(STORE_NAME, { keyPath: 'id' });
                    store.createIndex('type', 'indexTags.type', { unique: false, multiEntry: true });
                    store.createIndex('issuer', 'indexTags.issuer', { unique: false });
                }
            };

            request.onsuccess = (event) => {
                const db = (event.target as IDBOpenDBRequest).result;
                // Auto-close this connection if another context wants to upgrade or
                // delete the database (e.g. SecureStorage.reset() → deleteDatabase).
                // Without this, a lingering open connection makes deleteDatabase fire
                // `blocked` and never resolve, deadlocking callers. Canonical IDB idiom.
                db.onversionchange = () => db.close();
                resolve(db);
            };

            request.onerror = (event) => {
                reject((event.target as IDBOpenDBRequest).error);
            };
        });
    }

    async save(entry: EncryptedDocument): Promise<void> {
        const db = await this.dbPromise;
        return new Promise((resolve, reject) => {
            const transaction = db.transaction(STORE_NAME, 'readwrite');
            const store = transaction.objectStore(STORE_NAME);
            store.put(entry);
            // Only a committed transaction counts: it can still abort after the request succeeded.
            transaction.oncomplete = () => resolve();
            transaction.onabort = () => reject(transaction.error ?? new Error('IndexedDB save aborted.'));
        });
    }

    async load(id: string): Promise<EncryptedDocument | null> {
        const db = await this.dbPromise;
        return new Promise((resolve, reject) => {
            const transaction = db.transaction(STORE_NAME, 'readonly');
            const store = transaction.objectStore(STORE_NAME);
            const request = store.get(id);
            request.onsuccess = () => resolve(request.result as EncryptedDocument ?? null);
            request.onerror = () => reject(request.error);
        });
    }

    async delete(id: string): Promise<boolean> {
        const db = await this.dbPromise;
        return new Promise((resolve, reject) => {
            const transaction = db.transaction(STORE_NAME, 'readwrite');
            const store = transaction.objectStore(STORE_NAME);
            let existed = false;
            const getReq = store.get(id);
            getReq.onsuccess = () => {
                existed = getReq.result !== undefined;
                if (existed) store.delete(id);
            };
            // Only a committed transaction counts: it can still abort after the request succeeded.
            transaction.oncomplete = () => resolve(existed);
            transaction.onabort = () => reject(transaction.error ?? new Error('IndexedDB delete aborted.'));
        });
    }

    async has(id: string): Promise<boolean> {
        const db = await this.dbPromise;
        return new Promise((resolve, reject) => {
            const transaction = db.transaction(STORE_NAME, 'readonly');
            const store = transaction.objectStore(STORE_NAME);
            const request = store.count(id);
            request.onsuccess = () => resolve(request.result > 0);
            request.onerror = () => reject(request.error);
        });
    }

    async getAllMetadata(): Promise<StoredCredentialMetadata[]> {
        const db = await this.dbPromise;
        return new Promise((resolve, reject) => {
            const transaction = db.transaction(STORE_NAME, 'readonly');
            const store = transaction.objectStore(STORE_NAME);
            const request = store.getAll();
            request.onsuccess = () => {
                const results = request.result as EncryptedDocument[];
                resolve(results.map(r => r.indexTags));
            };
            request.onerror = () => reject(request.error);
        });
    }

    async clear(): Promise<void> {
        await new Promise<void>((resolve, reject) => {
            const request = indexedDB.deleteDatabase(this.databaseName);
            request.onsuccess = () => resolve();
            request.onerror = () => reject(request.error);
            request.onblocked = () => reject(new Error('IndexedDB delete blocked.'));
        });
    }
}
