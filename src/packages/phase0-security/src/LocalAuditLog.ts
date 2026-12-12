/**
 * Local Audit Log (Phase-0 Security)
 * 
 * Implements a tamper-evident, hash-chained audit log stored in IndexedDB.
 * This ensures "User Custody" - the user holds their own audit history, not the server.
 * 
 * Features:
 * - IndexedDB Storage (mitch-audit-log)
 * - SHA-256 Hash Chaining (prevHash + content)
 * - Tamper Evidence Verification
 */

import { auditTimestampOrNull } from './audit-timestamp.js';

export interface LogEntry {
    timestamp: number;
    action: string;
    verifier?: string;
    verdict?: 'ALLOW' | 'DENY' | 'PROMPT';
    details?: any;
}

export interface ChainedEntry extends LogEntry {
    sequence: number;
    prevHash: string;
    hash: string;
}

type ReadChainedEntry = Omit<ChainedEntry, 'timestamp'> & { timestamp: number | null };
type DecryptedChainedEntry = Omit<ChainedEntry, 'timestamp'> & { timestamp?: unknown };

interface EncryptedChainedEntry {
    sequence: number;
    prevHash: string;
    hash: string;
    iv: string;         // Hex encoded IV
    ciphertext: string; // Hex encoded encrypted payload
}

export class LocalAuditLog {
    private dbName = 'mitch-audit-log';
    private storeName = 'entries';
    private db: IDBDatabase | null = null;
    private encryptionKey: CryptoKey | null = null;

    constructor() { }

    async initialize(): Promise<void> {
        if (this.db && this.encryptionKey) return;

        // 1. Generate Session Encryption Key (AES-GCM-256)
        // Non-extractable = Structural Non-Existence (Key dies with RAM)
        if (!this.encryptionKey) {
            this.encryptionKey = await crypto.subtle.generateKey(
                { name: 'AES-GCM', length: 256 },
                false, // NON-EXTRACTABLE
                ['encrypt', 'decrypt']
            );
        }

        return new Promise((resolve, reject) => {
            const request = indexedDB.open(this.dbName, 1);

            request.onupgradeneeded = (event) => {
                const db = (event.target as IDBOpenDBRequest).result;
                if (!db.objectStoreNames.contains(this.storeName)) {
                    const store = db.createObjectStore(this.storeName, { keyPath: 'sequence' });
                    store.createIndex('hash', 'hash', { unique: true });
                }
            };

            request.onsuccess = (event) => {
                this.db = (event.target as IDBOpenDBRequest).result;
                resolve();
            };

            request.onerror = (event) => {
                console.error('AuditLog DB Error:', event);
                reject('Failed to open audit log database');
            };
        });
    }

    async append(entry: LogEntry): Promise<ChainedEntry> {
        const timestamp = auditTimestampOrNull(entry.timestamp);
        if (timestamp === null) {
            throw new RangeError('Invalid audit event timestamp');
        }
        if (!this.db || !this.encryptionKey) await this.initialize();

        const lastEntry = await this.getLastEntry();
        const sequence = (lastEntry?.sequence ?? 0) + 1;
        const prevHash = lastEntry?.hash ?? 'GENESIS_HASH'; // Structural Non-Existence anchor

        const chained: ChainedEntry = {
            ...entry,
            timestamp,
            sequence,
            prevHash,
            hash: '' // Calculated below
        };

        // 1. Compute Hash on CLEARTEXT (Canonical)
        // We hash the cleartext to ensure the chain represents the actual events.
        chained.hash = await this.computeHash(chained);

        // 2. Encrypt the payload
        // We encrypt the sensitive parts: timestamp, action, verifier, verdict, details.
        // Sequence, prevHash, hash remain plaintext for chain traversal (but hash protects integrity).
        const payload = JSON.stringify({
            timestamp: chained.timestamp,
            action: chained.action,
            verifier: chained.verifier,
            verdict: chained.verdict,
            details: chained.details
        });

        const iv = crypto.getRandomValues(new Uint8Array(12));
        const encoded = new TextEncoder().encode(payload);

        const encryptedBuffer = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv },
            this.encryptionKey!,
            encoded
        );

        const storedObject: EncryptedChainedEntry = {
            sequence: chained.sequence,
            prevHash: chained.prevHash,
            hash: chained.hash,
            iv: this.bufferToHex(iv.buffer as ArrayBuffer),
            ciphertext: this.bufferToHex(encryptedBuffer)
        };

        return new Promise((resolve, reject) => {
            const tx = this.db!.transaction(this.storeName, 'readwrite');
            const store = tx.objectStore(this.storeName);
            const req = store.add(storedObject);

            req.onsuccess = () => resolve(chained);
            req.onerror = () => reject('Failed to write audit entry');
        });
    }

    async verifyIntegrity(): Promise<{ valid: boolean; brokenSequence?: number }> {
        const stored = await this.readStoredEntries();
        let prevHash = 'GENESIS_HASH';
        for (const item of stored) {
            const entry = await this.decryptEntry(item);
            if (!entry || entry.prevHash !== prevHash || await this.computeHash(entry) !== entry.hash) {
                return { valid: false, brokenSequence: item.sequence };
            }
            prevHash = entry.hash;
        }
        return { valid: true };
    }

    async getAllEntries(): Promise<ReadChainedEntry[]> {
        const stored = await this.readStoredEntries();
        const entries: ReadChainedEntry[] = [];
        for (const item of stored) {
            const entry = await this.decryptEntry(item);
            if (entry) {
                entries.push({ ...entry, timestamp: auditTimestampOrNull(entry.timestamp) });
            } else {
                entries.push({
                    sequence: item.sequence,
                    prevHash: item.prevHash,
                    hash: item.hash,
                    timestamp: null,
                    action: '[ENCRYPTED - KEY LOST]',
                    verifier: 'UNKNOWN',
                    verdict: undefined,
                    details: { error: 'Decryption failed: Key mismatch or missing' }
                });
            }
        }
        return entries;
    }

    private async readStoredEntries(): Promise<EncryptedChainedEntry[]> {
        if (!this.db || !this.encryptionKey) await this.initialize();
        return new Promise((resolve, reject) => {
            const tx = this.db!.transaction(this.storeName, 'readonly');
            // getAll reads the object store in primary-key (sequence) order.
            const req = tx.objectStore(this.storeName).getAll();
            req.onsuccess = () => resolve(req.result);
            req.onerror = () => reject(req.error);
        });
    }

    private async decryptEntry(item: EncryptedChainedEntry): Promise<DecryptedChainedEntry | null> {
        try {
            const decrypted = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: this.hexToBuffer(item.iv) as BufferSource },
                this.encryptionKey!,
                this.hexToBuffer(item.ciphertext) as BufferSource
            );
            const payload = JSON.parse(new TextDecoder().decode(decrypted));
            return { ...payload, sequence: item.sequence, prevHash: item.prevHash, hash: item.hash };
        } catch (error) {
            console.warn(`[Audit] Failed to decrypt entry ${item.sequence}:`, error);
            return null;
        }
    }

    private async getLastEntry(): Promise<Pick<ChainedEntry, 'sequence' | 'hash'> | null> {
        // Optimization: We don't need to decrypt everything just to get the last hash/sequence.
        // We can peek at the last stored object directly.
        if (!this.db) await this.initialize();

        return new Promise((resolve, reject) => {
            const tx = this.db!.transaction(this.storeName, 'readonly');
            const store = tx.objectStore(this.storeName);
            const req = store.openCursor(null, 'prev'); // Get last element

            req.onsuccess = (event) => {
                const cursor = (event.target as IDBRequest).result as IDBCursorWithValue;
                if (cursor) {
                    const stored = cursor.value as EncryptedChainedEntry;
                    resolve({ sequence: stored.sequence, hash: stored.hash });
                } else {
                    resolve(null);
                }
            };
            req.onerror = () => reject('Failed to get last entry');
        });
    }

    private async computeHash(entry: DecryptedChainedEntry): Promise<string> {
        // Canonicalize by excluding hash and sorting keys (simple JSON for Phase-0)
        const data = {
            sequence: entry.sequence,
            prevHash: entry.prevHash,
            timestamp: entry.timestamp,
            action: entry.action,
            verifier: entry.verifier,
            verdict: entry.verdict,
            details: entry.details
        };

        const json = JSON.stringify(data);
        const msgBuffer = new TextEncoder().encode(json);
        const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
        return this.bufferToHex(hashBuffer);
    }

    private bufferToHex(buffer: ArrayBuffer): string {
        return Array.from(new Uint8Array(buffer))
            .map(b => b.toString(16).padStart(2, '0'))
            .join('');
    }

    private hexToBuffer(hex: string): Uint8Array {
        const bytes = new Uint8Array(hex.length / 2);
        for (let i = 0; i < bytes.length; i++) {
            bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
        }
        return bytes;
    }

    // GDPR Art. 20 - Data Portability / Export
    async exportForUser(): Promise<{
        entries: ReadChainedEntry[];
        integrityProof: {
            rootHash: string;
            totalEntries: number;
            firstTimestamp: number | null;
            lastTimestamp: number | null;
        };
    }> {
        const entries = await this.getAllEntries();
        const lastEntry = entries[entries.length - 1];

        return {
            entries,
            integrityProof: {
                rootHash: lastEntry?.hash || 'GENESIS_HASH',
                totalEntries: entries.length,
                firstTimestamp: entries[0]?.timestamp ?? null,
                lastTimestamp: lastEntry?.timestamp ?? null
            }
        };
    }

    // GDPR Art. 17 - Right to Erasure
    async deleteAll(): Promise<void> {
        if (!this.db) await this.initialize();

        return new Promise((resolve, reject) => {
            const tx = this.db!.transaction(this.storeName, 'readwrite');
            const store = tx.objectStore(this.storeName);
            const req = store.clear();

            req.onsuccess = () => {
                console.warn('[Audit] ALL ENTRIES DELETED by user (GDPR Art. 17)');
                resolve();
            };
            req.onerror = () => reject('Failed to delete entries');
        });
    }
}
