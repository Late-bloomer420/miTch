import 'fake-indexeddb/auto';
import { expect, it } from 'vitest';
import { AuditLog, IndexedDBAuditStore } from '../src/index';

it('preserves stored event times in the JSON report after reopening IndexedDB', async () => {
    const walletId = 'audit-timestamp-roundtrip';
    const store = new IndexedDBAuditStore(walletId);
    await store.initialize();
    const timestamps = ['not-a-date', '1969-12-31T23:59:59.999Z', '1970-01-01T00:00:00.000Z'];
    for (const timestamp of timestamps) {
        await store.append({
            id: timestamp, timestamp, action: 'KEY_CREATED', previousHash: '', currentHash: '',
        });
    }
    store.close();

    const reader = new AuditLog(walletId, { useProductionStorage: true });
    try {
        await reader.initialize();
        const report = JSON.parse(JSON.stringify(await reader.exportReport()));
        for (const timestamp of timestamps) {
            expect(report.entries).toContainEqual(expect.objectContaining({ id: timestamp, timestamp }));
        }
    } finally {
        await reader.cleanup();
    }
});
