import { describe, it, expect, beforeAll, vi } from 'vitest';
import { EscrowBackupService } from '../src/storage/escrow-backup';
import type { AuditLogEntry } from '@askmi/shared-types';

const makeEntry = (id: string): AuditLogEntry => ({
    id,
    timestamp: new Date().toISOString(),
    action: 'KEY_CREATED',
    subjectId: 'test-subject',
    metadata: {},
});

let dpaKeyPair: CryptoKeyPair;

beforeAll(async () => {
    dpaKeyPair = await crypto.subtle.generateKey(
        {
            name: 'RSA-OAEP',
            modulusLength: 2048,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: 'SHA-256',
        },
        true,
        ['encrypt', 'decrypt']
    );
});

describe('EscrowBackupService.createBackup()', () => {
    it('returns EncryptedBackup with all required fields', async () => {
        const service = new EscrowBackupService({
            dpaPublicKey: dpaKeyPair.publicKey,
            retentionDays: 30,
        });

        const entries = [makeEntry('e1'), makeEntry('e2')];
        const backup = await service.createBackup(entries, 'wallet-001');

        expect(backup.backupId).toBeTruthy();
        expect(backup.walletId).toBe('wallet-001');
        expect(backup.encryptedData).toBeTruthy();
        expect(backup.encryptedKey).toBeTruthy();
        expect(backup.createdAt).toBeTruthy();
        expect(backup.expiresAt).toBeTruthy();
        expect(backup.metadata.entryCount).toBe(2);
    });

    it('throws when entries array is empty', async () => {
        const service = new EscrowBackupService({
            dpaPublicKey: dpaKeyPair.publicKey,
            retentionDays: 30,
        });

        await expect(service.createBackup([], 'wallet-001')).rejects.toThrow();
    });

    it('sets expiresAt based on retentionDays', async () => {
        const service = new EscrowBackupService({
            dpaPublicKey: dpaKeyPair.publicKey,
            retentionDays: 7,
        });

        const before = Date.now();
        const backup = await service.createBackup([makeEntry('e1')], 'wallet-001');
        const after = Date.now();

        const expiresMs = new Date(backup.expiresAt).getTime();
        const expectedMin = before + 7 * 24 * 60 * 60 * 1000;
        const expectedMax = after + 7 * 24 * 60 * 60 * 1000;

        expect(expiresMs).toBeGreaterThanOrEqual(expectedMin);
        expect(expiresMs).toBeLessThanOrEqual(expectedMax);
    });

    it('encryptedData contains IV prefix separated by colon', async () => {
        const service = new EscrowBackupService({
            dpaPublicKey: dpaKeyPair.publicKey,
            retentionDays: 30,
        });

        const backup = await service.createBackup([makeEntry('e1')], 'wallet-001');
        expect(backup.encryptedData).toContain(':');
    });

    it('calls fetch when endpoint is configured', async () => {
        const fetchMock = vi.fn().mockResolvedValue({ ok: true });
        vi.stubGlobal('fetch', fetchMock);

        const service = new EscrowBackupService({
            dpaPublicKey: dpaKeyPair.publicKey,
            retentionDays: 30,
            endpoint: 'https://escrow.example.com/backups',
        });

        await service.createBackup([makeEntry('e1')], 'wallet-001');
        expect(fetchMock).toHaveBeenCalledOnce();
        expect(fetchMock).toHaveBeenCalledWith(
            'https://escrow.example.com/backups',
            expect.objectContaining({ method: 'POST' })
        );

        vi.unstubAllGlobals();
    });

    it('does not call fetch when no endpoint is configured', async () => {
        const fetchMock = vi.fn();
        vi.stubGlobal('fetch', fetchMock);

        const service = new EscrowBackupService({
            dpaPublicKey: dpaKeyPair.publicKey,
            retentionDays: 30,
        });

        await service.createBackup([makeEntry('e1')], 'wallet-001');
        expect(fetchMock).not.toHaveBeenCalled();

        vi.unstubAllGlobals();
    });
});

describe('EscrowBackupService.decryptBackup()', () => {
    it('round-trip: decrypted entries match original', async () => {
        const service = new EscrowBackupService({
            dpaPublicKey: dpaKeyPair.publicKey,
            retentionDays: 30,
        });

        const original = [
            { ...makeEntry('e1'), timestamp: 'not-a-date' },
            { ...makeEntry('e2'), timestamp: '1970-01-01T00:00:00.000Z' },
        ];
        const backup = await service.createBackup(original, 'wallet-001');
        const restored = await service.decryptBackup(backup, dpaKeyPair.privateKey);

        expect(restored).toEqual(original);
    });

    it('rejects when decrypted with a wrong private key', async () => {
        const service = new EscrowBackupService({
            dpaPublicKey: dpaKeyPair.publicKey,
            retentionDays: 30,
        });

        const wrongKeyPair = await crypto.subtle.generateKey(
            {
                name: 'RSA-OAEP',
                modulusLength: 2048,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: 'SHA-256',
            },
            true,
            ['encrypt', 'decrypt']
        );

        const backup = await service.createBackup([makeEntry('e1')], 'wallet-001');
        await expect(service.decryptBackup(backup, wrongKeyPair.privateKey)).rejects.toThrow();
    });

    it('metadata firstEntry/lastEntry reflect entry timestamps', async () => {
        const service = new EscrowBackupService({
            dpaPublicKey: dpaKeyPair.publicKey,
            retentionDays: 30,
        });

        const entries = [
            { ...makeEntry('e1'), timestamp: '2025-01-01T00:00:00.000Z' },
            { ...makeEntry('e2'), timestamp: '2025-06-01T00:00:00.000Z' },
        ];

        const backup = await service.createBackup(entries, 'wallet-001');
        expect(backup.metadata.firstEntry).toBe('2025-01-01T00:00:00.000Z');
        expect(backup.metadata.lastEntry).toBe('2025-06-01T00:00:00.000Z');
    });
});

describe('EscrowBackupService.createBackupWithStatus() (#349)', () => {
    const okJson = (body: unknown) => ({ ok: true, json: async () => body });

    it('reports NOT_CONFIGURED and makes no request without an endpoint', async () => {
        const fetchMock = vi.fn();
        vi.stubGlobal('fetch', fetchMock);
        const service = new EscrowBackupService({ dpaPublicKey: dpaKeyPair.publicKey, retentionDays: 30 });

        const { backup, upload } = await service.createBackupWithStatus([makeEntry('e1')], 'wallet-001');
        expect(upload).toBe('NOT_CONFIGURED');
        expect(backup.backupId).toBeTruthy();
        expect(fetchMock).not.toHaveBeenCalled();
        vi.unstubAllGlobals();
    });

    it('reports UPLOADED after a successful POST without read-back', async () => {
        const fetchMock = vi.fn().mockResolvedValue({ ok: true });
        vi.stubGlobal('fetch', fetchMock);
        const service = new EscrowBackupService({
            dpaPublicKey: dpaKeyPair.publicKey,
            retentionDays: 30,
            endpoint: 'https://escrow.example.com/backups',
        });

        const { upload } = await service.createBackupWithStatus([makeEntry('e1')], 'wallet-001');
        expect(upload).toBe('UPLOADED');
        expect(fetchMock).toHaveBeenCalledOnce();
        vi.unstubAllGlobals();
    });

    it('reports VERIFIED only after the stored copy matches', async () => {
        let stored: unknown;
        const fetchMock = vi.fn().mockImplementation(async (_url: string, init?: RequestInit) => {
            if (init?.method === 'POST') {
                stored = JSON.parse(String(init.body));
                return { ok: true };
            }
            return okJson(stored);
        });
        vi.stubGlobal('fetch', fetchMock);
        const service = new EscrowBackupService({
            dpaPublicKey: dpaKeyPair.publicKey,
            retentionDays: 30,
            endpoint: 'https://escrow.example.com/backups',
        });

        const { backup, upload } = await service.createBackupWithStatus([makeEntry('e1')], 'wallet-001', {
            verifyUpload: true,
        });
        expect(upload).toBe('VERIFIED');
        expect(fetchMock).toHaveBeenCalledTimes(2);
        expect(fetchMock.mock.calls[1][0]).toBe(`https://escrow.example.com/backups/${backup.backupId}`);
        vi.unstubAllGlobals();
    });

    it.each([
        ['encrypted data', { encryptedData: 'tampered' }],
        ['expiration', { expiresAt: '1970-01-01T00:00:00.000Z' }],
        ['missing metadata', { metadata: null }],
    ] as const)('rejects a read-back with changed %s', async (_field, change) => {
        let stored: Record<string, unknown> = {};
        const fetchMock = vi.fn().mockImplementation(async (_url: string, init?: RequestInit) => {
            if (init?.method === 'POST') {
                stored = JSON.parse(String(init.body));
                return { ok: true };
            }
            return okJson({ ...stored, ...change });
        });
        vi.stubGlobal('fetch', fetchMock);
        const service = new EscrowBackupService({
            dpaPublicKey: dpaKeyPair.publicKey,
            retentionDays: 30,
            endpoint: 'https://escrow.example.com/backups',
        });

        await expect(
            service.createBackupWithStatus([makeEntry('e1')], 'wallet-001', { verifyUpload: true })
        ).rejects.toThrow(/verification failed/i);
        vi.unstubAllGlobals();
    });

    it('rejects verifyUpload without an endpoint instead of reporting success', async () => {
        const service = new EscrowBackupService({ dpaPublicKey: dpaKeyPair.publicKey, retentionDays: 30 });
        await expect(
            service.createBackupWithStatus([makeEntry('e1')], 'wallet-001', { verifyUpload: true })
        ).rejects.toThrow(/endpoint/i);
    });
});
