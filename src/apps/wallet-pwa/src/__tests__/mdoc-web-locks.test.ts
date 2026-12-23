// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { buildMdocDocument, encode } from '@askmi/mdoc';
import { SecureStorage } from '@askmi/secure-storage';
import { WalletService } from '../services/WalletService';
import * as cryptoDb from '../utils/crypto-db';
import { getKey } from '../utils/crypto-db';
import { createWebLocks, setWebLocks } from './helpers/web-locks';

// mdoc credentials and their keys live in two databases. Without Web Locks nothing keeps them
// consistent across tabs, so mdoc operations are refused; a wallet reset still works. With Web Locks,
// a reset never runs beside another mdoc operation: it waits, then asks to close the other tabs.

const NS = 'org.iso.18013.5.1';
const DOCTYPE = 'org.iso.18013.5.1.mDL';
const DEMO_MDL = 'mdoc-mdl-001';
const IMPORTED = 'mdoc-imported';

async function open(): Promise<WalletService> {
  const wallet = new WalletService();
  await wallet.initialize('test-pin-1234', 'mdoc-web-locks-test');
  return wallet;
}
const ids = async (wallet: WalletService) => (await wallet.getCredentials()).map((c) => c.id);

async function importMdoc(wallet: WalletService, id = IMPORTED): Promise<void> {
  const es256 = { name: 'ECDSA', namedCurve: 'P-256' } as const;
  const issuer = await crypto.subtle.generateKey(es256, false, ['sign', 'verify']);
  const device = await crypto.subtle.generateKey(es256, false, ['sign', 'verify']);
  const { document } = await buildMdocDocument({
    docType: DOCTYPE,
    nameSpaces: { [NS]: { given_name: 'Erika' } },
    issuerPrivateKey: issuer.privateKey,
    devicePublicKey: device.publicKey,
    validityInfo: {
      signed: new Date('2026-01-01T00:00:00Z'),
      validFrom: new Date('2026-01-01T00:00:00Z'),
      validUntil: new Date('2027-12-31T00:00:00Z'),
    },
  });
  const cbor = encode(document.issuerSigned);
  await wallet.addMdocCredential(id, cbor, DOCTYPE, 'did:example:gov', ['given_name'], device);
}
const present = (wallet: WalletService, id: string) =>
  wallet.generateProximityResponse(id, [{ ns: NS, element: 'given_name' }], [null, null, null]);

const refused = { name: 'WebLocksRequiredError' };

afterEach(() => vi.restoreAllMocks());

describe('browser without Web Locks', () => {
  it('opens the wallet with the other credentials but seeds no demo mDL', async () => {
    setWebLocks(undefined);
    const wallet = await open();
    const stored = await ids(wallet);
    expect(stored.length).toBeGreaterThan(0);
    expect(stored).not.toContain(DEMO_MDL);
    expect(await getKey(DEMO_MDL)).toBeUndefined();
  });

  it('refuses an mdoc import and stores neither credential nor key', async () => {
    setWebLocks(undefined);
    const wallet = await open();
    await expect(importMdoc(wallet)).rejects.toMatchObject(refused);
    expect(await ids(wallet)).not.toContain(IMPORTED);
    expect(await getKey(IMPORTED)).toBeUndefined();
  });

  it('refuses to present a stored mdoc', async () => {
    const wallet = await open();
    expect(await present(wallet, DEMO_MDL)).toBeInstanceOf(Uint8Array);
    setWebLocks(undefined);
    await expect(present(wallet, DEMO_MDL)).rejects.toMatchObject(refused);
  });

  it('refuses to disclose mdoc claims on the online request path', async () => {
    const wallet = await open();
    const rsa = { name: 'RSA-OAEP', modulusLength: 2048, hash: 'SHA-256' };
    const verifier = await crypto.subtle.generateKey(
      { ...rsa, publicExponent: new Uint8Array([1, 0, 1]) },
      true,
      ['encrypt', 'wrapKey', 'decrypt', 'unwrapKey']
    );
    const decide = async () => {
      const result = await wallet.evaluateRequest(
        {
          verifierId: 'did:askmi:proximity-reader',
          nonce: crypto.randomUUID(),
          requirements: [{ credentialType: DOCTYPE, requestedClaims: ['given_name'] }],
          ephemeralResponseKey: verifier.publicKey,
        },
        { timestamp: Date.now(), userDID: 'did:askmi:wallet-holder' },
        'mso_mdoc'
      );
      expect(result.verdict).toBe('ALLOW');
      return result.decisionCapsule!;
    };
    const { auditLog } = await wallet.generatePresentation(await decide());
    expect(auditLog.some((line) => line.includes('mdoc'))).toBe(true);

    const capsule = await decide();
    setWebLocks(undefined);
    await expect(wallet.generatePresentation(capsule)).rejects.toMatchObject(refused);
  });

  it('refuses to delete a single mdoc and changes nothing', async () => {
    const wallet = await open();
    setWebLocks(undefined);
    await expect(wallet.deleteCredential(DEMO_MDL)).rejects.toMatchObject(refused);
    expect(await ids(wallet)).toContain(DEMO_MDL);
    expect(await getKey(DEMO_MDL)).toBeDefined();
  });

  it('still adds and deletes other credential types', async () => {
    setWebLocks(undefined);
    const wallet = await open();
    const meta = { issuer: 'did:example:i', type: ['T'], claims: ['a'], issuedAt: '2026-01-01' };
    await wallet.addCredential('vc-other', { a: 1 }, meta);
    expect(await wallet.deleteCredential('vc-other')).toBe(true);
    expect(await ids(wallet)).not.toContain('vc-other');
    expect(await wallet.deleteCredential('vc-unknown')).toBe(false);
  });
});

describe('lock acquisition fails', () => {
  const denied = { request: () => Promise.reject(new Error('lock denied')) };

  it('an mdoc import and an mdoc deletion fail and change nothing', async () => {
    const wallet = await open();
    setWebLocks(denied);
    await expect(importMdoc(wallet)).rejects.toThrow('lock denied');
    expect(await ids(wallet)).not.toContain(IMPORTED);
    expect(await getKey(IMPORTED)).toBeUndefined();
    await expect(wallet.deleteCredential(DEMO_MDL)).rejects.toThrow('lock denied');
    expect(await ids(wallet)).toContain(DEMO_MDL);
    expect(await getKey(DEMO_MDL)).toBeDefined();
  });

  it('other credential types do not depend on the lock', async () => {
    const wallet = await open();
    setWebLocks(denied);
    const other = (await ids(wallet)).find((id) => id !== DEMO_MDL)!;
    expect(await wallet.deleteCredential(other)).toBe(true);
  });

  it('the wallet still opens, without a demo mDL', async () => {
    setWebLocks(denied);
    const stored = await ids(await open());
    expect(stored.length).toBeGreaterThan(0);
    expect(stored).not.toContain(DEMO_MDL);
  });
});

describe('wallet reset', () => {
  let wallet: WalletService;
  beforeEach(async () => {
    wallet = await open();
    await importMdoc(wallet);
  });

  async function expectWiped(): Promise<void> {
    expect(await getKey(IMPORTED)).toBeUndefined();
    expect(await getKey(DEMO_MDL)).toBeUndefined();
    setWebLocks(undefined); // reopen without seeding a new demo mDL
    expect(await ids(await open())).not.toEqual(expect.arrayContaining([IMPORTED]));
    expect(await ids(await open())).not.toContain(DEMO_MDL);
  }

  it('without Web Locks', async () => {
    setWebLocks(undefined);
    await wallet.resetWallet();
    await expectWiped();
  });

  /** Shortens the 5 s a reset waits for the lock. */
  function shortenLockWait(): void {
    const realSetTimeout = globalThis.setTimeout;
    vi.spyOn(globalThis, 'setTimeout').mockImplementation(((
      callback: () => void,
      delay?: number,
      ...args: []
    ) => realSetTimeout(callback, delay === 5000 ? 20 : delay, ...args)) as typeof setTimeout);
  }

  it('does not wipe when the lock is refused: nothing is deleted, the wallet is locked', async () => {
    setWebLocks({ request: () => Promise.reject(new Error('lock denied')) });
    await expect(wallet.resetWallet()).rejects.toMatchObject({ name: 'ResetBlockedError' });
    await expect(wallet.getCredentials()).rejects.toThrow('Wallet locked');
    expect(await getKey(IMPORTED)).toBeDefined();

    setWebLocks(createWebLocks());
    expect(await ids(await open())).toContain(IMPORTED);
    await wallet.resetWallet();
    await expectWiped();
  });

  it('while an import hangs in another tab: reset fails, the import completes, retry wipes', async () => {
    shortenLockWait();
    const importingTab = await open();
    let resume = () => {};
    let arrive = () => {};
    const gate = new Promise<void>((resolve) => (resume = resolve));
    const reached = new Promise<void>((resolve) => (arrive = resolve));
    const realSave = SecureStorage.prototype.save;
    vi.spyOn(SecureStorage.prototype, 'save').mockImplementation(async function (
      this: SecureStorage,
      ...args: Parameters<SecureStorage['save']>
    ) {
      if (args[0] === 'mdoc-hanging') {
        arrive();
        await gate;
      }
      return realSave.apply(this, args);
    });
    let importState = 'pending';
    const importing = importMdoc(importingTab, 'mdoc-hanging').then(
      () => (importState = 'done'),
      () => (importState = 'failed')
    );
    await reached;

    await expect(wallet.resetWallet()).rejects.toThrow(/Close all other wallet tabs/);
    await expect(wallet.getCredentials()).rejects.toThrow('Wallet locked');
    expect(importState).toBe('pending'); // not reported as failed while it can still succeed
    expect(await getKey(IMPORTED)).toBeDefined();
    expect(await getKey('mdoc-hanging')).toBeDefined();

    resume();
    await importing;
    expect(importState).toBe('done');
    expect(await ids(importingTab)).toEqual(expect.arrayContaining([IMPORTED, 'mdoc-hanging']));
    const audited = importingTab
      .getRecentAuditLogs(50)
      .some((entry) => JSON.stringify(entry).includes('mdoc-hanging'));
    expect(audited).toBe(true);

    await wallet.resetWallet();
    expect(await getKey('mdoc-hanging')).toBeUndefined();
    await expectWiped();
  });

  it('removes a key that another tab writes while the vault is being deleted', async () => {
    setWebLocks(undefined);
    const key = (await getKey(IMPORTED))!;
    const realReset = SecureStorage.reset.bind(SecureStorage);
    vi.spyOn(SecureStorage, 'reset').mockImplementation(async (adapter) => {
      await cryptoDb.putKey(key);
      await realReset(adapter);
    });
    await wallet.resetWallet();
    await expectWiped();
  });

  it('reports a failure without Web Locks and finishes on retry', async () => {
    setWebLocks(undefined);
    vi.spyOn(SecureStorage, 'reset').mockRejectedValueOnce(new Error('blocked'));
    await expect(wallet.resetWallet()).rejects.toMatchObject({ name: 'DeletionIncompleteError' });
    expect(await getKey(IMPORTED)).toBeUndefined();
    await wallet.resetWallet();
    await expectWiped();
  });

  it('a failed wipe under the lock is reported, not silently repeated', async () => {
    const reset = vi.spyOn(SecureStorage, 'reset').mockRejectedValue(new Error('blocked'));
    await expect(wallet.resetWallet()).rejects.toMatchObject({ name: 'DeletionIncompleteError' });
    expect(reset).toHaveBeenCalledTimes(1);
  });
});

describe('cleanup after a failed credential write', () => {
  /** The credential write and the removal of its key both fail. */
  function failWriteAndCleanup(id: string): void {
    const realSave = SecureStorage.prototype.save;
    vi.spyOn(SecureStorage.prototype, 'save').mockImplementation(async function (
      this: SecureStorage,
      ...args: Parameters<SecureStorage['save']>
    ) {
      if (args[0] === id) throw new Error('quota exceeded');
      return realSave.apply(this, args);
    });
    vi.spyOn(cryptoDb, 'deleteKey').mockRejectedValue(new Error('cleanup failed'));
  }

  it('an import reports the original error', async () => {
    const wallet = await open();
    failWriteAndCleanup(IMPORTED);
    await expect(importMdoc(wallet)).rejects.toThrow('quota exceeded');
  });

  it('demo seeding reports the original error', async () => {
    failWriteAndCleanup(DEMO_MDL);
    const warn = vi.spyOn(console, 'warn');
    await open();
    expect(warn).toHaveBeenCalledWith(
      '[WalletService] Demo mDL not available:',
      expect.objectContaining({ message: 'quota exceeded' })
    );
  });
});
