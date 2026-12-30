// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { buildMdocDocument, encode } from '@askmi/mdoc';
import { SecureStorage } from '@askmi/secure-storage';
import { canonicalStringify } from '@askmi/shared-crypto';
import type { DecisionCapsule } from '@askmi/shared-types';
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

  it('keeps the audit log when the reset is blocked, and it still verifies after unlocking', async () => {
    const before = wallet.getRecentAuditLogs(50).map((entry) => entry.id);
    expect(before.length).toBeGreaterThan(0);
    setWebLocks({ request: () => Promise.reject(new Error('lock denied')) });
    await expect(wallet.resetWallet()).rejects.toMatchObject({ name: 'ResetBlockedError' });
    expect(wallet.getRecentAuditLogs(50).map((entry) => entry.id)).toEqual(before);

    setWebLocks(createWebLocks());
    await wallet.initialize('test-pin-1234', 'mdoc-web-locks-test');
    await wallet.logVpSent('after-unlock', {});
    const report = await wallet.exportAuditReport();
    expect(report.entries.map((entry) => entry.id)).toEqual(expect.arrayContaining(before));
    expect(report.chainIntegrity.valid).toBe(true);
  });

  it('drops an audit entry that is written while the wipe runs', async () => {
    const realReset = SecureStorage.reset.bind(SecureStorage);
    vi.spyOn(SecureStorage, 'reset').mockImplementation(async (adapter) => {
      await wallet.logVpSent('during-wipe', {});
      await realReset(adapter);
    });
    await wallet.resetWallet();
    expect(wallet.getRecentAuditLogs(50)).toEqual([]);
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

describe('online disclosure needs the device key named in the mdoc', () => {
  /** Policy decision for a request of `given_name` from the demo mDL. */
  async function decide(wallet: WalletService): Promise<DecisionCapsule> {
    const verifier = await crypto.subtle.generateKey(
      {
        name: 'RSA-OAEP',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['encrypt', 'wrapKey', 'decrypt', 'unwrapKey']
    );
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
  }
  /** Audit actions that say a credential was used or a presentation was made. */
  const usage = (wallet: WalletService) =>
    wallet
      .getRecentAuditLogs(200)
      .filter((e) => ['KEY_USED', 'VP_GENERATED', 'VP_SENT'].includes(e.action)).length;

  it('control: with its key the mdoc is disclosed and audited', async () => {
    const wallet = await open();
    const before = usage(wallet);
    await wallet.generatePresentation(await decide(wallet));
    expect(usage(wallet)).toBeGreaterThan(before);
  });

  it('refuses after a half-finished deletion', async () => {
    const wallet = await open();
    const capsule = await decide(wallet);
    vi.spyOn(SecureStorage.prototype, 'delete').mockRejectedValueOnce(new Error('store down'));
    await expect(wallet.deleteCredential(DEMO_MDL)).rejects.toMatchObject({
      name: 'DeletionIncompleteError',
    });
    const before = usage(wallet);
    await expect(wallet.generatePresentation(capsule)).rejects.toThrow(/device key unavailable/);
    expect(usage(wallet)).toBe(before);
  });

  it('refuses a key that is not the one in the mdoc', async () => {
    const wallet = await open();
    const capsule = await decide(wallet);
    const other = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
      'sign',
      'verify',
    ]);
    await cryptoDb.putKey({ ...(await getKey(DEMO_MDL))!, privateKey: other.privateKey });
    const before = usage(wallet);
    await expect(wallet.generatePresentation(capsule)).rejects.toThrow(/does not match/);
    expect(usage(wallet)).toBe(before);
  });

  /** The same decision for exactly these credentials, signed by the wallet. */
  async function decideFor(wallet: WalletService, selected: string[]): Promise<DecisionCapsule> {
    const { wallet_attestation: _signature, ...decision } = await decide(wallet);
    const [requirement] = decision.authorized_requirements!;
    const capsule = {
      ...decision,
      authorized_requirements: selected.map((id) => ({
        ...requirement,
        selected_credential_id: id,
      })),
    };
    const { identityKeyGuardian } = wallet as unknown as {
      identityKeyGuardian: { signIdentityPayload(p: string): Promise<{ signature: string }> };
    };
    const { signature } = await identityKeyGuardian.signIdentityPayload(
      canonicalStringify(capsule)
    );
    return { ...capsule, wallet_attestation: signature } as DecisionCapsule;
  }
  const OTHER = 'vc-other';
  const addOther = (wallet: WalletService) =>
    wallet.addCredential(
      OTHER,
      { given_name: 'Erika' },
      { issuer: 'did:example:i', type: ['T'], claims: ['given_name'], issuedAt: '2026-01-01' }
    );

  it('refuses the whole request if one of two mdocs has no key, without an entry for the other', async () => {
    const wallet = await open();
    await importMdoc(wallet);
    const capsule = await decideFor(wallet, [DEMO_MDL, IMPORTED]);
    await cryptoDb.deleteKey(IMPORTED);
    const before = usage(wallet);
    await expect(wallet.generatePresentation(capsule)).rejects.toThrow(/device key unavailable/);
    expect(usage(wallet)).toBe(before);
  });

  /** Runs `action` right after the credential was read for disclosure (an mdoc is checked first). */
  function afterDisclosureRead(id: string, action: () => Promise<unknown>): void {
    const { load } = SecureStorage.prototype;
    let remaining = id === OTHER ? 1 : 2;
    vi.spyOn(SecureStorage.prototype, 'load').mockImplementation(async function (
      this: SecureStorage,
      requested: string
    ) {
      const data = await load.call(this, requested);
      if (requested === id && --remaining === 0) await action();
      return data as never;
    });
  }

  for (const [kind, id, add] of [
    ['mdoc', IMPORTED, importMdoc],
    ['other credential', OTHER, addOther],
  ] as const) {
    it(`refuses the whole request if one selected ${kind} was deleted before it`, async () => {
      const wallet = await open();
      await add(wallet);
      const capsule = await decideFor(wallet, [DEMO_MDL, id]);
      await wallet.deleteCredential(id);
      const before = usage(wallet);
      await expect(wallet.generatePresentation(capsule)).rejects.toThrow(`${id} not found`);
      expect(usage(wallet)).toBe(before);
    });

    it(`refuses the whole request if one selected ${kind} is deleted while it runs`, async () => {
      const wallet = await open();
      await add(wallet);
      const capsule = await decideFor(wallet, [DEMO_MDL, id]);
      afterDisclosureRead(id, () => wallet.deleteCredential(id));
      const before = usage(wallet);
      await expect(wallet.generatePresentation(capsule)).rejects.toThrow(`${id} not found`);
      expect(usage(wallet)).toBe(before);
    });
  }

  it('refuses if only the device key is deleted while the request runs', async () => {
    const wallet = await open();
    const capsule = await decide(wallet);
    afterDisclosureRead(DEMO_MDL, () => cryptoDb.deleteKey(DEMO_MDL));
    const before = usage(wallet);
    await expect(wallet.generatePresentation(capsule)).rejects.toThrow(/device key unavailable/);
    expect(usage(wallet)).toBe(before);
  });

  it('control: an mdoc and another credential are presented and audited together', async () => {
    const wallet = await open();
    await addOther(wallet);
    const before = usage(wallet);
    await wallet.generatePresentation(await decideFor(wallet, [DEMO_MDL, OTHER]));
    const added = wallet.getRecentAuditLogs(200).filter((e) => e.action === 'KEY_USED');
    expect(added.map((e) => JSON.stringify(e)).join()).toContain(OTHER);
    expect(usage(wallet)).toBe(before + 4);
  });
});

it('an import whose storage transaction aborts is not audited and leaves no key', async () => {
  const wallet = await open();
  const realPut = IDBObjectStore.prototype.put;
  vi.spyOn(IDBObjectStore.prototype, 'put').mockImplementation(function (
    this: IDBObjectStore,
    ...args: Parameters<IDBObjectStore['put']>
  ) {
    const request = realPut.apply(this, args);
    if ((args[0] as { id?: string }).id === IMPORTED) {
      request.addEventListener('success', () => this.transaction.abort());
    }
    return request;
  });
  await expect(importMdoc(wallet)).rejects.toThrow();
  expect(await ids(wallet)).not.toContain(IMPORTED);
  expect(await getKey(IMPORTED)).toBeUndefined();
  expect(JSON.stringify(wallet.getRecentAuditLogs(200))).not.toContain(IMPORTED);
});
