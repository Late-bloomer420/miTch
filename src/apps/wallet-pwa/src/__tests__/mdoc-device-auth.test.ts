// @vitest-environment node
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import {
  buildMdocDocument,
  buildOpenID4VPHandover,
  decodeCoseSign1,
  decodeMdoc,
  encode,
  importCoseKey,
  openID4VPSessionTranscript,
  parseDeviceResponse,
  verifyDeviceSignature,
} from '@askmi/mdoc';
import { WalletService } from '../services/WalletService';
import * as cryptoDb from '../utils/crypto-db';
import { deleteKey, getKey, putKey } from '../utils/crypto-db';
import { SecureStorage } from '@askmi/secure-storage';

// The wallet's proximity mdoc presentation carries a real DeviceAuth
// (previously a constant 0xdeadbeef "mock signature").

const NS = 'org.iso.18013.5.1';
const DOCTYPE = 'org.iso.18013.5.1.mDL';

/** Device key as bound by the issuer in the MSO (not as claimed by the wallet). */
async function msoDeviceKey(issuerAuth: Uint8Array): Promise<CryptoKey> {
  const payload = decodeCoseSign1(issuerAuth).payload!;
  const mso = decodeMdoc<Map<string, unknown>>(payload);
  const deviceKeyInfo = mso.get('deviceKeyInfo') as Map<string, unknown>;
  return importCoseKey(deviceKeyInfo.get('deviceKey') as Map<number, unknown>);
}

describe('wallet proximity DeviceAuth', () => {
  let wallet: WalletService;
  beforeEach(async () => {
    wallet = new WalletService();
    await wallet.initialize('test-pin-1234', 'mdoc-device-auth-test');
  });

  it('signs DeviceAuthenticationBytes with the MSO-bound device key; another transcript fails', async () => {
    const transcript = openID4VPSessionTranscript(
      await buildOpenID4VPHandover({ clientId: 'did:askmi:proximity-reader', nonce: 'n-1', responseUri: 'https://reader/post' })
    );
    const bytes = await wallet.generateProximityResponse('mdoc-mdl-001', [{ ns: NS, element: 'given_name' }], transcript, {
      decisionId: 'mdoc-device-auth',
      verifierDid: 'did:askmi:proximity-reader',
    });
    const doc = parseDeviceResponse(bytes).documents[0];
    const deviceSigned = doc.deviceSigned!;
    // Sent as DeviceNameSpacesBytes (Tag 24): the parser recovers the exact bytes.
    expect(deviceSigned.nameSpacesBytes).toBeDefined();
    expect(Array.from(deviceSigned.deviceAuth.deviceSignature!)).not.toEqual([0xde, 0xad, 0xbe, 0xef]);
    // Transmitted COSE payload is nil (detached).
    expect(decodeCoseSign1(deviceSigned.deviceAuth.deviceSignature!).payload).toBeNull();

    const key = await msoDeviceKey(doc.issuerSigned.issuerAuth);
    const sig = deviceSigned.deviceAuth.deviceSignature!;
    expect((await verifyDeviceSignature(sig, key, transcript, DOCTYPE, deviceSigned.nameSpacesBytes)).valid).toBe(true);

    const otherTranscript = openID4VPSessionTranscript(
      await buildOpenID4VPHandover({ clientId: 'did:askmi:other-reader', nonce: 'n-1', responseUri: 'https://reader/post' })
    );
    expect((await verifyDeviceSignature(sig, key, otherTranscript, DOCTYPE, deviceSigned.nameSpacesBytes)).valid).toBe(false);
  });

  it('fails closed without a device key instead of sending a placeholder', async () => {
    const fresh = new WalletService();
    await fresh.initialize('test-pin-1234', 'mdoc-device-auth-test');
    // Drop both the durable and the session copy of the device key.
    await deleteKey('mdoc-mdl-001');
    (fresh as unknown as { holderKeys: Map<string, CryptoKeyPair> }).holderKeys.delete('mdoc-mdl-001');
    await expect(
      fresh.generateProximityResponse('mdoc-mdl-001', [{ ns: NS, element: 'given_name' }], [null, null, null], {
        decisionId: 'mdoc-no-key',
        verifierDid: 'did:askmi:proximity-reader',
      })
    ).rejects.toThrow(/device key/);
  });
});

const PIN = 'test-pin-1234';
const SALT = 'mdoc-device-auth-test';
const MDL_ID = 'mdoc-mdl-001';
const P256 = { name: 'ECDSA', namedCurve: 'P-256' } as const;
const newDeviceKey = (extractable = false) =>
  crypto.subtle.generateKey(P256, extractable, ['sign', 'verify']);

/** Presents given_name and checks DeviceAuth against the key named in the MSO. */
async function presentAndVerify(wallet: WalletService, credentialId: string): Promise<boolean> {
  const transcript: [null, null, string] = [null, null, 'handover'];
  const bytes = await wallet.generateProximityResponse(
    credentialId,
    [{ ns: NS, element: 'given_name' }],
    transcript,
    { decisionId: crypto.randomUUID(), verifierDid: 'did:askmi:proximity-reader' }
  );
  const doc = parseDeviceResponse(bytes).documents[0];
  const { deviceAuth, nameSpacesBytes } = doc.deviceSigned!;
  const key = await msoDeviceKey(doc.issuerSigned.issuerAuth);
  return (
    await verifyDeviceSignature(deviceAuth.deviceSignature!, key, transcript, DOCTYPE, nameSpacesBytes)
  ).valid;
}

async function replaceStoredKey(credentialId: string): Promise<void> {
  const other = await newDeviceKey();
  await putKey({
    credentialId,
    poolId: 'mdoc-device-keys',
    publicKeyJwk: await crypto.subtle.exportKey('jwk', other.publicKey),
    privateKey: other.privateKey,
    createdAt: Date.now(),
  });
}

describe('credential and device key stay paired', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('repairs a stored demo mDL whose device key is not the one in the MSO', async () => {
    await new WalletService().initialize(PIN, SALT);
    await replaceStoredKey(MDL_ID);

    const reopened = new WalletService();
    await reopened.initialize(PIN, SALT);
    expect(await presentAndVerify(reopened, MDL_ID)).toBe(true);
  });

  it('refuses to present when the held key is not the one in the MSO', async () => {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    await replaceStoredKey(MDL_ID);
    (wallet as unknown as { holderKeys: Map<string, CryptoKeyPair> }).holderKeys.delete(MDL_ID);
    await expect(presentAndVerify(wallet, MDL_ID)).rejects.toThrow(/does not match/);
  });

  it('two tabs starting together seed once and both can present', async () => {
    // Hold the lock until both tabs have found the seed missing, then run them one by one.
    let bothWaiting = () => {};
    let tail: Promise<unknown> = new Promise<void>((resolve) => (bothWaiting = resolve));
    const request = vi.fn((_name: string, _options: LockOptions, task: () => Promise<void>) => {
      const run = tail.then(task);
      tail = run.catch(() => undefined);
      if (request.mock.calls.length === 2) bothWaiting();
      return run;
    });
    vi.stubGlobal('navigator', { ...globalThis.navigator, locks: { request } });
    await deleteKey(MDL_ID);

    const seed = vi.spyOn(
      WalletService.prototype as unknown as { seedDeviceBoundMdl: () => Promise<void> },
      'seedDeviceBoundMdl'
    );
    const tabs = [new WalletService(), new WalletService()];
    await Promise.all(tabs.map((tab) => tab.initialize(PIN, SALT)));

    expect(request).toHaveBeenCalledTimes(2);
    expect(seed).toHaveBeenCalledTimes(1);
    seed.mockRestore();
    for (const tab of tabs) expect(await presentAndVerify(tab, MDL_ID)).toBe(true);
  });
});

async function issueFor(devicePublicKey: CryptoKey): Promise<Uint8Array> {
  const issuer = await newDeviceKey();
  const { document } = await buildMdocDocument({
    docType: DOCTYPE,
    nameSpaces: { [NS]: { given_name: 'Erika' } },
    issuerPrivateKey: issuer.privateKey,
    devicePublicKey,
    validityInfo: {
      signed: new Date('2026-01-01T00:00:00Z'),
      validFrom: new Date('2026-01-01T00:00:00Z'),
      validUntil: new Date('2027-12-31T00:00:00Z'),
    },
  });
  return encode(document.issuerSigned);
}

describe('addMdocCredential keeps the device key', () => {
  it('presents an imported credential, also after a reload', async () => {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    const device = await newDeviceKey();
    const cbor = await issueFor(device.publicKey);
    await wallet.addMdocCredential('mdoc-imported', cbor, DOCTYPE, 'did:example:gov-issuer', ['given_name'], device);
    expect(await getKey('mdoc-imported')).toBeDefined();

    const reopened = new WalletService();
    await reopened.initialize(PIN, SALT);
    expect(await presentAndVerify(reopened, 'mdoc-imported')).toBe(true);
  });

  it('rejects a key that the credential was not issued for and stores nothing', async () => {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    const cbor = await issueFor((await newDeviceKey()).publicKey);
    await expect(
      wallet.addMdocCredential('mdoc-wrong-key', cbor, DOCTYPE, 'did:example:gov-issuer', ['given_name'], await newDeviceKey())
    ).rejects.toThrow(/does not match/);
    expect((await wallet.getCredentials()).some((c) => c.id === 'mdoc-wrong-key')).toBe(false);
  });

  const stored = async (wallet: WalletService, id: string) =>
    (await wallet.getCredentials()).some((c) => c.id === id);

  async function importInto(wallet: WalletService, id: string): Promise<void> {
    const device = await newDeviceKey();
    const cbor = await issueFor(device.publicKey);
    await wallet.addMdocCredential(id, cbor, DOCTYPE, 'did:example:gov-issuer', ['given_name'], device);
  }

  it('deleting a credential also deletes its private key', async () => {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    await importInto(wallet, 'mdoc-delete');
    expect(await wallet.deleteCredential('mdoc-delete')).toBe(true);
    expect(await getKey('mdoc-delete')).toBeUndefined();
    expect(wallet.getHolderKey('mdoc-delete')).toBeUndefined();
  });

  it('resetting the wallet deletes every mdoc private key', async () => {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    await importInto(wallet, 'mdoc-reset');
    await wallet.resetWallet();
    expect(await getKey('mdoc-reset')).toBeUndefined();
    expect(await getKey(MDL_ID)).toBeUndefined();
  });

  it('a failed key write leaves no credential behind', async () => {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    const put = vi.spyOn(cryptoDb, 'putKey').mockRejectedValueOnce(new Error('aborted'));
    await expect(importInto(wallet, 'mdoc-key-fails')).rejects.toThrow('aborted');
    put.mockRestore();
    expect(await stored(wallet, 'mdoc-key-fails')).toBe(false);
    expect(wallet.getHolderKey('mdoc-key-fails')).toBeUndefined();
  });

  it('a failed credential write leaves no private key behind', async () => {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    const save = vi.spyOn(SecureStorage.prototype, 'save').mockRejectedValueOnce(new Error('quota'));
    await expect(importInto(wallet, 'mdoc-save-fails')).rejects.toThrow('quota');
    save.mockRestore();
    expect(await getKey('mdoc-save-fails')).toBeUndefined();
  });

  it('refuses to overwrite a stored credential, which stays usable', async () => {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    await importInto(wallet, 'mdoc-again');
    await expect(importInto(wallet, 'mdoc-again')).rejects.toThrow('already stored');
    expect(await presentAndVerify(wallet, 'mdoc-again')).toBe(true);
  });

  it('rejects an extractable private key', async () => {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    const device = await newDeviceKey(true);
    const cbor = await issueFor(device.publicKey);
    await expect(
      wallet.addMdocCredential('mdoc-extractable', cbor, DOCTYPE, 'did:example:gov-issuer', ['given_name'], device)
    ).rejects.toThrow('non-extractable');
    expect(await getKey('mdoc-extractable')).toBeUndefined();
  });
});

describe('failure and minimal-disclosure boundaries', () => {
  it('sends nothing when no authorized element is found', async () => {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    await expect(
      wallet.generateProximityResponse(
        MDL_ID,
        [{ ns: 'unknown.namespace', element: 'given_name' }],
        [null, null, 'handover'],
        { decisionId: crypto.randomUUID(), verifierDid: 'did:askmi:proximity-reader' }
      )
    ).rejects.toThrow('No authorized element');
  });

  it('a failing holder-key store does not block the rest of the wallet', async () => {
    const get = vi.spyOn(cryptoDb, 'getKey').mockRejectedValue(new Error('idb unavailable'));
    const put = vi.spyOn(cryptoDb, 'putKey').mockRejectedValue(new Error('idb unavailable'));
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    expect((await wallet.getCredentials()).length).toBeGreaterThan(0);
    get.mockRestore();
    put.mockRestore();
  });

  it('a failed demo key write leaves no demo mDL without a key; the next start repairs it', async () => {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    await wallet.deleteCredential(MDL_ID);

    const put = vi.spyOn(cryptoDb, 'putKey').mockRejectedValue(new Error('aborted'));
    const failing = new WalletService();
    await failing.initialize(PIN, SALT);
    put.mockRestore();
    expect((await failing.getCredentials()).some((c) => c.id === MDL_ID)).toBe(false);

    const reopened = new WalletService();
    await reopened.initialize(PIN, SALT);
    expect(await presentAndVerify(reopened, MDL_ID)).toBe(true);
  });

  it('a failed demo mDL write leaves no orphaned private key', async () => {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    await wallet.deleteCredential(MDL_ID);

    const realSave = SecureStorage.prototype.save;
    const save = vi.spyOn(SecureStorage.prototype, 'save').mockImplementation(async function (
      this: SecureStorage,
      ...args: Parameters<SecureStorage['save']>
    ) {
      if (args[0] === MDL_ID) throw new Error('quota');
      return realSave.apply(this, args);
    });
    const failing = new WalletService();
    await failing.initialize(PIN, SALT);
    save.mockRestore();
    expect(await getKey(MDL_ID)).toBeUndefined();
    expect(failing.getHolderKey(MDL_ID)).toBeUndefined();
  });

  it('retries opening the holder-key store after a failure', async () => {
    cryptoDb.__resetConnectionForTests();
    const open = vi.spyOn(indexedDB, 'open').mockImplementationOnce(() => {
      const request = { error: new Error('open failed') } as unknown as IDBOpenDBRequest;
      queueMicrotask(() => request.onerror?.({ target: request } as unknown as Event));
      return request;
    });
    await expect(getKey('any')).rejects.toThrow('open failed');
    open.mockRestore();
    expect(await getKey('any')).toBeUndefined();
  });
});

describe('deleting while another tab writes a credential and its key', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  /** Holds the credential write of `id` (its key is already stored) until released. */
  function pauseCredentialWrite(id: string): { reached: Promise<void>; release: () => void } {
    let release = () => {};
    let arrive = () => {};
    const reached = new Promise<void>((resolve) => (arrive = resolve));
    const released = new Promise<void>((resolve) => (release = resolve));
    const realSave = SecureStorage.prototype.save;
    vi.spyOn(SecureStorage.prototype, 'save').mockImplementation(async function (
      this: SecureStorage,
      ...args: Parameters<SecureStorage['save']>
    ) {
      if (args[0] === id) {
        arrive();
        await released;
      }
      return realSave.apply(this, args);
    });
    return { reached, release };
  }

  /** Lets an operation that is not waiting for the lock run to its end. */
  const settle = () => new Promise((resolve) => setTimeout(resolve, 100));

  it('deleting the demo mDL during seeding leaves no credential without a key', async () => {
    const staleTab = new WalletService();
    await staleTab.initialize(PIN, SALT);
    await staleTab.deleteCredential(MDL_ID);

    const write = pauseCredentialWrite(MDL_ID);
    const seedingTab = new WalletService();
    const seeding = seedingTab.initialize(PIN, SALT);
    await write.reached;
    const deleting = staleTab.deleteCredential(MDL_ID);
    await settle();
    write.release();
    await Promise.all([seeding, deleting]);

    expect((await staleTab.getCredentials()).some((c) => c.id === MDL_ID)).toBe(false);
    expect(await getKey(MDL_ID)).toBeUndefined();
  });

  it('resetting the wallet waits for a running import', async () => {
    const [importingTab, resettingTab] = [new WalletService(), new WalletService()];
    await importingTab.initialize(PIN, SALT);
    await resettingTab.initialize(PIN, SALT);
    const device = await newDeviceKey();
    const cbor = await issueFor(device.publicKey);

    const write = pauseCredentialWrite('mdoc-race');
    const importing = importingTab.addMdocCredential(
      'mdoc-race',
      cbor,
      DOCTYPE,
      'did:example:gov-issuer',
      ['given_name'],
      device
    );
    await write.reached;
    const reset = vi.spyOn(SecureStorage, 'reset').mockResolvedValue(undefined);
    const resetting = resettingTab.resetWallet();
    await settle();
    expect(await getKey('mdoc-race')).toBeDefined();
    expect(reset).not.toHaveBeenCalled();
    write.release();
    await Promise.all([importing, resetting]);

    expect(reset).toHaveBeenCalledTimes(1);
    expect(await getKey('mdoc-race')).toBeUndefined();
  });
});

describe('interrupted deletion is reported and can be finished', () => {
  const POOL = 'mdoc-device-keys';
  /** Name of the credential-key-pair lock, as the wallet requests it. */
  async function lockName(): Promise<string> {
    const request = vi.spyOn(navigator.locks, 'request');
    await wallet.deleteCredential('no-such-credential');
    const name = request.mock.calls[0][0];
    request.mockRestore();
    return name;
  }
  const ID = 'mdoc-interrupted';
  let wallet: WalletService;

  async function openWallet(): Promise<WalletService> {
    const opened = new WalletService();
    await opened.initialize(PIN, SALT);
    return opened;
  }
  const isStored = async (w: WalletService, id: string) =>
    (await w.getCredentials()).some((c) => c.id === id);

  beforeEach(async () => {
    wallet = await openWallet();
    if (await isStored(wallet, ID)) await wallet.deleteCredential(ID);
    const device = await newDeviceKey();
    const cbor = await issueFor(device.publicKey);
    await wallet.addMdocCredential(ID, cbor, DOCTYPE, 'did:example:gov-issuer', ['given_name'], device);
  });
  afterEach(() => vi.restoreAllMocks());

  it('a failed key deletion deletes nothing and can be retried', async () => {
    vi.spyOn(cryptoDb, 'markKeyDeleted').mockRejectedValueOnce(new Error('key store down'));
    await expect(wallet.deleteCredential(ID)).rejects.toThrow('key store down');
    expect(await getKey(ID)).toBeDefined();
    expect(await isStored(wallet, ID)).toBe(true);

    expect(await wallet.deleteCredential(ID)).toBe(true);
    expect(await getKey(ID)).toBeUndefined();
    expect(await isStored(wallet, ID)).toBe(false);
  });

  it('a failed credential deletion is reported as incomplete, never as success', async () => {
    const cause = new Error('credential store down');
    vi.spyOn(SecureStorage.prototype, 'delete').mockRejectedValueOnce(cause);
    await expect(wallet.deleteCredential(ID)).rejects.toMatchObject({
      name: 'DeletionIncompleteError',
      cause,
    });
    expect(await getKey(ID)).toBeUndefined();
    expect(await isStored(wallet, ID)).toBe(true);
    await expect(presentAndVerify(wallet, ID)).rejects.toThrow();
  });

  it('an incomplete deletion can be finished by deleting again', async () => {
    vi.spyOn(SecureStorage.prototype, 'delete').mockRejectedValueOnce(new Error('down'));
    await expect(wallet.deleteCredential(ID)).rejects.toThrow();
    expect(await wallet.deleteCredential(ID)).toBe(true);
    expect(await isStored(wallet, ID)).toBe(false);
    expect(await cryptoDb.getDeletedKeyIds(POOL)).toEqual([]);
  });

  it('the next start finishes an interrupted deletion by itself', async () => {
    vi.spyOn(SecureStorage.prototype, 'delete').mockRejectedValueOnce(new Error('down'));
    await expect(wallet.deleteCredential(ID)).rejects.toThrow();

    const reopened = await openWallet();
    expect(await isStored(reopened, ID)).toBe(false);
    expect(await cryptoDb.getDeletedKeyIds(POOL)).toEqual([]);
  });

  it('the next start keeps an mdoc that was stored without a key and never deleted', async () => {
    const device = await newDeviceKey();
    const keyless = 'mdoc-keyless';
    await wallet.addMdocCredential(keyless, await issueFor(device.publicKey), DOCTYPE, 'did:example:gov-issuer', ['given_name']);
    expect(await isStored(await openWallet(), keyless)).toBe(true);
  });

  it('a new credential under the ID of an old deletion is not deleted at the next start', async () => {
    // The deletion removed the credential, but its marker was left behind.
    vi.spyOn(cryptoDb, 'deleteKey').mockRejectedValueOnce(new Error('marker not removed'));
    expect(await wallet.deleteCredential(ID)).toBe(true);
    expect(await cryptoDb.getDeletedKeyIds(POOL)).toEqual([ID]);

    // The import cannot clear the marker beforehand, as if another tab held the lock at that moment.
    vi.spyOn(cryptoDb, 'getDeletedKeyIds').mockResolvedValueOnce([]);
    const device = await newDeviceKey();
    await wallet.addMdocCredential(ID, await issueFor(device.publicKey), DOCTYPE, 'did:example:gov-issuer', ['given_name']);
    expect(await isStored(await openWallet(), ID)).toBe(true);
  });

  it('a start does not finish a deletion while another tab holds the lock', async () => {
    vi.spyOn(SecureStorage.prototype, 'delete').mockRejectedValueOnce(new Error('down'));
    await expect(wallet.deleteCredential(ID)).rejects.toThrow();
    let release!: () => void;
    const held = navigator.locks.request(await lockName(), () => new Promise<void>((r) => (release = r)));
    const reopened = await openWallet();
    expect(await isStored(reopened, ID)).toBe(true);
    await expect(presentAndVerify(reopened, ID)).rejects.toThrow(/device key unavailable/);
    release();
    await held;
    expect(await isStored(await openWallet(), ID)).toBe(false);
  });

  it('another tab cannot present with a cached copy of a deleted key', async () => {
    const [cached, other] = [wallet, await openWallet()];
    vi.spyOn(SecureStorage.prototype, 'delete').mockRejectedValueOnce(new Error('down'));
    await expect(other.deleteCredential(ID)).rejects.toThrow();
    await expect(presentAndVerify(cached, ID)).rejects.toThrow(/device key unavailable/);
  });

  it('a reset that fails after deleting the keys locks the wallet and keeps no key usable', async () => {
    const cause = new Error('IndexedDB delete blocked.');
    vi.spyOn(SecureStorage, 'reset').mockRejectedValueOnce(cause);
    await expect(wallet.resetWallet()).rejects.toMatchObject({
      name: 'DeletionIncompleteError',
      cause,
    });
    expect(await getKey(ID)).toBeUndefined();
    expect(wallet.getHolderKey(ID)).toBeUndefined();
    await expect(wallet.getCredentials()).rejects.toThrow('Wallet locked');

    // Unlocking again must not bring the key back.
    await wallet.initialize(PIN, SALT);
    await expect(presentAndVerify(wallet, ID)).rejects.toThrow();
  });

  it('a reset that fails before deleting anything locks the wallet and loses nothing', async () => {
    vi.spyOn(cryptoDb, 'deletePoolKeys').mockRejectedValueOnce(new Error('key store down'));
    await expect(wallet.resetWallet()).rejects.toThrow('key store down');
    await expect(wallet.getCredentials()).rejects.toThrow('Wallet locked');

    await wallet.initialize(PIN, SALT);
    expect(await isStored(wallet, ID)).toBe(true);
    expect(await getKey(ID)).toBeDefined();
  });

  it('a failed reset can be retried without unlocking', async () => {
    vi.spyOn(SecureStorage, 'reset').mockRejectedValueOnce(new Error('blocked'));
    await expect(wallet.resetWallet()).rejects.toThrow();
    await wallet.resetWallet();

    await wallet.initialize(PIN, SALT);
    expect(await isStored(wallet, ID)).toBe(false);
    expect(await presentAndVerify(wallet, MDL_ID)).toBe(true);
  });
});

it('an old demo mDL without its key is removed if the key write keeps failing, and seeded at the next start', async () => {
  await new WalletService().initialize(PIN, SALT);
  await deleteKey(MDL_ID);

  const put = vi.spyOn(cryptoDb, 'putKey').mockRejectedValue(new Error('aborted'));
  const failing = new WalletService();
  await failing.initialize(PIN, SALT);
  put.mockRestore();
  expect((await failing.getCredentials()).map((c) => c.id)).not.toContain(MDL_ID);

  const reopened = new WalletService();
  await reopened.initialize(PIN, SALT);
  expect(await presentAndVerify(reopened, MDL_ID)).toBe(true);
});

it('a single failed demo key write is retried in the same start', async () => {
  await new WalletService().initialize(PIN, SALT);
  await deleteKey(MDL_ID);
  const put = vi.spyOn(cryptoDb, 'putKey').mockRejectedValueOnce(new Error('aborted'));
  const wallet = new WalletService();
  await wallet.initialize(PIN, SALT);
  put.mockRestore();
  expect(await presentAndVerify(wallet, MDL_ID)).toBe(true);
});
