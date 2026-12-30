import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SecureStorage } from '@askmi/secure-storage';
import { WalletService } from '../services/WalletService';
import * as cryptoDb from '../utils/crypto-db';

const PIN = 'test-pin-1234';
const SALT = 'reset-during-issuance';

function pausePoint() {
  let release = () => {};
  let arrive = () => {};
  const gate = new Promise<void>((resolve) => (release = resolve));
  const reached = new Promise<void>((resolve) => (arrive = resolve));
  return { reached, release: () => release(), pause: () => (arrive(), gate) };
}

/** Issuer whose response is held back until released. */
function slowIssuer(body: unknown) {
  const point = pausePoint();
  vi.stubGlobal('fetch', async () => {
    await point.pause();
    return new Response(JSON.stringify(body), { status: 200 });
  });
  return point;
}

const jwt = `e30.${btoa(JSON.stringify({ iss: 'did:example:i', credentialSubject: { age: 30 } }))}.s`;

/** An issuance that started before the reset must not reach the wallet that follows it. */
describe('issuance that is running during a reset', () => {
  let wallet: WalletService;
  let fresh: string[];
  const ids = async () => (await wallet.getCredentials()).map((c) => c.id).sort();
  const resetAndReopen = async () => {
    await wallet.resetWallet();
    await wallet.initialize(PIN, SALT);
  };

  beforeEach(async () => {
    wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    fresh = await ids();
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  async function expectFreshWallet() {
    expect(await ids()).toEqual(fresh);
    expect(wallet.getRecentAuditLogs(50)).toEqual([]);
  }

  it('SD-JWT VC: the issuer answers after the new wallet is open', async () => {
    const issuer = slowIssuer({ credential: `${jwt}~` });
    const issuing = wallet.fetchAndStoreSdJwtVc('http://issuer.test').catch((e: Error) => e);
    await issuer.reached;
    await resetAndReopen();
    issuer.release();
    const result = await issuing;
    await expectFreshWallet();
    expect(result).toMatchObject({ name: 'WalletWasResetError' });
  });

  it('batch: the issuer answers after the new wallet is open', async () => {
    const put = vi.spyOn(cryptoDb, 'putKey');
    const issuer = slowIssuer({ credentials: [jwt, jwt] });
    const issuing = wallet.fetchCredentialBatch(2, 'http://issuer.test').catch((e: Error) => e);
    await issuer.reached;
    await resetAndReopen();
    put.mockClear();
    issuer.release();
    const result = await issuing;
    await expectFreshWallet();
    expect(put).not.toHaveBeenCalled();
    expect(result).toMatchObject({ name: 'WalletWasResetError' });
  });

  it.each(['before', 'after'] as const)(
    'batch: the reset runs %s a credential is written',
    async (when) => {
      const point = pausePoint();
      const realSave = SecureStorage.prototype.save;
      vi.spyOn(SecureStorage.prototype, 'save').mockImplementation(async function (
        this: SecureStorage,
        ...args: Parameters<SecureStorage['save']>
      ) {
        const issued = args[0].startsWith('vc-pool-');
        if (issued && when === 'before') await point.pause();
        await realSave.apply(this, args);
        if (issued && when === 'after') await point.pause();
      });
      const put = vi.spyOn(cryptoDb, 'putKey');
      const issuer = slowIssuer({ credentials: [jwt, jwt] });
      const issuing = wallet.fetchCredentialBatch(2, 'http://issuer.test').catch((e: Error) => e);
      issuer.release();
      await point.reached;
      await resetAndReopen();
      put.mockClear();
      point.release();
      const result = await issuing;
      await expectFreshWallet();
      expect(put).not.toHaveBeenCalled();
      // A write that hits the deleted database fails with the browser's own error.
      expect(result).toMatchObject({
        name: when === 'before' ? 'InvalidStateError' : 'WalletWasResetError',
      });
    }
  );
});
