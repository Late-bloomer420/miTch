import 'fake-indexeddb/auto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SecureStorage } from '@askmi/secure-storage';
import { ASKMI_STORAGE_KEYS } from '@askmi/shared-types';
import { WalletService } from '../services/WalletService';
import { __resetConnectionForTests } from '../utils/crypto-db';

const PIN = 'test-pin-1234';
const SALT = 'test-salt-for-unit-tests-v1';

beforeEach(() => __resetConnectionForTests());
afterEach(() => vi.restoreAllMocks());

const ageRequest = () =>
  [
    {
      verifierId: 'did:askmi:verifier-liquor-store',
      nonce: crypto.randomUUID(),
      requestedClaims: [],
      requestedProvenClaims: ['age >= 18'],
      origin: 'http://localhost:3004',
      serviceEndpoint: 'http://localhost:3004/present',
    },
    { userAgent: 'test-agent', timestamp: Date.now() },
  ] as const;

describe('a wallet whose start failed', () => {
  it('loads the saved policy on the next try and decides nothing before that', async () => {
    const first = new WalletService();
    await first.initialize(PIN, SALT);
    await first.savePolicy({ ...first.getPolicy(), rules: [] });

    const wallet = new WalletService();
    const getAllMetadata = vi
      .spyOn(SecureStorage.prototype, 'getAllMetadata')
      .mockRejectedValueOnce(new Error('unreadable'))
      .mockRejectedValueOnce(new Error('unreadable'));
    await expect(wallet.initialize(PIN, SALT)).rejects.toThrow('INIT_FAILED@seedCredentials');
    expect(getAllMetadata).toHaveBeenCalledTimes(2);
    await expect(wallet.evaluateRequest(...ageRequest())).rejects.toThrow('Wallet locked');

    await wallet.initialize(PIN, SALT);
    expect(wallet.getPolicy().rules).toEqual([]);
  });

  it('starts with the saved policy although nothing can be written', async () => {
    const first = new WalletService();
    await first.initialize(PIN, SALT);
    await first.savePolicy({ ...first.getPolicy(), rules: [] });

    vi.spyOn(SecureStorage.prototype, 'save').mockRejectedValue(new Error('quota'));
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    expect(wallet.getPolicy().rules).toEqual([]);
  });

  /** Policy of an older version, which kept it in localStorage. */
  async function legacyPolicyWithoutRules() {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    const policy = { ...wallet.getPolicy(), rules: [] };
    await wallet.resetWallet();
    localStorage.setItem(ASKMI_STORAGE_KEYS.walletPolicy, JSON.stringify(policy));
  }

  it('keeps a policy of an older version when saving it fails once', async () => {
    await legacyPolicyWithoutRules();
    const save = SecureStorage.prototype.save;
    let failed = false;
    vi.spyOn(SecureStorage.prototype, 'save').mockImplementation(function (
      this: SecureStorage,
      ...args
    ) {
      if (args[2].type.includes('SystemPolicy') && !failed) {
        failed = true;
        return Promise.reject(new Error('quota'));
      }
      return save.apply(this, args);
    });
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    expect(failed).toBe(true);
    expect(wallet.getPolicy().rules).toEqual([]);
    expect(localStorage.getItem(ASKMI_STORAGE_KEYS.walletPolicy)).toBeNull();
  });

  it('a reset also removes the policy of an older version', async () => {
    await legacyPolicyWithoutRules();
    await new WalletService().resetWallet();
    expect(localStorage.getItem(ASKMI_STORAGE_KEYS.walletPolicy)).toBeNull();
  });
});
