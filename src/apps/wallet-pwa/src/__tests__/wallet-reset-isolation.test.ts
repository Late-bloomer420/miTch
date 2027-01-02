/**
 * Data of the old identity must not survive an explicit wallet
 * reset (see docs/qa/WALLET_RESET_ISOLATION_2026-12-09.md):
 * holder private keys, the in-memory audit log and the consent receipt history all
 * stayed visible to the re-enrolled identity in the same tab.
 */
import 'fake-indexeddb/auto';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { generateKeyPair } from '@askmi/shared-crypto';
import { WalletService } from '../services/WalletService';
import { adoptIdentityEpoch, isSessionOfOldIdentity } from '../utils/identity-epoch';
import * as cryptoDb from '../utils/crypto-db';
import { putKey, getKey, __resetConnectionForTests } from '../utils/crypto-db';
import {
  appendConsentReceiptHistory,
  clearConsentReceiptHistory,
  loadConsentReceiptHistory,
} from '../consent-manager/receipt-store';

const PIN = 'test-pin-1234';
const EPOCH = 'mitch_wallet_v1:identity-epoch';
const SALT = 'test-salt-for-unit-tests-v1';
const OLD_VERIFIER = 'did:askmi:verifier-liquor-store';

async function holderKey(credentialId: string) {
  const kp = await generateKeyPair();
  return {
    credentialId,
    poolId: 'pool-identity-a',
    publicKeyJwk: await crypto.subtle.exportKey('jwk', kp.publicKey),
    privateKey: kp.privateKey,
    createdAt: Date.now(),
  };
}

beforeEach(() => {
  __resetConnectionForTests();
  sessionStorage.clear();
});
afterEach(() => vi.restoreAllMocks());

describe('resetWallet removes data of the old identity', () => {
  it('shreds every stored holder private key', async () => {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    await putKey(await holderKey('a-1'));
    await putKey(await holderKey('a-2'));

    await wallet.resetWallet();

    expect(await getKey('a-1')).toBeUndefined();
    expect(await getKey('a-2')).toBeUndefined();
  });

  it('marks the session data of every tab as old before it deletes anything', async () => {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    adoptIdentityEpoch();
    vi.spyOn(cryptoDb, 'deleteAllKeys').mockImplementation(async () => {
      expect(isSessionOfOldIdentity()).toBe(true);
      throw new Error('tab closed here');
    });
    expect(isSessionOfOldIdentity()).toBe(false);
    await expect(wallet.resetWallet()).rejects.toThrow();
    expect(isSessionOfOldIdentity()).toBe(true);
  });

  it('marks a tab as old that started while the wipe was running', async () => {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    const deleteAllKeys = cryptoDb.deleteAllKeys;
    vi.spyOn(cryptoDb, 'deleteAllKeys').mockImplementation(async () => {
      adoptIdentityEpoch();
      await deleteAllKeys();
    });
    await wallet.resetWallet();
    expect(isSessionOfOldIdentity()).toBe(true);
  });

  it.each([
    ['succeeds', undefined],
    ['fails', new Error('blocked')],
  ])('marks the wipe as running until it %s', async (_, failure) => {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    const deleteAllKeys = cryptoDb.deleteAllKeys;
    let during: string | null = null;
    vi.spyOn(cryptoDb, 'deleteAllKeys').mockImplementation(async () => {
      during = localStorage.getItem(EPOCH);
      if (failure) throw failure;
      await deleteAllKeys();
    });
    await wallet.resetWallet().catch(() => {});
    expect(during).toMatch(/^wiping:/);
    expect(localStorage.getItem(EPOCH)).toMatch(/^(?!wiping:)./);
  });

  it('starts the re-enrolled identity with an empty audit log', async () => {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    await wallet.evaluateRequest(
      {
        verifierId: OLD_VERIFIER,
        nonce: crypto.randomUUID(),
        requestedClaims: [],
        requestedProvenClaims: ['age >= 18'],
        origin: 'http://localhost:3004',
        serviceEndpoint: 'http://localhost:3004/present',
      },
      { userAgent: 'test-agent', timestamp: Date.now() }
    );
    expect(JSON.stringify(await wallet.exportAuditReport())).toContain(OLD_VERIFIER);

    await wallet.resetWallet();
    await wallet.initialize(PIN, SALT);

    expect(JSON.stringify(await wallet.exportAuditReport())).not.toContain(OLD_VERIFIER);
  });
});

describe('a partial reset is reported, not hidden', () => {
  it('throws when holder-key shredding fails, but still drops the audit log', async () => {
    const wallet = new WalletService();
    await wallet.initialize(PIN, SALT);
    await wallet.evaluateRequest(
      {
        verifierId: OLD_VERIFIER,
        nonce: crypto.randomUUID(),
        requestedClaims: [],
        requestedProvenClaims: ['age >= 18'],
        origin: 'http://localhost:3004',
        serviceEndpoint: 'http://localhost:3004/present',
      },
      { userAgent: 'test-agent', timestamp: Date.now() }
    );
    vi.spyOn(cryptoDb, 'deleteAllKeys').mockRejectedValueOnce(new Error('idb blocked'));

    await expect(wallet.resetWallet()).rejects.toMatchObject({ name: 'DeletionIncompleteError' });

    await wallet.initialize(PIN, SALT);
    expect(JSON.stringify(await wallet.exportAuditReport())).not.toContain(OLD_VERIFIER);
  });
});

describe('consent receipt history', () => {
  it('clearConsentReceiptHistory removes session and in-memory history', () => {
    appendConsentReceiptHistory({
      receipt: {
        id: 'r-a',
        verifier: 'verifier-a',
        purpose: 'canary',
        claimsShared: ['age_over_18'],
        timestamp: new Date().toISOString(),
      },
      outcome: 'SUCCESS',
      decisionId: 'd-a',
    });
    expect(loadConsentReceiptHistory()).toHaveLength(1);

    clearConsentReceiptHistory();

    expect(loadConsentReceiptHistory()).toHaveLength(0);
    expect(sessionStorage.getItem('mitch_consent_receipt_history')).toBeNull();
  });
});
