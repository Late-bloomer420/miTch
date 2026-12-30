// @vitest-environment node
// Synthetic issuer-signed SD-JWTs, real WebCrypto and fake IndexedDB. No network.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { WalletService } from '../services/WalletService';
import { BrowserIndexedDBAdapter } from '@askmi/secure-storage';
import { createWebLocks, setWebLocks } from './helpers/web-locks';
import * as cryptoApi from '@askmi/shared-crypto';
import type { DecisionCapsule } from '@askmi/shared-types';

const PIN = 'test-pin-1234';
const SALT = 'test-salt-for-unit-tests-v1';
const ID = 'synthetic-sdjwt';
const keys = () => crypto.subtle.generateKey(
  { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']
);

afterEach(() => vi.restoreAllMocks());

async function wallet() {
  const instance = new WalletService();
  await instance.initialize(PIN, SALT);
  return instance;
}

function present(instance: WalletService, nonce: string, change?: (capsule: DecisionCapsule) => void) {
  const capsule: DecisionCapsule = {
    verdict: 'ALLOW',
    decision_id: 'synthetic-' + nonce,
    request_hash: 'test-request',
    policy_hash: 'test-policy',
    verifier_did: 'did:v',
    nonce,
    risk_level: 'LOW',
    requires_presence: false,
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    authorized_requirements: [{
      selected_credential_id: ID,
      allowed_claims: ['age_over_18'],
      proven_claims: [],
      credential_type: 'test',
      issuer_trust_refs: [],
    }],
  };
  change?.(capsule);
  return instance.presentStoredSdJwtVc(
    ID, ['age_over_18', 'dummy'], { aud: 'did:v', nonce }, capsule
  );
}

async function fixture(singleUse = true) {
  const instance = await wallet();
  const issuer = await keys();
  const holder = await keys();
  const { _sd, disclosures } = await cryptoApi.createSDJWTDisclosures({
    age_over_18: true, dummy: 'withheld',
  });
  const now = Math.floor(Date.now() / 1000);
  const jwt = await cryptoApi.issueSDJWTVC({
    iss: 'https://synthetic.invalid', vct: 'urn:synthetic:age', iat: now,
    exp: now + 3600, cnf: { jwk: await crypto.subtle.exportKey('jwk', holder.publicKey) }, _sd,
  }, issuer.privateKey);
  expect((await cryptoApi.validateSDJWTVC(jwt, issuer.publicKey)).ok).toBe(true);
  await instance.addSdJwtVc(
    ID, jwt + '~' + disclosures.join('~') + '~',
    await crypto.subtle.exportKey('jwk', holder.privateKey),
    { singleUse, claimProfile: 'age-over-18-v1' }
  );
  return { instance, jwt };
}

describe('stored SD-JWT single-use release boundary (#171, scoped)', () => {
  it('only releases one token; marks consumed and removes stored holder material before return', async () => {
    const { instance, jwt } = await fixture();
    const first = await present(instance, 'first');
    expect(first?.disclosedClaims).toEqual({ age_over_18: true });
    expect(first?.vpToken.split('~')[0] === jwt).toBe(true);
    expect(Boolean(await present(instance, 'again'))).toBe(false);
    expect((await instance.getCredentials()).find(c => c.id === ID)?.consumedAt).toBeTruthy();
    expect(Boolean(await instance.getSdJwtVc(ID))).toBe(false);
  });

  it('rejects concurrent releases from two service instances backed by the same vault', async () => {
    const { instance } = await fixture();
    const second = await wallet();
    const outcomes = await Promise.all([present(instance, 'left'), present(second, 'right')]);
    expect(outcomes.filter(Boolean)).toHaveLength(1);
    expect(Boolean(await instance.getSdJwtVc(ID))).toBe(false);
    expect(Boolean(await second.getSdJwtVc(ID))).toBe(false);
  });

  it('consumed tombstone survives a fresh wallet initialization', async () => {
    const { instance } = await fixture();
    expect(Boolean(await present(instance, 'first'))).toBe(true);
    const reloaded = await wallet();
    expect((await reloaded.getCredentials()).find(c => c.id === ID)?.consumedAt).toBeTruthy();
    expect(Boolean(await present(reloaded, 'reload'))).toBe(false);
    expect(Boolean(await reloaded.getSdJwtVc(ID))).toBe(false);
  });

  it('deletion after proof preparation wins; no token or resurrected record', async () => {
    const { instance } = await fixture();
    const other = await wallet();
    const original = cryptoApi.buildSdJwtPresentation;
    vi.spyOn(cryptoApi, 'buildSdJwtPresentation').mockImplementation(async (...args) => {
      const result = await original(...args);
      expect(await other.deleteCredential(ID)).toBe(true);
      return result;
    });
    expect(Boolean(await present(instance, 'delete'))).toBe(false);
    expect((await instance.getCredentials()).some(c => c.id === ID)).toBe(false);
  });

  it('fails closed without Web Locks, before proof generation', async () => {
    const { instance } = await fixture();
    const builder = vi.spyOn(cryptoApi, 'buildSdJwtPresentation');
    setWebLocks(undefined);
    expect(Boolean(await present(instance, 'no-lock'))).toBe(false);
    expect(builder).not.toHaveBeenCalled();
    expect((await instance.getCredentials()).find(c => c.id === ID)?.consumedAt).toBeUndefined();
  });

  it('a reset started while preparing supersedes the pending release', async () => {
    const { instance } = await fixture();
    const original = cryptoApi.buildSdJwtPresentation;
    let reset: Promise<void> | undefined;
    vi.spyOn(cryptoApi, 'buildSdJwtPresentation').mockImplementation(async (...args) => {
      const result = await original(...args);
      reset = instance.resetWallet();
      // The reset queues behind the enclosing presentation lock.
      return result;
    });
    expect(Boolean(await present(instance, 'reset'))).toBe(false);
    await reset;
  });

  it('a storage abort releases no token and no delivery is claimed', async () => {
    const { instance } = await fixture();
    const cas = vi.spyOn(BrowserIndexedDBAdapter.prototype, 'replaceUnconsumed')
      .mockRejectedValueOnce(new Error('synthetic write abort'));
    await expect(present(instance, 'abort')).rejects.toThrow('synthetic write abort');
    expect((await instance.getCredentials()).find(c => c.id === ID)?.consumedAt).toBeUndefined();
    expect(instance.getRecentAuditLogs(50).some(e => e.action === 'VP_SENT')).toBe(false);
    cas.mockRestore();
    expect(Boolean(await present(instance, 'retry'))).toBe(true);
  });

  it('a capsule expiring while queued for the wallet lock cannot release a proof', async () => {
    const { instance } = await fixture();
    const clock = vi.spyOn(Date, 'now');
    const before = Date.now();
    clock.mockReturnValue(before);
    const locks = createWebLocks();
    const request = locks.request.bind(locks);
    vi.spyOn(locks, 'request').mockImplementation(((name: string, options: LockOptions, callback: LockGrantedCallback) =>
      request(name, options, lock => {
        clock.mockReturnValue(before + 60_001);
        return callback(lock);
      })) as LockManager['request']);
    setWebLocks(locks);
    const builder = vi.spyOn(cryptoApi, 'buildSdJwtPresentation');
    expect(Boolean(await present(instance, 'queued-expiry'))).toBe(false);
    expect(builder).not.toHaveBeenCalled();
    expect((await instance.getCredentials()).find(c => c.id === ID)?.consumedAt).toBeUndefined();
  });

  it('a capsule expiring during preparation cannot release or consume', async () => {
    const { instance } = await fixture();
    const clock = vi.spyOn(Date, 'now');
    const before = Date.now();
    clock.mockReturnValue(before);
    const original = cryptoApi.buildSdJwtPresentation;
    vi.spyOn(cryptoApi, 'buildSdJwtPresentation').mockImplementation(async (...args) => {
      const result = await original(...args);
      clock.mockReturnValue(before + 60_001);
      return result;
    });
    expect(Boolean(await present(instance, 'prepared-expiry'))).toBe(false);
    expect((await instance.getCredentials()).find(c => c.id === ID)?.consumedAt).toBeUndefined();
  });

  it('expiry during committed consumption leaves a tombstone but releases no proof', async () => {
    const { instance } = await fixture();
    const clock = vi.spyOn(Date, 'now');
    const before = Date.now();
    clock.mockReturnValue(before);
    const original = BrowserIndexedDBAdapter.prototype.replaceUnconsumed;
    vi.spyOn(BrowserIndexedDBAdapter.prototype, 'replaceUnconsumed').mockImplementation(async function (this: BrowserIndexedDBAdapter, ...args) {
      const result = await original.apply(this, args);
      clock.mockReturnValue(before + 60_001);
      return result;
    });
    expect(Boolean(await present(instance, 'commit-expiry'))).toBe(false);
    expect((await instance.getCredentials()).find(c => c.id === ID)?.consumedAt).toBeTruthy();
    expect(Boolean(await instance.getSdJwtVc(ID))).toBe(false);
  });

  it('authorization changed during preparation cannot release the initially prepared claims', async () => {
    const { instance } = await fixture();
    let capsule: DecisionCapsule;
    const original = cryptoApi.buildSdJwtPresentation;
    vi.spyOn(cryptoApi, 'buildSdJwtPresentation').mockImplementation(async (...args) => {
      const result = await original(...args);
      capsule.authorized_requirements[0].allowed_claims = ['dummy'];
      return result;
    });
    expect(Boolean(await present(instance, 'changed', c => { capsule = c; }))).toBe(false);
    expect((await instance.getCredentials()).find(c => c.id === ID)?.consumedAt).toBeUndefined();
  });

  it('explicitly reusable credential remains reusable and is not marked consumed', async () => {
    const { instance } = await fixture(false);
    expect(Boolean(await present(instance, 'one'))).toBe(true);
    expect(Boolean(await present(instance, 'two'))).toBe(true);
    expect((await instance.getCredentials()).find(c => c.id === ID)?.consumedAt).toBeUndefined();
    expect(Boolean(await instance.getSdJwtVc(ID))).toBe(true);
  });

  it('failed preparation releases nothing and does not report delivery or consume', async () => {
    const { instance } = await fixture();
    const builder = vi.spyOn(cryptoApi, 'buildSdJwtPresentation')
      .mockRejectedValueOnce(new Error('synthetic preparation failure'));
    await expect(present(instance, 'failed')).rejects.toThrow('synthetic preparation failure');
    expect((await instance.getCredentials()).find(c => c.id === ID)?.consumedAt).toBeUndefined();
    expect(instance.getRecentAuditLogs(50).some(e => e.action === 'VP_SENT')).toBe(false);
    builder.mockRestore();
    expect(Boolean(await present(instance, 'retry'))).toBe(true);
  });
});
