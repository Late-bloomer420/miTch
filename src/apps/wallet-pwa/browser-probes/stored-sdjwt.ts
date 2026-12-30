// Test-only Vite page. Never deploy this page or use real holder data.
// Directly exercises the production service and native browser primitives.
import { WalletService } from '../src/services/WalletService';
import { walletDatabaseName } from '../src/runtime';
import * as cryptoApi from '@askmi/shared-crypto';
import type { DecisionCapsule } from '@askmi/shared-types';

const PIN = 'test-pin-1234';
const SALT = 'test-salt-for-unit-tests-v1';
const LOCK = walletDatabaseName + ':credential-key-pair';
const MARKER = 'synthetic-withheld-marker';
const keys = () => crypto.subtle.generateKey(
  { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']
);
const wallet = new WalletService();
let releaseLock: (() => void) | undefined;
let lockTask: Promise<unknown> | undefined;

async function fixture(id: string, singleUse = true) {
  const issuer = await keys();
  const holder = await keys();
  const { _sd, disclosures } = await cryptoApi.createSDJWTDisclosures({
    age_over_18: true, dummy: MARKER,
  });
  const now = Math.floor(Date.now() / 1000);
  const jwt = await cryptoApi.issueSDJWTVC({
    iss: 'https://synthetic.invalid', vct: 'urn:synthetic:age', iat: now,
    exp: now + 3600, cnf: { jwk: await crypto.subtle.exportKey('jwk', holder.publicKey) }, _sd,
  }, issuer.privateKey);
  const valid = (await cryptoApi.validateSDJWTVC(jwt, issuer.publicKey)).ok;
  if (!valid) throw new Error('Fixture signature invalid');
  await wallet.addSdJwtVc(
    id, jwt + '~' + disclosures.join('~') + '~',
    await crypto.subtle.exportKey('jwk', holder.privateKey),
    { singleUse, claimProfile: 'age-over-18-v1' }
  );
}
async function present(id: string, nonce: string, ttlMs = 60_000) {
  const capsule: DecisionCapsule = {
    verdict: 'ALLOW', decision_id: 'synthetic-' + nonce,
    request_hash: 'test-request', policy_hash: 'test-policy', verifier_did: 'did:v',
    nonce, risk_level: 'LOW', requires_presence: false,
    expires_at: new Date(Date.now() + ttlMs).toISOString(),
    authorized_requirements: [{
      selected_credential_id: id, allowed_claims: ['age_over_18'],
      proven_claims: [], credential_type: 'test', issuer_trust_refs: [],
    }],
  };
  try {
    const result = await wallet.presentStoredSdJwtVc(id, ['age_over_18', 'dummy'], { aud: 'did:v', nonce }, capsule);
    const audit = JSON.stringify(wallet.getRecentAuditLogs(50));
    // Never return the raw credential, proof, key, or audit payload to the runner.
    if (!result) return { released: false, error: null, noFalseDelivery: !audit.includes('"VP_SENT"'), rawAbsent: !audit.includes(MARKER) };
    const pieces = result.vpToken.split('~');
    const names = pieces.slice(1, -1).filter(Boolean).map(s =>
      JSON.parse(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')))[1]
    );
    return {
      released: true, error: null,
      allowedOnly: JSON.stringify(result.disclosedClaims) === '{"age_over_18":true}' &&
        JSON.stringify(names) === '["age_over_18"]',
      keyBoundShape: pieces[0].split('.').length === 3 && pieces.at(-1)?.split('.').length === 3,
      noFalseDelivery: !audit.includes('"VP_SENT"'),
      rawAbsent: !audit.includes(MARKER) && !audit.includes(result.vpToken) && !audit.includes(pieces[0]),
    };
  } catch (error) {
    // Redact the error message: only a stable error CLASS is recorded.
    return { released: false, error: error instanceof Error ? error.name : 'Unknown' };
  }
}
async function state(id: string) {
  const record = (await wallet.getCredentials()).find(c => c.id === id);
  return { consumed: Boolean(record?.consumedAt), storedProofReadable: Boolean(await wallet.getSdJwtVc(id)) };
}
async function hold() {
  if (lockTask) throw new Error('Already holding test guard');
  await new Promise<void>((ready, reject) => {
    lockTask = navigator.locks.request(LOCK, async () => {
      ready();
      await new Promise<void>(resolve => { releaseLock = resolve; });
    }).catch(reject);
  });
}
async function unlock() {
  releaseLock?.();
  await lockTask;
  releaseLock = undefined;
  lockTask = undefined;
}
async function pending() {
  return (await navigator.locks.query()).pending?.filter(lock => lock.name === LOCK).length ?? 0;
}
const probe = {
  initialize: () => wallet.initialize(PIN, SALT),
  fixture, present, state, hold, unlock, pending,
  native: () => ({
    secureContext: isSecureContext,
    indexedDB: Object.prototype.toString.call(indexedDB) === '[object IDBFactory]',
    webLocks: Object.prototype.toString.call(navigator.locks) === '[object LockManager]',
    subtle: Boolean(crypto.subtle),
    database: walletDatabaseName,
  }),
};
declare global { interface Window { sdjwtProbe: typeof probe } }
window.sdjwtProbe = probe;
document.querySelector('#status')!.textContent = 'Synthetic test harness ready';
