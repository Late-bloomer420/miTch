/* global btoa, crypto, TextEncoder */
/**
 * Bidirectional SD-JWT VC + KB-JWT cross-verification tests (SL-4):
 * - Direction 1: Worker WebCrypto issuer (`issueDemoSdJwtCredential`)
 *   -> verified by canonical `@askmi/oid4vp` (`validateSDJWTPresentation`) &
 *      `@askmi/shared-crypto` (`buildSdJwtPresentation`, `createKeyBindingJWT`).
 * - Direction 2: Canonical `@askmi/shared-crypto` issuer & holder
 *   (`createSDJWTDisclosures`, `issueSDJWTVC`, `buildCNFClaim`, `buildSdJwtPresentation`)
 *   -> verified by Worker WebCrypto verifier (`verifySdJwtPresentationWebCrypto`).
 *
 * Uses throwaway runtime ECDSA P-256 keys only — zero static/real key material.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildCNFClaim,
  buildSdJwtPresentation,
  createKeyBindingJWT,
  createSDJWTDisclosures,
  issueSDJWTVC,
} from '@askmi/shared-crypto';
import { buildOID4VPRequest, validateSDJWTPresentation } from '@askmi/oid4vp';
import {
  ACTIVE_ISSUER_KID,
  AGE_VCT,
  checkStatusIndex,
  issueDemoSdJwtCredential,
  verifySdJwtPresentationWebCrypto,
} from '../dist/test-exports.js';

const BASE = 'https://askmi-live-api.askmi.workers.dev';
const ISSUER_DID = 'did:web:askmi-live-api.askmi.workers.dev';
const VERIFIER_DID = 'did:web:askmi-live-api.askmi.workers.dev:verifier';

function b64uEncodeJson(value) {
  const bytes = new TextEncoder().encode(JSON.stringify(value));
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function generateThrowawayP256Pair() {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ]);
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  return {
    pair,
    privateJwkJson: JSON.stringify({
      kty: privateJwk.kty,
      crv: privateJwk.crv,
      x: privateJwk.x,
      y: privateJwk.y,
      d: privateJwk.d,
    }),
    publicJwk: {
      kty: publicJwk.kty,
      crv: publicJwk.crv,
      x: publicJwk.x,
      y: publicJwk.y,
    },
  };
}

function makeSubmission(request) {
  return {
    id: 'sub-cross-verify',
    definition_id: request.presentation_definition.id,
    descriptor_map: request.presentation_definition.input_descriptors.map((desc) => ({
      id: desc.id,
      format: 'sd-jwt',
      path: '$',
    })),
  };
}

// ── Direction 1: Worker issues -> @askmi/oid4vp + @askmi/shared-crypto verify ──

test('Cross-verify D1 (valid): Worker-issued SD-JWT VC verifies with @askmi/oid4vp and @askmi/shared-crypto', async () => {
  const issuer = await generateThrowawayP256Pair();
  const holder = await generateThrowawayP256Pair();

  const issued = await issueDemoSdJwtCredential({
    rawSecret: issuer.privateJwkJson,
    baseUrl: BASE,
    issuerDid: ISSUER_DID,
    holderJwk: holder.publicJwk,
    profile: 'adult',
  });
  assert.equal(issued.ok, true);

  const { request, nonce } = buildOID4VPRequest({
    verifierClientId: VERIFIER_DID,
    redirectUri: `${BASE}/askmi/connect/sessions/cross-verify/presentation`,
    scenarioId: 'liquor-store',
  });

  const { vpToken } = await buildSdJwtPresentation(
    issued.body.credential,
    ['age'],
    holder.pair.privateKey,
    { aud: request.client_id, nonce }
  );

  const verified = await validateSDJWTPresentation({
    vpTokenString: vpToken,
    presentationSubmission: makeSubmission(request),
    request,
    issuerPublicKey: issuer.pair.publicKey,
    checkRevocation: false,
    checkTrust: false,
  });

  assert.equal(
    verified.ok,
    true,
    `Expected valid cross-verify, got: ${verified.errors.join('; ')}`
  );
  assert.deepEqual(verified.errors, []);
  assert.equal(verified.disclosedClaims?.age, 24);
  assert.equal(verified.disclosedClaims?.dateOfBirth, undefined);
  assert.equal(verified.disclosedClaims?.isOver18, undefined);
});

test('Cross-verify D1 (negative): @askmi/oid4vp rejects tampered disclosure on Worker-issued SD-JWT VC', async () => {
  const issuer = await generateThrowawayP256Pair();
  const holder = await generateThrowawayP256Pair();

  const issued = await issueDemoSdJwtCredential({
    rawSecret: issuer.privateJwkJson,
    baseUrl: BASE,
    issuerDid: ISSUER_DID,
    holderJwk: holder.publicJwk,
    profile: 'adult',
  });
  assert.equal(issued.ok, true);

  const { request, nonce } = buildOID4VPRequest({
    verifierClientId: VERIFIER_DID,
    redirectUri: `${BASE}/askmi/connect/sessions/cross-verify/presentation`,
    scenarioId: 'liquor-store',
  });

  const issuerJwt = issued.body.credential.split('~')[0];
  const forgedDisclosure = b64uEncodeJson(['forged-salt-123456', 'age', 99]);
  const tamperedSdJwt = `${issuerJwt}~${forgedDisclosure}~`;
  // Re-sign KB-JWT over the tampered SD-JWT so sd_hash passes and disclosure verification is isolated.
  const kbJwt = await createKeyBindingJWT(
    { aud: request.client_id, nonce, sdJwtWithDisclosures: tamperedSdJwt },
    holder.pair.privateKey
  );

  const verified = await validateSDJWTPresentation({
    vpTokenString: `${tamperedSdJwt}${kbJwt}`,
    presentationSubmission: makeSubmission(request),
    request,
    issuerPublicKey: issuer.pair.publicKey,
    checkRevocation: false,
    checkTrust: false,
  });

  assert.equal(verified.ok, false);
  assert.ok(
    verified.errors.includes('Invalid SD-JWT disclosure'),
    `Expected 'Invalid SD-JWT disclosure', got: ${JSON.stringify(verified.errors)}`
  );
});

test('Cross-verify D1 (negative): @askmi/oid4vp rejects wrong sd_hash on Worker-issued SD-JWT VC', async () => {
  const issuer = await generateThrowawayP256Pair();
  const holder = await generateThrowawayP256Pair();

  const issued = await issueDemoSdJwtCredential({
    rawSecret: issuer.privateJwkJson,
    baseUrl: BASE,
    issuerDid: ISSUER_DID,
    holderJwk: holder.publicJwk,
    profile: 'adult',
  });
  assert.equal(issued.ok, true);

  const { request, nonce } = buildOID4VPRequest({
    verifierClientId: VERIFIER_DID,
    redirectUri: `${BASE}/askmi/connect/sessions/cross-verify/presentation`,
    scenarioId: 'liquor-store',
  });

  const { vpToken } = await buildSdJwtPresentation(
    issued.body.credential,
    ['age'],
    holder.pair.privateKey,
    { aud: request.client_id, nonce }
  );

  const parts = vpToken.split('~');
  const sdJwtWithDisclosures = `${parts.slice(0, -1).join('~')}~`;
  // Sign KB-JWT over issuerJwt~ (without the disclosure) so aud/nonce/sig pass and sd_hash fails.
  const wrongHashKbJwt = await createKeyBindingJWT(
    { aud: request.client_id, nonce, sdJwtWithDisclosures: `${parts[0]}~` },
    holder.pair.privateKey
  );

  const verified = await validateSDJWTPresentation({
    vpTokenString: `${sdJwtWithDisclosures}${wrongHashKbJwt}`,
    presentationSubmission: makeSubmission(request),
    request,
    issuerPublicKey: issuer.pair.publicKey,
    checkRevocation: false,
    checkTrust: false,
  });

  assert.equal(verified.ok, false);
  assert.ok(
    verified.errors.includes('sd_hash does not match SD-JWT'),
    `Expected 'sd_hash does not match SD-JWT', got: ${JSON.stringify(verified.errors)}`
  );
});

// ── Direction 2: @askmi/shared-crypto issues & presents -> Worker verifies ────

async function issueCanonicalCredentialAndPresentation(issuerPair, holderPair, opts) {
  const nowSec = Math.floor(Date.now() / 1000);
  const { _sd, disclosures } = await createSDJWTDisclosures({
    age: 24,
    dateOfBirth: '2000-01-01',
    isOver18: true,
  });
  const cnf = await buildCNFClaim(holderPair.publicKey);
  const issuerJwt = await issueSDJWTVC(
    {
      iss: ISSUER_DID,
      vct: AGE_VCT,
      iat: nowSec,
      exp: nowSec + 3600,
      cnf,
      status: { status_list: { idx: 0, uri: `${BASE}/status-list/1` } },
      _sd,
    },
    issuerPair.privateKey,
    { kid: ACTIVE_ISSUER_KID }
  );
  const sdJwtVc = `${issuerJwt}~${disclosures.join('~')}~`;
  const { vpToken } = await buildSdJwtPresentation(sdJwtVc, ['age'], holderPair.privateKey, {
    aud: opts.aud,
    nonce: opts.nonce,
  });
  return { issuerJwt, sdJwtVc, vpToken };
}

test('Cross-verify D2 (valid): @askmi/shared-crypto SD-JWT VC + presentation verifies with Worker WebCrypto verifier', async () => {
  const issuer = await generateThrowawayP256Pair();
  const holder = await generateThrowawayP256Pair();
  const nonce = 'cross-verify-nonce-valid-001';

  const { vpToken } = await issueCanonicalCredentialAndPresentation(issuer.pair, holder.pair, {
    aud: VERIFIER_DID,
    nonce,
  });

  const verified = await verifySdJwtPresentationWebCrypto({
    vpTokenString: vpToken,
    issuerPublicKey: issuer.pair.publicKey,
    expectedAud: VERIFIER_DID,
    expectedNonce: nonce,
    expectedVct: AGE_VCT,
    expectedKid: ACTIVE_ISSUER_KID,
    expectedStatusListUri: `${BASE}/status-list/1`,
    checkRevocation: true,
    checkStatusIndex,
  });

  assert.equal(
    verified.ok,
    true,
    `Expected valid cross-verify, got: ${verified.errors.join('; ')}`
  );
  assert.deepEqual(verified.errors, []);
  assert.equal(verified.disclosedClaims?.age, 24);
  assert.equal(verified.disclosedClaims?.dateOfBirth, undefined);
  assert.equal(verified.disclosedClaims?.isOver18, undefined);
});

test('Cross-verify D2 (negative): Worker WebCrypto verifier rejects tampered disclosure from @askmi/shared-crypto credential', async () => {
  const issuer = await generateThrowawayP256Pair();
  const holder = await generateThrowawayP256Pair();
  const nonce = 'cross-verify-nonce-tampered-disc-002';

  const { issuerJwt } = await issueCanonicalCredentialAndPresentation(issuer.pair, holder.pair, {
    aud: VERIFIER_DID,
    nonce,
  });

  const forgedDisclosure = b64uEncodeJson(['forged-salt-abcdef', 'age', 99]);
  const tamperedSdJwt = `${issuerJwt}~${forgedDisclosure}~`;
  const kbJwt = await createKeyBindingJWT(
    { aud: VERIFIER_DID, nonce, sdJwtWithDisclosures: tamperedSdJwt },
    holder.pair.privateKey
  );

  const verified = await verifySdJwtPresentationWebCrypto({
    vpTokenString: `${tamperedSdJwt}${kbJwt}`,
    issuerPublicKey: issuer.pair.publicKey,
    expectedAud: VERIFIER_DID,
    expectedNonce: nonce,
    expectedVct: AGE_VCT,
    expectedKid: ACTIVE_ISSUER_KID,
    expectedStatusListUri: `${BASE}/status-list/1`,
    checkRevocation: true,
    checkStatusIndex,
  });

  assert.equal(verified.ok, false);
  assert.ok(
    verified.errors.includes('Disclosed claim digest not present in issuer-signed _sd'),
    `Expected _sd digest rejection, got: ${JSON.stringify(verified.errors)}`
  );
});

test('Cross-verify D2 (negative): Worker WebCrypto verifier rejects wrong sd_hash on @askmi/shared-crypto presentation', async () => {
  const issuer = await generateThrowawayP256Pair();
  const holder = await generateThrowawayP256Pair();
  const nonce = 'cross-verify-nonce-wrong-sdhash-003';

  const { vpToken } = await issueCanonicalCredentialAndPresentation(issuer.pair, holder.pair, {
    aud: VERIFIER_DID,
    nonce,
  });

  const parts = vpToken.split('~');
  const sdJwtWithDisclosures = `${parts.slice(0, -1).join('~')}~`;
  const wrongHashKbJwt = await createKeyBindingJWT(
    { aud: VERIFIER_DID, nonce, sdJwtWithDisclosures: `${parts[0]}~` },
    holder.pair.privateKey
  );

  const verified = await verifySdJwtPresentationWebCrypto({
    vpTokenString: `${sdJwtWithDisclosures}${wrongHashKbJwt}`,
    issuerPublicKey: issuer.pair.publicKey,
    expectedAud: VERIFIER_DID,
    expectedNonce: nonce,
    expectedVct: AGE_VCT,
    expectedKid: ACTIVE_ISSUER_KID,
    expectedStatusListUri: `${BASE}/status-list/1`,
    checkRevocation: true,
    checkStatusIndex,
  });

  assert.equal(verified.ok, false);
  assert.ok(
    verified.errors.includes('sd_hash does not match SD-JWT'),
    `Expected sd_hash mismatch rejection, got: ${JSON.stringify(verified.errors)}`
  );
});
