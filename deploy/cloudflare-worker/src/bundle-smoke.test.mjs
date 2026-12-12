/* global atob, btoa, console, crypto, Request, TextEncoder */
import test from 'node:test';
import assert from 'node:assert/strict';
import workerDefault, {
  checkStatusIndex,
  handleWorkerRequest,
  verifySdJwtPresentationWebCrypto,
} from '../dist/worker.js';

const BASE = 'https://askmi-live-api.askmi.workers.dev';
const ORIGIN = 'https://late-bloomer420.github.io';

class MemoryKV {
  constructor() {
    this.map = new Map();
  }
  async get(k) {
    return this.map.get(k) ?? null;
  }
  async put(k, v) {
    this.map.set(k, v);
  }
  async delete(k) {
    this.map.delete(k);
  }
}

function makeEnv() {
  return {
    SESSIONS: new MemoryKV(),
    PUBLIC_BASE_URL: BASE,
    WALLET_BASE_URL: 'https://late-bloomer420.github.io/miTch/',
  };
}

function b64urlBytes(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlJson(obj) {
  return b64urlBytes(new TextEncoder().encode(JSON.stringify(obj)));
}

function decodeDisclosure(encoded) {
  const norm = encoded.replace(/-/g, '+').replace(/_/g, '/');
  const padded = norm.padEnd(norm.length + ((4 - (norm.length % 4)) % 4), '=');
  return JSON.parse(atob(padded));
}

async function createBrowserKbJwt({ aud, nonce, sdJwtWithDisclosures }, privateKey) {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(sdJwtWithDisclosures)
  );
  const sdHash = b64urlBytes(new Uint8Array(digest));
  const header = b64urlJson({ alg: 'ES256', typ: 'kb+jwt' });
  const payload = b64urlJson({
    aud,
    nonce,
    iat: Math.floor(Date.now() / 1000),
    sd_hash: sdHash,
  });
  const signingInput = `${header}.${payload}`;
  const sigBuf = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    new TextEncoder().encode(signingInput)
  );
  return `${signingInput}.${b64urlBytes(new Uint8Array(sigBuf))}`;
}

async function generateHolder() {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ]);
  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  return { privateKey: pair.privateKey, publicJwk };
}

async function runFullFlow(env, profile) {
  const holder = await generateHolder();
  const issueRes = await workerDefault.fetch(
    new Request(`${BASE}/credential`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({ proof: { jwk: holder.publicJwk }, profile }),
    }),
    env
  );
  assert.equal(issueRes.status, 200);
  const { credential } = await issueRes.json();

  const createRes = await workerDefault.fetch(
    new Request(`${BASE}/askmi/connect/sessions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({ policyId: 'age-liquor-store-v1' }),
    }),
    env
  );
  assert.equal(createRes.status, 201);
  const created = await createRes.json();

  const reqRes = await workerDefault.fetch(
    new Request(`${BASE}/askmi/connect/sessions/${created.sessionId}/request`, {
      headers: { Origin: ORIGIN },
    }),
    env
  );
  assert.equal(reqRes.status, 200);
  const { authRequest } = await reqRes.json();

  const parts = credential.split('~').filter(Boolean);
  const issuerJwt = parts[0];
  const ageDisclosure = parts.slice(1).find((d) => decodeDisclosure(d)[1] === 'age');
  assert.ok(ageDisclosure, 'age disclosure must be present');

  const sdJwtWithDisclosures = `${issuerJwt}~${ageDisclosure}~`;
  const kbJwt = await createBrowserKbJwt(
    { aud: authRequest.client_id, nonce: authRequest.nonce, sdJwtWithDisclosures },
    holder.privateKey
  );
  const vpToken = `${sdJwtWithDisclosures}${kbJwt}`;

  const submitRes = await workerDefault.fetch(
    new Request(`${BASE}/askmi/connect/sessions/${created.sessionId}/presentation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({
        vp_token: vpToken,
        state: created.sessionId,
        presentation_submission: {
          id: `sub-${created.sessionId}`,
          definition_id: authRequest.presentation_definition.id,
          descriptor_map: [{ id: 'age-credential', format: 'sd-jwt', path: '$' }],
        },
      }),
    }),
    env
  );
  return {
    sessionId: created.sessionId,
    submitRes,
    body: await submitRes.json(),
    vpToken,
    authRequest,
  };
}

test('health, JWKS, DID doc, and CORS fail-closed', async () => {
  const env = makeEnv();
  const hRes = await handleWorkerRequest(
    new Request(`${BASE}/health`, { headers: { Origin: ORIGIN } }),
    env
  );
  assert.equal(hRes.status, 200);
  assert.equal(hRes.headers.get('Access-Control-Allow-Origin'), ORIGIN);
  const h = await hRes.json();
  assert.equal(h.status, 'ok');
  assert.equal(h.issuerDid, 'did:web:askmi-live-api.askmi.workers.dev');

  const jwksRes = await handleWorkerRequest(new Request(`${BASE}/.well-known/jwks.json`), env);
  assert.equal(jwksRes.status, 200);
  const jwks = await jwksRes.json();
  assert.equal(jwks.keys[0].alg, 'ES256');

  const evilRes = await handleWorkerRequest(
    new Request(`${BASE}/health`, { headers: { Origin: 'https://evil.example' } }),
    env
  );
  assert.equal(evilRes.status, 403);
});

test('adult real SD-JWT + browser WebCrypto KB-JWT -> CONFIRMED + replay blocked (409)', async () => {
  const env = makeEnv();
  const { sessionId, submitRes, body, vpToken, authRequest } = await runFullFlow(env, 'adult');
  assert.equal(submitRes.status, 200);
  assert.equal(body.status, 'verified');
  assert.equal(body.outcome, 'CONFIRMED');
  assert.equal(body.result.eligible, true);

  const replayRes = await workerDefault.fetch(
    new Request(`${BASE}/askmi/connect/sessions/${sessionId}/presentation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({
        vp_token: vpToken,
        presentation_submission: {
          id: 'sub-replay',
          definition_id: authRequest.presentation_definition.id,
          descriptor_map: [{ id: 'age-credential', format: 'sd-jwt', path: '$' }],
        },
      }),
    }),
    env
  );
  assert.equal(replayRes.status, 409);
});

test('minor (age 16) real SD-JWT -> NOT_ELIGIBLE', async () => {
  const env = makeEnv();
  const { submitRes, body } = await runFullFlow(env, 'minor');
  assert.equal(submitRes.status, 403);
  assert.equal(body.outcome, 'NOT_ELIGIBLE');
  assert.equal(body.error.category, 'NOT_ELIGIBLE');
});

test('revoked (#42) real SD-JWT -> UNVERIFIABLE', async () => {
  const env = makeEnv();
  const { submitRes, body } = await runFullFlow(env, 'revoked');
  assert.equal(submitRes.status, 403);
  assert.equal(body.outcome, 'UNVERIFIABLE');
  assert.equal(body.error.category, 'UNVERIFIABLE');
});

test('nonce-verified user decline -> CANCELLED', async () => {
  const env = makeEnv();
  const createRes = await workerDefault.fetch(
    new Request(`${BASE}/askmi/connect/sessions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({ policyId: 'age-liquor-store-v1' }),
    }),
    env
  );
  const { sessionId } = await createRes.json();
  const { authRequest } = await (
    await workerDefault.fetch(
      new Request(`${BASE}/askmi/connect/sessions/${sessionId}/request`),
      env
    )
  ).json();
  const cancelRes = await workerDefault.fetch(
    new Request(`${BASE}/askmi/connect/sessions/${sessionId}/cancel`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({ state: sessionId, nonce: authRequest.nonce }),
    }),
    env
  );
  assert.equal(cancelRes.status, 200);
  const body = await cancelRes.json();
  assert.equal(body.outcome, 'CANCELLED');
  assert.equal(body.error.code, 'USER_CANCELLED');
});

test('positive-list logging redacts session IDs on cors_denied and raw error messages on unhandled errors', async () => {
  const env = makeEnv();
  const capturedLogs = [];
  const capturedErrors = [];
  const origLog = console.log;
  const origError = console.error;
  console.log = (...args) => capturedLogs.push(args.join(' '));
  console.error = (...args) => capturedErrors.push(args.join(' '));
  try {
    const corsSessionRes = await workerDefault.fetch(
      new Request(`${BASE}/askmi/connect/sessions/askmi_sess_secret-leak-123/presentation`, {
        method: 'POST',
        headers: { Origin: 'https://evil.example' },
      }),
      env
    );
    assert.equal(corsSessionRes.status, 403);

    const corsUnknownRes = await workerDefault.fetch(
      new Request(`${BASE}/secret-token-xyz/private`, {
        method: 'GET',
        headers: { Origin: 'https://evil.example' },
      }),
      env
    );
    assert.equal(corsUnknownRes.status, 403);

    const brokenEnv = {
      ...env,
      SESSIONS: {
        async get() {
          throw new Error('sensitive-session-999-token-in-message');
        },
        async put() {},
        async delete() {},
      },
    };
    const errRes = await workerDefault.fetch(new Request(`${BASE}/health`), brokenEnv);
    assert.equal(errRes.status, 500);
  } finally {
    console.log = origLog;
    console.error = origError;
  }

  const parsedLogs = capturedLogs.map((line) => JSON.parse(line));
  assert.equal(parsedLogs[0].event, 'cors_denied');
  assert.equal(parsedLogs[0].path, '/askmi/connect/sessions/:id/presentation');
  assert.equal(parsedLogs[1].event, 'cors_denied');
  assert.equal(parsedLogs[1].path, '<unmatched>');
  assert.ok(!capturedLogs.join('\n').includes('secret-leak-123'));
  assert.ok(!capturedLogs.join('\n').includes('secret-token-xyz'));

  assert.equal(capturedErrors.length, 1);
  const parsedErr = JSON.parse(capturedErrors[0]);
  assert.equal(parsedErr.event, 'unhandled_worker_error');
  assert.equal(parsedErr.route, '/health');
  assert.equal(parsedErr.errorClass, 'INTERNAL_ERROR');
  assert.equal(parsedErr.error, undefined);
  assert.ok(!capturedErrors[0].includes('sensitive-session-999-token-in-message'));
});

test('/health exposes CF_VERSION_METADATA deployment fields when bound', async () => {
  const env = {
    ...makeEnv(),
    CF_VERSION_METADATA: {
      id: 'ver-test-uuid-123',
      tag: 'test-commit-sha',
      timestamp: '2026-12-12T00:00:00Z',
    },
  };
  const res = await workerDefault.fetch(new Request(`${BASE}/health`), env);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.deepEqual(body.deployment, {
    versionId: 'ver-test-uuid-123',
    tag: 'test-commit-sha',
    timestamp: '2026-12-12T00:00:00Z',
  });
});

async function signJwtWithKey(header, payload, privateKey) {
  const h = b64urlJson(header);
  const p = b64urlJson(payload);
  const signingInput = `${h}.${p}`;
  const sigBuf = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    new TextEncoder().encode(signingInput)
  );
  return `${signingInput}.${b64urlBytes(new Uint8Array(sigBuf))}`;
}

async function sha256B64(input) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return b64urlBytes(new Uint8Array(digest));
}

async function createSessionWithRequest(env) {
  const createRes = await workerDefault.fetch(
    new Request(`${BASE}/askmi/connect/sessions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({ policyId: 'age-liquor-store-v1' }),
    }),
    env
  );
  assert.equal(createRes.status, 201);
  const { sessionId } = await createRes.json();
  const reqRes = await workerDefault.fetch(
    new Request(`${BASE}/askmi/connect/sessions/${sessionId}/request`, {
      headers: { Origin: ORIGIN },
    }),
    env
  );
  const { authRequest } = await reqRes.json();
  return { sessionId, authRequest };
}

async function loadIssuerPrivateKey(env) {
  // Ensure issuer key is initialized via /health
  await workerDefault.fetch(new Request(`${BASE}/health`), env);
  const stored = JSON.parse(await env.SESSIONS.get('issuer:ecdsa-p256:key-1'));
  return crypto.subtle.importKey(
    'jwk',
    stored.privateJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
}

async function submitVp(env, sessionId, authRequest, vpToken) {
  const res = await workerDefault.fetch(
    new Request(`${BASE}/askmi/connect/sessions/${sessionId}/presentation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({
        vp_token: vpToken,
        state: sessionId,
        presentation_submission: {
          id: 'sub-neg',
          definition_id: authRequest.presentation_definition.id,
          descriptor_map: [{ id: 'age-credential', format: 'sd-jwt', path: '$' }],
        },
      }),
    }),
    env
  );
  return { status: res.status, body: await res.json() };
}

async function buildCraftedPresentation(env, overrides = {}) {
  const issuerPrivateKey = await loadIssuerPrivateKey(env);
  const holder = await generateHolder();
  const { sessionId, authRequest } = await createSessionWithRequest(env);

  const ageDisc1 = b64urlJson(['salt-1', 'age', 24]);
  const ageDisc2 = b64urlJson(['salt-2', 'age', 24]);
  const disclosures = overrides.disclosures ?? [ageDisc1];
  const sdList = await Promise.all((overrides.sdDisclosures ?? disclosures).map(sha256B64));
  const nowSec = Math.floor(Date.now() / 1000);

  const vcHeader = {
    alg: 'ES256',
    typ: 'vc+sd-jwt',
    kid: 'key-1',
    ...(overrides.vcHeader ?? {}),
  };
  const vcPayload = {
    _sd_alg: 'sha-256',
    iss: 'did:web:askmi-live-api.askmi.workers.dev',
    vct: 'https://askmi.demo/vct/age-credential',
    iat: nowSec,
    exp: nowSec + 3600,
    cnf: {
      jwk: {
        kty: holder.publicJwk.kty,
        crv: holder.publicJwk.crv,
        x: holder.publicJwk.x,
        y: holder.publicJwk.y,
        alg: 'ES256',
      },
    },
    _sd: sdList,
    ...(overrides.vcPayload ?? {}),
  };
  if (overrides.omitExp) delete vcPayload.exp;

  let issuerJwt = await signJwtWithKey(vcHeader, vcPayload, issuerPrivateKey);
  if (overrides.tamperSig) {
    const parts = issuerJwt.split('.');
    const flipped = parts[2][0] === 'A' ? 'B' : 'A';
    issuerJwt = `${parts[0]}.${parts[1]}.${flipped}${parts[2].slice(1)}`;
  }
  if (overrides.corruptSigBase64) {
    const parts = issuerJwt.split('.');
    issuerJwt = `${parts[0]}.${parts[1]}.!!!not-base64!!!`;
  }

  const sdJwtWithDisclosures = `${issuerJwt}~${disclosures.join('~')}~`;
  const kbJwt = await createBrowserKbJwt(
    {
      aud: overrides.kbAud ?? authRequest.client_id,
      nonce: overrides.kbNonce ?? authRequest.nonce,
      sdJwtWithDisclosures,
    },
    holder.privateKey
  );
  return {
    sessionId,
    authRequest,
    vpToken: `${sdJwtWithDisclosures}${kbJwt}`,
    ageDisc1,
    ageDisc2,
  };
}

test('POST /credential rejects dateOfBirth, unknown fields, missing/unknown profile, and accepts wallet credential_definition', async () => {
  const env = makeEnv();
  const holder = await generateHolder();

  const cases = [
    {
      name: 'dateOfBirth rejected (S5)',
      payload: { proof: { jwk: holder.publicJwk }, profile: 'adult', dateOfBirth: '1990-01-01' },
      expectedError: 'unknown_field',
    },
    {
      name: 'unknown top-level field rejected',
      payload: { proof: { jwk: holder.publicJwk }, profile: 'adult', extra: true },
      expectedError: 'unknown_field',
    },
    {
      name: 'missing profile rejected (no default to adult)',
      payload: { proof: { jwk: holder.publicJwk } },
      expectedError: 'invalid_profile',
    },
    {
      name: 'unknown profile rejected',
      payload: { proof: { jwk: holder.publicJwk }, profile: 'superadmin' },
      expectedError: 'invalid_profile',
    },
    {
      name: 'invalid credential_definition rejected',
      payload: {
        proof: { jwk: holder.publicJwk },
        profile: 'adult',
        credential_definition: { type: ['OtherCredential'] },
      },
      expectedError: 'invalid_credential_definition',
    },
  ];

  for (const tc of cases) {
    const res = await workerDefault.fetch(
      new Request(`${BASE}/credential`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify(tc.payload),
      }),
      env
    );
    assert.equal(res.status, 400, tc.name);
    const body = await res.json();
    assert.equal(body.error, tc.expectedError, tc.name);
  }

  // Valid wallet-pwa payload with standard credential_definition succeeds
  const validWalletRes = await workerDefault.fetch(
    new Request(`${BASE}/credential`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({
        proof: { jwk: holder.publicJwk },
        profile: 'adult',
        credential_definition: { type: ['VerifiableCredential', 'AgeCredential'] },
      }),
    }),
    env
  );
  assert.equal(validWalletRes.status, 200);
});

test('negative crypto checks: tampered signature, wrong aud, wrong nonce, and no raw exception leak', async () => {
  const env = makeEnv();

  const tampered = await buildCraftedPresentation(env, { tamperSig: true });
  const rTampered = await submitVp(env, tampered.sessionId, tampered.authRequest, tampered.vpToken);
  assert.equal(rTampered.status, 403);
  assert.equal(rTampered.body.outcome, 'UNVERIFIABLE');
  assert.equal(rTampered.body.error.code, 'SIGNATURE_INVALID');

  const wrongAud = await buildCraftedPresentation(env, { kbAud: 'did:web:other-verifier.example' });
  const rAud = await submitVp(env, wrongAud.sessionId, wrongAud.authRequest, wrongAud.vpToken);
  assert.equal(rAud.status, 403);
  assert.equal(rAud.body.outcome, 'UNVERIFIABLE');
  assert.equal(rAud.body.error.code, 'WRONG_AUDIENCE');

  const wrongNonce = await buildCraftedPresentation(env, { kbNonce: 'wrong-nonce-value' });
  const rNonce = await submitVp(
    env,
    wrongNonce.sessionId,
    wrongNonce.authRequest,
    wrongNonce.vpToken
  );
  assert.equal(rNonce.status, 403);
  assert.equal(rNonce.body.outcome, 'UNVERIFIABLE');
  assert.equal(rNonce.body.error.code, 'WRONG_NONCE');

  const corruptSig = await buildCraftedPresentation(env, { corruptSigBase64: true });
  const rCorrupt = await submitVp(
    env,
    corruptSig.sessionId,
    corruptSig.authRequest,
    corruptSig.vpToken
  );
  assert.equal(rCorrupt.status, 403);
  assert.equal(rCorrupt.body.outcome, 'UNVERIFIABLE');
  assert.ok(!JSON.stringify(rCorrupt.body).includes('Signature verify threw'));
});

test('negative VC claim checks (HTTP + direct bundled validator exact reasons): missing exp, expired exp, wrong vct, wrong kid, duplicate disclosures', async () => {
  const env = makeEnv();
  const nowSec = Math.floor(Date.now() / 1000);

  async function loadIssuerPublicKey() {
    await workerDefault.fetch(new Request(`${BASE}/health`), env);
    const stored = JSON.parse(await env.SESSIONS.get('issuer:ecdsa-p256:key-1'));
    return crypto.subtle.importKey(
      'jwk',
      stored.publicJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['verify']
    );
  }

  async function runDirectValidator(crafted) {
    const issuerPublicKey = await loadIssuerPublicKey();
    return verifySdJwtPresentationWebCrypto({
      vpTokenString: crafted.vpToken,
      issuerPublicKey,
      expectedAud: crafted.authRequest.client_id,
      expectedNonce: crafted.authRequest.nonce,
      expectedVct: 'https://askmi.demo/vct/age-credential',
      expectedKid: 'key-1',
      expectedStatusListUri: `${BASE}/status-list/1`,
      checkStatusIndex,
    });
  }

  const noExp = await buildCraftedPresentation(env, { omitExp: true });
  const directNoExp = await runDirectValidator(noExp);
  assert.equal(directNoExp.ok, false);
  assert.equal(directNoExp.errors[0], 'Missing or invalid exp claim');
  const rNoExp = await submitVp(env, noExp.sessionId, noExp.authRequest, noExp.vpToken);
  assert.equal(rNoExp.status, 403);
  assert.equal(rNoExp.body.outcome, 'UNVERIFIABLE');
  assert.equal(rNoExp.body.error.code, 'SIGNATURE_INVALID');

  const expired = await buildCraftedPresentation(env, { vcPayload: { exp: nowSec - 10 } });
  const directExp = await runDirectValidator(expired);
  assert.equal(directExp.ok, false);
  assert.equal(directExp.errors[0], 'Credential expired');
  const rExp = await submitVp(env, expired.sessionId, expired.authRequest, expired.vpToken);
  assert.equal(rExp.status, 403);
  assert.equal(rExp.body.outcome, 'UNVERIFIABLE');
  assert.equal(rExp.body.error.code, 'SIGNATURE_INVALID');

  const wrongVct = await buildCraftedPresentation(env, {
    vcPayload: { vct: 'https://askmi.demo/vct/other-credential' },
  });
  const directVct = await runDirectValidator(wrongVct);
  assert.equal(directVct.ok, false);
  assert.equal(directVct.errors[0], 'Unexpected credential vct');
  const rVct = await submitVp(env, wrongVct.sessionId, wrongVct.authRequest, wrongVct.vpToken);
  assert.equal(rVct.status, 403);
  assert.equal(rVct.body.outcome, 'UNVERIFIABLE');
  assert.equal(rVct.body.error.code, 'SIGNATURE_INVALID');

  const wrongKid = await buildCraftedPresentation(env, { vcHeader: { kid: 'key-old' } });
  const directKid = await runDirectValidator(wrongKid);
  assert.equal(directKid.ok, false);
  assert.equal(directKid.errors[0], 'Unexpected or missing issuer kid');
  const rKid = await submitVp(env, wrongKid.sessionId, wrongKid.authRequest, wrongKid.vpToken);
  assert.equal(rKid.status, 403);
  assert.equal(rKid.body.outcome, 'UNVERIFIABLE');
  assert.equal(rKid.body.error.code, 'UNTRUSTED_ISSUER');

  const ageDisc = b64urlJson(['salt-dup', 'age', 24]);
  const dupSeg = await buildCraftedPresentation(env, {
    disclosures: [ageDisc, ageDisc],
    sdDisclosures: [ageDisc],
  });
  const directDupSeg = await runDirectValidator(dupSeg);
  assert.equal(directDupSeg.ok, false);
  assert.equal(directDupSeg.errors[0], 'Duplicate SD-JWT disclosure segment');
  const rDupSeg = await submitVp(env, dupSeg.sessionId, dupSeg.authRequest, dupSeg.vpToken);
  assert.equal(rDupSeg.status, 403);
  assert.equal(rDupSeg.body.outcome, 'UNVERIFIABLE');
  assert.equal(rDupSeg.body.error.code, 'SIGNATURE_INVALID');

  const ageDiscA = b64urlJson(['salt-a', 'age', 24]);
  const ageDiscB = b64urlJson(['salt-b', 'age', 24]);
  const dupName = await buildCraftedPresentation(env, {
    disclosures: [ageDiscA, ageDiscB],
    sdDisclosures: [ageDiscA, ageDiscB],
  });
  const directDupName = await runDirectValidator(dupName);
  assert.equal(directDupName.ok, false);
  assert.equal(directDupName.errors[0], 'Duplicate claim name in SD-JWT disclosures');
  const rDupName = await submitVp(env, dupName.sessionId, dupName.authRequest, dupName.vpToken);
  assert.equal(rDupName.status, 403);
  assert.equal(rDupName.body.outcome, 'UNVERIFIABLE');
  assert.equal(rDupName.body.error.code, 'SIGNATURE_INVALID');

  const corruptSig = await buildCraftedPresentation(env, { corruptSigBase64: true });
  const directCorrupt = await runDirectValidator(corruptSig);
  assert.equal(directCorrupt.ok, false);
  assert.equal(
    directCorrupt.errors[0],
    'Signature verification failed: ECDSA signature verification error'
  );
});

test('out-of-range and malformed status_list references fail closed with invalid_status_reference on BOTH POST and GET (not revoked)', async () => {
  const env = makeEnv();

  async function getSession(sessionId) {
    const res = await workerDefault.fetch(
      new Request(`${BASE}/askmi/connect/sessions/${sessionId}`, { headers: { Origin: ORIGIN } }),
      env
    );
    assert.equal(res.status, 200);
    return res.json();
  }

  const outOfRange = await buildCraftedPresentation(env, {
    vcPayload: { status: { status_list: { idx: 9999, uri: `${BASE}/status-list/1` } } },
  });
  const rOor = await submitVp(
    env,
    outOfRange.sessionId,
    outOfRange.authRequest,
    outOfRange.vpToken
  );
  assert.equal(rOor.status, 403);
  assert.equal(rOor.body.outcome, 'UNVERIFIABLE');
  assert.equal(rOor.body.error.code, 'invalid_status_reference');
  assert.ok(!/revoked/i.test(rOor.body.error.message));
  const gOor = await getSession(outOfRange.sessionId);
  assert.equal(gOor.status, 'failed');
  assert.equal(gOor.outcome, 'UNVERIFIABLE');
  assert.equal(gOor.error.code, 'invalid_status_reference');
  assert.ok(!/revoked/i.test(JSON.stringify(gOor.error)));

  const negIdx = await buildCraftedPresentation(env, {
    vcPayload: { status: { status_list: { idx: -1, uri: `${BASE}/status-list/1` } } },
  });
  const rNeg = await submitVp(env, negIdx.sessionId, negIdx.authRequest, negIdx.vpToken);
  assert.equal(rNeg.status, 403);
  assert.equal(rNeg.body.outcome, 'UNVERIFIABLE');
  assert.equal(rNeg.body.error.code, 'invalid_status_reference');
  const gNeg = await getSession(negIdx.sessionId);
  assert.equal(gNeg.outcome, 'UNVERIFIABLE');
  assert.equal(gNeg.error.code, 'invalid_status_reference');
  assert.ok(!/revoked/i.test(JSON.stringify(gNeg.error)));

  const malformedStatus = await buildCraftedPresentation(env, {
    vcPayload: { status: {} },
  });
  const rMal = await submitVp(
    env,
    malformedStatus.sessionId,
    malformedStatus.authRequest,
    malformedStatus.vpToken
  );
  assert.equal(rMal.status, 403);
  assert.equal(rMal.body.outcome, 'UNVERIFIABLE');
  assert.equal(rMal.body.error.code, 'invalid_status_reference');
  const gMal = await getSession(malformedStatus.sessionId);
  assert.equal(gMal.outcome, 'UNVERIFIABLE');
  assert.equal(gMal.error.code, 'invalid_status_reference');
  assert.ok(!/revoked/i.test(JSON.stringify(gMal.error)));
});
