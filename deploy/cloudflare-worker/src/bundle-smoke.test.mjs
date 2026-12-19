/* global atob, btoa, console, crypto, Request, TextEncoder */
import test from 'node:test';
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import process from 'node:process';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath, URL } from 'node:url';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import * as workerModule from '../dist/worker.js';
import {
  ACTIVE_ISSUER_KID,
  checkStatusIndex,
  handleWorkerRequest,
  loadIssuerKeysFromSecret,
  verifySdJwtPresentationWebCrypto,
} from '../dist/test-exports.js';

const workerDefault = workerModule.default;
const SessionDurableObjectClass = workerModule.SessionDurableObject;
const BASE = 'https://askmi-live-api.askmi.workers.dev';
const ORIGIN = 'https://late-bloomer420.github.io';
const __dirname = path.dirname(fileURLToPath(import.meta.url));

class SqliteDurableObjectNamespace {
  constructor() {
    this.instances = new Map();
    this.accessCount = 0;
  }
  idFromName(name) {
    return String(name);
  }
  get(id) {
    const key = String(id);
    this.accessCount += 1;
    let entry = this.instances.get(key);
    if (!entry) {
      let db = new DatabaseSync(':memory:');
      const alarms = [];
      const ctx = {
        storage: {
          sql: {
            exec(query, ...bindings) {
              const stmt = db.prepare(query);
              if (/^\s*SELECT\b/i.test(query)) {
                const rows = stmt.all(...bindings);
                return { toArray: () => rows };
              }
              stmt.run(...bindings);
              return { toArray: () => [] };
            },
          },
          async setAlarm(when) {
            alarms.push(when);
          },
          async deleteAll() {
            db.close();
            db = new DatabaseSync(':memory:');
          },
        },
        async blockConcurrencyWhile(fn) {
          return await fn();
        },
      };
      const instance = new SessionDurableObjectClass(ctx, {});
      entry = { instance, alarms, readRow: () => db.prepare('SELECT * FROM session_state').get() };
      this.instances.set(key, entry);
    }
    return {
      fetch(input, init) {
        const req = input instanceof Request ? input : new Request(input, init);
        return entry.instance.fetch(req);
      },
    };
  }
}

function makeAllowRateLimiter(seenKeys = []) {
  return {
    async limit({ key }) {
      seenKeys.push(key);
      return { success: true };
    },
  };
}

async function generateThrowawayIssuerKeyPair() {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ]);
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  return {
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    publicJwk,
    secretJson: JSON.stringify({
      kty: privateJwk.kty,
      crv: privateJwk.crv,
      x: privateJwk.x,
      y: privateJwk.y,
      d: privateJwk.d,
    }),
  };
}

async function makeEnv(overrides = {}) {
  const issuer = overrides.issuer ?? (await generateThrowawayIssuerKeyPair());
  const sessionStore =
    'SESSION_STORE' in overrides ? overrides.SESSION_STORE : new SqliteDurableObjectNamespace();
  const seenRateLimitKeys = [];
  return {
    env: {
      SESSION_STORE: sessionStore,
      ISSUER_PRIVATE_JWK:
        'ISSUER_PRIVATE_JWK' in overrides ? overrides.ISSUER_PRIVATE_JWK : issuer.secretJson,
      RATE_LIMITER:
        'RATE_LIMITER' in overrides
          ? overrides.RATE_LIMITER
          : makeAllowRateLimiter(seenRateLimitKeys),
      PUBLIC_BASE_URL: BASE,
      WALLET_BASE_URL:
        'WALLET_BASE_URL' in overrides
          ? overrides.WALLET_BASE_URL
          : 'https://askmi-wallet.pages.dev/',
      ...(overrides.CORS_ALLOWED_ORIGINS
        ? { CORS_ALLOWED_ORIGINS: overrides.CORS_ALLOWED_ORIGINS }
        : {}),
      ...(overrides.CF_VERSION_METADATA
        ? { CF_VERSION_METADATA: overrides.CF_VERSION_METADATA }
        : {}),
    },
    issuer,
    sessionStore,
    seenRateLimitKeys,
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

async function createSessionWithRequest(
  env,
  policyId = 'age-liquor-store-v1',
  { merchantOrigin = ORIGIN, walletOrigin = ORIGIN, merchantToken } = {}
) {
  const createRes = await workerDefault.fetch(
    new Request(`${BASE}/askmi/connect/sessions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(merchantToken ? { Authorization: 'Bearer ' + merchantToken } : { Origin: merchantOrigin }),
      },
      body: JSON.stringify({ policyId }),
    }),
    env
  );
  assert.equal(createRes.status, 201);
  const { sessionId, handoff, merchantReceipt } = await createRes.json();
  assert.equal(merchantReceipt, merchantToken ? true : undefined);
  const reqRes = await workerDefault.fetch(
    new Request(`${BASE}/askmi/connect/sessions/${sessionId}/request`, {
      headers: { Origin: walletOrigin },
    }),
    env
  );
  const { authRequest } = await reqRes.json();
  return { sessionId, authRequest, handoff };
}

async function submitVp(env, sessionId, authRequest, vpToken, origin = ORIGIN) {
  const res = await workerDefault.fetch(
    new Request(`${BASE}/askmi/connect/sessions/${sessionId}/presentation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: origin },
      body: JSON.stringify({
        vp_token: vpToken,
        state: sessionId,
        presentation_submission: {
          id: 'sub-test',
          definition_id: authRequest.presentation_definition.id,
          descriptor_map: [{ id: 'age-credential', format: 'sd-jwt', path: '$' }],
        },
      }),
    }),
    env
  );
  return { status: res.status, body: await res.json(), cacheControl: res.headers.get('cache-control') };
}

async function runFullFlow(
  env,
  profile,
  {
    booleanOnly = false,
    includeDisclosure = true,
    legacyCredential = false,
    merchantOrigin = ORIGIN,
    walletOrigin = ORIGIN,
    merchantToken,
  } = {}
) {
  const policyId = booleanOnly ? 'age-over-18-v1' : 'age-liquor-store-v1';
  const claimName = booleanOnly && !legacyCredential ? 'age_over_18' : 'age';
  const holder = await generateHolder();
  const issueRes = await workerDefault.fetch(
    new Request(`${BASE}/credential`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: walletOrigin },
      body: JSON.stringify({
        proof: { jwk: holder.publicJwk },
        profile,
        ...(booleanOnly && !legacyCredential ? { policyId } : {}),
      }),
    }),
    env
  );
  assert.equal(issueRes.status, 200);
  const { credential } = await issueRes.json();

  const { sessionId, authRequest, handoff } = await createSessionWithRequest(env, policyId, { merchantOrigin, walletOrigin, merchantToken });

  const parts = credential.split('~').filter(Boolean);
  const issuerJwt = parts[0];
  const ageDisclosure = parts.slice(1).find((d) => decodeDisclosure(d)[1] === claimName);
  assert.ok(ageDisclosure, 'age disclosure must be present');

  const sdJwtWithDisclosures = includeDisclosure ? `${issuerJwt}~${ageDisclosure}~` : `${issuerJwt}~`;
  const kbJwt = await createBrowserKbJwt(
    { aud: authRequest.client_id, nonce: authRequest.nonce, sdJwtWithDisclosures },
    holder.privateKey
  );
  const vpToken = `${sdJwtWithDisclosures}${kbJwt}`;
  const { status, body, cacheControl } = await submitVp(env, sessionId, authRequest, vpToken, walletOrigin);
  return { submitRes: { status, cacheControl }, body, sessionId, authRequest, vpToken, credential, handoff };
}

async function buildCraftedPresentation(env, issuerPrivateKey, overrides = {}) {
  const holder = await generateHolder();
  const { sessionId, authRequest } = await createSessionWithRequest(env);

  const ageDisc1 = b64urlJson(['salt-1', 'age', 24]);
  const disclosures = overrides.disclosures ?? [ageDisc1];
  const sdList = await Promise.all((overrides.sdDisclosures ?? disclosures).map(sha256B64));
  const nowSec = Math.floor(Date.now() / 1000);

  const vcHeader = {
    alg: 'ES256',
    typ: 'vc+sd-jwt',
    kid: ACTIVE_ISSUER_KID,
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

  let issuerJwt = await signJwtWithKey(
    vcHeader,
    vcPayload,
    overrides.signingKey ?? issuerPrivateKey
  );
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
  };
}

test('deployed Worker bundle exports only default and SessionDurableObject (no test-only named exports)', () => {
  assert.deepEqual(Object.keys(workerModule).sort(), ['SessionDurableObject', 'default']);
  assert.equal(typeof workerModule.default?.fetch, 'function');
  assert.equal(typeof workerModule.SessionDurableObject, 'function');
});

test('health, JWKS (no private d), DID doc, and CORS fail-closed without touching SessionDurableObject', async () => {
  const { env, sessionStore } = await makeEnv();

  const healthRes = await handleWorkerRequest(new Request(`${BASE}/health`), env);
  assert.equal(healthRes.status, 200);
  const health = await healthRes.json();
  assert.equal(health.status, 'ok');
  assert.equal(health.issuerDid, 'did:web:askmi-live-api.askmi.workers.dev');
  assert.equal(health.issuerKey, 'configured');
  assert.equal(health.sessionStore, 'configured');

  const jwksRes = await handleWorkerRequest(new Request(`${BASE}/.well-known/jwks.json`), env);
  assert.equal(jwksRes.status, 200);
  const jwks = await jwksRes.json();
  assert.equal(jwks.keys.length, 1);
  assert.equal(jwks.keys[0].alg, 'ES256');
  assert.equal(jwks.keys[0].kid, ACTIVE_ISSUER_KID);
  assert.equal(jwks.keys[0].d, undefined);

  const didRes = await handleWorkerRequest(new Request(`${BASE}/.well-known/did.json`), env);
  assert.equal(didRes.status, 200);
  const didDoc = await didRes.json();
  assert.equal(didDoc.id, 'did:web:askmi-live-api.askmi.workers.dev');
  assert.equal(didDoc.verificationMethod[0].id, `${didDoc.id}#${ACTIVE_ISSUER_KID}`);
  assert.equal(didDoc.verificationMethod[0].publicKeyJwk.d, undefined);

  assert.equal(sessionStore.accessCount, 0);

  const badCors = await handleWorkerRequest(
    new Request(`${BASE}/health`, { headers: { Origin: 'https://evil.example' } }),
    env
  );
  assert.equal(badCors.status, 403);
});

test('CORS production defaults allow dedicated wallet origin and github.io, reject localhost unless explicitly configured', async () => {
  const { env } = await makeEnv();

  // Dedicated wallet origin (https://askmi-wallet.pages.dev) and marketing origin allowed
  for (const allowedOrigin of [
    'https://askmi-wallet.pages.dev',
    'https://late-bloomer420.github.io',
  ]) {
    const res = await workerDefault.fetch(
      new Request(`${BASE}/health`, { headers: { Origin: allowedOrigin } }),
      env
    );
    assert.equal(res.status, 200, `Expected 200 for allowed origin ${allowedOrigin}`);
    assert.equal(res.headers.get('access-control-allow-origin'), allowedOrigin);
  }

  // Localhost origins rejected by default in production (S9)
  for (const localOrigin of [
    'http://localhost:5174',
    'https://localhost:5174',
    'http://localhost:4173',
    'http://127.0.0.1:5174',
  ]) {
    const res = await workerDefault.fetch(
      new Request(`${BASE}/health`, { headers: { Origin: localOrigin } }),
      env
    );
    assert.equal(res.status, 403, `Expected 403 for localhost origin ${localOrigin}`);
    assert.equal((await res.json()).error, 'CORS_ORIGIN_DENIED');
  }

  // Explicit CORS_ALLOWED_ORIGINS opt-in works for local development
  const { env: devEnv } = await makeEnv({ CORS_ALLOWED_ORIGINS: 'http://localhost:5174' });
  const devRes = await workerDefault.fetch(
    new Request(`${BASE}/health`, { headers: { Origin: 'http://localhost:5174' } }),
    devEnv
  );
  assert.equal(devRes.status, 200);
  assert.equal(devRes.headers.get('access-control-allow-origin'), 'http://localhost:5174');

  // Custom HTTPS WALLET_BASE_URL automatically enters CORS allowlist (single-line config)
  const { env: customWalletEnv } = await makeEnv({
    WALLET_BASE_URL: 'https://wallet.askmi.example/',
  });
  const customRes = await workerDefault.fetch(
    new Request(`${BASE}/health`, { headers: { Origin: 'https://wallet.askmi.example' } }),
    customWalletEnv
  );
  assert.equal(customRes.status, 200);
  assert.equal(
    customRes.headers.get('access-control-allow-origin'),
    'https://wallet.askmi.example'
  );
});

test('/health succeeds without Durable Object access and without key import (configured vs missing)', async () => {
  const throwingSessionStore = {
    idFromName() {
      throw new Error('DO must not be addressed on /health');
    },
    get() {
      throw new Error('DO must not be accessed on /health');
    },
  };

  const { env: configuredEnv } = await makeEnv({ SESSION_STORE: throwingSessionStore });
  const r1 = await workerDefault.fetch(new Request(`${BASE}/health`), configuredEnv);
  assert.equal(r1.status, 200);
  const b1 = await r1.json();
  assert.equal(b1.issuerKey, 'configured');
  assert.equal(b1.sessionStore, 'configured');

  const { env: missingEnv } = await makeEnv({
    SESSION_STORE: undefined,
    ISSUER_PRIVATE_JWK: undefined,
  });
  const r2 = await workerDefault.fetch(new Request(`${BASE}/health`), missingEnv);
  assert.equal(r2.status, 200);
  const b2 = await r2.json();
  assert.equal(b2.issuerKey, 'missing');
  assert.equal(b2.sessionStore, 'missing');
});

test('missing, malformed, wrong-curve, or public-only ISSUER_PRIVATE_JWK fails closed with 503 issuer_key_unavailable on all key routes', async () => {
  const holder = await generateHolder();
  const p384Pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, [
    'sign',
    'verify',
  ]);
  const p384PrivateJwk = await crypto.subtle.exportKey('jwk', p384Pair.privateKey);
  const validPairA = await generateThrowawayIssuerKeyPair();
  const validPairB = await generateThrowawayIssuerKeyPair();
  const parsedA = JSON.parse(validPairA.secretJson);
  const parsedB = JSON.parse(validPairB.secretJson);
  const mismatchedKeyPairJson = JSON.stringify({
    kty: 'EC',
    crv: 'P-256',
    x: parsedB.x,
    y: parsedB.y,
    d: parsedA.d,
  });

  const invalidSecrets = [
    { name: 'missing secret', value: undefined },
    { name: 'empty secret', value: '   ' },
    { name: 'malformed JSON', value: '{not-json' },
    { name: 'wrong curve P-384', value: JSON.stringify(p384PrivateJwk) },
    { name: 'public-only JWK (missing d)', value: JSON.stringify(validPairA.publicJwk) },
    {
      name: 'invalid EC coordinates',
      value: JSON.stringify({ kty: 'EC', crv: 'P-256', x: 'bad', y: 'bad', d: 'bad' }),
    },
    { name: 'mismatched d (key A) with x/y (key B)', value: mismatchedKeyPairJson },
  ];

  for (const tc of invalidSecrets) {
    const { env } = await makeEnv({ ISSUER_PRIVATE_JWK: tc.value });

    const jwksRes = await workerDefault.fetch(new Request(`${BASE}/.well-known/jwks.json`), env);
    assert.equal(jwksRes.status, 503, `${tc.name}: jwks`);
    assert.equal((await jwksRes.json()).error, 'issuer_key_unavailable', `${tc.name}: jwks`);

    const didRes = await workerDefault.fetch(new Request(`${BASE}/.well-known/did.json`), env);
    assert.equal(didRes.status, 503, `${tc.name}: did`);
    assert.equal((await didRes.json()).error, 'issuer_key_unavailable', `${tc.name}: did`);

    const issueRes = await workerDefault.fetch(
      new Request(`${BASE}/credential`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({ proof: { jwk: holder.publicJwk }, profile: 'adult' }),
      }),
      env
    );
    assert.equal(issueRes.status, 503, `${tc.name}: credential`);
    assert.equal((await issueRes.json()).error, 'issuer_key_unavailable', `${tc.name}: credential`);

    const { sessionId } = await createSessionWithRequest(env);
    const presentRes = await workerDefault.fetch(
      new Request(`${BASE}/askmi/connect/sessions/${sessionId}/presentation`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({ vp_token: 'dummy', state: sessionId, presentation_submission: {} }),
      }),
      env
    );
    assert.equal(presentRes.status, 503, `${tc.name}: presentation`);
    const presentBody = await presentRes.json();
    assert.equal(presentBody.error.code, 'issuer_key_unavailable', `${tc.name}: presentation`);
    assert.equal(presentBody.outcome, 'UNVERIFIABLE', `${tc.name}: presentation`);
  }
});

test('adult SD-JWT + browser WebCrypto KB-JWT -> CONFIRMED + replay blocked (409) + per-session DO only', async () => {
  const { env, sessionStore } = await makeEnv();
  const { submitRes, body, sessionId, authRequest, vpToken } = await runFullFlow(env, 'adult');
  assert.equal(submitRes.status, 200);
  assert.equal(body.outcome, 'CONFIRMED');
  assert.equal(body.result.eligible, true);
  assert.deepEqual(body.provenance.claimsShared, ['age']);
  assert.deepEqual([...sessionStore.instances.keys()], [sessionId]);

  const replayRes = await workerDefault.fetch(
    new Request(`${BASE}/askmi/connect/sessions/${sessionId}/presentation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({
        vp_token: vpToken,
        state: sessionId,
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

test('credential signed with a rotated/different issuer key is rejected (403 SIGNATURE_INVALID)', async () => {
  const { env } = await makeEnv();
  const rotatedOldKey = await generateThrowawayIssuerKeyPair();
  const crafted = await buildCraftedPresentation(env, rotatedOldKey.privateKey);
  const res = await submitVp(env, crafted.sessionId, crafted.authRequest, crafted.vpToken);
  assert.equal(res.status, 403);
  assert.equal(res.body.outcome, 'UNVERIFIABLE');
  assert.equal(res.body.error.code, 'SIGNATURE_INVALID');
});

test('minor (age 16) SD-JWT -> NOT_ELIGIBLE', async () => {
  const { env } = await makeEnv();
  const { submitRes, body } = await runFullFlow(env, 'minor');
  assert.equal(submitRes.status, 403);
  assert.equal(body.outcome, 'NOT_ELIGIBLE');
  assert.equal(body.error.category, 'NOT_ELIGIBLE');
});

test('revoked (#42) SD-JWT -> UNVERIFIABLE', async () => {
  const { env } = await makeEnv();
  const { submitRes, body } = await runFullFlow(env, 'revoked');
  assert.equal(submitRes.status, 403);
  assert.equal(body.outcome, 'UNVERIFIABLE');
  assert.equal(body.error.category, 'UNVERIFIABLE');
});

test('nonce-verified user decline -> CANCELLED', async () => {
  const { env } = await makeEnv();
  const { sessionId, authRequest } = await createSessionWithRequest(env);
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

test('rate limiting enforces 429 rate_limit_exceeded using client IP without logging IP, and fails closed 503 when binding missing', async () => {
  const holder = await generateHolder();
  const clientIp = '203.0.113.42';
  const capturedLogs = [];
  const origLog = console.log;
  console.log = (...args) => capturedLogs.push(args.join(' '));
  try {
    const seenKeys = [];
    const denyLimiter = {
      async limit({ key }) {
        seenKeys.push(key);
        return { success: false };
      },
    };
    const { env: denyEnv } = await makeEnv({ RATE_LIMITER: denyLimiter });

    const rCred429 = await workerDefault.fetch(
      new Request(`${BASE}/credential`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          'CF-Connecting-IP': clientIp,
        },
        body: JSON.stringify({ proof: { jwk: holder.publicJwk }, profile: 'adult' }),
      }),
      denyEnv
    );
    assert.equal(rCred429.status, 429);
    assert.equal((await rCred429.json()).error, 'rate_limit_exceeded');

    const rSess429 = await workerDefault.fetch(
      new Request(`${BASE}/askmi/connect/sessions`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          'CF-Connecting-IP': clientIp,
        },
        body: JSON.stringify({ policyId: 'age-liquor-store-v1' }),
      }),
      denyEnv
    );
    assert.equal(rSess429.status, 429);
    assert.equal((await rSess429.json()).error.code, 'rate_limit_exceeded');
    assert.deepEqual(seenKeys, [clientIp, clientIp]);

    // Missing RATE_LIMITER binding fails closed with 503 rate_limiter_unavailable
    const { env: missingLimiterEnv } = await makeEnv({ RATE_LIMITER: undefined });

    const rCred503 = await workerDefault.fetch(
      new Request(`${BASE}/credential`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          'CF-Connecting-IP': clientIp,
        },
        body: JSON.stringify({ proof: { jwk: holder.publicJwk }, profile: 'adult' }),
      }),
      missingLimiterEnv
    );
    assert.equal(rCred503.status, 503);
    assert.equal((await rCred503.json()).error, 'rate_limiter_unavailable');

    const rSess503 = await workerDefault.fetch(
      new Request(`${BASE}/askmi/connect/sessions`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: ORIGIN,
          'CF-Connecting-IP': clientIp,
        },
        body: JSON.stringify({ policyId: 'age-liquor-store-v1' }),
      }),
      missingLimiterEnv
    );
    assert.equal(rSess503.status, 503);
    assert.equal((await rSess503.json()).error.code, 'rate_limiter_unavailable');
  } finally {
    console.log = origLog;
  }

  assert.ok(
    !capturedLogs.join('\n').includes(clientIp),
    'Client IP must never appear in Worker logs'
  );
});

test('positive-list logging redacts session IDs on cors_denied and raw error messages on unhandled errors', async () => {
  const { env } = await makeEnv();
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
      SESSION_STORE: {
        idFromName(name) {
          return name;
        },
        get() {
          return {
            async fetch() {
              throw new Error('sensitive-session-999-token-in-message');
            },
          };
        },
      },
    };
    const errRes = await workerDefault.fetch(
      new Request(`${BASE}/askmi/connect/sessions/askmi_sess_11111111-2222-4333-8444-555555555555`),
      brokenEnv
    );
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
  assert.equal(parsedErr.route, '/askmi/connect/sessions/:id');
  assert.equal(parsedErr.errorClass, 'INTERNAL_ERROR');
  assert.equal(parsedErr.error, undefined);
  assert.ok(!capturedErrors[0].includes('sensitive-session-999-token-in-message'));
  assert.ok(!capturedErrors[0].includes('11111111-2222-4333-8444-555555555555'));
});

test('/health exposes CF_VERSION_METADATA deployment fields when bound', async () => {
  const { env } = await makeEnv({
    CF_VERSION_METADATA: {
      id: 'ver-test-uuid-123',
      tag: 'test-commit-sha',
      timestamp: '2026-12-12T00:00:00Z',
    },
  });
  const res = await workerDefault.fetch(new Request(`${BASE}/health`), env);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.deepEqual(body.deployment, {
    versionId: 'ver-test-uuid-123',
    tag: 'test-commit-sha',
    timestamp: '2026-12-12T00:00:00Z',
  });
});

test('POST /credential rejects dateOfBirth, unknown fields, missing/unknown profile, and accepts wallet credential_definition', async () => {
  const { env } = await makeEnv();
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
  const { env, issuer } = await makeEnv();

  const tampered = await buildCraftedPresentation(env, issuer.privateKey, { tamperSig: true });
  const rTampered = await submitVp(env, tampered.sessionId, tampered.authRequest, tampered.vpToken);
  assert.equal(rTampered.status, 403);
  assert.equal(rTampered.body.outcome, 'UNVERIFIABLE');
  assert.equal(rTampered.body.error.code, 'SIGNATURE_INVALID');

  const wrongAud = await buildCraftedPresentation(env, issuer.privateKey, {
    kbAud: 'did:web:other-verifier.example',
  });
  const rAud = await submitVp(env, wrongAud.sessionId, wrongAud.authRequest, wrongAud.vpToken);
  assert.equal(rAud.status, 403);
  assert.equal(rAud.body.outcome, 'UNVERIFIABLE');
  assert.equal(rAud.body.error.code, 'WRONG_AUDIENCE');

  const wrongNonce = await buildCraftedPresentation(env, issuer.privateKey, {
    kbNonce: 'wrong-nonce-value',
  });
  const rNonce = await submitVp(
    env,
    wrongNonce.sessionId,
    wrongNonce.authRequest,
    wrongNonce.vpToken
  );
  assert.equal(rNonce.status, 403);
  assert.equal(rNonce.body.outcome, 'UNVERIFIABLE');
  assert.equal(rNonce.body.error.code, 'WRONG_NONCE');

  const corruptSig = await buildCraftedPresentation(env, issuer.privateKey, {
    corruptSigBase64: true,
  });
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

test('negative VC claim checks (HTTP + direct test-exports validator exact reasons): missing exp, expired exp, wrong vct, wrong kid, duplicate disclosures', async () => {
  const { env, issuer } = await makeEnv();
  const nowSec = Math.floor(Date.now() / 1000);

  async function runDirectValidator(crafted) {
    return verifySdJwtPresentationWebCrypto({
      vpTokenString: crafted.vpToken,
      issuerPublicKey: issuer.publicKey,
      expectedAud: crafted.authRequest.client_id,
      expectedNonce: crafted.authRequest.nonce,
      expectedVct: 'https://askmi.demo/vct/age-credential',
      expectedKid: ACTIVE_ISSUER_KID,
      expectedStatusListUri: `${BASE}/status-list/1`,
      checkStatusIndex,
    });
  }

  const noExp = await buildCraftedPresentation(env, issuer.privateKey, { omitExp: true });
  const directNoExp = await runDirectValidator(noExp);
  assert.equal(directNoExp.ok, false);
  assert.equal(directNoExp.errors[0], 'Missing or invalid exp claim');
  const rNoExp = await submitVp(env, noExp.sessionId, noExp.authRequest, noExp.vpToken);
  assert.equal(rNoExp.status, 403);
  assert.equal(rNoExp.body.outcome, 'UNVERIFIABLE');
  assert.equal(rNoExp.body.error.code, 'SIGNATURE_INVALID');

  const expired = await buildCraftedPresentation(env, issuer.privateKey, {
    vcPayload: { exp: nowSec - 10 },
  });
  const directExp = await runDirectValidator(expired);
  assert.equal(directExp.ok, false);
  assert.equal(directExp.errors[0], 'Credential expired');
  const rExp = await submitVp(env, expired.sessionId, expired.authRequest, expired.vpToken);
  assert.equal(rExp.status, 403);
  assert.equal(rExp.body.outcome, 'UNVERIFIABLE');
  assert.equal(rExp.body.error.code, 'SIGNATURE_INVALID');

  const wrongVct = await buildCraftedPresentation(env, issuer.privateKey, {
    vcPayload: { vct: 'https://askmi.demo/vct/other-credential' },
  });
  const directVct = await runDirectValidator(wrongVct);
  assert.equal(directVct.ok, false);
  assert.equal(directVct.errors[0], 'Unexpected credential vct');
  const rVct = await submitVp(env, wrongVct.sessionId, wrongVct.authRequest, wrongVct.vpToken);
  assert.equal(rVct.status, 403);
  assert.equal(rVct.body.outcome, 'UNVERIFIABLE');
  assert.equal(rVct.body.error.code, 'SIGNATURE_INVALID');

  const wrongKid = await buildCraftedPresentation(env, issuer.privateKey, {
    vcHeader: { kid: 'key-1' },
  });
  const directKid = await runDirectValidator(wrongKid);
  assert.equal(directKid.ok, false);
  assert.equal(directKid.errors[0], 'Unexpected or missing issuer kid');
  const rKid = await submitVp(env, wrongKid.sessionId, wrongKid.authRequest, wrongKid.vpToken);
  assert.equal(rKid.status, 403);
  assert.equal(rKid.body.outcome, 'UNVERIFIABLE');
  assert.equal(rKid.body.error.code, 'UNTRUSTED_ISSUER');

  const ageDisc = b64urlJson(['salt-dup', 'age', 24]);
  const dupSeg = await buildCraftedPresentation(env, issuer.privateKey, {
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
  const dupName = await buildCraftedPresentation(env, issuer.privateKey, {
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

  const corruptSig = await buildCraftedPresentation(env, issuer.privateKey, {
    corruptSigBase64: true,
  });
  const directCorrupt = await runDirectValidator(corruptSig);
  assert.equal(directCorrupt.ok, false);
  assert.equal(
    directCorrupt.errors[0],
    'Signature verification failed: ECDSA signature verification error'
  );
});

test('out-of-range and malformed status_list references fail closed with invalid_status_reference on BOTH POST and GET (not revoked)', async () => {
  const { env, issuer } = await makeEnv();

  async function getSession(sessionId) {
    const res = await workerDefault.fetch(
      new Request(`${BASE}/askmi/connect/sessions/${sessionId}`, { headers: { Origin: ORIGIN } }),
      env
    );
    assert.equal(res.status, 200);
    return res.json();
  }

  const outOfRange = await buildCraftedPresentation(env, issuer.privateKey, {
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

  const negIdx = await buildCraftedPresentation(env, issuer.privateKey, {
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

  const malformedStatus = await buildCraftedPresentation(env, issuer.privateKey, {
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

test('generate-issuer-key.mjs writes a valid ECDSA P-256 private JWK to stdout that loadIssuerKeysFromSecret imports', async () => {
  const scriptPath = path.resolve(__dirname, '..', 'scripts', 'generate-issuer-key.mjs');
  const stdout = execFileSync(process.execPath, [scriptPath], { encoding: 'utf8' });
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.kty, 'EC');
  assert.equal(parsed.crv, 'P-256');
  assert.equal(typeof parsed.d, 'string');
  const loaded = await loadIssuerKeysFromSecret(stdout);
  assert.equal(loaded.ok, true);
  assert.equal(loaded.keys.publicJwk.d, undefined);
});

test('public Boolean profile: signed test credential and VP carry only age_over_18', async (t) => {
  const logger = t.mock.method(console, 'log', () => {});
  const { env } = await makeEnv();
  for (const [fixture, value, outcome] of [
    ['adult', true, 'CONFIRMED'],
    ['minor', false, 'NOT_ELIGIBLE'],
    ['revoked', true, 'UNVERIFIABLE'],
  ]) {
    const { submitRes, body, authRequest, credential, vpToken, handoff } = await runFullFlow(
      env, fixture, { booleanOnly: true }
    );
    assert.equal(body.outcome, outcome);
    assert.equal(submitRes.status, fixture === 'adult' ? 200 : 403);
    assert.deepEqual(authRequest.presentation_definition.input_descriptors[0].constraints.fields, [
      { path: ['$.age_over_18'], filter: { type: 'boolean' } },
    ]);
    const [jwt, disclosure, end] = credential.split('~');
    assert.equal(end, '');
    assert.equal(credential.split('~').length, 3);
    const payload = decodeDisclosure(jwt.split('.')[1]);
    for (const key of ['age', 'dateOfBirth', 'birthDate', 'birth_date', 'isOver18', 'age_over_18']) {
      assert(!Object.hasOwn(payload, key), 'No clear application claim: ' + key);
    }
    assert.equal(payload._sd.length, 1);
    assert.deepEqual(decodeDisclosure(disclosure).slice(1), ['age_over_18', value]);
    assert.deepEqual(vpToken.split('~').slice(1, -1), [disclosure]);
    assert.equal(new URL(handoff.url).origin, 'https://askmi-wallet.pages.dev');
    if (fixture === 'adult') {
      assert.deepEqual(body.provenance.claimsShared, ['age_over_18']);
      assert.deepEqual(body.result, { eligible: true });
    } else {
      assert.equal(body.result, undefined);
    }
  }
  const logs = logger.mock.calls.map(({ arguments: [line] }) => JSON.parse(line));
  const issuanceLogs = logs.filter((log) => log.event === 'credential_issued');
  assert.equal(issuanceLogs.length, 3);
  assert(issuanceLogs.every((log) => !Object.hasOwn(log, 'outcome')));
  assert(logs.every((log) => Object.keys(log).every((key) =>
    ['ts', 'event', 'method', 'path', 'status', 'outcome', 'errorCode'].includes(key)
  )));

});

test('public Boolean policy does not turn a missing claim or a legacy credential into an age verdict', async () => {
  const { env } = await makeEnv();
  for (const options of [{ includeDisclosure: false }, { legacyCredential: true }]) {
    const { body } = await runFullFlow(env, 'adult', { booleanOnly: true, ...options });
    assert.equal(body.outcome, 'UNVERIFIABLE');
    assert.equal(body.result, undefined);
  }
});

test('public Boolean session can be declined without requesting a credential', async () => {
  const { env } = await makeEnv();
  const { sessionId, authRequest } = await createSessionWithRequest(env, 'age-over-18-v1');
  const response = await workerDefault.fetch(new Request(`${BASE}/askmi/connect/sessions/${sessionId}/cancel`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
    body: JSON.stringify({ state: sessionId, nonce: authRequest.nonce }),
  }), env);
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.outcome, 'CANCELLED');
  assert.equal(body.result, undefined);
});

test('actual public page proof runner talks to the bundled Worker for each fictional scenario', async () => {
  const page = readFileSync(path.resolve(__dirname, '../../../site/index.html'), 'utf8');
  function source(name) {
    const start = page.indexOf('    function ' + name + '(');
    const index = start >= 0 ? start : page.indexOf('    async function ' + name + '(');
    assert.ok(index >= 0, name + ' must be present in the real site');
    return page.slice(index, page.indexOf('\n    }', index) + '\n    }'.length);
  }
  const realFunctions = [
    'liveB64UrlBytes', 'liveB64UrlJson', 'liveDecodeDisclosure',
    'liveSignKbJwt', 'liveAgeOutcome', 'publicDemoTestReport', 'runLiveCryptoProof',
  ].map(source).join('\n');
  const { env } = await makeEnv();
  for (const [mode, verdict] of [
    ['adult', 'Bestätigt'], ['minor', 'Nicht erfüllt'],
    ['revoked', 'Nicht prüfbar'], ['cancel', 'Abgebrochen'],
  ]) {
    const rendered = [];
    const calledPaths = [];
    const run = runInNewContext(realFunctions + '\nrunLiveCryptoProof', {
      LIVE_API_BASE: BASE,
      crypto, atob, btoa, TextEncoder,
      document: { getElementById: () => ({ style: {}, textContent: '' }) },
      renderLiveSteps() {},
      renderLiveVerdict(_el, data) { rendered.push(data.title); },
      launchConfetti() {},
      async fetch(url, init) {
        const headers = { ...init?.headers, Origin: ORIGIN };
        calledPaths.push(new URL(url).pathname);
        return workerDefault.fetch(new Request(url, { ...init, headers }), env);
      },
    });
    await run(mode);
    assert(rendered.at(-1)?.includes(verdict), `${mode}: ${rendered.join(', ')}`);
    if (mode === 'cancel') assert(!calledPaths.includes('/credential'));
  }
});

test('staged rollout preserves the old QR target only for the numeric profile', async () => {
  const { env } = await makeEnv();
  const legacy = await createSessionWithRequest(env, 'age-liquor-store-v1');
  const current = await createSessionWithRequest(env, 'age-over-18-v1');
  const numeric = new URL(legacy.handoff.url);
  const boolean = new URL(current.handoff.url);
  assert.equal(numeric.origin + numeric.pathname, 'https://late-bloomer420.github.io/miTch/wallet');
  assert.equal(boolean.origin + boolean.pathname, 'https://askmi-wallet.pages.dev/');
});


test('opt-in receipt signs only the decision and fresh hash; SQLite keeps no proof or receipt', async () => {
  const { env, issuer, sessionStore } = await makeEnv();
  const signer = await generateThrowawayIssuerKeyPair();
  Object.assign(env, {
    DECISION_RECEIPTS: 'true',
    RECEIPT_PRIVATE_JWK: signer.secretJson,
    RECEIPT_KEY_ID: 'receipt-test',
  });
  const a = await runFullFlow(env, 'adult', { booleanOnly: true });
  const b = await runFullFlow(env, 'adult', { booleanOnly: true });
  assert.equal(a.submitRes.status, 200);
  assert.equal(a.submitRes.cacheControl, 'no-store');
  assert.notEqual(a.body.receipt_hash, b.body.receipt_hash);
  assert.match(a.body.receipt_hash, /^[A-Za-z0-9_-]{43}$/);
  assert.deepEqual(Object.keys(a.body).sort(), ['receipt_hash', 'receipt_jws', 'verified']);
  assert.equal(a.body.verified, true);
  const [protectedHeader, payload, signature] = a.body.receipt_jws.split('.');
  assert.deepEqual(decodeDisclosure(protectedHeader), {
    alg: 'ES256', typ: 'askmi-decision-receipt+jwt', kid: 'receipt-test',
  });
  assert.deepEqual(decodeDisclosure(payload), { verified: true, receipt_hash: a.body.receipt_hash });
  const input = new TextEncoder().encode(protectedHeader + '.' + payload);
  const sig = Buffer.from(signature, 'base64url');
  const algorithm = { name: 'ECDSA', hash: 'SHA-256' };
  const pub = async (pair) =>
    crypto.subtle.importKey('jwk', pair.publicJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  assert.equal(await crypto.subtle.verify(algorithm, await pub(signer), sig, input), true);
  assert.equal(await crypto.subtle.verify(algorithm, await pub(issuer), sig, input), false);
  const row = sessionStore.instances.get(a.sessionId).readRow();
  assert.equal(row.consumed, 1);
  const stored = JSON.stringify(row);
  for (const forbidden of [a.vpToken, a.credential, a.body.receipt_hash, a.body.receipt_jws, 'receipt_hash']) {
    assert(!stored.includes(forbidden));
  }
  assert(!Object.hasOwn(JSON.parse(row.session_json), 'vp_token'));
  const poll = await workerDefault.fetch(new Request(BASE + '/askmi/connect/sessions/' + a.sessionId, {
    headers: { Origin: ORIGIN },
  }), env);
  const polled = await poll.json();
  assert.equal(polled.outcome, 'CONFIRMED');
  assert(!Object.hasOwn(polled, 'receipt_jws'));
  assert.equal(poll.headers.get('cache-control'), 'no-store');
  assert.equal((await submitVp(env, a.sessionId, a.authRequest, a.vpToken)).status, 409);
});

test('missing, malformed or reused receipt key fails before consumption; retries after repair', async () => {
  const { env, issuer, sessionStore } = await makeEnv();
  env.DECISION_RECEIPTS = 'true';
  env.RECEIPT_KEY_ID = 'different-kid-is-not-a-different-key';
  for (const key of [undefined, '{}', issuer.secretJson]) {
    env.RECEIPT_PRIVATE_JWK = key;
    const flow = await runFullFlow(env, 'adult', { booleanOnly: true });
    assert.equal(flow.submitRes.status, 503);
    assert.deepEqual(flow.body, { error: { code: 'RECEIPT_UNAVAILABLE' } });
    assert.equal(sessionStore.instances.get(flow.sessionId).readRow().consumed, 0);
    env.RECEIPT_PRIVATE_JWK = (await generateThrowawayIssuerKeyPair()).secretJson;
    assert.equal((await submitVp(env, flow.sessionId, flow.authRequest, flow.vpToken)).body.verified, true);
  }
});

test('opt-in does not return a signed candidate on refusal or cancellation', async () => {
  const { env, sessionStore } = await makeEnv();
  Object.assign(env, {
    DECISION_RECEIPTS: 'true',
    RECEIPT_PRIVATE_JWK: (await generateThrowawayIssuerKeyPair()).secretJson,
    RECEIPT_KEY_ID: 'receipt-test',
  });
  for (const [mode, outcome] of [['minor', 'NOT_ELIGIBLE'], ['revoked', 'UNVERIFIABLE']]) {
    const flow = await runFullFlow(env, mode, { booleanOnly: true });
    assert.equal(flow.body.outcome, outcome);
    assert(!JSON.stringify(flow.body).includes('receipt'));
    const stored = JSON.stringify(sessionStore.instances.get(flow.sessionId).readRow());
    assert(!stored.includes('receipt'));
    assert(!stored.includes(flow.vpToken));
  }
  const { sessionId, authRequest } = await createSessionWithRequest(env, 'age-over-18-v1');
  const res = await workerDefault.fetch(new Request(BASE + '/askmi/connect/sessions/' + sessionId + '/cancel', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
    body: JSON.stringify({ state: sessionId, nonce: authRequest.nonce }),
  }), env);
  const body = await res.json();
  assert.equal(body.outcome, 'CANCELLED');
  assert(!JSON.stringify(body).includes('receipt'));
});


test('two-client receipt boundary: Wallet POST gets receipt, merchant status gets verdict only', async () => {
  const merchantOrigin = 'https://merchant.fixture.test';
  const walletOrigin = 'https://wallet.fixture.test';
  const { env } = await makeEnv({
    WALLET_BASE_URL: walletOrigin + '/',
    CORS_ALLOWED_ORIGINS: merchantOrigin,
  });
  const signer = await generateThrowawayIssuerKeyPair();
  Object.assign(env, {
    DECISION_RECEIPTS: 'true',
    RECEIPT_PRIVATE_JWK: signer.secretJson,
    RECEIPT_KEY_ID: 'receipt-fixture',
  });

  // Distinct clients in an in-process harness: these origins are not merchant authorization.
  const approved = await runFullFlow(env, 'adult', { booleanOnly: true, merchantOrigin, walletOrigin });
  assert.equal(new URL(approved.handoff.url).origin, walletOrigin);
  assert.equal(approved.submitRes.status, 200);
  assert.equal(approved.body.verified, true);
  assert.equal(typeof approved.body.receipt_jws, 'string');

  const readMerchantStatus = async (sessionId) => {
    const response = await workerDefault.fetch(new Request(BASE + '/askmi/connect/sessions/' + sessionId, {
      headers: { Origin: merchantOrigin },
    }), env);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('access-control-allow-origin'), merchantOrigin);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    const body = await response.json();
    assert.equal(Object.hasOwn(body, 'receipt_jws'), false);
    assert.equal(Object.hasOwn(body, 'receipt_hash'), false);
    return body.outcome;
  };
  assert.equal(await readMerchantStatus(approved.sessionId), 'CONFIRMED');

  for (const [mode, outcome] of [['minor', 'NOT_ELIGIBLE'], ['revoked', 'UNVERIFIABLE']]) {
    const flow = await runFullFlow(env, mode, { booleanOnly: true, merchantOrigin, walletOrigin });
    assert.equal(flow.submitRes.status, 403);
    assert.equal(Object.hasOwn(flow.body, 'receipt_jws'), false);
    assert.equal(Object.hasOwn(flow.body, 'receipt_hash'), false);
    assert.equal(await readMerchantStatus(flow.sessionId), outcome);
  }

  const cancelled = await createSessionWithRequest(env, 'age-over-18-v1', { merchantOrigin, walletOrigin });
  const cancelledResponse = await workerDefault.fetch(new Request(
    BASE + '/askmi/connect/sessions/' + cancelled.sessionId + '/cancel', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: walletOrigin },
      body: JSON.stringify({ state: cancelled.sessionId, nonce: cancelled.authRequest.nonce }),
    }
  ), env);
  assert.equal(cancelledResponse.status, 200);
  const cancellation = await cancelledResponse.json();
  assert.equal(Object.hasOwn(cancellation, 'receipt_jws'), false);
  assert.equal(Object.hasOwn(cancellation, 'receipt_hash'), false);
  assert.equal(await readMerchantStatus(cancelled.sessionId), 'CANCELLED');
});


test('merchant receipt is server-only, session-bound, idempotent and expires without persisting the proof', async () => {
  const { env, sessionStore } = await makeEnv();
  const signer = await generateThrowawayIssuerKeyPair();
  const secretA = b64urlBytes(crypto.getRandomValues(new Uint8Array(32)));
  const secretB = b64urlBytes(crypto.getRandomValues(new Uint8Array(32)));
  const tokenA = 'test-a.' + secretA;
  const tokenB = 'test-b.' + secretB;
  Object.assign(env, {
    DECISION_RECEIPTS: 'true',
    RECEIPT_PRIVATE_JWK: signer.secretJson,
    RECEIPT_KEY_ID: 'receipt-test',
    SANDBOX_MERCHANT_SECRETS: JSON.stringify({ 'test-a': secretA, 'test-b': secretB }),
  });
  const receiptReq = (sessionId, token, origin) => new Request(
    BASE + '/askmi/connect/sessions/' + sessionId + '/receipt',
    { headers: {
      ...(token ? { Authorization: 'Bearer ' + token } : {}),
      ...(origin ? { Origin: origin } : {}),
    } }
  );
  const pending = await createSessionWithRequest(env, 'age-over-18-v1', { merchantToken: tokenA });
  assert.equal((await workerDefault.fetch(receiptReq(pending.sessionId, tokenA), env)).status, 202);
  assert(!JSON.stringify(pending.handoff).includes(tokenA));
  assert(!JSON.stringify(pending.handoff).includes('test-a'));
  const flow = await runFullFlow(env, 'adult', { booleanOnly: true, merchantToken: tokenA });
  assert.equal(flow.body.outcome, 'CONFIRMED');
  assert(!Object.hasOwn(flow.body, 'receipt_jws'));
  assert.equal((await workerDefault.fetch(receiptReq(flow.sessionId), env)).status, 401);
  assert.equal((await workerDefault.fetch(receiptReq(flow.sessionId, tokenB), env)).status, 404);
  assert.equal((await workerDefault.fetch(receiptReq(flow.sessionId, 'test-a.' + secretB), env)).status, 401);
  const unbound = await runFullFlow(env, 'adult', { booleanOnly: true });
  assert.equal(unbound.body.outcome, 'CONFIRMED');
  assert(!Object.hasOwn(unbound.body, 'receipt_jws'));
  assert.equal((await workerDefault.fetch(receiptReq(unbound.sessionId, tokenA), env)).status, 404);
  const browser = await workerDefault.fetch(receiptReq(flow.sessionId, tokenA, ORIGIN), env);
  assert.equal(browser.status, 403);
  assert.equal(browser.headers.get('access-control-allow-origin'), null);
  const ready = await workerDefault.fetch(receiptReq(flow.sessionId, tokenA), env);
  assert.equal(ready.status, 200);
  assert.equal(ready.headers.get('cache-control'), 'no-store');
  const body = await ready.json();
  assert.deepEqual(Object.keys(body).sort(), ['receipt_hash', 'receipt_jws', 'verified']);
  const [header, payload, signature] = body.receipt_jws.split('.');
  assert.deepEqual(decodeDisclosure(payload), { verified: true, receipt_hash: body.receipt_hash });
  const pub = await crypto.subtle.importKey('jwk', signer.publicJwk, {
    name: 'ECDSA', namedCurve: 'P-256',
  }, false, ['verify']);
  assert.equal(await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' }, pub, Buffer.from(signature, 'base64url'),
    new TextEncoder().encode(header + '.' + payload)
  ), true);
  assert.deepEqual(await (await workerDefault.fetch(receiptReq(flow.sessionId, tokenA), env)).json(), body);
  const row = sessionStore.instances.get(flow.sessionId).readRow();
  assert.equal(row.consumed, 1);
  const stored = JSON.stringify(row);
  for (const value of [secretA, secretB, flow.vpToken, flow.credential]) {
    assert(!stored.includes(value));
  }
  const timestamp = Date.parse(JSON.parse(row.session_json).expiresAt);
  assert.equal((await handleWorkerRequest(receiptReq(flow.sessionId, tokenA), env, {
    now: () => timestamp,
  })).status, 410);
  assert.equal((await handleWorkerRequest(receiptReq(flow.sessionId, tokenB), env, {
    now: () => timestamp,
  })).status, 404);
  const cancel = await workerDefault.fetch(
    new Request(BASE + '/askmi/connect/sessions/' + pending.sessionId + '/cancel', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({ state: pending.sessionId, nonce: pending.authRequest.nonce }),
    }),
    env
  );
  assert.equal((await cancel.json()).outcome, 'CANCELLED');
  assert.equal((await workerDefault.fetch(receiptReq(pending.sessionId, tokenA), env)).status, 409);
  const minor = await runFullFlow(env, 'minor', { booleanOnly: true, merchantToken: tokenA });
  assert.equal((await workerDefault.fetch(receiptReq(minor.sessionId, tokenA), env)).status, 409);
  const poll = await workerDefault.fetch(new Request(BASE + '/askmi/connect/sessions/' + flow.sessionId), env);
  assert(!JSON.stringify(await poll.json()).includes(body.receipt_hash));
});

test('Connect merchant SDK independently verifies the Worker receipt for the owner', async () => {
  const { createMerchantReceiptClient } = await import('@askmi/connect/merchant');
  const signer = await generateThrowawayIssuerKeyPair();
  const walletOrigin = 'https://wallet.fixture.test';
  const { env } = await makeEnv({ WALLET_BASE_URL: walletOrigin + '/' });
  const aSecret = b64urlBytes(crypto.getRandomValues(new Uint8Array(32)));
  const bSecret = b64urlBytes(crypto.getRandomValues(new Uint8Array(32)));
  const keyId = 'integration-receipt';
  Object.assign(env, {
    DECISION_RECEIPTS: 'true',
    RECEIPT_PRIVATE_JWK: signer.secretJson,
    RECEIPT_KEY_ID: keyId,
    SANDBOX_MERCHANT_SECRETS: JSON.stringify({ 'test-a': aSecret, 'test-b': bSecret }),
  });
  const receiptKey = await crypto.subtle.importKey('jwk', signer.publicJwk,
    { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  const makeMerchant = (token) => createMerchantReceiptClient({
    baseUrl: BASE, token, receiptKey, receiptKeyId: keyId,
    fetchFn: (url, init) => workerDefault.fetch(new Request(url, init), env),
  });
  const owner = makeMerchant('test-a.' + aSecret);
  const other = makeMerchant('test-b.' + bSecret);
  const { sessionId, walletUrl } = await owner.createSession();
  assert.equal(new URL(walletUrl).origin, walletOrigin);
  assert(!walletUrl.includes(aSecret));
  assert.deepEqual(await owner.getReceipt(sessionId), { status: 'pending' });
  assert.deepEqual(await other.getReceipt(sessionId), { status: 'not_found' });

  const walletRequest = await workerDefault.fetch(new Request(
    BASE + '/askmi/connect/sessions/' + sessionId + '/request',
    { headers: { Origin: walletOrigin } }
  ), env);
  assert.equal(walletRequest.status, 200);
  const { authRequest } = await walletRequest.json();
  const holder = await generateHolder();
  const issuance = await workerDefault.fetch(new Request(BASE + '/credential', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: walletOrigin },
    body: JSON.stringify({ proof: { jwk: holder.publicJwk }, profile: 'adult', policyId: 'age-over-18-v1' }),
  }), env);
  assert.equal(issuance.status, 200);
  const { credential } = await issuance.json();
  const [issuerJwt, ...disclosures] = credential.split('~');
  const age = disclosures.filter(Boolean).find((d) => decodeDisclosure(d)[1] === 'age_over_18');
  assert(age);
  const sdJwtWithDisclosures = issuerJwt + '~' + age + '~';
  const kbJwt = await createBrowserKbJwt(
    { aud: authRequest.client_id, nonce: authRequest.nonce, sdJwtWithDisclosures }, holder.privateKey
  );
  const submission = await submitVp(env, sessionId, authRequest, sdJwtWithDisclosures + kbJwt, walletOrigin);
  assert.equal(submission.status, 200);
  assert.equal(Object.hasOwn(submission.body, 'receipt_jws'), false);

  const first = await owner.getReceipt(sessionId);
  assert.equal(first.status, 'ready');
  assert.equal(first.receipt.verified, true);
  assert.deepEqual(await owner.getReceipt(sessionId), first);
  assert.deepEqual(await other.getReceipt(sessionId), { status: 'not_found' });
});
