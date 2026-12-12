/* global atob, btoa, console, crypto, Request, TextEncoder */
import test from 'node:test';
import assert from 'node:assert/strict';
import workerDefault, { handleWorkerRequest } from '../dist/worker.js';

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
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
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
  return { sessionId: created.sessionId, submitRes, body: await submitRes.json(), vpToken, authRequest };
}

test('health, JWKS, DID doc, and CORS fail-closed', async () => {
  const env = makeEnv();
  const hRes = await handleWorkerRequest(new Request(`${BASE}/health`, { headers: { Origin: ORIGIN } }), env);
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
    await workerDefault.fetch(new Request(`${BASE}/askmi/connect/sessions/${sessionId}/request`), env)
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
