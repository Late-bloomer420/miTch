/* global console, fetch, setTimeout */
/**
 * Post-deploy live smoke verification for `deploy-worker.yml`.
 * Verifies:
 *  1. GET /health -> deployment.tag matches EXPECTED_TAG and issuerKey === 'configured'
 *  2. POST /credential with dateOfBirth -> 400 unknown_field
 *  3. GET /.well-known/jwks.json -> active kid matches ACTIVE_ISSUER_KID and no private `d`
 *
 * Never reads or logs any secrets.
 */
import assert from 'node:assert/strict';
import process from 'node:process';
import { ACTIVE_ISSUER_KID } from '../dist/test-exports.js';

const baseUrl = (process.env.WORKER_BASE_URL || 'https://askmi-live-api.askmi.workers.dev').replace(
  /\/+$/,
  ''
);
const expectedTag = process.env.EXPECTED_TAG;
const allowedOrigin = 'https://late-bloomer420.github.io';

if (!expectedTag) {
  throw new Error('EXPECTED_TAG environment variable is required');
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

let healthBody = null;
for (let attempt = 1; attempt <= 6; attempt += 1) {
  const res = await fetch(`${baseUrl}/health`, {
    headers: { Origin: allowedOrigin },
  });
  if (res.status === 200) {
    const body = await res.json();
    if (body?.deployment?.tag === expectedTag) {
      healthBody = body;
      break;
    }
    healthBody = body;
  }
  if (attempt < 6) {
    await sleep(3000);
  }
}

assert.ok(healthBody, 'GET /health did not return HTTP 200');
assert.equal(
  healthBody.deployment?.tag,
  expectedTag,
  `Expected deployment.tag=${expectedTag}, got ${String(healthBody.deployment?.tag)}`
);
assert.equal(
  healthBody.issuerKey,
  'configured',
  `Expected issuerKey=configured, got ${String(healthBody.issuerKey)}`
);
assert.equal(
  healthBody.sessionStore,
  'configured',
  `Expected sessionStore=configured, got ${String(healthBody.sessionStore)}`
);
console.log(
  `Live /health OK: tag=${healthBody.deployment.tag} versionId=${String(healthBody.deployment.versionId)} issuerKey=${healthBody.issuerKey} sessionStore=${healthBody.sessionStore}`
);

const dobRes = await fetch(`${baseUrl}/credential`, {
  method: 'POST',
  headers: {
    Origin: allowedOrigin,
    'Content-Type': 'application/json',
  },
  body: JSON.stringify({ profile: 'adult', dateOfBirth: '1990-01-01' }),
});
const dobBody = await dobRes.json();
assert.equal(dobRes.status, 400, `Expected HTTP 400 for dateOfBirth, got ${dobRes.status}`);
assert.equal(
  dobBody?.error,
  'unknown_field',
  `Expected error=unknown_field, got ${String(dobBody?.error)}`
);
console.log('Live POST /credential dateOfBirth rejection OK: 400 unknown_field');

const jwksRes = await fetch(`${baseUrl}/.well-known/jwks.json`, {
  headers: { Origin: allowedOrigin },
});
assert.equal(jwksRes.status, 200, `Expected HTTP 200 for JWKS, got ${jwksRes.status}`);
const jwksBody = await jwksRes.json();
assert.ok(Array.isArray(jwksBody?.keys) && jwksBody.keys.length > 0, 'JWKS keys array is empty');
assert.ok(
  jwksBody.keys.some((key) => key && typeof key === 'object' && key.kid === ACTIVE_ISSUER_KID),
  `Expected JWKS to include active kid=${ACTIVE_ISSUER_KID}`
);
for (const key of jwksBody.keys) {
  assert.equal(
    key?.d,
    undefined,
    `JWKS key ${String(key?.kid)} must never expose private key material (d)`
  );
}
console.log(
  `Live JWKS OK: active kid=${ACTIVE_ISSUER_KID} verified across ${jwksBody.keys.length} public key(s)`
);
