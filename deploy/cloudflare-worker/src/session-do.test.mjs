/* global atob, btoa, crypto, Request, TextEncoder */
/**
 * Durable Object session-store tests (PR-E / S3):
 * - Parallel presentation race (50x): exactly 1 CONFIRMED (200), 1 rejected (409 REPLAY_DETECTED / SESSION_TERMINAL).
 * - Parallel cancel + presentation race (50x): exactly 1 winner (200 CANCELLED or CONFIRMED), 1 loser (409).
 * - Session expiry (TTL) fail-closed across get/request/presentation/cancel + alarm storage purge.
 * - Missing / invalid SESSION_STORE binding fails closed with 503 session_store_unavailable (no KV fallback).
 * - Data minimization check: SQLite row stores only session_json, consumed, failure_json — zero client IPs.
 *
 * Test environment note: executes `SessionDurableObject` from `dist/worker.js` in-process against
 * Node's built-in synchronous SQLite (`node:sqlite`). This proves DO SQL queries, synchronous
 * check-and-mutate logic, TTL/alarm behavior, and fail-closed routing; actual Cloudflare `workerd`
 * isolate serialization is verified separately via `wrangler dev`.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import * as workerModule from '../dist/worker.js';
import {
  DurableObjectAskMIConnectSessionStore,
  handleWorkerRequest,
} from '../dist/test-exports.js';

const workerDefault = workerModule.default;
const SessionDurableObjectClass = workerModule.SessionDurableObject;
const BASE = 'https://askmi-live-api.askmi.workers.dev';
const ORIGIN = 'https://late-bloomer420.github.io';

class InspectableSqliteDONamespace {
  constructor() {
    this.entries = new Map();
  }
  idFromName(name) {
    return String(name);
  }
  get(id) {
    const key = String(id);
    let entry = this.entries.get(key);
    if (!entry) {
      let db = new DatabaseSync(':memory:');
      const alarms = [];
      const writeQueries = [];
      let deleteAllCalls = 0;
      const ctx = {
        storage: {
          sql: {
            exec(query, ...bindings) {
              const stmt = db.prepare(query);
              if (/^\s*SELECT\b/i.test(query)) {
                const rows = stmt.all(...bindings);
                return { toArray: () => rows };
              }
              writeQueries.push(query.trim());
              stmt.run(...bindings);
              return { toArray: () => [] };
            },
          },
          async setAlarm(when) {
            alarms.push(when);
          },
          async deleteAll() {
            deleteAllCalls += 1;
            db.close();
            db = new DatabaseSync(':memory:');
          },
        },
        async blockConcurrencyWhile(fn) {
          return await fn();
        },
      };
      const instance = new SessionDurableObjectClass(ctx, {});
      entry = {
        instance,
        alarms,
        writeQueries,
        getDb: () => db,
        getDeleteAllCalls: () => deleteAllCalls,
      };
      this.entries.set(key, entry);
    }
    return {
      fetch(input, init) {
        const req = input instanceof Request ? input : new Request(input, init);
        return entry.instance.fetch(req);
      },
    };
  }
}

async function generateThrowawayIssuerSecret() {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ]);
  const jwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  return JSON.stringify({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d });
}

async function generateHolder() {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ]);
  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  return { privateKey: pair.privateKey, publicJwk };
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

async function createKbJwt({ aud, nonce, sdJwtWithDisclosures }, privateKey) {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(sdJwtWithDisclosures)
  );
  const header = b64urlJson({ alg: 'ES256', typ: 'kb+jwt' });
  const payload = b64urlJson({
    aud,
    nonce,
    iat: Math.floor(Date.now() / 1000),
    sd_hash: b64urlBytes(new Uint8Array(digest)),
  });
  const signingInput = `${header}.${payload}`;
  const sigBuf = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    new TextEncoder().encode(signingInput)
  );
  return `${signingInput}.${b64urlBytes(new Uint8Array(sigBuf))}`;
}

async function makeEnv(overrides = {}) {
  const secret = overrides.ISSUER_PRIVATE_JWK ?? (await generateThrowawayIssuerSecret());
  const namespace =
    'SESSION_STORE' in overrides ? overrides.SESSION_STORE : new InspectableSqliteDONamespace();
  return {
    env: {
      SESSION_STORE: namespace,
      ISSUER_PRIVATE_JWK: secret,
      RATE_LIMITER: {
        async limit() {
          return { success: true };
        },
      },
      PUBLIC_BASE_URL: BASE,
      WALLET_BASE_URL: 'https://late-bloomer420.github.io/miTch/wallet/',
    },
    namespace,
  };
}

async function issueAdultCredential(env, holder) {
  const res = await workerDefault.fetch(
    new Request(`${BASE}/credential`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: ORIGIN,
        'CF-Connecting-IP': '198.51.100.77',
      },
      body: JSON.stringify({ proof: { jwk: holder.publicJwk }, profile: 'adult' }),
    }),
    env
  );
  assert.equal(res.status, 200);
  return (await res.json()).credential;
}

async function createSessionAndPresentation(env, holder, credential, nowFn) {
  const callWorker = (req) =>
    nowFn ? handleWorkerRequest(req, env, { now: nowFn }) : workerDefault.fetch(req, env);

  const createRes = await callWorker(
    new Request(`${BASE}/askmi/connect/sessions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: ORIGIN,
        'CF-Connecting-IP': '198.51.100.77',
      },
      body: JSON.stringify({ policyId: 'age-liquor-store-v1' }),
    })
  );
  assert.equal(createRes.status, 201);
  const { sessionId } = await createRes.json();

  const reqRes = await callWorker(
    new Request(`${BASE}/askmi/connect/sessions/${sessionId}/request`, {
      headers: { Origin: ORIGIN },
    })
  );
  assert.equal(reqRes.status, 200);
  const { authRequest } = await reqRes.json();

  const parts = credential.split('~').filter(Boolean);
  const issuerJwt = parts[0];
  const ageDisclosure = parts.slice(1).find((d) => decodeDisclosure(d)[1] === 'age');
  const sdJwtWithDisclosures = `${issuerJwt}~${ageDisclosure}~`;
  const kbJwt = await createKbJwt(
    { aud: authRequest.client_id, nonce: authRequest.nonce, sdJwtWithDisclosures },
    holder.privateKey
  );
  const vpToken = `${sdJwtWithDisclosures}${kbJwt}`;

  const presentationPayload = JSON.stringify({
    vp_token: vpToken,
    state: sessionId,
    presentation_submission: {
      id: 'sub-do-test',
      definition_id: authRequest.presentation_definition.id,
      descriptor_map: [{ id: 'age-credential', format: 'sd-jwt', path: '$' }],
    },
  });

  return { sessionId, authRequest, presentationPayload };
}

test('missing or invalid SESSION_STORE binding fails closed with 503 session_store_unavailable on all session routes', async () => {
  const invalidBindings = [undefined, null, {}, { idFromName: () => 'x' }];

  for (const badBinding of invalidBindings) {
    const { env } = await makeEnv({ SESSION_STORE: badBinding });
    const validDummyId = 'askmi_sess_00000000-0000-4000-8000-000000000001';
    const routes = [
      new Request(`${BASE}/askmi/connect/sessions`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({ policyId: 'age-liquor-store-v1' }),
      }),
      new Request(`${BASE}/askmi/connect/sessions/${validDummyId}`, {
        headers: { Origin: ORIGIN },
      }),
      new Request(`${BASE}/askmi/connect/sessions/${validDummyId}/request`, {
        headers: { Origin: ORIGIN },
      }),
      new Request(`${BASE}/askmi/connect/sessions/${validDummyId}/opened`, {
        method: 'POST',
        headers: { Origin: ORIGIN },
      }),
      new Request(`${BASE}/askmi/connect/sessions/${validDummyId}/presentation`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({}),
      }),
      new Request(`${BASE}/askmi/connect/sessions/${validDummyId}/cancel`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({ nonce: 'n' }),
      }),
    ];

    for (const req of routes) {
      const res = await workerDefault.fetch(req, env);
      assert.equal(res.status, 503, `Expected 503 for ${req.method} ${req.url}`);
      const body = await res.json();
      assert.equal(body.error?.code, 'session_store_unavailable');
    }
  }
});

test('50x parallel POST /presentation races: exactly 1 accepted (200 CONFIRMED) and 1 rejected (409)', async () => {
  const { env } = await makeEnv();
  const holder = await generateHolder();
  const credential = await issueAdultCredential(env, holder);

  for (let i = 0; i < 50; i += 1) {
    const { sessionId, presentationPayload } = await createSessionAndPresentation(
      env,
      holder,
      credential
    );

    const makePresentReq = () =>
      new Request(`${BASE}/askmi/connect/sessions/${sessionId}/presentation`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: presentationPayload,
      });

    const [r1, r2] = await Promise.all([
      workerDefault.fetch(makePresentReq(), env),
      workerDefault.fetch(makePresentReq(), env),
    ]);
    const [b1, b2] = await Promise.all([r1.json(), r2.json()]);

    const results = [
      { status: r1.status, body: b1 },
      { status: r2.status, body: b2 },
    ];
    const winners = results.filter((r) => r.status === 200);
    const losers = results.filter((r) => r.status === 409);

    assert.equal(
      winners.length,
      1,
      `Iteration ${i}: expected exactly 1 winner, got ${JSON.stringify(results)}`
    );
    assert.equal(
      losers.length,
      1,
      `Iteration ${i}: expected exactly 1 409 loser, got ${JSON.stringify(results)}`
    );
    assert.equal(winners[0].body.outcome, 'CONFIRMED');
    assert.ok(
      losers[0].body.error?.code === 'REPLAY_DETECTED' ||
        losers[0].body.error?.code === 'SESSION_TERMINAL',
      `Iteration ${i}: unexpected loser error code ${JSON.stringify(losers[0].body)}`
    );

    const pollRes = await workerDefault.fetch(
      new Request(`${BASE}/askmi/connect/sessions/${sessionId}`, { headers: { Origin: ORIGIN } }),
      env
    );
    assert.equal(pollRes.status, 200);
    const poll = await pollRes.json();
    assert.equal(poll.status, 'verified');
    assert.equal(poll.outcome, 'CONFIRMED');
  }
});

test('50x parallel cancel + presentation races: exactly 1 winner (CANCELLED or CONFIRMED) and 1 loser (409)', async () => {
  const { env } = await makeEnv();
  const holder = await generateHolder();
  const credential = await issueAdultCredential(env, holder);

  for (let i = 0; i < 50; i += 1) {
    const { sessionId, authRequest, presentationPayload } = await createSessionAndPresentation(
      env,
      holder,
      credential
    );

    const presentReq = new Request(`${BASE}/askmi/connect/sessions/${sessionId}/presentation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: presentationPayload,
    });
    const cancelReq = new Request(`${BASE}/askmi/connect/sessions/${sessionId}/cancel`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({ state: sessionId, nonce: authRequest.nonce }),
    });

    const pair =
      i % 2 === 0
        ? [workerDefault.fetch(cancelReq, env), workerDefault.fetch(presentReq, env)]
        : [workerDefault.fetch(presentReq, env), workerDefault.fetch(cancelReq, env)];

    const [r1, r2] = await Promise.all(pair);
    const [b1, b2] = await Promise.all([r1.json(), r2.json()]);
    const results = [
      { status: r1.status, body: b1 },
      { status: r2.status, body: b2 },
    ];

    const winners = results.filter((r) => r.status === 200);
    const losers = results.filter((r) => r.status === 409);

    assert.equal(
      winners.length,
      1,
      `Iteration ${i}: expected exactly 1 winner, got ${JSON.stringify(results)}`
    );
    assert.equal(
      losers.length,
      1,
      `Iteration ${i}: expected exactly 1 409 loser, got ${JSON.stringify(results)}`
    );
    const winnerOutcome = winners[0].body.outcome;
    assert.ok(
      winnerOutcome === 'CONFIRMED' || winnerOutcome === 'CANCELLED',
      `Iteration ${i}: unexpected winner outcome ${String(winnerOutcome)}`
    );
    assert.ok(
      losers[0].body.error?.code === 'REPLAY_DETECTED' ||
        losers[0].body.error?.code === 'SESSION_TERMINAL',
      `Iteration ${i}: unexpected loser error ${JSON.stringify(losers[0].body)}`
    );

    const pollRes = await workerDefault.fetch(
      new Request(`${BASE}/askmi/connect/sessions/${sessionId}`, { headers: { Origin: ORIGIN } }),
      env
    );
    const poll = await pollRes.json();
    assert.equal(poll.outcome, winnerOutcome);
  }
});

test('expired session fails closed across request/presentation/cancel and DO alarm purges SQLite state', async () => {
  let clockMs = Date.now();
  const nowFn = () => clockMs;
  const { env, namespace } = await makeEnv();
  const holder = await generateHolder();
  const credential = await issueAdultCredential(env, holder);

  const { sessionId, authRequest, presentationPayload } = await createSessionAndPresentation(
    env,
    holder,
    credential,
    nowFn
  );

  // Advance clock past the 5-minute default TTL
  clockMs += 5 * 60 * 1000 + 1000;

  const reqAfterExpiry = await handleWorkerRequest(
    new Request(`${BASE}/askmi/connect/sessions/${sessionId}/request`, {
      headers: { Origin: ORIGIN },
    }),
    env,
    { now: nowFn }
  );
  assert.equal(reqAfterExpiry.status, 410);
  assert.equal((await reqAfterExpiry.json()).error?.code, 'SESSION_EXPIRED');

  const presentAfterExpiry = await handleWorkerRequest(
    new Request(`${BASE}/askmi/connect/sessions/${sessionId}/presentation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: presentationPayload,
    }),
    env,
    { now: nowFn }
  );
  assert.equal(presentAfterExpiry.status, 410);
  assert.equal((await presentAfterExpiry.json()).error?.code, 'SESSION_EXPIRED');

  const cancelAfterExpiry = await handleWorkerRequest(
    new Request(`${BASE}/askmi/connect/sessions/${sessionId}/cancel`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({ state: sessionId, nonce: authRequest.nonce }),
    }),
    env,
    { now: nowFn }
  );
  assert.equal(cancelAfterExpiry.status, 410);
  assert.equal((await cancelAfterExpiry.json()).error?.code, 'SESSION_EXPIRED');

  const pollExpired = await handleWorkerRequest(
    new Request(`${BASE}/askmi/connect/sessions/${sessionId}`, { headers: { Origin: ORIGIN } }),
    env,
    { now: nowFn }
  );
  assert.equal(pollExpired.status, 200);
  const expiredBody = await pollExpired.json();
  assert.equal(expiredBody.status, 'expired');
  assert.equal(expiredBody.outcome, 'UNVERIFIABLE');

  // Alarm was scheduled at expiresAt + 600_000 ms; firing alarm purges all SQLite state
  const entry = namespace.entries.get(sessionId);
  assert.ok(entry && entry.alarms.length === 1, 'Expected exactly one cleanup alarm scheduled');
  assert.equal(entry.alarms[0], Date.parse(expiredBody.expiresAt) + 600_000);

  await entry.instance.alarm();
  assert.equal(entry.getDeleteAllCalls(), 1);

  const pollAfterPurge = await handleWorkerRequest(
    new Request(`${BASE}/askmi/connect/sessions/${sessionId}`, { headers: { Origin: ORIGIN } }),
    env,
    { now: nowFn }
  );
  assert.equal(pollAfterPurge.status, 404);
  assert.equal((await pollAfterPurge.json()).error?.code, 'UNKNOWN_SESSION');
});

test('SQLite Durable Object stores only minimal session fields (zero client IPs or extra columns)', async () => {
  const { env, namespace } = await makeEnv();
  const holder = await generateHolder();
  const credential = await issueAdultCredential(env, holder);

  const { sessionId, presentationPayload } = await createSessionAndPresentation(
    env,
    holder,
    credential
  );

  const presentRes = await workerDefault.fetch(
    new Request(`${BASE}/askmi/connect/sessions/${sessionId}/presentation`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: ORIGIN,
        'CF-Connecting-IP': '198.51.100.77',
      },
      body: presentationPayload,
    }),
    env
  );
  assert.equal(presentRes.status, 200);

  const entry = namespace.entries.get(sessionId);
  assert.ok(entry, 'Expected per-session DO instance');
  const rows = entry
    .getDb()
    .prepare('SELECT id, session_json, consumed, failure_json FROM session_state')
    .all();
  assert.equal(rows.length, 1);
  assert.deepEqual(Object.keys(rows[0]).sort(), ['consumed', 'failure_json', 'id', 'session_json']);
  assert.equal(rows[0].consumed, 1);
  assert.ok(!JSON.stringify(rows[0]).includes('198.51.100.77'), 'Client IP must never be stored');
});

test('DO atomicity guards: parallel consume claims once, cancel after consume/verified fails closed (409), terminal update rejected', async () => {
  const { env, namespace } = await makeEnv();
  const holder = await generateHolder();
  const credential = await issueAdultCredential(env, holder);
  const store = new DurableObjectAskMIConnectSessionStore(namespace);

  // 1. Direct 50x parallel consume() without update(): proves /consume one-shot guard alone prevents double claim
  for (let i = 0; i < 50; i += 1) {
    const { sessionId } = await createSessionAndPresentation(env, holder, credential);
    const [c1, c2] = await Promise.all([store.consume(sessionId), store.consume(sessionId)]);
    const claimed = [c1, c2].filter(Boolean);
    assert.equal(
      claimed.length,
      1,
      `Iteration ${i}: expected exactly 1 consume() claim, got ${claimed.length}`
    );
  }

  // 2. Cancel arriving while a session is already consumed (in-flight presentation) MUST fail closed
  const inFlight = await createSessionAndPresentation(env, holder, credential);
  const claimed = await store.consume(inFlight.sessionId);
  assert.ok(claimed, 'Expected initial consume() to succeed');
  const cancelInFlight = await workerDefault.fetch(
    new Request(`${BASE}/askmi/connect/sessions/${inFlight.sessionId}/cancel`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({ state: inFlight.sessionId, nonce: inFlight.authRequest.nonce }),
    }),
    env
  );
  assert.equal(cancelInFlight.status, 409);
  assert.equal((await cancelInFlight.json()).error?.code, 'SESSION_TERMINAL');

  // 3. Cancel arriving AFTER verified (CONFIRMED) MUST fail closed and preserve CONFIRMED
  const verifiedCase = await createSessionAndPresentation(env, holder, credential);
  const okPresent = await workerDefault.fetch(
    new Request(`${BASE}/askmi/connect/sessions/${verifiedCase.sessionId}/presentation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: verifiedCase.presentationPayload,
    }),
    env
  );
  assert.equal(okPresent.status, 200);
  const cancelAfterVerified = await workerDefault.fetch(
    new Request(`${BASE}/askmi/connect/sessions/${verifiedCase.sessionId}/cancel`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({
        state: verifiedCase.sessionId,
        nonce: verifiedCase.authRequest.nonce,
      }),
    }),
    env
  );
  assert.equal(cancelAfterVerified.status, 409);
  assert.equal((await cancelAfterVerified.json()).error?.code, 'SESSION_TERMINAL');

  // 4. Terminal update() MUST return applied: false and preserve terminal status
  const rejectedUpdate = await store.update(verifiedCase.sessionId, {
    status: 'failed',
    errorCode: 'POLICY_DENIED',
  });
  assert.equal(rejectedUpdate.applied, false);
  assert.equal(rejectedUpdate.session?.status, 'verified');
});

test('invalid session IDs return 404 UNKNOWN_SESSION before addressing SESSION_STORE', async () => {
  let doLookups = 0;
  const strictNoTouchDO = {
    idFromName() {
      doLookups += 1;
      throw new Error('SESSION_STORE.idFromName must not be called for invalid session ID');
    },
    get() {
      doLookups += 1;
      throw new Error('SESSION_STORE.get must not be called for invalid session ID');
    },
  };
  const { env } = await makeEnv({ SESSION_STORE: strictNoTouchDO });

  const invalidIds = [
    'not-a-session',
    'askmi_sess_123',
    'askmi_sess_gggggggg-0000-4000-8000-000000000000',
    'askmi_sess_AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE',
    'askmi_sess_00000000-0000-4000-8000-000000000000-extra',
    '00000000-0000-4000-8000-000000000000',
    '%E0%A4%A',
  ];

  for (const badId of invalidIds) {
    const requests = [
      new Request(`${BASE}/askmi/connect/sessions/${badId}`, { headers: { Origin: ORIGIN } }),
      new Request(`${BASE}/askmi/connect/sessions/${badId}/request`, {
        headers: { Origin: ORIGIN },
      }),
      new Request(`${BASE}/askmi/connect/sessions/${badId}/opened`, {
        method: 'POST',
        headers: { Origin: ORIGIN },
      }),
      new Request(`${BASE}/askmi/connect/sessions/${badId}/presentation`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({}),
      }),
      new Request(`${BASE}/askmi/connect/sessions/${badId}/cancel`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({ nonce: 'n' }),
      }),
    ];

    for (const req of requests) {
      const res = await workerDefault.fetch(req, env);
      assert.equal(res.status, 404, `Expected 404 for ${req.method} ${req.url}`);
      const body = await res.json();
      assert.equal(body.error?.code, 'UNKNOWN_SESSION');
    }
  }
  assert.equal(doLookups, 0, 'Durable Object namespace must never be touched for invalid IDs');
});

test('DO performs zero SQLite writes or table creation on reads (non-existent valid UUID and expired session)', async () => {
  let clockMs = Date.now();
  const nowFn = () => clockMs;
  const { env, namespace } = await makeEnv();

  // 1. Non-existent syntactically valid UUID across all read/mutate routes -> 404 with ZERO writes/DDL
  const unknownUuid = 'askmi_sess_00000000-0000-4000-8000-000000000099';
  const probeRequests = [
    new Request(`${BASE}/askmi/connect/sessions/${unknownUuid}`, { headers: { Origin: ORIGIN } }),
    new Request(`${BASE}/askmi/connect/sessions/${unknownUuid}/request`, {
      headers: { Origin: ORIGIN },
    }),
    new Request(`${BASE}/askmi/connect/sessions/${unknownUuid}/opened`, {
      method: 'POST',
      headers: { Origin: ORIGIN },
    }),
    new Request(`${BASE}/askmi/connect/sessions/${unknownUuid}/presentation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({ vp_token: 'x', state: unknownUuid, presentation_submission: {} }),
    }),
    new Request(`${BASE}/askmi/connect/sessions/${unknownUuid}/cancel`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({ state: unknownUuid, nonce: 'n' }),
    }),
  ];
  for (const req of probeRequests) {
    const res = await handleWorkerRequest(req, env, { now: nowFn });
    assert.equal(res.status, 404, `Expected 404 for unknown valid UUID on ${req.url}`);
    assert.equal((await res.json()).error?.code, 'UNKNOWN_SESSION');
  }

  const unknownEntry = namespace.entries.get(unknownUuid);
  assert.ok(unknownEntry, 'DO stub was addressed for valid UUID');
  assert.deepEqual(
    unknownEntry.writeQueries,
    [],
    `Expected zero SQLite writes/DDL on non-existent session, got: ${JSON.stringify(unknownEntry.writeQueries)}`
  );
  assert.equal(unknownEntry.alarms.length, 0, 'No alarm may be scheduled for non-existent session');
  const tables = unknownEntry
    .getDb()
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'session_state'")
    .all();
  assert.equal(tables.length, 0, 'session_state table must not exist before /create');

  // 2. Existing session: GET while active and GET after expiry both execute ZERO SQLite writes
  const holder = await generateHolder();
  const credential = await issueAdultCredential(env, holder);
  const { sessionId } = await createSessionAndPresentation(env, holder, credential, nowFn);
  const createdEntry = namespace.entries.get(sessionId);
  assert.ok(createdEntry, 'Expected DO entry for created session');
  assert.ok(
    createdEntry.writeQueries.some((q) => /^CREATE TABLE/i.test(q)),
    'CREATE TABLE should run on /create'
  );
  const writesAfterCreate = createdEntry.writeQueries.length;

  const activeGet = await handleWorkerRequest(
    new Request(`${BASE}/askmi/connect/sessions/${sessionId}`, { headers: { Origin: ORIGIN } }),
    env,
    { now: nowFn }
  );
  assert.equal(activeGet.status, 200);
  assert.equal(createdEntry.writeQueries.length, writesAfterCreate);

  // Advance clock past expiry and call GET /:id and GET /:id/request -> ZERO SQLite writes
  clockMs += 5 * 60 * 1000 + 1000;
  const expiredGet = await handleWorkerRequest(
    new Request(`${BASE}/askmi/connect/sessions/${sessionId}`, { headers: { Origin: ORIGIN } }),
    env,
    { now: nowFn }
  );
  assert.equal(expiredGet.status, 200);
  assert.equal((await expiredGet.json()).status, 'expired');
  const expiredReqGet = await handleWorkerRequest(
    new Request(`${BASE}/askmi/connect/sessions/${sessionId}/request`, {
      headers: { Origin: ORIGIN },
    }),
    env,
    { now: nowFn }
  );
  assert.equal(expiredReqGet.status, 410);
  assert.equal(
    createdEntry.writeQueries.length,
    writesAfterCreate,
    'Read endpoints must not write to SQLite even when observing an expired session'
  );
});
