// Local-only synthetic comparison, no network or persistent keys. Run on Node 24:
// node --experimental-transform-types docs/qa/evidence-reports/oauth-status-list-compare.mjs
import { registerHooks } from 'node:module';
import { fileURLToPath } from 'node:url';
import { deflateSync } from 'node:zlib';
import assert from 'node:assert/strict';
const repo = new URL('../../../', import.meta.url);
registerHooks({
  resolve(spec, context, next) {
    if (spec === '@askmi/revocation-statuslist') {
      return next(
        fileURLToPath(new URL('src/packages/revocation-statuslist/src/index.ts', repo)),
        context
      );
    }
    const sourceImport =
      context.parentURL?.includes('/revocation-statuslist/src/') && spec.endsWith('.js');
    return next(sourceImport ? spec.replace(/\.js$/, '.ts') : spec, context);
  },
});
const { SDJWTStatusResolver } =
  await import('../../../src/packages/shared-crypto/src/status-resolver.ts');
const { makeStatusListCredential, signStatusListCredential } =
  await import('../../../src/packages/revocation-statuslist/src/test-helpers.ts');
const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
  'sign',
  'verify',
]);
const list = 'https://status.example.test/shared/1';
const iss = 'https://issuer.example.test';
const now = Math.floor(Date.now() / 1000);
const legacy = await signStatusListCredential(
  makeStatusListCredential({
    url: list,
    issuer: iss,
    encodedList: Buffer.from([64]).toString('base64'),
  }),
  keys.privateKey,
  { exp: now + 60 }
);
const encode = (v) => Buffer.from(JSON.stringify(v)).toString('base64url');
const tst =
  encode({ alg: 'ES256', typ: 'statuslist+jwt' }) +
  '.' +
  encode({
    iss,
    sub: list,
    iat: now,
    exp: now + 60,
    ttl: 10,
    status_list: { bits: 1, lst: deflateSync(Buffer.from([2])).toString('base64url') },
  });
const sig = await crypto.subtle.sign(
  { name: 'ECDSA', hash: 'SHA-256' },
  keys.privateKey,
  Buffer.from(tst)
);
const oauth = tst + '.' + Buffer.from(sig).toString('base64url');
const unavailable = { decision: 'DENY', reason: 'STATUS_SOURCE_UNAVAILABLE', fromCache: false };
for (const [label, body, contentType, expectedFetches, expected] of [
  [
    'existing signed StatusList2021',
    legacy,
    'application/vc+jwt',
    1,
    [
      { decision: 'ALLOW', reason: undefined, fromCache: false },
      { decision: 'DENY', reason: 'REVOKED', fromCache: true },
    ],
  ],
  [
    'IETF draft-22 synthetic JWT',
    oauth,
    'application/statuslist+jwt',
    2,
    [unavailable, unavailable],
  ],
]) {
  const calls = [];
  const checker = new SDJWTStatusResolver({
    statusListMode: 'live',
    resolveStatusListKey: async (i) => (i === iss ? keys.publicKey : null),
    fetchFn: async (url, options) => {
      calls.push({
        url,
        method: options.method ?? 'GET',
        headers: options.headers,
        body: options.body ?? null,
      });
      return new Response(body, { status: 200, headers: { 'Content-Type': contentType } });
    },
  });
  const checked = [
    await checker.checkStatus({ status_list: { idx: 0, uri: list } }),
    await checker.checkStatus({ status_list: { idx: 1, uri: list } }),
  ];
  const results = checked.map(({ decision, reason, fromCache }) => ({
    decision,
    reason,
    fromCache,
  }));
  assert.deepEqual(results, expected);
  assert.equal(calls.length, expectedFetches);
  for (const x of calls) {
    assert.deepEqual([x.url, x.method, x.body], [list, 'GET', null]);
    assert.deepEqual(Object.keys(x.headers), ['Accept']);
    assert.match(x.headers.Accept, /application\/statuslist\+jwt/);
  }
  console.log(JSON.stringify({ label, calls, results }));
}
