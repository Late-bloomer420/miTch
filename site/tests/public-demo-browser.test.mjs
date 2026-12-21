/* global URL, crypto, TextEncoder, Buffer, window, document */
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { chromium } from 'playwright';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const LIVE_API_ORIGIN = 'https://askmi-live-api.askmi.workers.dev';
const DEDICATED_WALLET_ORIGIN = 'https://askmi-wallet.pages.dev/';

function b64urlEncode(bytes) {
  return Buffer.from(bytes).toString('base64url');
}

function b64urlJson(obj) {
  return b64urlEncode(new TextEncoder().encode(JSON.stringify(obj)));
}

function b64urlDecodeJson(segment) {
  return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
}

async function createDisposableIssuer() {
  // Ephemeral test-only P-256 keypair generated at runtime (never committed or persisted).
  const keyPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ]);

  async function issueBooleanSdJwt({ holderJwk, ageOver18, extraClaims = [] }) {
    const disclosures = [];
    const sdHashes = [];

    const addDisclosure = async (claimName, claimValue) => {
      const salt = b64urlEncode(crypto.getRandomValues(new Uint8Array(12)));
      const encoded = b64urlJson([salt, claimName, claimValue]);
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(encoded));
      disclosures.push(encoded);
      sdHashes.push(b64urlEncode(new Uint8Array(digest)));
    };

    await addDisclosure('age_over_18', ageOver18);
    for (const [name, value] of extraClaims) {
      await addDisclosure(name, value);
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const header = b64urlJson({ alg: 'ES256', typ: 'vc+sd-jwt', kid: 'test-ephemeral-kid' });
    const payload = b64urlJson({
      iss: 'did:web:askmi-live-api.askmi.workers.dev',
      vct: 'https://askmi.demo/vct/age-over-18',
      iat: nowSec,
      exp: nowSec + 3600,
      cnf: { jwk: holderJwk },
      _sd_alg: 'sha-256',
      _sd: sdHashes,
    });
    const signingInput = `${header}.${payload}`;
    const sig = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      keyPair.privateKey,
      new TextEncoder().encode(signingInput)
    );
    return `${signingInput}.${b64urlEncode(new Uint8Array(sig))}~${disclosures.join('~')}~`;
  }

  async function verifyPresentationKbJwt(vpToken, expectedAud, expectedNonce) {
    const segments = vpToken.split('~');
    assert.ok(segments.length >= 3, 'vp_token must contain issuer JWT, disclosure(s), and kb+jwt');
    const kbJwt = segments.at(-1);
    const sdJwtWithDisclosures = `${segments.slice(0, -1).join('~')}~`;

    const issuerParts = segments[0].split('.');
    assert.equal(issuerParts.length, 3, 'issuer JWT must have 3 JWS segments');
    const issuerPayload = b64urlDecodeJson(issuerParts[1]);
    const holderJwk = issuerPayload.cnf?.jwk;
    assert.ok(holderJwk, 'issuer JWT must carry cnf.jwk');

    const kbParts = kbJwt.split('.');
    assert.equal(kbParts.length, 3, 'kb+jwt must have 3 JWS segments');
    const kbHeader = b64urlDecodeJson(kbParts[0]);
    const kbPayload = b64urlDecodeJson(kbParts[1]);

    assert.equal(kbHeader.alg, 'ES256');
    assert.equal(kbHeader.typ, 'kb+jwt');
    assert.equal(kbPayload.aud, expectedAud);
    assert.equal(kbPayload.nonce, expectedNonce);

    const expectedSdHash = b64urlEncode(
      new Uint8Array(
        await crypto.subtle.digest('SHA-256', new TextEncoder().encode(sdJwtWithDisclosures))
      )
    );
    assert.equal(
      kbPayload.sd_hash,
      expectedSdHash,
      'kb+jwt sd_hash must bind presented disclosures'
    );

    const holderPubKey = await crypto.subtle.importKey(
      'jwk',
      holderJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const kbVerified = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      holderPubKey,
      Buffer.from(kbParts[2], 'base64url'),
      new TextEncoder().encode(`${kbParts[0]}.${kbParts[1]}`)
    );
    assert.equal(kbVerified, true, 'browser-signed kb+jwt ES256 signature must verify');

    const disclosedClaims = segments.slice(1, -1).map((seg) => b64urlDecodeJson(seg));
    return { kbPayload, disclosedClaims };
  }

  return { issueBooleanSdJwt, verifyPresentationKbJwt };
}

function startStaticSiteServer() {
  const routes = new Map([
    ['/miTch/', { file: join(ROOT, 'site', 'index.html'), type: 'text/html; charset=utf-8' }],
    [
      '/miTch/vendor/qrcode.min.js',
      {
        file: join(ROOT, 'site', 'vendor', 'qrcode.min.js'),
        type: 'application/javascript; charset=utf-8',
      },
    ],
  ]);

  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const entry = routes.get(url.pathname);
    if (!entry) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not found');
      return;
    }
    res.writeHead(200, { 'Content-Type': entry.type });
    res.end(readFileSync(entry.file));
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        baseUrl: `http://127.0.0.1:${port}`,
        close: async () => {
          server.closeAllConnections();
          await new Promise((done) => server.close(done));
        },
      });
    });
  });
}

async function openMockedSitePage(browser, baseUrl, handlers = {}) {
  const context = await browser.newContext();
  const page = await context.newPage();
  const pageErrors = [];
  const consoleErrors = [];

  await page.addInitScript(() => {
    window.__cspViolations = [];
    document.addEventListener('securitypolicyviolation', (e) => {
      window.__cspViolations.push({
        violatedDirective: e.violatedDirective,
        blockedURI: e.blockedURI,
      });
    });
  });
  page.on('pageerror', (err) => pageErrors.push(String(err)));
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });

  // Stub external Google Fonts so offline/CI browser runs stay 100% deterministic.
  await page.route('https://fonts.googleapis.com/**', (route) =>
    route.fulfill({ status: 200, contentType: 'text/css', body: '' })
  );
  await page.route('https://fonts.gstatic.com/**', (route) =>
    route.fulfill({ status: 200, contentType: 'font/woff2', body: '' })
  );

  await page.route(`${LIVE_API_ORIGIN}/**`, async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const method = req.method();
    const body = req.postData() ? JSON.parse(req.postData()) : undefined;
    const cors = { 'access-control-allow-origin': '*' };

    if (handlers.onRequest) {
      const custom = await handlers.onRequest({ method, pathname: url.pathname, body });
      if (custom) {
        return route.fulfill({
          status: custom.status ?? 200,
          contentType: 'application/json',
          headers: cors,
          body: JSON.stringify(custom.body),
        });
      }
    }

    if (method === 'GET' && url.pathname === '/health') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: cors,
        body: JSON.stringify({
          status: 'ok',
          issuerDid: 'did:web:askmi-live-api.askmi.workers.dev',
          issuerKey: 'configured',
          sessionStore: 'configured',
        }),
      });
    }

    return route.fulfill({
      status: 404,
      contentType: 'application/json',
      headers: cors,
      body: JSON.stringify({ error: { code: 'UNHANDLED_MOCK_ROUTE' } }),
    });
  });

  await page.goto(`${baseUrl}/miTch/`, { waitUntil: 'networkidle' });
  await page.waitForFunction(() => {
    const el = document.getElementById('live-edge-status');
    return Boolean(el && !String(el.textContent || '').includes('Checking Cloudflare Edge'));
  });
  return { context, page, pageErrors, consoleErrors };
}

test('public demo site/index.html real-browser E2E & fail-closed security invariants', async (t) => {
  const siteServer = await startStaticSiteServer();
  const issuer = await createDisposableIssuer();
  const browser = await chromium.launch({ headless: true });

  t.after(async () => {
    await browser.close();
    await siteServer.close();
  });

  await t.test(
    'T1: loads cleanly with health badge, zero console/page errors, and zero CSP violations',
    async () => {
      const { context, page, pageErrors, consoleErrors } = await openMockedSitePage(
        browser,
        siteServer.baseUrl
      );
      try {
        const statusText = await page.locator('#live-edge-status').textContent();
        assert.match(
          statusText || '',
          /Cloudflare Edge Live · did:web:askmi-live-api\.askmi\.workers\.dev/
        );
        const violations = await page.evaluate(() => window.__cspViolations);
        assert.deepEqual(violations, []);
        assert.deepEqual(pageErrors, []);
        assert.deepEqual(consoleErrors, []);
      } finally {
        await context.close();
      }
    }
  );

  await t.test(
    'T2: adult browser-simulation performs real WebCrypto ES256 SD-JWT + KB-JWT round-trip -> CONFIRMED',
    async () => {
      const sessionId = 'askmi_sess_00000000-0000-4000-8000-000000000101';
      const nonce = 'fresh-verifier-nonce-adult-101';
      const clientId = 'did:web:askmi-live-api.askmi.workers.dev';
      let verifiedPresentation = null;

      const { context, page, pageErrors, consoleErrors } = await openMockedSitePage(
        browser,
        siteServer.baseUrl,
        {
          async onRequest({ method, pathname, body }) {
            if (method === 'POST' && pathname === '/askmi/connect/sessions') {
              assert.deepEqual(body, { policyId: 'age-over-18-v1' });
              return { status: 201, body: { sessionId, policy: { id: 'age-over-18-v1' } } };
            }
            if (method === 'GET' && pathname === `/askmi/connect/sessions/${sessionId}/request`) {
              return {
                body: {
                  authRequest: {
                    client_id: clientId,
                    nonce,
                    presentation_definition: { id: 'pd-age-over-18-v1' },
                  },
                },
              };
            }
            if (method === 'POST' && pathname === '/credential') {
              assert.equal(body.profile, 'adult');
              assert.equal(body.policyId, 'age-over-18-v1');
              assert.equal('dateOfBirth' in body, false, 'client must never send dateOfBirth');
              const credential = await issuer.issueBooleanSdJwt({
                holderJwk: body.proof.jwk,
                ageOver18: true,
              });
              return {
                body: {
                  credential,
                  issuerDid: 'did:web:askmi-live-api.askmi.workers.dev',
                },
              };
            }
            if (
              method === 'POST' &&
              pathname === `/askmi/connect/sessions/${sessionId}/presentation`
            ) {
              verifiedPresentation = await issuer.verifyPresentationKbJwt(
                body.vp_token,
                clientId,
                nonce
              );
              assert.equal(verifiedPresentation.disclosedClaims.length, 1);
              assert.equal(verifiedPresentation.disclosedClaims[0][1], 'age_over_18');
              assert.equal(verifiedPresentation.disclosedClaims[0][2], true);
              return {
                status: 200,
                body: {
                  status: 'verified',
                  outcome: 'CONFIRMED',
                  result: { eligible: true },
                  policy: { id: 'age-over-18-v1' },
                  provenance: { claimsShared: ['age_over_18'] },
                  sessionId,
                  nonce,
                  vp_token: body.vp_token,
                },
              };
            }
            return null;
          },
        }
      );

      try {
        await page.locator('#live-btn-adult').click();
        await page.locator('#live-edge-verdict .live-edge-verdict').waitFor({ state: 'visible' });

        assert.ok(verifiedPresentation, 'real browser KB-JWT presentation must be verified');
        const verdictText = await page.locator('#live-edge-verdict').textContent();
        assert.match(verdictText || '', /Bestätigt/);

        const reportJson = JSON.parse((await page.locator('#live-edge-raw').textContent()) || '{}');
        assert.deepEqual(reportJson, {
          test: 'browser-simulation',
          outcome: 'CONFIRMED',
          httpStatus: 200,
          reportedClaims: 'age_over_18 only',
        });
        assert.equal(JSON.stringify(reportJson).includes(sessionId), false);
        assert.equal(JSON.stringify(reportJson).includes(nonce), false);
        assert.deepEqual(pageErrors, []);
        assert.deepEqual(consoleErrors, []);
      } finally {
        await context.close();
      }
    }
  );

  await t.test(
    'T3: minor and revoked flows render NOT_ELIGIBLE / UNVERIFIABLE and never CONFIRMED',
    async () => {
      for (const scenario of [
        {
          mode: 'minor',
          btn: '#live-btn-minor',
          ageOver18: false,
          response: { status: 'failed', outcome: 'NOT_ELIGIBLE', error: { code: 'POLICY_DENIED' } },
          expectedHeading: /Nicht erfüllt/,
          expectedOutcome: 'NOT_ELIGIBLE',
        },
        {
          mode: 'revoked',
          btn: '#live-btn-revoked',
          ageOver18: true,
          response: {
            status: 'failed',
            outcome: 'UNVERIFIABLE',
            error: { code: 'CREDENTIAL_REVOKED' },
          },
          expectedHeading: /Nicht prüfbar/,
          expectedOutcome: 'UNVERIFIABLE',
        },
      ]) {
        const sessionId = `askmi_sess_00000000-0000-4000-8000-00000000020${scenario.mode === 'minor' ? '1' : '2'}`;
        const nonce = `nonce-${scenario.mode}`;
        const clientId = 'did:web:askmi-live-api.askmi.workers.dev';

        const { context, page, pageErrors } = await openMockedSitePage(
          browser,
          siteServer.baseUrl,
          {
            async onRequest({ method, pathname, body }) {
              if (method === 'POST' && pathname === '/askmi/connect/sessions') {
                return { status: 201, body: { sessionId, policy: { id: 'age-over-18-v1' } } };
              }
              if (method === 'GET' && pathname === `/askmi/connect/sessions/${sessionId}/request`) {
                return {
                  body: {
                    authRequest: {
                      client_id: clientId,
                      nonce,
                      presentation_definition: { id: 'pd-age-over-18-v1' },
                    },
                  },
                };
              }
              if (method === 'POST' && pathname === '/credential') {
                const credential = await issuer.issueBooleanSdJwt({
                  holderJwk: body.proof.jwk,
                  ageOver18: scenario.ageOver18,
                });
                return { body: { credential, issuerDid: clientId } };
              }
              if (
                method === 'POST' &&
                pathname === `/askmi/connect/sessions/${sessionId}/presentation`
              ) {
                await issuer.verifyPresentationKbJwt(body.vp_token, clientId, nonce);
                return { status: 403, body: scenario.response };
              }
              return null;
            },
          }
        );

        try {
          await page.locator(scenario.btn).click();
          await page.locator('#live-edge-verdict .live-edge-verdict').waitFor({ state: 'visible' });
          const verdictText = await page.locator('#live-edge-verdict').textContent();
          assert.match(verdictText || '', scenario.expectedHeading);
          assert.doesNotMatch(verdictText || '', /Bestätigt/);
          const reportJson = JSON.parse(
            (await page.locator('#live-edge-raw').textContent()) || '{}'
          );
          assert.equal(reportJson.outcome, scenario.expectedOutcome);
          assert.deepEqual(pageErrors, []);
        } finally {
          await context.close();
        }
      }
    }
  );

  await t.test(
    'T4: decline flow posts nonce to /cancel without calling /credential -> CANCELLED',
    async () => {
      const sessionId = 'askmi_sess_00000000-0000-4000-8000-000000000301';
      const nonce = 'cancel-nonce-301';
      let credentialCalled = false;
      let cancelPayload = null;

      const { context, page, pageErrors, consoleErrors } = await openMockedSitePage(
        browser,
        siteServer.baseUrl,
        {
          async onRequest({ method, pathname, body }) {
            if (method === 'POST' && pathname === '/askmi/connect/sessions') {
              return { status: 201, body: { sessionId, policy: { id: 'age-over-18-v1' } } };
            }
            if (method === 'GET' && pathname === `/askmi/connect/sessions/${sessionId}/request`) {
              return {
                body: {
                  authRequest: {
                    client_id: 'did:web:askmi-live-api.askmi.workers.dev',
                    nonce,
                    presentation_definition: { id: 'pd-age-over-18-v1' },
                  },
                },
              };
            }
            if (method === 'POST' && pathname === '/credential') {
              credentialCalled = true;
              return { status: 500, body: { error: 'should not be called' } };
            }
            if (method === 'POST' && pathname === `/askmi/connect/sessions/${sessionId}/cancel`) {
              cancelPayload = body;
              return {
                status: 200,
                body: { outcome: 'CANCELLED', error: { code: 'USER_CANCELLED' } },
              };
            }
            return null;
          },
        }
      );

      try {
        await page.locator('#live-btn-cancel').click();
        await page.locator('#live-edge-verdict .live-edge-verdict').waitFor({ state: 'visible' });
        assert.equal(credentialCalled, false);
        assert.deepEqual(cancelPayload, { state: sessionId, nonce });
        const verdictText = await page.locator('#live-edge-verdict').textContent();
        assert.match(verdictText || '', /Abgebrochen/);
        const reportJson = JSON.parse((await page.locator('#live-edge-raw').textContent()) || '{}');
        assert.equal(reportJson.outcome, 'CANCELLED');
        assert.equal(reportJson.reportedClaims, 'none reported');
        assert.deepEqual(pageErrors, []);
        assert.deepEqual(consoleErrors, []);
      } finally {
        await context.close();
      }
    }
  );

  await t.test(
    'T5: fail-closed UI rejects downgraded policy, extra claims, or missing eligible=true on HTTP 200',
    async () => {
      const tamperedResponses = [
        {
          label: 'wrong policy id',
          body: {
            status: 'verified',
            outcome: 'CONFIRMED',
            result: { eligible: true },
            policy: { id: 'age-liquor-store-v1' },
            provenance: { claimsShared: ['age_over_18'] },
          },
          expectedClaims: 'age_over_18 only',
        },
        {
          label: 'excess claim birth_date',
          body: {
            status: 'verified',
            outcome: 'CONFIRMED',
            result: { eligible: true },
            policy: { id: 'age-over-18-v1' },
            provenance: { claimsShared: ['age_over_18', 'birth_date'] },
          },
          expectedClaims: 'unexpected claim set',
        },
        {
          label: 'missing eligible flag',
          body: {
            status: 'verified',
            outcome: 'CONFIRMED',
            result: {},
            policy: { id: 'age-over-18-v1' },
            provenance: { claimsShared: ['age_over_18'] },
          },
          expectedClaims: 'age_over_18 only',
        },
      ];

      for (const tc of tamperedResponses) {
        const sessionId = 'askmi_sess_00000000-0000-4000-8000-000000000401';
        const { context, page, pageErrors } = await openMockedSitePage(
          browser,
          siteServer.baseUrl,
          {
            async onRequest({ method, pathname, body }) {
              if (method === 'POST' && pathname === '/askmi/connect/sessions') {
                return { status: 201, body: { sessionId, policy: { id: 'age-over-18-v1' } } };
              }
              if (method === 'GET' && pathname === `/askmi/connect/sessions/${sessionId}/request`) {
                return {
                  body: {
                    authRequest: {
                      client_id: 'did:web:askmi-live-api.askmi.workers.dev',
                      nonce: 'nonce-tamper',
                      presentation_definition: { id: 'pd-age-over-18-v1' },
                    },
                  },
                };
              }
              if (method === 'POST' && pathname === '/credential') {
                const credential = await issuer.issueBooleanSdJwt({
                  holderJwk: body.proof.jwk,
                  ageOver18: true,
                });
                return {
                  body: { credential, issuerDid: 'did:web:askmi-live-api.askmi.workers.dev' },
                };
              }
              if (
                method === 'POST' &&
                pathname === `/askmi/connect/sessions/${sessionId}/presentation`
              ) {
                return { status: 200, body: tc.body };
              }
              return null;
            },
          }
        );

        try {
          await page.locator('#live-btn-adult').click();
          await page.locator('#live-edge-verdict .live-edge-verdict').waitFor({ state: 'visible' });
          const verdictText = await page.locator('#live-edge-verdict').textContent();
          assert.match(verdictText || '', /Nicht prüfbar/, tc.label);
          assert.doesNotMatch(verdictText || '', /Bestätigt/, tc.label);
          const rawText = (await page.locator('#live-edge-raw').textContent()) || '';
          assert.equal(
            rawText.includes('birth_date'),
            false,
            'test report must never echo unexpected claim names'
          );
          assert.equal(JSON.parse(rawText).outcome, 'UNVERIFIABLE', tc.label);
          assert.equal(JSON.parse(rawText).reportedClaims, tc.expectedClaims, tc.label);
          assert.deepEqual(pageErrors, []);
        } finally {
          await context.close();
        }
      }
    }
  );

  await t.test(
    'T6: browser aborts before /presentation if issuer injects extra non-Boolean disclosure',
    async () => {
      const sessionId = 'askmi_sess_00000000-0000-4000-8000-000000000501';
      let presentationCalled = false;

      const { context, page, pageErrors } = await openMockedSitePage(browser, siteServer.baseUrl, {
        async onRequest({ method, pathname, body }) {
          if (method === 'POST' && pathname === '/askmi/connect/sessions') {
            return { status: 201, body: { sessionId, policy: { id: 'age-over-18-v1' } } };
          }
          if (method === 'GET' && pathname === `/askmi/connect/sessions/${sessionId}/request`) {
            return {
              body: {
                authRequest: {
                  client_id: 'did:web:askmi-live-api.askmi.workers.dev',
                  nonce: 'nonce-extra',
                  presentation_definition: { id: 'pd-age-over-18-v1' },
                },
              },
            };
          }
          if (method === 'POST' && pathname === '/credential') {
            const credential = await issuer.issueBooleanSdJwt({
              holderJwk: body.proof.jwk,
              ageOver18: true,
              extraClaims: [['age', 24]],
            });
            return { body: { credential, issuerDid: 'did:web:askmi-live-api.askmi.workers.dev' } };
          }
          if (
            method === 'POST' &&
            pathname === `/askmi/connect/sessions/${sessionId}/presentation`
          ) {
            presentationCalled = true;
            return { status: 200, body: { status: 'verified', outcome: 'CONFIRMED' } };
          }
          return null;
        },
      });

      try {
        await page.locator('#live-btn-adult').click();
        await page.locator('#live-edge-verdict .live-edge-verdict').waitFor({ state: 'visible' });
        assert.equal(presentationCalled, false, 'must fail closed before posting presentation');
        const verdictText = await page.locator('#live-edge-verdict').textContent();
        assert.doesNotMatch(verdictText || '', /Bestätigt/);
        assert.match(verdictText || '', /age_over_18-only/);
        assert.deepEqual(pageErrors, []);
      } finally {
        await context.close();
      }
    }
  );

  await t.test(
    'T7: cross-device QR renders data:image for askmi-wallet.pages.dev, cancels cleanly, and rejects untrusted origins',
    async () => {
      const sessionId = 'askmi_sess_00000000-0000-4000-8000-000000000601';
      const validHandoff = `${DEDICATED_WALLET_ORIGIN}?state=${sessionId}&nonce=n601&request_uri=${encodeURIComponent(`${LIVE_API_ORIGIN}/askmi/connect/sessions/${sessionId}/request`)}`;

      // 7a: Valid dedicated wallet origin
      {
        const { context, page, pageErrors, consoleErrors } = await openMockedSitePage(
          browser,
          siteServer.baseUrl,
          {
            async onRequest({ method, pathname }) {
              if (method === 'POST' && pathname === '/askmi/connect/sessions') {
                return {
                  status: 201,
                  body: {
                    sessionId,
                    policy: { id: 'age-over-18-v1' },
                    handoff: { url: validHandoff },
                  },
                };
              }
              if (method === 'GET' && pathname === `/askmi/connect/sessions/${sessionId}`) {
                return { body: { status: 'pending', outcome: null } };
              }
              return null;
            },
          }
        );

        try {
          await page.locator('#live-btn-qr').click();
          await page.locator('#live-qr-panel img').waitFor({ state: 'visible' });
          const imgSrc = await page.locator('#live-qr-panel img').getAttribute('src');
          assert.ok(imgSrc?.startsWith('data:image/'), 'QR must render as data:image');
          const linkHref = await page
            .locator('#live-qr-panel a[href^="https://askmi-wallet.pages.dev/"]')
            .getAttribute('href');
          assert.equal(linkHref, validHandoff);

          await page.locator('#live-qr-panel button', { hasText: 'Cancel Session' }).click();
          const cancelledText = await page.locator('#live-qr-panel').textContent();
          assert.match(cancelledText || '', /Abgebrochen/);
          assert.deepEqual(pageErrors, []);
          assert.deepEqual(consoleErrors, []);
        } finally {
          await context.close();
        }
      }

      // 7b: Untrusted / javascript: attacker handoff URLs must fail closed with zero QR/links
      for (const maliciousUrl of [
        `https://evil.example/?state=${sessionId}`,
        'javascript:alert(1)',
      ]) {
        const { context, page, pageErrors } = await openMockedSitePage(
          browser,
          siteServer.baseUrl,
          {
            async onRequest({ method, pathname }) {
              if (method === 'POST' && pathname === '/askmi/connect/sessions') {
                return {
                  status: 201,
                  body: {
                    sessionId,
                    policy: { id: 'age-over-18-v1' },
                    handoff: { url: maliciousUrl },
                  },
                };
              }
              return null;
            },
          }
        );

        try {
          await page.locator('#live-btn-qr').click();
          // Wait until startLiveWalletQrSession finishes (past the initial loading verdict).
          await page.waitForFunction(() => {
            const panel = document.getElementById('live-qr-panel');
            const btn = document.getElementById('live-btn-qr');
            return Boolean(
              panel &&
              btn &&
              !btn.disabled &&
              !String(panel.textContent || '').includes('Creating real')
            );
          });
          assert.equal(await page.locator('#live-qr-panel img').count(), 0);
          assert.equal(await page.locator('#live-qr-panel a').count(), 0);
          const panelText = await page.locator('#live-qr-panel').textContent();
          assert.match(panelText || '', /Unexpected wallet handoff origin/);
          assert.deepEqual(pageErrors, []);
        } finally {
          await context.close();
        }
      }
    }
  );

  await t.test('T8: hostile HTML payloads in API error/DID fields cannot execute XSS', async () => {
    const xssPayload = '<img src=x onerror="window.__askmiXss=1">';
    const sessionId = 'askmi_sess_00000000-0000-4000-8000-000000000801';

    const { context, page, pageErrors } = await openMockedSitePage(browser, siteServer.baseUrl, {
      async onRequest({ method, pathname, body }) {
        if (method === 'GET' && pathname === '/health') {
          return { body: { status: 'ok', issuerDid: xssPayload } };
        }
        if (method === 'POST' && pathname === '/askmi/connect/sessions') {
          return { status: 201, body: { sessionId, policy: { id: 'age-over-18-v1' } } };
        }
        if (method === 'GET' && pathname === `/askmi/connect/sessions/${sessionId}/request`) {
          return {
            body: {
              authRequest: {
                client_id: 'did:web:askmi-live-api.askmi.workers.dev',
                nonce: 'nonce-xss',
                presentation_definition: { id: 'pd-age-over-18-v1' },
              },
            },
          };
        }
        if (method === 'POST' && pathname === '/credential') {
          const credential = await issuer.issueBooleanSdJwt({
            holderJwk: body.proof.jwk,
            ageOver18: true,
          });
          return { body: { credential, issuerDid: xssPayload } };
        }
        if (method === 'POST' && pathname === `/askmi/connect/sessions/${sessionId}/presentation`) {
          return {
            status: 403,
            body: { status: 'failed', outcome: 'UNVERIFIABLE', error: { code: xssPayload } },
          };
        }
        if (method === 'POST' && pathname === `/askmi/connect/sessions/${sessionId}/cancel`) {
          return {
            status: 200,
            body: { outcome: 'CANCELLED', error: { code: xssPayload } },
          };
        }
        return null;
      },
    });

    try {
      // Exercises #live-edge-status (issuerDid) and #live-edge-steps (verifyBody.error.code)
      await page.locator('#live-btn-adult').click();
      await page.locator('#live-edge-verdict .live-edge-verdict').waitFor({ state: 'visible' });
      // Exercises #live-edge-verdict detail directly (cancelBody.error.code -> renderLiveVerdict)
      await page.locator('#live-btn-cancel').click();
      await page.locator('#live-edge-verdict', { hasText: 'Abgebrochen' }).waitFor({
        state: 'visible',
      });
      const xssTriggered = await page.evaluate(() => window.__askmiXss === 1);
      assert.equal(xssTriggered, false, 'XSS payload must never execute');
      assert.equal(await page.locator('#live-edge-status img').count(), 0);
      assert.equal(await page.locator('#live-edge-steps img').count(), 0);
      assert.equal(await page.locator('#live-edge-verdict img').count(), 0);
      assert.deepEqual(pageErrors, []);
    } finally {
      await context.close();
    }
  });
});
