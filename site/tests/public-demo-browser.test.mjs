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
const VERIFIER_DID = 'did:web:askmi-live-api.askmi.workers.dev';
const POLICY_ID = 'age-over-18-v1';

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
      iss: VERIFIER_DID,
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

  async function verifyPresentation(vpToken, expectedAud, expectedNonce) {
    const segments = vpToken.split('~');
    assert.ok(segments.length >= 3, 'vp_token must contain issuer JWT, disclosure(s), and kb+jwt');
    const kbJwt = segments.at(-1);
    const sdJwtWithDisclosures = `${segments.slice(0, -1).join('~')}~`;

    const issuerParts = segments[0].split('.');
    assert.equal(issuerParts.length, 3, 'issuer JWT must have 3 JWS segments');
    const issuerVerified = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      keyPair.publicKey,
      Buffer.from(issuerParts[2], 'base64url'),
      new TextEncoder().encode(`${issuerParts[0]}.${issuerParts[1]}`)
    );
    assert.equal(issuerVerified, true, 'issuer JWT signature must verify');
    const issuerPayload = b64urlDecodeJson(issuerParts[1]);
    for (const disclosure of segments.slice(1, -1)) {
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(disclosure));
      assert.ok(
        issuerPayload._sd.includes(b64urlEncode(new Uint8Array(digest))),
        'presented disclosure must be one the issuer signed'
      );
    }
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

  return { issueBooleanSdJwt, verifyPresentation };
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

/**
 * Mock of the Worker API for one session. Every POST body is recorded in `calls`, so tests assert on
 * it after the browser flow instead of inside a Playwright route handler.
 */
function mockConnectApi({
  issuer,
  sessionId,
  nonce = 'test-nonce',
  health = { status: 'ok', issuerDid: VERIFIER_DID },
  issuerDid = VERIFIER_DID,
  credential = { ageOver18: true },
  presentation,
  cancel,
  handoffUrl,
}) {
  const calls = { sessions: [], credential: [], presentation: [], cancel: [] };
  const sessionPath = `/askmi/connect/sessions/${sessionId}`;

  const routes = {
    'GET /health': () => ({ body: health }),
    'POST /askmi/connect/sessions': (body) => {
      calls.sessions.push(body);
      return {
        status: 201,
        body: {
          sessionId,
          policy: { id: POLICY_ID },
          ...(handoffUrl && { handoff: { url: handoffUrl } }),
        },
      };
    },
    [`GET ${sessionPath}`]: () => ({ body: { status: 'pending', outcome: null } }),
    [`GET ${sessionPath}/request`]: () => ({
      body: {
        authRequest: {
          client_id: VERIFIER_DID,
          nonce,
          presentation_definition: { id: `pd-${POLICY_ID}` },
        },
      },
    }),
    'POST /credential': async (body) => {
      calls.credential.push(body);
      return {
        body: {
          credential: await issuer.issueBooleanSdJwt({ holderJwk: body.proof.jwk, ...credential }),
          issuerDid,
        },
      };
    },
    [`POST ${sessionPath}/presentation`]: (body) => {
      calls.presentation.push(body);
      return typeof presentation === 'function' ? presentation(body) : presentation;
    },
    [`POST ${sessionPath}/cancel`]: (body) => {
      calls.cancel.push(body);
      return cancel;
    },
  };

  return { calls, respond: (method, pathname, body) => routes[`${method} ${pathname}`]?.(body) };
}

/**
 * Opens the demo page against `api`, runs `run`, and always closes the context.
 * An error thrown inside the mock is rethrown as the test failure. Without this it would only reach
 * the page as a failed request, which a test expecting a negative verdict could mistake for success.
 */
async function withSitePage({ browser, baseUrl, api }, run) {
  const context = await browser.newContext();
  const pageErrors = [];
  const consoleErrors = [];
  const mockErrors = [];

  try {
    const page = await context.newPage();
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
      const call = `${req.method()} ${new URL(req.url()).pathname}`;
      let response;
      try {
        const body = req.postData() ? JSON.parse(req.postData()) : undefined;
        response = await api.respond(req.method(), new URL(req.url()).pathname, body);
        assert.ok(response, `page called an endpoint this test does not mock: ${call}`);
      } catch (err) {
        mockErrors.push(err);
        return route.abort();
      }
      return route.fulfill({
        status: response.status ?? 200,
        contentType: 'application/json',
        headers: { 'access-control-allow-origin': '*' },
        body: JSON.stringify(response.body),
      });
    });

    try {
      await page.goto(`${baseUrl}/miTch/`, { waitUntil: 'networkidle' });
      await page.waitForFunction(() => {
        const el = document.getElementById('live-edge-status');
        return Boolean(el && !String(el.textContent || '').includes('Checking Cloudflare Edge'));
      });
      await run({ page, consoleErrors });
    } catch (err) {
      throw mockErrors[0] ?? err;
    }
    if (mockErrors.length > 0) throw mockErrors[0];
    assert.deepEqual(pageErrors, []);
  } finally {
    await context.close();
  }
}

/** Clicks a simulation button and returns the rendered verdict and the test report. */
async function runSimulation(page, button) {
  await page.locator(button).click();
  await page.locator('#live-edge-verdict .live-edge-verdict').waitFor({ state: 'visible' });
  return {
    verdict: (await page.locator('#live-edge-verdict').textContent()) || '',
    rawReport: (await page.locator('#live-edge-raw').textContent()) || '',
  };
}

test('public demo site/index.html real-browser E2E & fail-closed security invariants', async (t) => {
  const siteServer = await startStaticSiteServer();
  // Registered before the launch: a missing browser binary must fail the run, not leave the
  // listening server keeping the process alive.
  t.after(() => siteServer.close());
  const issuer = await createDisposableIssuer();
  const browser = await chromium.launch({ headless: true });
  t.after(() => browser.close());

  const openWith = (api, run) => withSitePage({ browser, baseUrl: siteServer.baseUrl, api }, run);

  await t.test(
    'T1: loads cleanly with health badge, zero console/page errors, and zero CSP violations',
    async () => {
      await openWith(mockConnectApi({ issuer }), async ({ page, consoleErrors }) => {
        assert.match(
          (await page.locator('#live-edge-status').textContent()) || '',
          /Cloudflare Edge Live · did:web:askmi-live-api\.askmi\.workers\.dev/
        );
        assert.deepEqual(await page.evaluate(() => window.__cspViolations), []);
        assert.deepEqual(consoleErrors, []);
      });
    }
  );

  await t.test(
    'T2: adult browser-simulation performs real WebCrypto ES256 SD-JWT + KB-JWT round-trip -> CONFIRMED',
    async () => {
      const sessionId = 'askmi_sess_00000000-0000-4000-8000-000000000101';
      const nonce = 'fresh-verifier-nonce-adult-101';
      const api = mockConnectApi({
        issuer,
        sessionId,
        nonce,
        presentation: (body) => ({
          body: {
            status: 'verified',
            outcome: 'CONFIRMED',
            result: { eligible: true },
            policy: { id: POLICY_ID },
            provenance: { claimsShared: ['age_over_18'] },
            sessionId,
            nonce,
            vp_token: body.vp_token,
          },
        }),
      });

      await openWith(api, async ({ page, consoleErrors }) => {
        const { verdict, rawReport } = await runSimulation(page, '#live-btn-adult');

        assert.deepEqual(api.calls.sessions, [{ policyId: POLICY_ID }]);
        assert.equal(api.calls.credential.length, 1);
        const [credentialRequest] = api.calls.credential;
        assert.equal(credentialRequest.profile, 'adult');
        assert.equal(credentialRequest.policyId, POLICY_ID);
        assert.equal(
          'dateOfBirth' in credentialRequest,
          false,
          'client must never send dateOfBirth'
        );

        assert.equal(api.calls.presentation.length, 1);
        const { disclosedClaims } = await issuer.verifyPresentation(
          api.calls.presentation[0].vp_token,
          VERIFIER_DID,
          nonce
        );
        assert.deepEqual(
          disclosedClaims.map(([, name, value]) => [name, value]),
          [['age_over_18', true]]
        );

        assert.match(verdict, /Bestätigt/);
        assert.deepEqual(JSON.parse(rawReport), {
          test: 'browser-simulation',
          outcome: 'CONFIRMED',
          httpStatus: 200,
          reportedClaims: 'age_over_18 only',
        });
        assert.equal(rawReport.includes(sessionId), false);
        assert.equal(rawReport.includes(nonce), false);
        assert.deepEqual(consoleErrors, []);
      });
    }
  );

  await t.test(
    'T3: minor and revoked flows render NOT_ELIGIBLE / UNVERIFIABLE and never CONFIRMED',
    async () => {
      for (const scenario of [
        {
          mode: 'minor',
          sessionId: 'askmi_sess_00000000-0000-4000-8000-000000000201',
          ageOver18: false,
          outcome: 'NOT_ELIGIBLE',
          errorCode: 'POLICY_DENIED',
          expectedHeading: /Nicht erfüllt/,
        },
        {
          mode: 'revoked',
          sessionId: 'askmi_sess_00000000-0000-4000-8000-000000000202',
          ageOver18: true,
          outcome: 'UNVERIFIABLE',
          errorCode: 'CREDENTIAL_REVOKED',
          expectedHeading: /Nicht prüfbar/,
        },
      ]) {
        const nonce = `nonce-${scenario.mode}`;
        const api = mockConnectApi({
          issuer,
          sessionId: scenario.sessionId,
          nonce,
          credential: { ageOver18: scenario.ageOver18 },
          presentation: {
            status: 403,
            body: {
              status: 'failed',
              outcome: scenario.outcome,
              error: { code: scenario.errorCode },
            },
          },
        });

        await openWith(api, async ({ page }) => {
          const { verdict, rawReport } = await runSimulation(page, `#live-btn-${scenario.mode}`);
          assert.deepEqual(
            api.calls.credential.map(({ profile }) => profile),
            [scenario.mode]
          );
          assert.equal(api.calls.presentation.length, 1, scenario.mode);
          await issuer.verifyPresentation(api.calls.presentation[0].vp_token, VERIFIER_DID, nonce);
          assert.match(verdict, scenario.expectedHeading);
          assert.doesNotMatch(verdict, /Bestätigt/);
          assert.equal(JSON.parse(rawReport).outcome, scenario.outcome);
        });
      }
    }
  );

  await t.test(
    'T4: decline flow posts nonce to /cancel without calling /credential -> CANCELLED',
    async () => {
      const sessionId = 'askmi_sess_00000000-0000-4000-8000-000000000301';
      const nonce = 'cancel-nonce-301';
      const api = mockConnectApi({
        issuer,
        sessionId,
        nonce,
        cancel: { body: { outcome: 'CANCELLED', error: { code: 'USER_CANCELLED' } } },
      });

      await openWith(api, async ({ page, consoleErrors }) => {
        const { verdict, rawReport } = await runSimulation(page, '#live-btn-cancel');
        assert.deepEqual(api.calls.credential, []);
        assert.deepEqual(api.calls.cancel, [{ state: sessionId, nonce }]);
        assert.match(verdict, /Abgebrochen/);
        const report = JSON.parse(rawReport);
        assert.equal(report.outcome, 'CANCELLED');
        assert.equal(report.reportedClaims, 'none reported');
        assert.deepEqual(consoleErrors, []);
      });
    }
  );

  await t.test(
    'T5: fail-closed UI rejects downgraded policy, extra claims, or missing eligible=true on HTTP 200',
    async () => {
      const confirmed = {
        status: 'verified',
        outcome: 'CONFIRMED',
        result: { eligible: true },
        policy: { id: POLICY_ID },
        provenance: { claimsShared: ['age_over_18'] },
      };

      for (const tc of [
        {
          label: 'wrong policy id',
          tamper: { policy: { id: 'age-liquor-store-v1' } },
          expectedClaims: 'age_over_18 only',
        },
        {
          label: 'excess claim birth_date',
          tamper: { provenance: { claimsShared: ['age_over_18', 'birth_date'] } },
          expectedClaims: 'unexpected claim set',
        },
        {
          label: 'missing eligible flag',
          tamper: { result: {} },
          expectedClaims: 'age_over_18 only',
        },
      ]) {
        const api = mockConnectApi({
          issuer,
          sessionId: 'askmi_sess_00000000-0000-4000-8000-000000000401',
          presentation: { body: { ...confirmed, ...tc.tamper } },
        });

        await openWith(api, async ({ page }) => {
          const { verdict, rawReport } = await runSimulation(page, '#live-btn-adult');
          assert.equal(api.calls.presentation.length, 1, tc.label);
          assert.match(verdict, /Nicht prüfbar/, tc.label);
          assert.doesNotMatch(verdict, /Bestätigt/, tc.label);
          assert.equal(
            rawReport.includes('birth_date'),
            false,
            'test report must never echo unexpected claim names'
          );
          const report = JSON.parse(rawReport);
          assert.equal(report.outcome, 'UNVERIFIABLE', tc.label);
          assert.equal(report.reportedClaims, tc.expectedClaims, tc.label);
        });
      }
    }
  );

  await t.test(
    'T6: browser aborts before /presentation if issuer injects extra non-Boolean disclosure',
    async () => {
      const api = mockConnectApi({
        issuer,
        sessionId: 'askmi_sess_00000000-0000-4000-8000-000000000501',
        credential: { ageOver18: true, extraClaims: [['age', 24]] },
        presentation: { body: { status: 'verified', outcome: 'CONFIRMED' } },
      });

      await openWith(api, async ({ page }) => {
        const { verdict } = await runSimulation(page, '#live-btn-adult');
        assert.equal(api.calls.credential.length, 1);
        assert.deepEqual(
          api.calls.presentation,
          [],
          'must fail closed before posting presentation'
        );
        assert.doesNotMatch(verdict, /Bestätigt/);
        assert.match(verdict, /age_over_18-only/);
      });
    }
  );

  await t.test(
    'T7: cross-device QR renders data:image for askmi-wallet.pages.dev, cancels locally, and rejects untrusted origins',
    async () => {
      const sessionId = 'askmi_sess_00000000-0000-4000-8000-000000000601';
      const validHandoff = `${DEDICATED_WALLET_ORIGIN}?state=${sessionId}&nonce=n601&request_uri=${encodeURIComponent(`${LIVE_API_ORIGIN}/askmi/connect/sessions/${sessionId}/request`)}`;

      // 7a: Valid dedicated wallet origin
      const api = mockConnectApi({ issuer, sessionId, handoffUrl: validHandoff });
      await openWith(api, async ({ page, consoleErrors }) => {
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
        // The page only stops polling. It does not end the session at the verifier.
        assert.deepEqual(api.calls.cancel, []);
        assert.deepEqual(consoleErrors, []);
      });

      // 7b: Untrusted / javascript: attacker handoff URLs must fail closed with zero QR/links
      for (const maliciousUrl of [
        `https://evil.example/?state=${sessionId}`,
        'javascript:alert(1)',
      ]) {
        await openWith(
          mockConnectApi({ issuer, sessionId, handoffUrl: maliciousUrl }),
          async ({ page }) => {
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
          }
        );
      }
    }
  );

  await t.test('T8: hostile HTML payloads in API error/DID fields cannot execute XSS', async () => {
    const xssPayload = '<img src=x onerror="window.__askmiXss=1">';
    const api = mockConnectApi({
      issuer,
      sessionId: 'askmi_sess_00000000-0000-4000-8000-000000000801',
      health: { status: 'ok', issuerDid: xssPayload },
      issuerDid: xssPayload,
      presentation: {
        status: 403,
        body: { status: 'failed', outcome: 'UNVERIFIABLE', error: { code: xssPayload } },
      },
      cancel: { body: { outcome: 'CANCELLED', error: { code: xssPayload } } },
    });

    await openWith(api, async ({ page }) => {
      const assertNoInjection = async () => {
        assert.equal(
          await page.evaluate(() => window.__askmiXss === 1),
          false,
          'XSS payload must never execute'
        );
        for (const target of ['#live-edge-status', '#live-edge-steps', '#live-edge-verdict']) {
          assert.equal(await page.locator(`${target} img`).count(), 0, target);
        }
      };

      // Exercises #live-edge-status (issuerDid) and #live-edge-steps (issuerDid, error.code).
      // Checked before the next flow, which replaces these steps.
      await runSimulation(page, '#live-btn-adult');
      assert.equal(api.calls.presentation.length, 1);
      await assertNoInjection();
      // Exercises #live-edge-verdict detail directly (cancelBody.error.code -> renderLiveVerdict)
      await page.locator('#live-btn-cancel').click();
      await page.locator('#live-edge-verdict', { hasText: 'Abgebrochen' }).waitFor({
        state: 'visible',
      });
      await assertNoInjection();
    });
  });
});
