# QA Evidence: Public Demo Browser E2E & Fail-Closed Suite

**Date:** 2026-12-30  
**Earlier record:** [`PUBLIC_SITE_BROWSER_E2E_2026-12-20.md`](PUBLIC_SITE_BROWSER_E2E_2026-12-20.md) covers revision `cfd2f49` on Windows and in CI, before the mock was refactored. It stays unchanged; this record covers the current files.  
**PR:** [#422](https://github.com/Late-bloomer420/miTch/pull/422)  
**Verified code revision:** `8dccc608f3865846f89c0f61cd8d986118787d23`; commits after it on the branch that change neither file below do not affect this evidence.

| File under test | Git blob (stays valid after a squash merge) |
|---|---|
| `site/tests/public-demo-browser.test.mjs` | `35d311e0958604834b9935642697c2c0018095be` |
| `site/index.html` | `0b13695c2e395e768fda46ef89b69639c727c5e1` |

Compare with `git rev-parse HEAD:<path>`. If a blob differs, this record does not cover that version.

**Scope:** headless Chromium runs `site/index.html` and `site/vendor/qrcode.min.js` from a local HTTP server against a mocked Worker API. This is not a live Cloudflare test, a device test, or a release or security PASS.

## Decisions

| Decision | Rationale |
|---|---|
| Playwright (already a dependency) with `node:test` | The `node:vm` tests in `site/tests/cost-assumptions.test.mjs` cannot cover real WebCrypto, DOM rendering, CSP events or XSS execution. |
| Mocked API with a P-256 issuer key generated per run | No network, rate-limit load or committed keys. The browser-signed `kb+jwt` is still verified: signature, `aud`, `nonce` and `sd_hash`. |
| Assertions run after the browser flow, on recorded requests | An assertion that throws inside a Playwright route handler crashes the run and hides its own message. |
| CI job pinned to `ubuntu-24.04` | Playwright `1.58.2` does not support `ubuntu-26.04`, which `ubuntu-latest` resolved to. Revisit when Playwright is upgraded. |

## Result

`pnpm test:site:browser`: **8/8 subtests passed** on 2026-12-30 (Linux, Node `22.24.0`, Playwright `1.58.2`). The run used the preinstalled Chromium revision 1243 through a launch override, not revision 1208, which Playwright `1.58.2` bundles. CI installs the bundled revision; its result is on the PR's `Public Site Browser E2E` check.

| Test | Covers |
|---|---|
| T1 | Clean load, health badge, no console or page errors, no CSP violations |
| T2 | Adult flow with verified KB-JWT gives `CONFIRMED`; report contains no session ID, nonce or token |
| T3 | Minor gives `NOT_ELIGIBLE`, revoked gives `UNVERIFIABLE`; never `CONFIRMED` |
| T4 | Decline posts state and nonce to `/cancel` and never calls `/credential` |
| T5 | HTTP 200 with a wrong policy, an extra claim or no `eligible: true` gives `UNVERIFIABLE` |
| T6 | An extra issuer disclosure stops the flow before `/presentation` |
| T7 | QR and link only for `askmi-wallet.pages.dev`; other origins and `javascript:` render neither |
| T8 | HTML in API error and DID fields is not executed |

## Mutation check

Each row was applied alone to the `site/index.html` blob above and the whole suite was run. To repeat one, make the replacement, run `pnpm test:site:browser`, then restore the file.

| ID | Replace | With | Failing tests |
|---|---|---|---|
| M1 | `body.policy?.id === 'age-over-18-v1' &&` | `true &&` | T5 |
| M2 | `disclosures.length !== 1 \|\|` | `false \|\|` | T6 |
| M3 | first line of the `sanitizeWalletHandoffUrl` body | `return rawUrl;` before it | T7 |
| M4 | `sub.textContent = opts.detail;` | `sub.innerHTML = opts.detail;` | T8 |
| M5 | `sd_hash: sdHash,` | `sd_hash: 'tampered',` | T2, T3 |

An error thrown by the mock itself was also injected into `/credential`: every test that uses the endpoint failed with that error, including the ones that expect a negative verdict.

## Not proven

- Live Cloudflare networking, Durable Object atomicity, rate limits, and Pages `_headers`.
- Camera scans on physical iOS or Android devices, and Home Screen installation.
