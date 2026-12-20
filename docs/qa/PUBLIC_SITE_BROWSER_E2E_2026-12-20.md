# QA Evidence — 2026-12-20: Public Demo Real-Browser E2E & Fail-Closed Security Suite

**Date:** 2026-12-20  
**Base revision:** `origin/master` @ `cb92c12` (PR #413)  
**Branch:** `test/site-public-demo-browser-e2e`  
**Runtime:** Windows 11, Node `v24.16.0`, pnpm `10.34.9`, Playwright Chromium `1.58.2`  
**Scope:** Real headless Chromium browser E2E verification of `site/index.html` (and `site/vendor/qrcode.min.js`) against a local static server and a deterministic, offline-safe ephemeral WebCrypto ES256 issuer/verifier mock. Does **not** test the live Cloudflare Edge network or physical mobile camera scanning.

---

## 1. Engineering Decisions & Rationale

| ID | Decision | Rationale | Files |
|---|---|---|---|
| **D1** | Add `site/tests/public-demo-browser.test.mjs` using already-installed `playwright` (`1.58.2`) and Node's built-in `node:test` runner (`pnpm test:site:browser`) | Closes the gap between existing `node:vm` unit tests (`site/tests/cost-assumptions.test.mjs`) and real browser execution (`window.crypto.subtle`, real DOM rendering, `qrcode.min.js`, CSP violation events, XSS execution). Zero new dependencies. | `site/tests/public-demo-browser.test.mjs`, `package.json` |
| **D2** | Offline-deterministic mocked Cloudflare API + ephemeral runtime-generated ECDSA P-256 issuer key (zero hardcoded keys, zero external network calls) | Prevents CI flakiness and rate-limit load against the live Cloudflare Worker while still cryptographically verifying the real browser-signed `kb+jwt` (ES256 signature against `cnf.jwk`, `aud`, `nonce`, and `sd_hash`) on every run. | `site/tests/public-demo-browser.test.mjs` |
| **D3** | Dedicated CI job `site-browser-e2e` in `.github/workflows/ci.yml` pinned to `ubuntu-24.04` with SHA-pinned actions and `--frozen-lockfile` | Isolates Chromium binary install (`playwright install --with-deps chromium`) from `build-and-test`, introduces zero merge conflicts with open `site/` PRs (e.g. #420), and avoids Playwright `1.58.2` incompatibility with `ubuntu-latest` (`ubuntu-26.04-x64`). | `.github/workflows/ci.yml` |
| **D4** | Zero modifications to `site/index.html` | Tests the current `master` public demo surface directly and remains conflict-free with pending `site/` changes. | — |

---

## 2. Executed Checks & Coverage

| Check | Exact Command | Result |
|---|---|---|
| Real-browser Playwright E2E (`T1`–`T8`) | `pnpm test:site:browser` | **PASS** — `8/8` subtests (`9/9` test nodes, `15.7s`): `T1` clean load/health/0 CSP violations, `T2` adult real WebCrypto ES256 SD-JWT + KB-JWT verified → `CONFIRMED` + allowlisted report (`age_over_18 only`, no sessionId/nonce/token leak), `T3` minor → `NOT_ELIGIBLE` & revoked → `UNVERIFIABLE` (never `CONFIRMED`), `T4` cancel posts nonce to `/cancel` without `/credential` → `CANCELLED`, `T5` fail-closed UI rejects downgraded policy (`age-liquor-store-v1`), extra claim (`birth_date`), and missing `eligible: true` on HTTP `200`, `T6` aborts before `/presentation` if issuer injects extra `age` disclosure, `T7` QR `data:image/` + `askmi-wallet.pages.dev` handoff + cancel + fails closed on `https://evil.example/` and `javascript:alert(1)`, `T8` XSS `<img onerror=...>` payloads in `issuerDid`, `verifyBody.error.code`, and `cancelBody.error.code` cannot execute (`0` injected `<img>` elements) |
| Existing site & toolchain tests | `node --test scripts/check-toolchain-pins.test.mjs site/tests/cost-assumptions.test.mjs` | **PASS** — `16/16` passed |
| ESLint & Prettier | `pnpm exec eslint site/tests/public-demo-browser.test.mjs` & `pnpm exec prettier --check site/tests/public-demo-browser.test.mjs` | **PASS** — `0` errors, `0` warnings |
| Repo guards & CI YAML | `node scripts/guard-active-rebrand.mjs`, `node scripts/guard-archived-imports.mjs`, `pnpm guard:capabilities`, `js-yaml` parse of `.github/workflows/ci.yml` | **PASS** (`24/24` capability entries match, `YAML OK`) |

---

## 3. Mutation Verification (5/5 Killed in Real Chromium)

Each invariant was verified by temporarily mutating `site/index.html` and confirming `public-demo-browser.test.mjs` fails:

| ID | Mutation in `site/index.html` | Failing Test | Outcome |
|---|---|---|---|
| **M1** | Relax `liveAgeOutcome` policy check (`age-over-18-v1` → `true`) | `T5` | **KILLED** |
| **M2** | Disable `disclosures.length !== 1` check before `/presentation` | `T6` | **KILLED** |
| **M3** | Bypass `sanitizeWalletHandoffUrl` to return `rawUrl` unchecked | `T7` | **KILLED** |
| **M4** | Switch `renderLiveVerdict` `detail` from `textContent` to `innerHTML` (initially survived when `T8` only exercised `verifyBody.error.code`; `T8` was strengthened to also exercise `cancelBody.error.code` → `renderLiveVerdict`) | `T8` | **KILLED** |
| **M5** | Tamper `sd_hash` inside `liveSignKbJwt` (`'tampered'`) | `T2` | **KILLED** |

---

## 4. Known Limits

- Runs against a local HTTP server and mocked Worker endpoints (not live Cloudflare Edge networking or Cloudflare Pages headers).
- Does not replace physical iOS/Android camera QR or Home Screen PWA tests, nor post-merge live smoke after GitHub Pages deployments.
- GitHub Actions `Public Site Browser E2E` (`ubuntu-24.04`) must pass on the PR to confirm Linux runner execution alongside this local Windows run.
