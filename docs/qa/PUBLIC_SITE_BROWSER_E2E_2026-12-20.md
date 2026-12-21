# QA Evidence — 2026-12-20: Public Demo Real-Browser E2E & Fail-Closed Security Suite

**Date:** 2026-12-20  
**Base revision:** `origin/master` @ `cb92c12` (PR #413)  
**Branch / PR:** `test/site-public-demo-browser-e2e` ([PR #422](https://github.com/Late-bloomer420/miTch/pull/422), Draft)  
**Verified code revision:** `cfd2f49d9cc892e08b7b1e6c6d679b9fce1e4262` (`cfd2f49`)  
**Runtimes observed:**
- Local: Windows 11, Node `v24.16.0`, pnpm `10.34.9`, Playwright Chromium `1.58.2`
- GitHub Actions CI: `ubuntu-24.04`, Node `22`, pnpm `10.34.9`, Playwright Chromium `1.58.2`

**Scope:** Real headless Chromium browser E2E verification of `site/index.html` (and `site/vendor/qrcode.min.js`) against a local static HTTP server and a deterministic, offline-safe ephemeral WebCrypto ES256 issuer/verifier mock. This is **not** a live Cloudflare Edge network test, Cloudflare Pages header verification, physical mobile camera scan, or release-readiness / security certification PASS.

---

## 1. Engineering Decisions & Rationale

| ID | Decision | Rationale | Files |
|---|---|---|---|
| **D1** | Add `site/tests/public-demo-browser.test.mjs` using already-installed `playwright` (`1.58.2`) and Node's built-in `node:test` runner (`pnpm test:site:browser`) | Closes the gap between existing `node:vm` unit tests (`site/tests/cost-assumptions.test.mjs`) and real browser execution (`window.crypto.subtle`, real DOM rendering, `qrcode.min.js`, CSP violation events, XSS execution). Zero new dependencies. | `site/tests/public-demo-browser.test.mjs`, `package.json` |
| **D2** | Offline-deterministic mocked Cloudflare API + ephemeral runtime-generated ECDSA P-256 issuer key (zero hardcoded keys, zero external network calls) | Prevents CI flakiness and rate-limit load against the live Cloudflare Worker while still cryptographically verifying the real browser-signed `kb+jwt` (ES256 signature against `cnf.jwk`, `aud`, `nonce`, and `sd_hash`) on every run. | `site/tests/public-demo-browser.test.mjs` |
| **D3** | Dedicated CI job `site-browser-e2e` in `.github/workflows/ci.yml` pinned to `ubuntu-24.04` with SHA-pinned actions and `--frozen-lockfile` | Isolates Chromium binary install (`playwright install --with-deps chromium`) from `build-and-test`, introduces zero merge conflicts with open `site/` PRs (e.g. #420), and avoids Playwright `1.58.2` incompatibility with `ubuntu-latest` (`ubuntu-26.04-x64`). | `.github/workflows/ci.yml` |
| **D4** | Explicit DOM state waits (`waitForFunction`) past initial loading banners in `openMockedSitePage` and `T7` | Prevents timing races where fast/slow runners inspect `#live-edge-status` (`Checking Cloudflare Edge…`) or `#live-qr-panel` (`Creating real @askmi/connect session…`) before mocked fetch responses settle, while keeping negative/mutation runs fast (no long timeouts). | `site/tests/public-demo-browser.test.mjs` |
| **D5** | Zero modifications to `site/index.html` | Tests the current `master` public demo surface directly and remains conflict-free with pending `site/` changes. | — |

---

## 2. Iterative Verification Trail (Honest Failure → Fix History)

Rather than recording only the final green run, every CI/local defect encountered during development is preserved below:

| Commit | Environment | Observed Result | Root Cause & Remediation |
|---|---|---|---|
| `7a1725f` | Local Windows (mutation check) | `M4` (`renderLiveVerdict` `textContent` → `innerHTML`) initially survived | `T8` only exercised `verifyBody.error.code` (rendered in `#live-edge-steps`), not `cancelBody.error.code` (rendered in `renderLiveVerdict`). Strengthened `T8` to exercise both flows before pushing `7a1725f`; `M4` killed. |
| `7a1725f` | GitHub Actions (`ubuntu-latest`, [job 156076855126](https://github.com/Late-bloomer420/miTch/actions/runs/50581951343/job/156076855126)) | `Install Playwright Chromium` **FAILED** | `ubuntu-latest` resolved to `ubuntu-26.04-x64`, which Playwright `1.58.2` rejects (`ERROR: Playwright does not support chromium on ubuntu26.04-x64`). Fixed in `b5d941c` by pinning `runs-on: ubuntu-24.04`. |
| `b5d941c` | GitHub Actions (`ubuntu-24.04`, [job 156078310851](https://github.com/Late-bloomer420/miTch/actions/runs/50582427778/job/156078310851)) | `Install Playwright Chromium` **PASSED**; `T1`–`T6` & `T8` **PASSED**; `T7` **FAILED** (and local `T1` reproduced a similar pre-fetch race) | `T7` matched the initial `.live-edge-verdict` loading banner (`Creating real @askmi/connect session…`) before mocked `POST /askmi/connect/sessions` settled; `T1` could read `Checking Cloudflare Edge…` before `/health` settled. Fixed in `cfd2f49` with explicit `waitForFunction` waits. |
| `cfd2f49` | Local Windows (`2x` consecutive) + GitHub Actions (`ubuntu-24.04`, [job 156079836124](https://github.com/Late-bloomer420/miTch/actions/runs/50582922766/job/156079836124)) | **PASS** (local `9/9` twice in `16.9s` / `16.9s`; Linux CI `Public Site Browser E2E` **success**; `Build & Test` [job 156079836125](https://github.com/Late-bloomer420/miTch/actions/runs/50582922766/job/156079836125) **success**) | All 8 browser subtests and 12/12 completed CI checks passed on `cfd2f49` (`Layer Protection Validation` and non-required `Entire Gates` were still `in_progress` at check time; this doc-only follow-up commit re-triggers CI on the new HEAD). |

---

## 3. Executed Checks & Coverage (`cfd2f49`)

| Check | Exact Command / Runner | Result |
|---|---|---|
| Real-browser Playwright E2E (`T1`–`T8`, local `2x`) | `pnpm test:site:browser` (Windows 11, Node `v24.16.0`, Playwright `1.58.2`) | **PASS** — `8/8` subtests (`9/9` test nodes), `2x` consecutive (`16.9s`, `16.9s`): `T1` clean load/health/0 CSP violations, `T2` adult real WebCrypto ES256 SD-JWT + KB-JWT verified → `CONFIRMED` + allowlisted report (`age_over_18 only`, no sessionId/nonce/token leak), `T3` minor → `NOT_ELIGIBLE` & revoked → `UNVERIFIABLE` (never `CONFIRMED`), `T4` cancel posts nonce to `/cancel` without `/credential` → `CANCELLED`, `T5` fail-closed UI rejects downgraded policy (`age-liquor-store-v1`), extra claim (`birth_date`), and missing `eligible: true` on HTTP `200`, `T6` aborts before `/presentation` if issuer injects extra `age` disclosure, `T7` QR `data:image/` + `askmi-wallet.pages.dev` handoff + cancel + fails closed on `https://evil.example/` and `javascript:alert(1)`, `T8` XSS `<img onerror=...>` payloads in `issuerDid`, `verifyBody.error.code`, and `cancelBody.error.code` cannot execute (`0` injected `<img>` elements) |
| Real-browser Playwright E2E (Linux CI) | GitHub Actions `Public Site Browser E2E` (`ubuntu-24.04`, [job 156079836124](https://github.com/Late-bloomer420/miTch/actions/runs/50582922766/job/156079836124)) | **PASS** (`success`) |
| Existing site & toolchain tests | `node --test scripts/check-toolchain-pins.test.mjs site/tests/cost-assumptions.test.mjs` | **PASS** — `16/16` passed |
| ESLint & Prettier | `pnpm exec eslint site/tests/public-demo-browser.test.mjs` & `pnpm exec prettier --check site/tests/public-demo-browser.test.mjs` | **PASS** — `0` errors, `0` warnings |
| Repo guards & CI YAML | `node scripts/guard-active-rebrand.mjs`, `node scripts/guard-archived-imports.mjs`, `pnpm guard:capabilities`, `js-yaml` parse of `.github/workflows/ci.yml` | **PASS** (`24/24` capability entries match, `YAML OK`) |

---

## 4. Mutation Verification (5/5 Killed in Real Chromium)

Executed locally against `site/index.html` on Windows (Playwright Chromium `1.58.2`, pre-race-fix revision `7a1725f`; `cfd2f49` only added deterministic waits before existing assertions):

| ID | Mutation in `site/index.html` | Failing Test | Outcome |
|---|---|---|---|
| **M1** | Relax `liveAgeOutcome` policy check (`age-over-18-v1` → `true`) | `T5` | **KILLED** |
| **M2** | Disable `disclosures.length !== 1` check before `/presentation` | `T6` | **KILLED** |
| **M3** | Bypass `sanitizeWalletHandoffUrl` to return `rawUrl` unchecked | `T7` | **KILLED** |
| **M4** | Switch `renderLiveVerdict` `detail` from `textContent` to `innerHTML` | `T8` | **KILLED** |
| **M5** | Tamper `sd_hash` inside `liveSignKbJwt` (`'tampered'`) | `T2` | **KILLED** |

---

## 5. Known Limits & What Is NOT Proven

- **Mocked API boundary:** Runs against a local HTTP server and mocked Worker endpoints (with real browser WebCrypto + real server-side ES256 KB-JWT verification). Does **not** test live Cloudflare Edge networking, Cloudflare Durable Object atomicity, rate limiting, or Cloudflare Pages HTTP headers (`_headers`).
- **Device & install boundary:** Does not replace physical iOS/Android camera QR scanning, Home Screen PWA installation checks, or post-merge live smoke after GitHub Pages deployments.
- **Mutation timing note:** The 5 mutation runs were executed on `7a1725f` before the `cfd2f49` wait-condition fix; `cfd2f49` did not weaken any assertion (`assert.*`) and only added explicit `waitForFunction` synchronization before assertions.
- **Runner pin maintenance:** `site-browser-e2e` is pinned to `ubuntu-24.04` until Playwright is upgraded to a version supporting `ubuntu-26.04-x64`.
