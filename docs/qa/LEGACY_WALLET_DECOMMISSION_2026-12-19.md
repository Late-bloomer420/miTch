# QA Review & Evidence — 2026-12-19: Live Demo Verification & Legacy `/miTch/wallet/` Retirement (PR-D Part 2)

**Date:** 2026-12-19  
**Base revision:** `origin/master` @ `cb92c12` (PR #413)  
**Branch:** `feat/site-d-retire-legacy-wallet`  
**Runtime:** Windows 11, Node `v24.16.0`, pnpm `10.34.9`, Playwright Chromium `1.58.2`  
**Scope:** Scoped verification of (1) the live public demo stack prior to this change, and (2) local static, unit, headless Chromium, and mutation checks for retiring `late-bloomer420.github.io/miTch/wallet/`. This is **not** a full-repository re-audit, physical mobile test, or release-readiness / certification PASS.

---

## 1. Live Pre-Change Browser Review (2026-12-19)

Before changing code, the published endpoints were inspected live in a Chromium browser session and via read-only HTTP checks:

| Target | Observed Status (2026-12-19) | Evidence |
|---|---|---|
| `https://askmi-live-api.askmi.workers.dev/health` | `HTTP 200`, `status: "ok"`, `issuerKey: "configured"`, `sessionStore: "configured"`, `publicDemo.policyId: "age-over-18-v1"`, `publicDemo.walletBaseUrl: "https://askmi-wallet.pages.dev/"`, `deployment.tag: "3f5fbfad1f1c886ab49496536ab53f74b8e146af"` (#406), `deployment.versionId: "e3d0af7f-98ce-4ee6-bf41-14a2db2b79d2"` (`2026-12-13T20:04:11.891412Z`) | Live browser check + `node deploy/cloudflare-worker/scripts/check-pages-release.mjs` |
| `https://askmi-live-api.askmi.workers.dev/.well-known/jwks.json` | `HTTP 200`, `kid: "key-2026-12"`, `alg: "ES256"`, no private `d` field | Live probe |
| `https://askmi-wallet.pages.dev/` | `HTTP 200`, `0` console errors, `<meta name="askmi-demo-policy" content="age-over-18-v1">`, all PR-D HTTP security headers active (`Content-Security-Policy` incl. `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy: same-origin`) | Live browser check + `check-pages-release.mjs` |
| `https://late-bloomer420.github.io/miTch/` | `HTTP 200`, `0` console errors; synthetic adult (`18+`) → `CONFIRMED` (`age_over_18 only`, see [`LIVE_BROWSER_REVIEW_2026-12-19_confirmed.png`](LIVE_BROWSER_REVIEW_2026-12-19_confirmed.png)); synthetic minor (`<18`) → `NOT_ELIGIBLE` (`403 POLICY_DENIED`); QR handoff points to `https://askmi-wallet.pages.dev/?state=...` | Live browser check |
| `https://late-bloomer420.github.io/miTch/wallet/` *(reproduced S2 gap)* | Still served the full legacy Wallet PWA on the shared `github.io` origin without HTTP security headers; static button on `site/index.html` still linked to `href="wallet/"` | Live browser check (closed by this PR once deployed) |

---

## 2. Engineering Decisions & Rationale

Every material change in this PR follows an explicit decision and trade-off:

| ID | Decision | Rationale & Rejected Alternative | Files |
|---|---|---|---|
| **D1** | Replace `/miTch/wallet/` with a static retirement notice, link to `https://askmi-wallet.pages.dev/`, and one-click local cleanup — **no kill-switch Service Worker** | `@askmi/wallet-pwa` registers no Service Worker (verified in PR #401 review and codebase). Shipping a new Service Worker solely to self-unregister would add caching risk with zero benefit. `cleanup.js` still calls `navigator.serviceWorker.getRegistrations()` defensively scoped to `/miTch/wallet`. | `site/wallet/index.html`, `site/wallet/cleanup.js` |
| **D2** | **Exact wallet-owned cleanup allowlists** on `late-bloomer420.github.io` (never calls `localStorage.clear()` / `sessionStorage.clear()`, no broad prefix regex, no unprefixed keys) | GitHub Pages shares `late-bloomer420.github.io` across repositories AND with `site/index.html` itself (which stores `askmi_passkey` and `askmi_theme`). `cleanup.js` therefore deletes **only** the 7 exact wallet-owned IndexedDB databases (`mitch_wallet_v1`, `mitch_holder_keys_v1`, `askmi_passkey_db`, `mitch_audit_log`, `askmi-audit-log`, `askmi_demo_wallet_v1`, `askmi_demo_holder_keys_v1`), 6 exact wallet `localStorage` keys (`askmi_user_policy`, `askmi_passkey_registration`, `askmi_identity_key_registration`, `__askmi_policy_manifest_v1`, `askmi.visibilityPanelDismissed`, `askmi.passkeyReRegisterPromptDismissed`), and 2 exact wallet `sessionStorage` keys (`askmi_webauthn_session`, `mitch_consent_receipt_history`). Landing-page keys (`askmi_passkey`, `askmi_theme`), unprefixed generic keys (`guidedDemoCompleted`), and unrelated repo data remain untouched. Storage/IDB/SW getters are guarded inside `try/catch` (`readStorageSafely`) so a `SecurityError` on one store never aborts the remaining cleanup or warning banner. Service Worker unregistration strictly matches `/miTch/wallet` or `/miTch/wallet/*` via `URL.pathname` (never `/other-repo/wallet/` or `/x/wallet/`). | `site/wallet/cleanup.js`, `site/wallet/index.html` |
| **D3** | Externalize `site/wallet/style.css` and `site/wallet/cleanup.js` so `site/wallet/index.html` runs under strict `<meta>` CSP (`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'none'`) | Eliminates `'unsafe-inline'` and `'unsafe-eval'` completely on the legacy path and guarantees zero outbound network calls from `/miTch/wallet/`. | `site/wallet/index.html`, `site/wallet/style.css`, `site/wallet/cleanup.js` |
| **D4** | Narrow `sanitizeWalletHandoffUrl` in `site/index.html` to `https://askmi-wallet.pages.dev/` only (rejecting `/miTch/wallet/` fail-closed) | Once `/miTch/wallet/` serves a retirement notice, allowing it as a QR handoff target would send users to a dead wallet path on misconfiguration. Aligns with `check-pages-release.mjs`, which already asserts `walletBaseUrl === 'https://askmi-wallet.pages.dev/'`. | `site/index.html`, `site/tests/cost-assumptions.test.mjs` |
| **D5** | Add `<meta http-equiv="Content-Security-Policy">` and `<meta name="referrer" content="no-referrer">` to `site/index.html` while documenting GitHub Pages limits honestly | Restricts `connect-src` to `'self' https://askmi-live-api.askmi.workers.dev`, blocks `object-src`/`form-action` and `'unsafe-eval'`. Honest limits: (1) `'unsafe-inline'` remains on `site/index.html` due to its single-file inline script/onclick/styles (separate refactor follow-up); (2) GitHub Pages cannot emit HTTP response headers, so `frame-ancestors` is unenforceable on `github.io` (browsers ignore it in `<meta>`). Framing protection lives on `https://askmi-wallet.pages.dev/` via `_headers`. | `site/index.html`, `site/README.md` |
| **D6** | Remove `pnpm install`, `pnpm build`, and legacy `@askmi/wallet-pwa build` from `.github/workflows/pages.yml` while keeping `node deploy/cloudflare-worker/scripts/check-pages-release.mjs` | `check-pages-release.mjs` and `verify-headers.mjs` use Node built-ins only. Dropping the unnecessary full-monorepo build retires the legacy `/miTch/wallet/` PWA artifact, preserves the #406 live release dependency gate, and addresses review finding A7. | `.github/workflows/pages.yml` |
| **D7** | Keep `LEGACY_WALLET_BASE_URL` in `deploy/cloudflare-worker/src/handler.ts` untouched | Used exclusively by the legacy numeric `age-liquor-store-v1` compatibility route (not by public `age-over-18-v1` clients) and asserted in `bundle-smoke.test.mjs`. Retiring that compatibility profile is an explicit separate decision out of scope here. | `deploy/cloudflare-worker/README.md` (note only) |

---

## 3. Executed Checks & Local Verification Results

All commands were executed in `feat/site-d-retire-legacy-wallet` on Windows (`Node v24.16.0`, `pnpm 10.34.9`):

| Check | Exact Command | Result |
|---|---|---|
| Live release dependency gate (#406) | `node deploy/cloudflare-worker/scripts/check-pages-release.mjs` | **PASS** — `Live Worker and dedicated Wallet advertise the expected Boolean demo contract.` |
| Site regressions, decommission tests & toolchain pins | `node --test site/tests/cost-assumptions.test.mjs site/tests/legacy-wallet-decommission.test.mjs scripts/check-toolchain-pins.test.mjs` | **PASS** — `21/21` passed (`0` failed) |
| Active rebrand & archived-import guards | `node scripts/guard-active-rebrand.mjs` & `node scripts/guard-archived-imports.mjs` | **PASS** |
| Capability catalog guard & unit tests | `node --test scripts/check-capability-catalog.test.mjs` & `pnpm guard:capabilities` | **PASS** — `6/6` tests, `24` catalog entries match |
| ESLint & Prettier | `pnpm exec eslint site/wallet/cleanup.js site/tests/legacy-wallet-decommission.test.mjs` & `pnpm exec prettier --check site/wallet/cleanup.js site/wallet/style.css site/tests/legacy-wallet-decommission.test.mjs` | **PASS** — `0` errors, `0` warnings |
| Workflow YAML parse | `js-yaml` load of `.github/workflows/pages.yml` and `.github/workflows/ci.yml` | **PASS** (`YAML OK`) |
| Headless Chromium CSP + QR + Scoped Cleanup (`Playwright 1.58.2`) | Local static HTTP server serving `_site/` layout (`/miTch/`, `/miTch/vendor/qrcode.min.js`, `/miTch/wallet/*`) | **PASS** — `/miTch/`: `0` CSP violations, `0` console/page errors, static CTA = `https://askmi-wallet.pages.dev/`, QR `data:image/` + `askmi-wallet.pages.dev` handoff verified; `/miTch/wallet/`: `0` CSP violations, `0` console/page errors; real IndexedDB (`mitch_wallet_v1`, `mitch_holder_keys_v1`, `askmi_passkey_db`, `askmi-audit-log`) and AskMI `localStorage`/`sessionStorage` keys deleted while unrelated `other_repo_notes`, `other_repo_theme`, and `other_repo_tab` survived intact (screenshot: [`LEGACY_WALLET_DECOMMISSION_2026-12-19_cleanup.png`](LEGACY_WALLET_DECOMMISSION_2026-12-19_cleanup.png)) |

---

## 4. Mutation Verification

Each security/retirement guard added in this PR was individually disabled and verified to fail tests:

| ID | Mutation | Runner | Outcome |
|---|---|---|---|
| **M1** | Restore static `href="wallet/"` in `site/index.html` | `node --test` | **KILLED** (`legacy-wallet-decommission.test.mjs`) |
| **M2** | Re-allow `/miTch/wallet/` in `sanitizeWalletHandoffUrl` (`site/index.html`) | `node --test` | **KILLED** (`cost-assumptions.test.mjs`) |
| **M3** | Add `'unsafe-inline'` to `script-src` in `site/wallet/index.html` CSP | `node --test` | **KILLED** (`legacy-wallet-decommission.test.mjs`) |
| **M4** | Remove `mitch_holder_keys_v1` from `KNOWN_IDB_DATABASES` in `site/wallet/cleanup.js` | `node --test` | **KILLED** (`legacy-wallet-decommission.test.mjs`) |
| **M5** | Replace scoped key removal with `storage.clear()` in `site/wallet/cleanup.js` | `node --test` | **KILLED** (`legacy-wallet-decommission.test.mjs`) |
| **M6** | Remove `check-pages-release.mjs` gate from `.github/workflows/pages.yml` | `node --test` | **KILLED** (`legacy-wallet-decommission.test.mjs`) |
| **M7** | Drop `https://askmi-live-api.askmi.workers.dev` from `site/index.html` `connect-src` | Headless Chromium (Playwright) | **KILLED** (CSP violation detected on live/mocked fetch) |
| **M8** | Remove `try/catch` around storage getter in `readStorageSafely` (`site/wallet/cleanup.js`) | `node --test` | **KILLED** (`legacy-wallet-decommission.test.mjs`, `SecurityError` getter test) |
| **M9** | Include landing-page key `askmi_passkey` in `WALLET_LOCAL_STORAGE_KEYS` | `node --test` | **KILLED** (`legacy-wallet-decommission.test.mjs`) |
| **M10** | Broaden `isLegacyWalletSwScope` to match any `/wallet/` path | `node --test` | **KILLED** (`legacy-wallet-decommission.test.mjs`, `/x/wallet/` & `/other-repo/wallet/` test) |

### Review Addendum (2026-12-20, PR #420)
Four code-review findings on `site/wallet/cleanup.js` were fixed and verified (`22/22` tests, ESLint/Prettier clean, Headless Chromium verified `askmi_passkey`, `askmi_theme`, `guidedDemoCompleted`, and `other_repo_*` preserved with `0` CSP violations, `M8`–`M10` killed):
1. Guarded `localStorage`, `sessionStorage`, `indexedDB`, and `navigator.serviceWorker` property getters inside `readStorageSafely` so `SecurityError` when browser storage is blocked never aborts remaining cleanup or the warning status.
2. Replaced broad `askmi`/`mitch` prefix sweeping with exact wallet-owned key allowlists so landing-page keys (`askmi_passkey`, `askmi_theme` in `site/index.html`) are never deleted.
3. Restricted Service Worker unregistration via `new URL(scope).pathname` to exact `/miTch/wallet` and `/miTch/wallet/*` descendants (verified against `/other-repo/wallet/`, `/x/wallet/`, and `/miTch/wallet-other/`).
4. Dropped unprefixed `guidedDemoCompleted` from cleanup (tab-scoped `sessionStorage` key that could collide with other repositories on `late-bloomer420.github.io`).

---

## 5. Known Limits & Post-Merge Verification Needed

- **Not yet live:** GitHub Pages only deploys from `master` after CI succeeds (`workflow_run` in `.github/workflows/pages.yml`). Until this PR is merged and `Deploy GitHub Pages` completes on `master`, `https://late-bloomer420.github.io/miTch/wallet/` continues serving the old build.
- **Post-merge Owner verification:** After merge and green `Deploy GitHub Pages` run:
  1. Open `https://late-bloomer420.github.io/miTch/wallet/` → confirm retirement notice loads, primary button opens `https://askmi-wallet.pages.dev/`, and clicking the cleanup button clears legacy AskMI/miTch stores without console errors.
  2. Open `https://late-bloomer420.github.io/miTch/` → confirm `"🔐 AskMI-Wallet öffnen ↗"` links to `https://askmi-wallet.pages.dev/` and run synthetic adult (`CONFIRMED`) + minor (`NOT_ELIGIBLE`) + QR handoff smoke.
- **Not verified here:** Physical iOS/Android camera QR scan and Home Screen PWA install behavior; Worker legacy `age-liquor-store-v1` path; full monorepo build/test (covered by GitHub CI on the PR).
