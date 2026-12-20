# QA Evidence — 2026-12-20: Public Site Third-Party Font Removal & Repo-Wide Workflow Action SHA Pinning

**Date:** 2026-12-20  
**Base revision:** `origin/master` @ `cb92c12` (PR #413)  
**Branch:** `fix/site-no-google-fonts-pin-workflows`  
**Runtime:** Windows 11, Node `v24.16.0`, Playwright Chromium `1.58.2`  
**Scope:** Removes third-party Google Fonts CDN requests from `site/index.html` and pins the last remaining unpinned GitHub Actions in `.github/workflows/ci-security.yml` and `.github/workflows/container-smoke.yml` to immutable 40-char commit SHAs, backed by automated regression guards and 3/3 mutation checks. This is a targeted privacy & supply-chain hardening slice, **not** a full security certification or release-readiness PASS.

---

## 1. Engineering Decisions & Rationale

| ID | Decision | Rationale | Files |
|---|---|---|---|
| **D1** | Remove `<link>` preconnect and Google Fonts stylesheet (`fonts.googleapis.com`, `fonts.gstatic.com`) from `site/index.html`, relying on the existing system font stack | Eliminates third-party IP/metadata leakage to Google on every visit to the public privacy demo. Note: once PR #420 merges (which adds a `<meta>` CSP to `site/index.html`), `https://fonts.googleapis.com` and `https://fonts.gstatic.com` can also be removed from `style-src` / `font-src` in a 1-line follow-up. | `site/index.html`, `site/tests/cost-assumptions.test.mjs` |
| **D2** | Pin remaining tag-referenced Actions in `ci-security.yml` and `container-smoke.yml` to the exact verified 40-char commit SHAs already used in `ci.yml` | Prevents supply-chain compromise via mutable action tags (`@v4`, `@v2`) across all workflows in `.github/workflows/`. | `.github/workflows/ci-security.yml`, `.github/workflows/container-smoke.yml` |
| **D3** | Enforce repo-wide 40-char commit SHA pinning in `scripts/check-toolchain-pins.test.mjs` (already executed by `ci-security.yml`) | Ensures no future workflow edit can reintroduce unpinned external action tags. | `scripts/check-toolchain-pins.test.mjs` |

---

## 2. Executed Checks & Verification

| Check | Exact Command / Runner | Result |
|---|---|---|
| Toolchain & SHA pin + public site regression tests | `node --test scripts/check-toolchain-pins.test.mjs site/tests/cost-assumptions.test.mjs` | **PASS** — `18/18` passed (`0` failed) |
| Repo guards | `node scripts/guard-active-rebrand.mjs`, `node scripts/guard-archived-imports.mjs` | **PASS** |
| Workflow YAML parse | `js-yaml` load of `.github/workflows/ci-security.yml` and `.github/workflows/container-smoke.yml` | **PASS** (`YAML OK`) |
| Headless Chromium outbound origin audit (`Playwright 1.58.2`) | Local static HTTP server serving `site/index.html` + `site/vendor/qrcode.min.js`, intercepting all requests | **PASS** — `0` unexpected third-party origins (zero Google Fonts / CDN requests), `0` page errors |

---

## 3. Mutation Verification (3/3 Killed)

| ID | Temporary Mutation | Failing Test | Outcome |
|---|---|---|---|
| **M1** | Re-add Google Fonts `<link>` stylesheet to `site/index.html` | `site/tests/cost-assumptions.test.mjs` | **KILLED** |
| **M2** | Revert `actions/checkout` SHA to `@v4` in `.github/workflows/ci-security.yml` | `scripts/check-toolchain-pins.test.mjs` | **KILLED** |
| **M3** | Revert `actions/checkout` SHA to `@v4` in `.github/workflows/container-smoke.yml` | `scripts/check-toolchain-pins.test.mjs` | **KILLED** |

---

## 4. Known Limits

- Removing third-party font CDNs eliminates Google Fonts network requests on page load, but does **not** hide visitor IP/TLS metadata from GitHub Pages or Cloudflare Workers (AskMI is not an anonymity network).
- Residual `'unsafe-inline'` in `site/index.html` (and 3 `<style>` blocks in `wallet-pwa`) remains a separate follow-up.
- GitHub Actions CI (`ci-security`, `container-smoke`, `Build & Test`) on the PR provides authoritative Linux runner verification of the pinned SHAs.
