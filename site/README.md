# `site/` — GitHub Pages source

`site/` holds the static assets published by `.github/workflows/pages.yml` to GitHub Pages:

- `index.html` — self-contained interactive demo & landing page (links to the dedicated Wallet PWA at `https://askmi-wallet.pages.dev/`)
- `vendor/qrcode.min.js` — vendored QR encoder used for cross-device OID4VP handoff
- `wallet/index.html`, `wallet/style.css`, `wallet/cleanup.js` — static retirement notice, redirect to `https://askmi-wallet.pages.dev/`, and scoped one-click cleanup for legacy AskMI/miTch browser storage on `late-bloomer420.github.io`

`.github/workflows/pages.yml` verifies live dependencies via `deploy/cloudflare-worker/scripts/check-pages-release.mjs` and copies these static files without rebuilding `@askmi/wallet-pwa` onto GitHub Pages.

## Provenance / why this exists

This file was **extracted from `src/packages/poc-hardened/src/poc-web/standalone.html`**
on 2026-07-07 to decouple the Pages deploy from the `@askmi/poc-hardened`
package. The PoC package's *logic* is dead (nothing imports `@askmi/poc-hardened`;
its proof-fatigue / rate-limiter behaviour was re-implemented in
`@askmi/policy-engine`), but the Pages workflow still reached into it for this
one HTML file — which blocked removing the package.

With this copy as the canonical Pages source, `poc-hardened` has no remaining
consumers. The original file is intentionally left in place for now (no delete
yet); once this separation is confirmed on `master`, the package can be removed
in a dedicated, reviewed step.

## Legacy `/miTch/wallet/` retirement & CSP boundaries

- **Origin isolation (S2):** The hosted Wallet PWA no longer deploys to `late-bloomer420.github.io/miTch/wallet/`. That path serves `site/wallet/index.html` (notice + link to `https://askmi-wallet.pages.dev/` + scoped one-click cleanup of AskMI/miTch IndexedDB databases and `localStorage`/`sessionStorage` keys, leaving unrelated repositories on the shared `late-bloomer420.github.io` origin untouched).
- **Content Security Policy limits on GitHub Pages:**
  - `site/wallet/index.html` enforces a strict `<meta http-equiv="Content-Security-Policy">` (`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'none'`; zero `'unsafe-inline'`, zero `'unsafe-eval'`).
  - `site/index.html` enforces a `<meta http-equiv="Content-Security-Policy">` (`connect-src 'self' https://askmi-live-api.askmi.workers.dev`, `object-src 'none'`, `form-action 'none'`, zero `'unsafe-eval'`). It still requires `'unsafe-inline'` in `script-src` and `style-src` because of its single-file inline `<script>`, inline `onclick` handlers, and inline `<style>` blocks (extracting those is a separate follow-up).
  - GitHub Pages does not support custom HTTP response headers, so `frame-ancestors` cannot be enforced on `github.io` (browsers ignore `frame-ancestors` in `<meta>` tags). Framing protection (`frame-ancestors 'none'`, `X-Frame-Options: DENY`) is enforced via Cloudflare Pages `_headers` on `https://askmi-wallet.pages.dev/`.

## Public age demo: QR versus browser simulation

The QR button opens the wallet app and uses an issuer-signed synthetic credential.
The wallet labels its **current window** (standalone or browser) locally. This is
a UI hint, not an installed-app inventory, attestation, authorization signal, or
evidence that a camera was used. The verifier never receives the window mode.

The separate browser simulation reuses the same demo issuer and verifier with
fictional presets, but bypasses QR and wallet installation. It is never a fallback
for a failed QR test. The on-page test report shows the path, outcome, HTTP status,
and an allowlisted summary of verifier-reported claims; it omits raw tokens,
session IDs, and challenges. This describes the visible report, not any hosting
or transport logs. No new dependency or protocol is introduced.

For a real iPhone test: generate the QR on another screen, scan with the Camera,
note whether the wallet says app window or browser, and repeat for adult, minor,
revoked, and declined. Separately try starting the wallet from its Home Screen
icon; opening in Safari is not evidence that the icon is absent. Browser
simulation checks outcomes but cannot count as any of those device checks.

The wallet manifest on `https://askmi-wallet.pages.dev/` requests a standalone Home Screen launch. It adds no service worker or offline persistence; physical device install behavior still needs on-device verification.

## Automated tests (`site/tests/`)

- **Unit & policy regressions (`node --test site/tests/cost-assumptions.test.mjs`):** Runs `site/index.html` functions in `node:vm` to verify unknown-cost handling, fail-closed claim/policy outcomes, and QR URL sanitization.
- **Real-browser Chromium E2E (`pnpm test:site:browser` → `site/tests/public-demo-browser.test.mjs`):** Serves `site/index.html` and `site/vendor/qrcode.min.js` on a local HTTP server against an offline-deterministic ephemeral ES256 issuer/verifier mock and runs real headless Chromium (`playwright`) checks:
  - Clean load, health badge, `0` console/page errors, `0` CSP violations (`T1`).
  - Real `window.crypto.subtle` ECDSA P-256 `kb+jwt` signing over a mock-issued SD-JWT, checked by the mock (issuer signature, `_sd`, holder signature, `sd_hash`, `nonce`), and rendering of the mocked verdicts for `adult` (`CONFIRMED`), `minor` (`NOT_ELIGIBLE`), `revoked` (`UNVERIFIABLE`), and `cancel` without `/credential` (`CANCELLED`) (`T2`–`T4`).
  - Fail-closed UI rejection on downgraded policies, extra/legacy claims, missing `eligible: true`, issuer-injected extra disclosures, untrusted/`javascript:` QR handoff URLs, and hostile `<img onerror=...>` XSS payloads (`T5`–`T8`).
  - Runs in GitHub Actions as the `Public Site Browser E2E` job (`ubuntu-24.04` for Playwright `1.58.2` compatibility).
- **Honest test boundary:** Both suites use mocked Worker responses locally and do **not** establish live Cloudflare Edge availability, Cloudflare Pages HTTP headers, or physical iOS/Android camera QR behavior. Current evidence: [`docs/qa/PUBLIC_SITE_BROWSER_E2E_2026-12-30.md`](../docs/qa/PUBLIC_SITE_BROWSER_E2E_2026-12-30.md); first run: [`docs/qa/PUBLIC_SITE_BROWSER_E2E_2026-12-20.md`](../docs/qa/PUBLIC_SITE_BROWSER_E2E_2026-12-20.md).
