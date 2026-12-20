# `site/` — GitHub Pages source

`index.html` is the self-contained landing page published by
`.github/workflows/pages.yml` to GitHub Pages.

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

The page is fully self-contained (no relative asset references), so this single
file is the entire deploy artifact.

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

The wallet manifest requests a standalone Home Screen launch. Its scope and
start URL are relative to the wallet directory, so the existing nested Pages
URL and dedicated origin resolve separately. It adds no service worker or
offline persistence; device install behavior still needs physical verification.

## Automated tests (`site/tests/`)

- **Unit & policy regressions (`node --test site/tests/cost-assumptions.test.mjs`):** Runs `site/index.html` functions in `node:vm` to verify unknown-cost handling, fail-closed claim/policy outcomes, and QR URL sanitization.
- **Real-browser Chromium E2E (`pnpm test:site:browser` → `site/tests/public-demo-browser.test.mjs`):** Serves `site/index.html` and `site/vendor/qrcode.min.js` on a local HTTP server against an offline-deterministic ephemeral ES256 issuer/verifier mock and runs real headless Chromium (`playwright`) checks:
  - Clean load, health badge, `0` console/page errors, `0` CSP violations (`T1`).
  - Real `window.crypto.subtle` ECDSA P-256 SD-JWT + `kb+jwt` signing and server-side signature/`sd_hash`/`nonce` verification for `adult` (`CONFIRMED`), `minor` (`NOT_ELIGIBLE`), `revoked` (`UNVERIFIABLE`), and `cancel` without `/credential` (`CANCELLED`) (`T2`–`T4`).
  - Fail-closed UI rejection on downgraded policies, extra/legacy claims, missing `eligible: true`, issuer-injected extra disclosures, untrusted/`javascript:` QR handoff URLs, and hostile `<img onerror=...>` XSS payloads (`T5`–`T8`).
  - Runs in GitHub Actions as the `Public Site Browser E2E` job (`ubuntu-24.04` for Playwright `1.58.2` compatibility).
- **Honest test boundary:** Both suites use mocked Worker responses locally and do **not** establish live Cloudflare Edge availability, Cloudflare Pages HTTP headers, or physical iOS/Android camera QR behavior. See [`docs/qa/PUBLIC_SITE_BROWSER_E2E_2026-12-20.md`](../docs/qa/PUBLIC_SITE_BROWSER_E2E_2026-12-20.md).
