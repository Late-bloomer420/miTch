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
