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

## What is deployed now (updated 2026-12-12)

The page is **no longer a single self-contained file**. Since #381 the Pages
workflow publishes:

- `index.html`,
- `vendor/qrcode.min.js` (vendored QR library, see
  [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md)),
- the built wallet PWA under `/wallet/` (from `src/apps/wallet-pwa`), which is
  why the workflow builds the monorepo.

The page also calls a **hosted backend**: the Cloudflare Worker
`askmi-live-api` in [`deploy/cloudflare-worker/`](../deploy/cloudflare-worker/)
issues fictional demo credentials and verifies presentations. Decision and
limits: [ADR-014](../docs/03-architecture/mvp/ADR-014_Hosted_Live_Demo_Cloudflare_Worker.md);
evidence: [`docs/qa/HOSTED_LIVE_DEMO_WORKER_2026-12-12.md`](../docs/qa/HOSTED_LIVE_DEMO_WORKER_2026-12-12.md).

Known limits of this hosting (tracked in `docs/BACKLOG.md`, "Gehostete Live-Demo"):

- The wallet under `/wallet/` shares its origin with this page and with every
  other GitHub Pages site of the account, and GitHub Pages cannot send
  `Content-Security-Policy` or `frame-ancestors` headers.
- The Pages deploy runs on every push to `master` and is not gated on CI.

The text above this section describes the original 2026-07-07 extraction and is
kept as history.
