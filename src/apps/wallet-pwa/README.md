# @askmi/wallet-pwa

**Status:** active — the wallet (React 18 + Vite PWA, port 5174)

## What it is

The holder wallet: stores credentials, keeps holder keys, evaluates requests with the policy engine, presents SD-JWT VCs and legacy predicate results, keeps an audit log and shows data flows and consent receipts.

## Entry point and main exports

- Entry: `src/main.tsx` → `src/App.tsx`; core logic in `src/services/WalletService.ts`
- Exports: `WalletService` (`src/services/`), credential pool and holder-key store (`src/utils/`), consent manager (`src/consent-manager/`), UI panels (`src/components/`)

## Used by

App; started by `pnpm dev:wallet` / `pnpm demo`

## Depends on

`@askmi/audit-log`, `@askmi/data-flow`, `@askmi/layer-resolver`, `@askmi/mdoc`, `@askmi/oid4vp`, `@askmi/policy-engine`, `@askmi/predicates`, `@askmi/secure-storage`, `@askmi/shared-crypto`, `@askmi/shared-types`, `@askmi/wallet-core` (only `ReputationSensor`)

## Hosted deployment & origin isolation (Cloudflare Pages)

- **Dedicated origin (working assumption):** `https://askmi-wallet.pages.dev` (Cloudflare Pages project `askmi-wallet`, built with `VITE_BASE_PATH=/` and deployed via `.github/workflows/deploy-wallet.yml`). The origin and project name are configured in a single `env` block in `deploy-wallet.yml` (and mirrored by `vars.WALLET_BASE_URL` in `deploy/cloudflare-worker/wrangler.jsonc`), so switching to a custom domain is a one-line change.
- **HTTP security headers (`public/_headers`):** Shipped into `dist/_headers` and enforced by Cloudflare Pages: strict `Content-Security-Policy` (including `frame-ancestors 'none'`, `script-src 'self'`, no `'unsafe-eval'`, `connect-src 'self' https://askmi-live-api.askmi.workers.dev`, `style-src 'self' 'unsafe-inline'` solely for the inline `<style>` blocks in `GuidedDemoMode.tsx`, `PrivacyAuditModal.tsx`, and `SecureIframeRenderer.tsx` — React `style={{ ... }}` props are not blocked by `style-src 'self'`, so moving those three `<style>` blocks into the CSS bundle allows dropping `'unsafe-inline'` in a follow-up PR), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy` (camera/microphone/geolocation disabled — wallet-pwa has no camera scanner), and `Cross-Origin-Opener-Policy: same-origin` (severs `window.opener`; safe because `opener-bridge.ts` stays disabled unless `VITE_WALLET_OPENER_ORIGINS` is set, and `deploy-wallet.yml` does not set it).
- **User-visible impact of the origin split:**
  - **Fresh IndexedDB vault:** Because the wallet runs on a new origin, credentials and holder keys stored under the legacy `late-bloomer420.github.io` origin are not present; users start with an empty wallet and obtain a fresh demo credential (acceptable for the public demo).
  - **Origin-bound passkeys:** WebAuthn passkeys are bound to the origin / `rpId`. Passkeys registered under `late-bloomer420.github.io` will not work on the new wallet origin.
  - **Legacy path transition:** The old hosted path `/miTch/wallet/` on GitHub Pages is retired and serves `site/wallet/index.html` — a static notice and link to `https://askmi-wallet.pages.dev/` with scoped one-click local cleanup on `github.io` (no Service Worker kill-switch is needed because `wallet-pwa` registers no Service Worker).

## Limits and open points

- `WalletService.ts` is a large class; decomposition plan: `docs/03-architecture/mvp/ADR-013_WalletService_Monolith_Decomposition_Strategy.md`.
- Single-use presentation (#171) is open on master.
- A wallet reset deletes logically, not physically. Remaining limits: `docs/qa/WALLET_RESET_ISOLATION_2026-12-09.md`.
- Tests run in jsdom with `fake-indexeddb` (see CLAUDE.md).

## Not for

Server-side use; it is a browser app.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- `wallet-service-pwa`
- `wallet-sdjwt-present`
- `wallet-predicate-present`
- `wallet-batch-pool`
- `wallet-holder-keys`
- `consent-receipts`
