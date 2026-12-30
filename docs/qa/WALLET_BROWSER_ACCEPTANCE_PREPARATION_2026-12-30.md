# Stored SD-JWT — independent browser acceptance preparation (30 Dec 2026)

**Source:** exact #439 candidate `f571a10ac9455bd0820abd87f7db788832457ac1`, base master `dcdfd6e`. Follow-up test-only files introduced on the same draft; runtime source is unchanged. No deployment, merge or real user data.

## Independently executed local checks

- Node v24.24.0, pnpm 10.34.9, Playwright 1.58.2, Vitest 4.1.12, Linux. Frozen install (38 workspaces/474 packages), full build 32/32 uncached. Build log SHA-256 `0677cd9ac98dc750f4e1f32276c48870953f0a6d70178522e58644caf43e4c2d`. An earlier build attempted an incompatible pnpm 11 fallback and was replaced by the pinned toolchain.
- Scoped wallet service + UI 62/62 and secure-storage CAS 5/5, synthetic fake IndexedDB/jsdom/Web Locks mocks; log SHA-256 `b4598e676c65ad420ad5d19f090eae07020f267e654ba726c9c1c5d6d217f776`. These are **not native-browser tests**.
- Browser harness TypeScript compile, runner syntax check, workflow YAML trigger and production-output absence check passed; no browser-probe files or markers in Wallet production dist. Static log SHA-256 `7137689faf9f4d784a29b23694947a801d1eb6869f48a2cf34cf8c9a76aef87f`.
- Native local attempt: localhost server reached readiness, Chromium launch failed because headless-shell binary 1208 is missing; official Chromium installation returned HTTP 403 / ECONNRESET. Log SHA-256 `30ba47432f5a79c0234ca4f3b5a9a53b30a30d51a0b3892dcf826f48bc6c5003`. **No native browser result yet.**

## Reproducible hosted browser acceptance

The new [workflow](../../.github/workflows/wallet-browser-acceptance.yml) uses normal Ubuntu GitHub-hosted CI, exact PR head, read-only repository permissions, Node 22/pnpm 10.34.9 and official Playwright Chromium install. It runs `node scripts/browser-stored-sdjwt-acceptance.mjs` against a test-only loopback Vite server and emits redacted outcome/log SHA. Five true two-tab races hold the actual Web Lock until both tabs are observed waiting, then verify only one release and durable tombstone; also reload, actual queued expiry and bounded lock timeout with retry, reusable control and simulated unavailable locks. Same-origin isolated browser context with service workers blocked; assert no non-local HTTP requests. Actual WalletService, native IndexedDB/WebCrypto/Web Locks; synthetic capsule and issuer keys, no policy-signature verification/real user action, actual verifier transport, passkey, camera or device-interoperability claim. The scoped #171/#429 gates remain open even if this job passes.

This report precedes the hosted run. Its result must be recorded with the actual run/commit, never inferred from this preparation.
