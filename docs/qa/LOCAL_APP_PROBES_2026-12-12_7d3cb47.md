# Local app probes — 12 December 2026

**Source:** master `7d3cb4771e5409a328121830380ac1d6e175cb98` (documentation-only working edits did not affect runtime). Linux, Node v24.19.0, pnpm 10.34.9. Selective development configuration; not a release or security gate.

- `corepack pnpm install --frozen-lockfile --filter '@askmi/wallet-pwa...' --filter '@askmi/issuer-mock...' --filter 'verifier-backend...'` succeeded.
- `corepack pnpm -r --sort --workspace-concurrency=2 --filter '@askmi/wallet-pwa...' --filter '@askmi/issuer-mock...' --filter 'verifier-backend...' build` succeeded for 18 selected workspace projects. Wallet build reported Vite config, externalized crypto, dynamic import and bundle size warnings.
- Filtered dev servers started locally. Issuer mock `/health` and `/.well-known/openid-credential-issuer` returned 200; health reported keys ready and metadata included AgeCredential and mDL. Verifier `/health` returned 200; empty JSON POSTs to `/present` and `/oid4vp-present` returned 400 `MISSING_SESSION_ID`. Wallet HTTPS `/` returned 200 with curl accepting the local development certificate.
- The Cloudflare Worker health and wallet Pages requests both failed with `CONNECT tunnel failed, response 403` from the environment proxy; this does not establish hosted endpoint state.

No browser E2E, real credential flow, full test graph or deployed runtime verification was performed. These probes do not change any release or pilot gate.
