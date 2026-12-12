# AskMI Live Cloudflare Edge API (`askmi-live-api`)

This demo Worker issues holder-bound SD-JWT credentials with WebCrypto and verifies presentations with `@askmi/connect`. The [Wrangler configuration](wrangler.jsonc) targets `askmi-live-api.askmi.workers.dev`.

## Endpoints

- `GET /health` — live edge status, DID metadata & Cloudflare `CF_VERSION_METADATA` deployment version/tag (zero PII)
- `GET /.well-known/jwks.json` — persistent ECDSA P-256 public JWK (`kid: key-1`, `alg: ES256`)
- `GET /.well-known/did.json` — W3C DID document (`did:web:askmi-live-api.askmi.workers.dev`)
- `GET /status-list/1` — StatusList2021 revocation list (index `42` revoked for testing)
- `GET /v1/eudi-lotl.json` — demo trust list entry for hosted Wallet PWA
- `POST /credential` — issues holder-bound ES256 `vc+sd-jwt` for fixed fictional presets only (`profile`: `adult` | `minor` | `revoked`; unknown fields and `dateOfBirth` are rejected with HTTP `400`)
- `POST /askmi/connect/sessions` (+ `/request`, `/opened`, `/presentation`, `/cancel`) — `@askmi/connect` 4-outcome verifier (`CONFIRMED`, `NOT_ELIGIBLE`, `UNVERIFIABLE`, `CANCELLED`)

## Build and test the Worker locally

From the repository root, use Node 22 and pnpm 10.34.9 to match the
[Cloudflare Worker Check](../../.github/workflows/ci.yml). A fresh checkout needs the frozen install.
These commands run locally without a Cloudflare login.

```bash
pnpm install --frozen-lockfile
pnpm --filter @askmi/connect... build
pnpm exec tsc -p deploy/cloudflare-worker/tsconfig.json --noEmit
node deploy/cloudflare-worker/scripts/bundle.mjs
node --test deploy/cloudflare-worker/src/bundle-smoke.test.mjs
```

Build the workspace dependencies first because the Worker typecheck reads the generated
`@askmi/connect` declarations. Run the [bundler](scripts/bundle.mjs) again after source changes.
The [smoke suite](src/bundle-smoke.test.mjs) imports its generated output from `dist/worker.js`.
A missing bundle stops the suite at import time, and an old bundle exercises old code.

The suite calls the Worker handler in Node with WebCrypto, synthetic requests, and in-memory KV.
It exercises credential issuance, the four verifier outcomes, replay rejection, and invalid
presentations. The [dated QA record](../../docs/qa/CLOUDFLARE_WORKER_LOCAL_TEST_2026-12-12.md)
records the tested revision, runtimes, and limits.

## Deployment Note

Merging changes to `master` does **not** automatically deploy the Cloudflare Worker; deploy changes explicitly via `wrangler deploy` and verify `GET /health` (`deployment.versionId`).

## Known Limitations

- Uses a self-asserted / demo-signed ECDSA P-256 issuer (not a national eID / EUDI PID).
- Active `age-liquor-store-v1` Connect profile discloses numeric `age` to the verifier (omitted from checkout result).
- Sessions are persisted in Cloudflare KV (eventually consistent across edge PoPs); pilot/production upgrades to per-session SQLite Durable Objects.
