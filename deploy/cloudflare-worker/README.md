# AskMI Live Cloudflare Edge API (`askmi-live-api`)

Zero-dependency pure-WebCrypto ES256 SD-JWT VC Issuer + `@askmi/connect` Verifier running on Cloudflare Workers (`https://askmi-live-api.askmi.workers.dev`).

## Endpoints

- `GET /health` — live edge status, DID metadata, `issuerKey` (`configured` | `missing`), and Cloudflare `CF_VERSION_METADATA` deployment version/tag (zero KV access, zero key import, zero PII). Note: `issuerKey: "configured"` only indicates that the `ISSUER_PRIVATE_JWK` secret is present (non-empty), **not** that the key is valid; cryptographic validity is verified by `GET /.well-known/jwks.json` (`200` vs `503 issuer_key_unavailable`).
- `GET /.well-known/jwks.json` — ECDSA P-256 public JWK derived from `ISSUER_PRIVATE_JWK` (`kid: key-2026-12`, `alg: ES256`, never exposes `d`; `503 issuer_key_unavailable` if secret missing/invalid)
- `GET /.well-known/did.json` — W3C DID document (`did:web:askmi-live-api.askmi.workers.dev`; `503 issuer_key_unavailable` if secret missing/invalid)
- `GET /status-list/1` — StatusList2021 revocation list (index `42` revoked for testing)
- `GET /v1/eudi-lotl.json` — demo trust list entry for hosted Wallet PWA
- `POST /credential` — rate-limited; issues holder-bound ES256 `vc+sd-jwt` for fixed fictional presets only (`profile`: `adult` | `minor` | `revoked`; unknown fields and `dateOfBirth` are rejected with HTTP `400`)
- `POST /askmi/connect/sessions` (+ `/request`, `/opened`, `/presentation`, `/cancel`) — rate-limited session creation; `@askmi/connect` 4-outcome verifier (`CONFIRMED`, `NOT_ELIGIBLE`, `UNVERIFIABLE`, `CANCELLED`)

## Key Custody & Rotation

- The issuer ECDSA P-256 signing key is read exclusively from the Cloudflare Worker secret `ISSUER_PRIVATE_JWK`. The `SESSIONS` KV namespace is used **only for sessions** (`session:`, `consumed:`, `outcome:`) and never stores signing keys.
- Generate a fresh key offline and pipe it directly to Cloudflare (never commit or write the private JWK to disk):
  ```bash
  node deploy/cloudflare-worker/scripts/generate-issuer-key.mjs | npx wrangler secret put ISSUER_PRIVATE_JWK
  ```
- **Rotation impact:** Rotating `ISSUER_PRIVATE_JWK` and updating `ACTIVE_ISSUER_KID` (`key-2026-12`) immediately invalidates previously issued demo credentials. The legacy KV entry `issuer:ecdsa-p256:key-1` is treated as compromised and must be deleted from `SESSIONS` KV after deploying this revision.
- **Wallet caching check (`src/apps/wallet-pwa/`):**
  - `wallet-pwa` does **not** cache issuer JWKS (`/.well-known/jwks.json`) or issuer DID documents in memory or IndexedDB (`validateStoredIssuerSignature` resolves keys via its caller-supplied callback without caching).
  - `WalletService.ts` (`keyCache`, 15-minute TTL) caches **verifier** public keys only, not issuer keys.
  - Standard HTTP caching applies to `/.well-known/jwks.json` and `/.well-known/did.json` (`Cache-Control: public, max-age=300`, 5 minutes). Previously issued credentials stored in the browser's IndexedDB vault remain stored until cleared and will fail verification against the rotated key.

## Rate Limiting

- `POST /credential` and `POST /askmi/connect/sessions` are guarded by the Cloudflare Workers Rate Limiting binding (`RATE_LIMITER`, keyed by `CF-Connecting-IP`, never logged). If `CF-Connecting-IP` is absent (e.g. outside Cloudflare edge), requests share a single fallback bucket (`missing-client-ip`); on Cloudflare Workers edge the header is always set by Cloudflare.
- **Important limitation:** The Workers Rate Limiting binding counts **per edge location (per PoP)** and is approximate — it is a **per-location cost brake, not exact abuse protection** (_Kostenbremse pro Standort, kein exakter Missbrauchsschutz_).
- If the `RATE_LIMITER` binding is absent or fails at runtime, the Worker fails closed with HTTP `503` (`rate_limiter_unavailable`).

## Build & Local E2E Test

```bash
pnpm --filter @askmi/connect... build
pnpm exec tsc -p deploy/cloudflare-worker/tsconfig.json --noEmit
node deploy/cloudflare-worker/scripts/bundle.mjs
node --test deploy/cloudflare-worker/src/bundle-smoke.test.mjs
```

## Deployment Note

Merging changes to `master` does **not** automatically deploy the Cloudflare Worker; deploy changes explicitly via `wrangler deploy` and verify `GET /health` (`issuerKey: "configured"` and `deployment.versionId`).

## Known Limitations

- Uses a self-asserted / demo-signed ECDSA P-256 issuer (not a national eID / EUDI PID).
- Active `age-liquor-store-v1` Connect profile discloses numeric `age` to the verifier (omitted from checkout result).
- Sessions are persisted in Cloudflare KV (eventually consistent across edge PoPs); pilot/production upgrades to per-session SQLite Durable Objects.
