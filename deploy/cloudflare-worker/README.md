# AskMI Live Cloudflare Edge API (`askmi-live-api`)

Zero-dependency pure-WebCrypto ES256 SD-JWT VC Issuer + `@askmi/connect` Verifier running on Cloudflare Workers (`https://askmi-live-api.askmi.workers.dev`).

## Endpoints
- `GET /health` — live edge status, DID metadata & Cloudflare `CF_VERSION_METADATA` deployment version/tag (zero PII)
- `GET /.well-known/jwks.json` — persistent ECDSA P-256 public JWK (`kid: key-1`, `alg: ES256`)
- `GET /.well-known/did.json` — W3C DID document (`did:web:askmi-live-api.askmi.workers.dev`)
- `GET /status-list/1` — StatusList2021 revocation list (index `42` revoked for testing)
- `GET /v1/eudi-lotl.json` — demo trust list entry for hosted Wallet PWA
- `POST /credential` — issues holder-bound ES256 `vc+sd-jwt` (supports user-entered `dateOfBirth` or `adult`/`minor`/`revoked`)
- `POST /askmi/connect/sessions` (+ `/request`, `/opened`, `/presentation`, `/cancel`) — real `@askmi/connect` 4-state VeriCred verifier (`CONFIRMED`, `NOT_ELIGIBLE`, `UNVERIFIABLE`, `CANCELLED`)

## Build & Local E2E Test
```bash
node deploy/cloudflare-worker/scripts/bundle.mjs
node --test deploy/cloudflare-worker/src/bundle-smoke.test.mjs
```

## Known Limitations
- Uses a self-asserted / demo-signed ECDSA P-256 issuer (not a national eID / EUDI PID).
- Active `age-liquor-store-v1` Connect profile discloses numeric `age` to the verifier (omitted from checkout result).
- Sessions are persisted in Cloudflare KV (eventually consistent across edge PoPs); pilot/production upgrades to per-session SQLite Durable Objects.
