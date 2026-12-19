# AskMI Live Cloudflare Edge API (`askmi-live-api`)

Zero-dependency pure-WebCrypto ES256 SD-JWT VC Issuer + `@askmi/connect` Verifier running on Cloudflare Workers (`https://askmi-live-api.askmi.workers.dev`).

## Endpoints

- `GET /health` — live edge status, DID metadata, `issuerKey` (`configured` | `missing`), `sessionStore` (`configured` | `missing`), and Cloudflare `CF_VERSION_METADATA` deployment version/tag (zero Durable Object access, zero key import, zero PII). Note: `issuerKey: "configured"` only indicates that the `ISSUER_PRIVATE_JWK` secret is present (non-empty), **not** that the key is valid; cryptographic validity is verified by `GET /.well-known/jwks.json` (`200` vs `503 issuer_key_unavailable`).
- `GET /.well-known/jwks.json` — ECDSA P-256 public JWK derived from `ISSUER_PRIVATE_JWK` (`kid: key-2026-12`, `alg: ES256`, never exposes `d`; `503 issuer_key_unavailable` if secret missing/invalid)
- `GET /.well-known/did.json` — W3C DID document (`did:web:askmi-live-api.askmi.workers.dev`; `503 issuer_key_unavailable` if secret missing/invalid)
- `GET /status-list/1` — StatusList2021 revocation list (index `42` revoked for testing)
- `GET /v1/eudi-lotl.json` — demo trust list entry for hosted Wallet PWA
- `POST /credential` — rate-limited; issues holder-bound ES256 `vc+sd-jwt` for fixed fictional presets only (`profile`: `adult` | `minor` | `revoked`; unknown fields and `dateOfBirth` are rejected with HTTP `400`)
- `POST /askmi/connect/sessions` (+ `/request`, `/opened`, `/presentation`, `/cancel`) — rate-limited session creation; `@askmi/connect` 4-outcome verifier (`CONFIRMED`, `NOT_ELIGIBLE`, `UNVERIFIABLE`, `CANCELLED`)

## Public Boolean-only age profile

Both public clients select `policyId: "age-over-18-v1"` for session creation and demo issuance. The issuer maps the fictional preset to one SD-JWT disclosure, `age_over_18: true | false`, without minting age or birth date in that credential. The signed JWT still carries protocol metadata (issuer, times, holder public key, and a status reference where applicable). The Wallet validates the expected request and disclosure shape before presenting; Connect independently binds the proof to the stored request, checks signature/status via the Worker, and rejects legacy or extra disclosures. A signed `false` means not eligible; missing, wrong type, excess, invalid or revoked means unverifiable. Cancel requires no credential. Checkout gets the decision and claim names, not the credential.

The issuer no longer logs which fictional profile was selected. Worker application logs still record route templates, event and outcome/error classes. Session storage still holds transaction metadata and the outcome; the Wallet stores the credential locally. This change does not establish Cloudflare infrastructure log retention, linkage resistance, or erasure.

## Key Custody & Rotation

- The issuer ECDSA P-256 signing key is read exclusively from the Cloudflare Worker secret `ISSUER_PRIVATE_JWK` and is never stored in Durable Objects or KV.
- Generate a fresh key offline and pipe it directly to Cloudflare (never commit or write the private JWK to disk):
  ```bash
  node deploy/cloudflare-worker/scripts/generate-issuer-key.mjs | npx wrangler secret put ISSUER_PRIVATE_JWK
  ```
- **Rotation impact:** Rotating `ISSUER_PRIVATE_JWK` and updating `ACTIVE_ISSUER_KID` (`key-2026-12`) immediately invalidates previously issued demo credentials. The legacy KV entry `issuer:ecdsa-p256:key-1` is treated as compromised and must be deleted from `SESSIONS` KV after deploying this revision.
- **Wallet caching check (`src/apps/wallet-pwa/`):**
  - `wallet-pwa` does **not** cache issuer JWKS (`/.well-known/jwks.json`) or issuer DID documents in memory or IndexedDB (`validateStoredIssuerSignature` resolves keys via its caller-supplied callback without caching).
  - `WalletService.ts` (`keyCache`, 15-minute TTL) caches **verifier** public keys only, not issuer keys.
  - Standard HTTP caching applies to `/.well-known/jwks.json` and `/.well-known/did.json` (`Cache-Control: public, max-age=300`, 5 minutes). Previously issued credentials stored in the browser's IndexedDB vault remain stored until cleared and will fail verification against the rotated key.

## Session Store (Per-Session SQLite Durable Object)

- Verifier sessions (`/askmi/connect/sessions/*`) are stored in a **SQLite-backed Cloudflare Durable Object** (`SessionDurableObject`, binding `SESSION_STORE`, migration `new_sqlite_classes` — supported on both Workers Free and Paid plans).
- **Routing & Atomicity:** Each `sessionId` maps deterministically via `SESSION_STORE.idFromName(sessionId)` to its own single-threaded Durable Object instance. State transitions (`create`, `get`, `update`, `consume`, `cancel`, `record-failure`) read and mutate SQLite synchronously without an `await` between check and write, so concurrent `POST .../presentation` and `POST .../cancel` requests against the same `sessionId` serialize atomically: at most one succeeds and subsequent attempts fail closed (`409 REPLAY_DETECTED` or `409 SESSION_TERMINAL`).
- **What this guarantees — and what it does not:**
  - **Guaranteed:** Strong consistency and atomic one-shot consumption **per `sessionId`** across edge PoPs; expired sessions fail closed (`410 SESSION_EXPIRED`) on access and are purged via a per-object alarm (`deleteAll()`) 10 minutes after `expiresAt`.
  - **Not guaranteed:** No global cross-session serialization, no global rate limiting (rate limiting remains per-PoP via `RATE_LIMITER`), and no cross-credential unlinkability or replay tracking across distinct `sessionId` values.
- **Fail-closed & zero-write reads:** If the `SESSION_STORE` binding is missing or invalid, all `/askmi/connect/sessions*` routes return HTTP `503` (`session_store_unavailable`) with **no fallback to KV**. Session IDs not matching `askmi_sess_<uuid>` are rejected with `404` before addressing any Durable Object, and the SQLite table is created exclusively on session creation (`POST /askmi/connect/sessions`) so reads never write to Durable Object storage.
- **Data minimization:** Each Durable Object stores only `session_json`, a `consumed` flag (`0`/`1`), and an optional `failure_json` record — identical to the former KV payload, with zero client IPs or extra metadata.

## Hosted Wallet Origin & CORS

- `WALLET_BASE_URL` points to the dedicated hosted Wallet origin (`https://askmi-wallet.pages.dev/` by default in `wrangler.jsonc`). Its HTTPS origin is added automatically to the Worker's CORS allowlist alongside `https://late-bloomer420.github.io` and `https://askmi-live-api.askmi.workers.dev`.
- **No `localhost` in production defaults (S9):** `localhost` and `127.0.0.1` origins are rejected by default in production (`403 CORS_ORIGIN_DENIED`). For local development, pass comma-separated origins via `CORS_ALLOWED_ORIGINS`.
- **User impact of the wallet origin split:** Existing IndexedDB credentials/keys and WebAuthn passkeys from `late-bloomer420.github.io` do not carry over to the dedicated wallet origin; `/miTch/wallet/` remains reachable until the separate notice/redirect PR lands.

## Rate Limiting

- `POST /credential` and `POST /askmi/connect/sessions` are guarded by the Cloudflare Workers Rate Limiting binding (`RATE_LIMITER`, keyed by `CF-Connecting-IP`, never logged). If `CF-Connecting-IP` is absent (e.g. outside Cloudflare edge), requests share a single fallback bucket (`missing-client-ip`); on Cloudflare Workers edge the header is always set by Cloudflare.
- **Important limitation:** The Workers Rate Limiting binding counts **per edge location (per PoP)** and is approximate — it is a **per-location cost brake, not exact abuse protection** (_Kostenbremse pro Standort, kein exakter Missbrauchsschutz_).
- If the `RATE_LIMITER` binding is absent or fails at runtime, the Worker fails closed with HTTP `503` (`rate_limiter_unavailable`).

## Build & Local E2E Test

```bash
pnpm --filter @askmi/live-api-worker... build
pnpm --filter @askmi/live-api-worker lint
pnpm --filter @askmi/live-api-worker test
```

## Deployment Note

Merging changes to `master` does **not** automatically deploy the Cloudflare Worker; deploy changes via the manual `.github/workflows/deploy-worker.yml` workflow (`cloudflare-production` environment) and verify `GET /health` (`issuerKey: "configured"`, `sessionStore: "configured"`, and `deployment.versionId`). Switching from KV to Durable Objects invalidates any in-flight sessions previously stored in KV (acceptable for the demo).

Coordinate public client publication with the Worker release: a new public client intentionally refuses the old numeric profile, including during a split rollout. Before promoting a Worker that points at the dedicated Wallet, publish Wallet Pages there and pass the live header check. Verify the Worker tag, then test the synthetic browser and real-phone QR runs; retain the old Wallet origin until those pass. Do not treat either a successful GitHub Pages build or a local Worker test as proof that the dedicated origin works.

## Known Limitations

- Uses a self-asserted / demo-signed ECDSA P-256 issuer (not a national eID / EUDI PID).
- The public site and hosted Wallet request `age-over-18-v1`. The legacy `age-liquor-store-v1` Connect profile remains available to existing integrations and is not a fallback for either public client.
- This is an issuer assertion over a fictional scenario, not a zero-knowledge proof, age certification, or proof of unlinkability.
- Atomic one-shot serialization applies per `sessionId` inside its Durable Object (not globally across independent sessions).

## Local opt-in: signed verification decision receipt

Set `DECISION_RECEIPTS=true` only in an isolated verifier-owned Edge sandbox.
Provide `RECEIPT_PRIVATE_JWK` (a dedicated ES256 P-256 private JWK, distinct
from the issuer key) and `RECEIPT_KEY_ID`. Missing, invalid or reused keys
fail closed before consuming a presentation attempt. Trust the receipt
public key out of band; check the protected type, algorithm and trusted key ID.

The existing verified presentation POST returns only `verified: true`,
`receipt_hash` and `receipt_jws` in this mode. The protected JWS signs the
first two fields; the hash covers fresh verifier-only randomness, never a proof,
credential, session identifier or client data. The signed candidate is released
only for a confirmed decision. A denied or cancelled request never receives it.
The Edge keeps its existing short-lived session state for replay protection and
does not persist the presentation or receipt in application session storage.
The response is not a compliance or deletion guarantee; it does not demonstrate
memory erasure, infrastructure log minimization or independent verification.

The receipt goes only to the client that submits the presentation; it is not
recoverable via polling and is not delivered to the verifier in the existing
cross-device QR flow. Do not enable this mode for the hosted browser demo or
Wallet. Disabled by default; existing response and Wallet contract are unchanged.

### Isolated merchant-to-Wallet handoff

The opt-in sandbox can additionally set the **secret** `SANDBOX_MERCHANT_SECRETS`
to a JSON object mapping opaque merchant labels (1–48 letters, digits, underscores
or hyphens) to distinct 32-byte random secrets encoded as unpadded base64url.
It accepts up to 64 entries and 8 KiB. Never send these credentials to a browser,
put them in build variables, or share them with the issuer or Wallet.

The merchant server creates a session on the existing POST with
`Authorization: Bearer <label>.<secret>` and requires the top-level
`merchantReceipt: true` marker. The returned Wallet handoff is unchanged.
The Wallet uses the existing presentation POST and sees the normal verdict, not
the signed receipt. Only the authenticated merchant can then fetch
`GET /askmi/connect/sessions/:id/receipt`: 200 signed receipt, 202 pending,
401 authentication required, 404 missing/not owned, 409 terminal without
receipt, or 410 expired until normal cleanup (then 404). Browser Origin
requests to the authenticated endpoints are rejected; merchant retrieval is
server-to-server and is not an issuer call. Polling is subject to the existing
per-edge limiter with a separate bucket from session creation; back off on 429.

The existing session row stores an opaque owner label and, once verified, the
signed receipt in the same terminal state update; it does not store raw proof,
credential, or merchant bearer. Repeated retrieval returns the same receipt
through the original session expiry; the row is removed by the existing alarm
after the configured retention grace. The normal public poll exposes the
unchanged verdict without a receipt. Rotating a secret for the same merchant
label preserves ownership of existing sessions through expiry; never reassign
an existing label to another merchant. This is sandbox-only: no production
readiness, hosted log-retention or legal compliance claim.

When a merchant registry is configured, unbound sessions retain verdict-only
responses; they do not get the earlier direct-sandbox receipt response.
