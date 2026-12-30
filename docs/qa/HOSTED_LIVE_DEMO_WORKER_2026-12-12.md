# Hosted live demo Worker (`askmi-live-api`): hardening, deploys and exposure windows — 2026-12-12

**Scope:** the Cloudflare Worker in `deploy/cloudflare-worker/` and the GitHub Pages site in `site/` that calls it. This record covers the hardening PRs #387 (A1) and #391 (A2), the live deploys made by the owner on 2026-12-12, the Worker and Pages deploy history, and the time windows in which personal data (`dateOfBirth`) could reach the Worker and in which the old issuer signing key was exposed.

**Not in scope:** the wallet origin (S2, still shared with the marketing page), the KV session store's atomicity (S3), the numeric `age` disclosure (A4), and log retention at Cloudflare. They remain open; see [Open items](#open-items).

**Later status (not re-verified here):** this record keeps the observations of 2026-12-12 unchanged. S2 was later addressed by #401 and #420, S3 by #399 and A4 by #406. The current task status and its evidence are in [`docs/BACKLOG.md`](../BACKLOG.md) (LD-03 to LD-06).

**Status:** evidence record for the dates and revisions below. It is not a security PASS, a release-readiness claim or a DPIA input that has been reviewed.

Decision record: [ADR-014](../03-architecture/mvp/ADR-014_Hosted_Live_Demo_Cloudflare_Worker.md). Threat-model entries: [ADR-009, section "Gehostete Live-Demo"](../03-architecture/mvp/ADR-009_Threat_Model.md#gehostete-live-demo-askmi-live-api--ergänzung-2026-12-12).

---

## 1. Background

The review of `origin/master` at `990cb82` (2026-12-12) found that #381 and #385 added a public Cloudflare Worker that is issuer, verifier and trust list at once. It kept its signing key in KV, accepted a user-entered `dateOfBirth`, and defaulted several unknown inputs to "allow". The findings and the fix plan (slices A1, A2, B, C, D, E, F) were tracked in the PR descriptions of #387 and #391. This record collects the evidence.

| Finding                    | Short                                                                                                                                                                                      | Closed by                               |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------- |
| S1                         | Issuer private key generated lazily and stored in plain text in the shared `SESSIONS` KV                                                                                                   | #391 (A2)                               |
| S4                         | Issuance and session creation open to anyone, no rate limit                                                                                                                                | #391 (A2), per-location cost brake only |
| S5                         | Worker accepted `dateOfBirth`                                                                                                                                                              | #387 (A1)                               |
| S6                         | Fail-open defaults (unknown profile → adult, out-of-range status index → not revoked, optional `exp`, duplicate disclosures, unchecked `vct`/`kid`, regex error class, raw exception text) | #387 (A1)                               |
| S2, S3, S7, S8, S9, A2, A4 | see [Open items](#open-items)                                                                                                                                                              | open                                    |

## 2. Pre-merge verification of #387 (A1)

Runtime: Linux cloud container, Node 22.23.5, pnpm 10.34.9. Clean checkouts, `pnpm install --frozen-lockfile`.

Commands (same for both revisions):

```bash
pnpm --filter "@askmi/connect..." build
pnpm exec tsc -p deploy/cloudflare-worker/tsconfig.json --noEmit
node deploy/cloudflare-worker/scripts/bundle.mjs
node --test deploy/cloudflare-worker/src/bundle-smoke.test.mjs
```

| Revision                        | Result                                                                                                                         |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `3515c33`                       | build ok, `tsc` 0 errors, bundle ok, 11/11 tests pass                                                                          |
| `4b06753` (merged as `6f2a77a`) | build ok, `tsc` 0 errors, bundle ok, 11/11 tests pass; `npx wrangler@4 deploy --dry-run` ok (41.23 KiB upload, no credentials) |

**Mutation checks** (each new verifier check disabled on its own, bundle rebuilt, tests re-run):

| Check disabled                              | `3515c33` | `4b06753` |
| ------------------------------------------- | --------- | --------- |
| `kid` in `verifySdJwtPresentationWebCrypto` | survived  | killed    |
| `vct`                                       | survived  | killed    |
| `exp` mandatory                             | killed    | killed    |
| `exp` expired                               | killed    | killed    |
| duplicate disclosure segment                | survived  | killed    |
| duplicate claim name                        | killed    | killed    |

At `3515c33` the surviving checks were defense in depth: `@askmi/connect` already rejects a wrong `vct` and the resolver already rejects an unknown `kid`. `4b06753` added tests that assert the exact rejection reason against the bundled validator, which kills all six mutations.

**Defect found and fixed before merge:** at `3515c33` an out-of-range status index returned `invalid_status_reference` on `POST …/presentation`, but `GET /askmi/connect/sessions/:id` still returned the session as stored by `@askmi/connect`: `POLICY_DENIED` with "Credential is revoked or its status denies the request." The cause is the regex in `mapValidationError` (`src/packages/connect/src/core/verifier.ts`), which matches `status`. `4b06753` persists the failure code in the Worker's KV store and serves it on `GET`; a test covers both endpoints. The regex classification in `@askmi/connect` itself is unchanged (proposal for PR-B).

Merged diff check: `git diff 4b06753 6f2a77a -- deploy/cloudflare-worker .github/workflows/ci.yml` is empty.

## 3. Pre-merge verification of #391 (A2)

Same runtime and commands.

| Revision                        | Result                                                                                             |
| ------------------------------- | -------------------------------------------------------------------------------------------------- |
| `f40fbfd`                       | `tsc` 0 errors, bundle ok (`dist/worker.js` 35.4 KB plus `dist/test-exports.js`), 17/17 tests pass |
| `1c8d7ad` (merged as `9a7e0af`) | bundle ok (35.6 KB), 17/17 tests pass                                                              |

Additional checks:

- A secret built from `d` of key A and `x`/`y` of key B is rejected by `loadIssuerKeysFromSecret` (`ok: false`). On Node the rejection happens at `crypto.subtle.importKey`.
- `1c8d7ad` adds a sign/verify self-test after import. Disabling it leaves 17/17 green, because Node already rejects the mixed pair at import. The self-test is a runtime-independent guard for workerd and is not testable in isolation under Node. **Not verified:** how workerd treats the mixed pair.
- The PR author's mutation table (8 checks, all killed, plus M9 surviving under Node as above) is in the #391 description. It was not re-run for this record.

## 4. Live verification (owner, Windows PowerShell, 2026-12-12)

### A1 — version `b00518f3-757a-4137-93ee-516c028e30a5`

Deployed by the owner from a clean `master` checkout with `npx wrangler deploy --tag 6f2a77a` (upload 41.23 KiB, the same size as the dry run of `4b06753`).

| Check                                                               | Observed                                                                                        |
| ------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `GET /health`                                                       | `deployment.versionId` `b00518f3-…`, `tag` `6f2a77a`, `timestamp` `2026-12-12T05:23:33.790363Z` |
| `POST /credential` `{"profile":"adult","dateOfBirth":"1990-01-01"}` | `400 {"error":"unknown_field","message":"Request contains an unsupported field."}`              |

Before this deploy the same request returned `400 holder_proof_required`, which is the old code path (the field allow-list did not exist). That confirmed the earlier "deployed" state had not reached the Worker.

### A2 — version `519c92b1-6129-4c06-9fa9-be0885a37934`

Order followed: secret set, then merge, then deploy, then verify, then delete the old key.

| Step                                                          | Observed                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| ------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `wrangler secret list` before deploy                          | `ISSUER_PRIVATE_JWK` (`secret_text`) present; set at 05:53:52Z (version `23991c26-…`, source "Secret Change"), before the merge of #391 at 05:55:03Z                                                                                                                                                                                                                                                                                                                               |
| `wrangler deploy --tag 9a7e0af`                               | bindings listed: `SESSIONS` (KV), `RATE_LIMITER (30 requests/60s)`, `CF_VERSION_METADATA`, `PUBLIC_BASE_URL`, `WALLET_BASE_URL`; upload 44.54 KiB                                                                                                                                                                                                                                                                                                                                  |
| `GET /health`                                                 | `issuerKey: "configured"`, `versionId` `519c92b1-…`, `tag` `9a7e0af`, `timestamp` `2026-12-12T06:03:01.401448Z`; notice text no longer says "Real". Up to and including A1 (e.g. `master` at `af34ff7`), `/health` called `getOrCreateIssuerKeys(env.SESSIONS)`, so an uptime poll could create the key; since A2 it reads neither KV nor the key. `/health` is a liveness check only; readiness (usable signing key) is `GET /.well-known/jwks.json` returning the expected `kid` |
| `GET /.well-known/jwks.json`                                  | one key, `kid: "key-2026-12"`, `kty EC`, `crv P-256`, no `d`                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `POST /credential` with `dateOfBirth`                         | `400 unknown_field` (this also shows the rate-limit binding answers: it runs before field validation and would return `503 rate_limiter_unavailable` otherwise)                                                                                                                                                                                                                                                                                                                    |
| Demo run on the public page                                   | adult → `CONFIRMED`; minor → `NOT_ELIGIBLE`; SD-JWT header `kid: key-2026-12` (owner, and independently the PR author's browser run)                                                                                                                                                                                                                                                                                                                                               |
| `wrangler kv key delete … "issuer:ecdsa-p256:key-1" --remote` | deleted (exact time not recorded; after 06:03:01Z)                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `wrangler kv key list … --prefix "issuer:" --remote`          | `[]`                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |

## 5. Deploy history

### Worker (`wrangler deployments list`, owner, 2026-12-12)

| UTC                 | Version                                | Tag / message                                                                                                 | Source traceable to a commit? |
| ------------------- | -------------------------------------- | ------------------------------------------------------------------------------------------------------------- | ----------------------------- |
| 2026-12-11 18:06:40 | `e1716196-80ba-4d71-b020-74a3406ed566` | none                                                                                                          | **no**                        |
| 2026-12-11 18:36:15 | `53bfb3ad-61bd-4dcb-bcad-5410c0ac3158` | none                                                                                                          | **no**                        |
| 2026-12-12 02:43:56 | `9322930d-7b87-4e03-a8c8-f2c18ae6dd76` | message "Sync exact bundle from git commit 63b85a9 (feat/cloudflare-live-api-worker) sha256:C296D0A8AF4E539B" | branch commit, not `master`   |
| 2026-12-12 02:55:26 | `b192a90f-4028-485f-a821-6eabe5771522` | tag `cc2289a`                                                                                                 | branch commit, not `master`   |
| 2026-12-12 05:23:33 | `b00518f3-757a-4137-93ee-516c028e30a5` | tag `6f2a77a` (A1)                                                                                            | yes, `master`                 |
| 2026-12-12 05:53:52 | `23991c26-a9ad-4bf6-860b-190f2f620353` | secret change                                                                                                 | —                             |
| 2026-12-12 06:03:01 | `519c92b1-6129-4c06-9fa9-be0885a37934` | tag `9a7e0af` (A2)                                                                                            | yes, `master`                 |

Facts from the repository:

- The earliest Worker commits (`63b85a9`, rebased as `b735535`) have author time 2026-12-11 19:15:51Z. **The first two Worker versions were uploaded before any Worker code existed in a commit.** They cannot be reproduced from the repository.
- `cc2289a` is the head of the #385 branch `feat/cloudflare-live-api-worker` (committed 2026-12-12 02:54Z). For `deploy/` and `site/` it is identical to `4366440` on `master`; the SHA differs because #385 was rebase-merged. It went live at 02:55:26Z; #385 was merged at 03:05:25Z.
- No Worker version before A1 was deployed from `master`.

### GitHub Pages (`site/`, GitHub deployments API, environment `github-pages`)

| UTC                                          | Commit           | Result                                                                                                                                                                                              |
| -------------------------------------------- | ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 2026-12-11 20:06:32                          | `dfbf2ae` (#381) | **failure** (deployment `8481871422`)                                                                                                                                                               |
| 2026-12-12 01:08:51 → success 01:09:51       | `e536d37` (#382) | success (deployment `8487332540`) — first public page with the Worker calls and the date-of-birth input                                                                                             |
| 2026-12-12 03:25:28 → run completed 03:26:29 | `990cb82` (#384) | success — date-of-birth input removed                                                                                                                                                               |
| 2026-12-12 06:48:50 → run completed 06:49:54 | `a33fadb` (#395) | success (deployment `8491334951`) — first deploy gated on CI: started by `workflow_run` only after `miTch CI/CD Pipeline` (run `48943320802`) succeeded on the same commit; Pages run `48943562394` |

## 6. Exposure windows

### Personal data (`dateOfBirth`)

| Side                                                   | Window                                                                                                     | Basis                                                                                                                              |
| ------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Client (public page invited real birth dates)          | **2026-12-12 01:09:51Z – 03:26:29Z** (02:09:51 – 04:26:29 CET), plus an unmeasured period of cached copies | Pages deployments above. `20:15` (11 Dec), used in earlier notes, is the author time of `dfbf2ae`, not a live time                 |
| Server (Worker accepted `dateOfBirth` from any client) | **from 2026-12-11 18:06:40Z at the latest possible start, to 2026-12-12 05:23:33Z**                        | Worker history. Whether `e1716196` and `53bfb3ad` accepted the field cannot be determined; it is recorded as "cannot be ruled out" |

Not known: whether any real birth date was actually received, and what Cloudflare retained. Request bodies are not part of Workers invocation logs according to Cloudflare's documentation (not re-checked for this record); URLs and session IDs in paths are (S8). No log export was examined.

### Old issuer signing key (`issuer:ecdsa-p256:key-1`)

- Created lazily on the first request after a Worker version with that code was live; earliest possible: 2026-12-11 18:06:40Z.
- Readable by anyone with access to the KV namespace (dashboard or API token with KV read) until its deletion on 2026-12-12 after 06:03:01Z.
- Not used for signing since 06:03:01Z. Credentials signed with it are no longer accepted: the JWKS and the verifier only know `key-2026-12`.
- Treated as compromised. No evidence of misuse was looked for or found.

## 7. Governance findings (as observed on 2026-12-12)

Read from the `master` ruleset with `gh api repos/…/rules/branches/master`; nothing was changed.

- `required_approving_review_count: 0`. #385 (Worker, keys, trust) was merged with one bot comment and no human approval; #384 had no review.
- Required status checks: Build & Test, security, CodeQL, Layer Protection Validation, Dependency Security Audit, Evidence (windows-latest). The standalone `Cloudflare Worker Check` job added in #387 was never required; since #395 (`a33fadb`) the Worker is the workspace package `@askmi/live-api-worker` and its typecheck, lint, smoke, negative and cross-verify tests run inside the required `Build & Test` job, and the standalone job was removed.
- Worker deploys before A1 came from a PR branch or from uncommitted code (section 5). A1 and A2 were deployed by hand from `master` with the merge SHA as tag. #395 adds `deploy-worker.yml` (manual dispatch, `master` only, environment `cloudflare-production`, live smoke after deploy, no automatic rollback); its first run is pending and is the actual verification of that workflow.

Whether to require reviews for `deploy/**` or to make the Worker check required is the repository owner's decision.

## 8. Not executed / limits

- No load test of the rate limiter. The binding counts per edge location and is approximate; it is a cost brake, not abuse protection.
- No concurrency test across edge locations for one-shot/replay (S3). The single-location replay test passes (`409`).
- workerd's handling of a mismatched key pair (see section 3).
- No check of browser or CDN caching of the Pages site.
- No review of Cloudflare log contents or retention.
- The live checks were run by the owner; their outputs were relayed into the review conversation and are transcribed here, not re-run independently.

## Open items

Tracked in [`docs/BACKLOG.md`, section "Gehostete Live-Demo"](../BACKLOG.md#gehostete-live-demo-askmi-live-api--folgearbeit-2026-12-12).

| Finding | Open item                                                                                                                                                                                                                                                                                                 |
| ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| S2      | Wallet shares its origin with the marketing page and all other Pages sites of the account; no `frame-ancestors`/CSP headers on GitHub Pages                                                                                                                                                               |
| S3      | One-shot/replay uses KV read-then-write, not atomic across locations                                                                                                                                                                                                                                      |
| S7      | Holder of a session ID controls that session (poll, cancel)                                                                                                                                                                                                                                               |
| S8      | Invocation logs at 100 % and traces at 10 % record URLs with session IDs; retention not documented                                                                                                                                                                                                        |
| S9 / A7 | Since #395: Pages deploys only after a successful CI run on `master` (`workflow_run`), and actions are SHA-pinned in `ci.yml`, `pages.yml` and `deploy-worker.yml`. Pages gating verified on its first run (`a33fadb`, section 5). Open: first run of `deploy-worker.yml`; other workflows still unpinned |
| A2      | Issuer, verifier and trust list run in one Worker; the wallet loads its trust list from the party it trusts                                                                                                                                                                                               |
| A3      | Since #395: cross-verification in both directions (`cross-verify.test.mjs`) and catalog entries marked `divergent` with `use_instead`. Open: whether to consolidate onto one implementation                                                                                                               |
| A4      | Policy `age-liquor-store-v1` discloses numeric `age`; the fixture also carries an inconsistent fictional `dateOfBirth` (`age: 24` vs `2000-01-01`)                                                                                                                                                        |
| —       | `@askmi/connect` classifies validator errors by regex on free text                                                                                                                                                                                                                                        |
