# ADR-014 — Hosted Live Demo on a Cloudflare Worker (`askmi-live-api`)

**Status:** ACCEPTED for the public demo with fictional data only — documented after the fact; the owner accepts it by merging this ADR
**Date:** 2026-12-12
**Owner:** Repository owner
**Decision:** The public demo at `late-bloomer420.github.io/miTch/` makes a real cryptographic round trip against one hosted Cloudflare Worker that issues a holder-bound SD-JWT VC, verifies the presentation with `@askmi/connect` and publishes a demo trust list. The Worker is a demo component. It is not the pilot or production architecture.

## Context

Until #381 the public page was a self-contained HTML file and the status bar said "No Server Required". #381 (site and wallet) and #385 (Worker) introduced a hosted backend so that visitors can see a real ES256 SD-JWT VC with a key-binding JWT being issued and verified, including across devices with a QR code.

That change was made without an ADR, a threat-model entry, a QA record or a CHANGELOG line, although it touches keys, trust decisions, a new data processor and new data flows (Critical tier in [DOCS_CANON](../../DOCS_CANON.md#engineering-documentation-and-explainability-definition-of-done)). The review of `990cb82` found the gaps listed in [the QA record](../../qa/HOSTED_LIVE_DEMO_WORKER_2026-12-12.md#1-background). #387 and #391 hardened the Worker. This ADR records the decision as it now stands and the limits that go with it.

## Decision

1. **One hosted Worker, three demo roles.** `deploy/cloudflare-worker/` runs on Cloudflare Workers as `askmi-live-api` and acts as:
   - demo issuer (`POST /credential`, `did:web:askmi-live-api.askmi.workers.dev`, JWKS, DID document, StatusList at `/status-list/1`),
   - verifier (`/askmi/connect/sessions…`, using `@askmi/connect` with policy `age-liquor-store-v1`),
   - demo trust-list publisher (`/v1/eudi-lotl.json`, read by the hosted wallet).
2. **Fictional data only.** `POST /credential` issues one of three fixed fictional profiles (`adult`, `minor`, `revoked`). Unknown fields, including `dateOfBirth`, are rejected with `400` (#387).
3. **Fail-closed inputs and verification** (#387): exact `vct` and `kid`, mandatory `exp`, no duplicate disclosures or claim names, out-of-range status index → `invalid_status_reference`, no exception text in responses.
4. **Key custody** (#391): the issuer signing key exists only as the Worker secret `ISSUER_PRIVATE_JWK`. It is generated offline by the owner and piped straight into `wrangler secret put`; no agent and no file sees it. The Worker derives the public key, checks the pair with a sign/verify self-test and answers `503 issuer_key_unavailable` if the secret is missing or invalid. KV holds sessions only. The active key id is `key-2026-12`.
5. **Cost brake, not abuse protection** (#391): the Workers Rate Limiting binding (30 requests per 60 s per client IP and edge location) guards issuance and session creation. A missing binding fails closed with `503`.
6. **Deploys** are made by the owner from `master` with the merge SHA as tag (`wrangler deploy --tag <sha>`), until a deploy workflow restricted to `master` with environment protection replaces them (planned in PR-B).
7. **Logging** uses a positive list of route templates and fixed codes; client IPs and session IDs are not written by the Worker's own logging. Cloudflare's invocation logs and traces are separate (see Consequences).

## Alternatives considered

| Alternative                                                                    | Why not (for the demo)                                                                                                                               |
| ------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| Keep the page fully client-side (simulated issuer and verifier in the browser) | Cannot show a real cross-device presentation or a verifier that holds no wallet secrets; the previous page was labelled a simulation for that reason |
| Reuse the Node services (`issuer-mock`, `verifier-demo`) on a container host   | Needs a server to operate and pay for; the Worker runs on the free tier and starts without a container                                               |
| Separate Workers or origins for issuer, verifier and trust list                | Correct for a pilot (see Consequences), but triples deploy and key handling for a demo with fictional data; deferred                                 |
| Keep the signing key in KV (as shipped in #385)                                | Plain-text key readable by anyone with KV access; lazy creation races across locations. Rejected and replaced in #391                                |
| Key in Cloudflare Secrets Store instead of a Worker secret                     | Possible later; a Worker secret is enough for one Worker and one key                                                                                 |

## Consequences

**What the demo shows:** a real ES256 SD-JWT VC with key binding, issued and verified on the edge, with selective disclosure, status-list revocation, replay rejection and fail-closed error paths.

**What it does not show:** trust. Issuer, verifier and trust list are the same party, and the hosted wallet loads its trust list from that party. The issuer is self-asserted, not a national eID or EUDI PID provider. Public wording must say "demo issuer" or "test credential", not imply an accredited trust list.

**Residual risks and open work** (threat-model entries HD-1 to HD-10 in [ADR-009](ADR-009_Threat_Model.md#gehostete-live-demo-askmi-live-api--ergänzung-2026-12-12); backlog section "Gehostete Live-Demo"):

- The wallet shares its origin with the marketing page and every other Pages site of the account, and GitHub Pages cannot send `frame-ancestors`/CSP headers (S2). Planned: own Cloudflare Pages project with `_headers` (PR-D).
- One-shot and replay protection rely on a KV read followed by a write, which is not atomic across locations (S3). Planned: one Durable Object per session (PR-E).
- Whoever holds a session ID controls that session (S7). Acceptable for the demo; a pilot needs a separate polling secret for the relying party.
- Cloudflare invocation logs (100 %) and traces (10 %) record URLs that contain session IDs (S8). Retention is not documented yet.
- Policy `age-liquor-store-v1` discloses the numeric `age` although `isOver18` would be enough (A4). Planned: an `isOver18`-only policy proposal through the ADOPT gate (PR-F).
- The Worker has its own WebCrypto SD-JWT implementation next to `@askmi/shared-crypto` and `@askmi/oid4vp` (A3). Since #395: cross-verification tests in both directions and catalog entries (`worker-sdjwt-vc-issue`, `worker-sdjwt-verify`, status `divergent`); consolidation remains open.
- **New processor.** Cloudflare processes requests to the demo, including client IP addresses for rate limiting. This belongs in the hosting and processor decisions of DP-02 (BACKLOG, "DPIA & öffentliche Demo-Aussagen"); this ADR does not replace them.

**Not for the pilot.** Before real personal data or a real relying party, the roles have to be split (separate issuer and verifier, a static trust list in the wallet), the wallet needs its own origin, sessions need atomic consumption, and the DPIA gate in DP-02 to DP-04 applies.

## Acceptance evidence

- Pre-merge tests, mutation checks and live verification: [`docs/qa/HOSTED_LIVE_DEMO_WORKER_2026-12-12.md`](../../qa/HOSTED_LIVE_DEMO_WORKER_2026-12-12.md).
- Live on 2026-12-12: version `519c92b1-6129-4c06-9fa9-be0885a37934`, tag `9a7e0af`.
- Operating notes: [`deploy/cloudflare-worker/README.md`](../../../deploy/cloudflare-worker/README.md).

## Change Log

- 2026-12-12: Written after the fact for #381, #382, #384, #385, #387 and #391.
