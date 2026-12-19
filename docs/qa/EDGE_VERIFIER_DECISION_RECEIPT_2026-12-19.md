# QA: opt-in Edge verifier decision receipt

**Base:** [`cb92c12f7687e56ecadd1153980ca4a5ef28c8c1`](https://github.com/Late-bloomer420/miTch/commit/cb92c12f7687e56ecadd1153980ca4a5ef28c8c1).
**Environment:** isolated Linux workspace, Node 24.24 / pnpm 10.34.9, freshly
built dependencies and Worker bundle, Node SQLite Durable Object harness.
All proofs and signing keys were generated for the tests. No hosted runs.

| Case | Observed |
| --- | --- |
| Valid eligible Boolean presentation | HTTP 200, no-store, exact `verified`, `receipt_hash`, `receipt_jws` only. Pinned test signer verifies the compact JWS; the issuer key does not. Independent approved sessions have different receipt hashes. |
| Missing, malformed or reused receipt key | HTTP 503 with a fixed error; the presentation attempt is not consumed. Repeating after fixing sandbox config is accepted. |
| Underage, revoked, cancelled | No receipt is returned. |
| Successful attempt and repeated submission | Session consumes once; retry rejected. Polling still reports the sanitized outcome, never the receipt. |
| App session database inspection | Tested rows contain short-lived session state and sanitized result only. Exact VP, credential and receipt values were absent in inspected SQLite rows. |

Executed: `pnpm -r --filter '@askmi/live-api-worker^...' build`,
`pnpm --filter @askmi/live-api-worker typecheck`,
`pnpm --filter @askmi/live-api-worker test` (43/43), and
`pnpm guard:capabilities` (25 entries). Existing default demo and QR target
checks are part of the test scope. See [ADR-014](../03-architecture/mvp/ADR-014_Verifier_Decision_Receipt.md)
and [Worker configuration](../../deploy/cloudflare-worker/README.md#local-opt-in-signed-verification-decision-receipt).

No Docker, real browser/handset, production or independent cross-device verifier
delivery was verified. No claim is made about RAM erasure, hosting logs or backups,
legal compliance, or full OpenID4VP conformance.
