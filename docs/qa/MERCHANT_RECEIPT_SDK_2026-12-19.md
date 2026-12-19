# QA: merchant-bound Connect receipt and server SDK

**Base:** [miTch #417](https://github.com/Late-bloomer420/miTch/pull/417),
`c0c07b324c7623399efa95ce086b2e80cafdf83e`. Isolated Linux, Node 24.24
and pnpm 10.34.9, frozen lockfile. Fictional issuance and ephemeral signers;
no live calls or deployment.

- Reused the existing Connect create-session, wallet request, presentation,
  cancel and verdict paths. The only new HTTP surface is a separate
  authenticated server-to-server receipt read.
- The [Connect merchant adapter](../../src/packages/connect/README.md#merchant-receipt-adapter-edge-sandbox)
  keeps merchant credentials in the HTTPS Authorization header, blocks redirects,
  requires confirmed merchant binding at creation, and verifies the returned
  ES256 JWS against a pinned verifier key before surfacing a receipt.
- Worker tests: owner can wait then retrieve the signed receipt and repeat the
  same read; a different merchant and an unauthenticated caller get no receipt.
  Expiry and terminal cancellation stop delivery. Normal Wallet submission and
  public status responses carry no receipt for the merchant-bound flow. The SDK
  uses the actual bundled Worker in a separate integration test.
- The inspected SQLite row holds the minimal decision receipt and opaque server
  owner label only alongside existing session state. The proof, credential and
  merchant bearer are not persisted by these code paths. Reads stop at session
  expiry; the existing cleanup alarm purges the row after the extra ten-minute
  retention grace. This is application evidence, not proof about cloud logs,
  backups, key rotation, phone handoff or legal compliance.

Executed `pnpm --filter @askmi/connect build`, `pnpm --filter @askmi/connect test`
(70/70), `pnpm --filter @askmi/live-api-worker lint`,
`pnpm --filter @askmi/live-api-worker test` (46/46) and
`pnpm guard:capabilities` (26 entries).
