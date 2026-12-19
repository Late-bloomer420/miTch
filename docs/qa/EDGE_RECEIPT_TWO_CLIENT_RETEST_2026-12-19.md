# QA: independent retest and Wallet-to-merchant receipt boundary

**Date:** 2026-12-19. Fresh, detached-equivalent checkouts at
[cache #415](https://github.com/Late-bloomer420/miTch/pull/415)
`feccf7204bd75cbae810fa070b9d1a4fd5f26b93` and
[Edge receipt #416](https://github.com/Late-bloomer420/miTch/pull/416)
`57c65cb8e3c2eb47028bcc32c0d2e1ff9c866712`.
Node 24.24, pnpm 10.34.9, frozen lockfile; local Worker and synthetic input only.

- Rebuilt and ran the cache package directly: 40/40.
- Rebuilt the receipt Worker dependencies, typechecked the Worker, and ran its
  test suite: 43/43 on the unchanged PR head, 44/44 with this additional test.
- On both exact PR heads the GitHub main CI, security, and container workflows
  were successful. This is not a release or deployment check.

## Run without a phone

Run `pnpm --filter @askmi/live-api-worker test` (includes the bundle build).
For just the boundary after a build, from `deploy/cloudflare-worker` run:

```sh
node --test --test-name-pattern 'two-client receipt boundary' src/bundle-smoke.test.mjs
```

The test uses the real local Worker API and its synthetic SQLite session harness.
A merchant fixture opens and polls a session from one origin; a separate Wallet
fixture opens the request and submits or cancels from another. No real browser,
camera, Wallet app, merchant authentication or network traffic is exercised.
CORS headers are not authorization.

| Outcome | Wallet response | Merchant's current poll |
| --- | --- | --- |
| Eligible and verified | Signed receipt | Confirmed, no signed receipt or receipt hash |
| Under threshold | Rejected, no receipt | Not eligible |
| Revoked fixture | Unverifiable, no receipt | Unverifiable |
| Cancelled | Cancelled, no receipt | Cancelled |

## Acceptance boundary for the next implementation (not yet verified)

The existing status poll must continue to carry no signed receipt. A separate
merchant-authorized delivery surface would need to bind the receipt to the
merchant's checkout server-side, with a short explicit lifetime and no VP,
holder data, or merchant credential in the QR, logs or receipt. The intended
merchant must be able to confirm the signer and retrieve the result; a different
merchant or expired retrieval must not receive it. Retrying merchant delivery
must not rerun or unconsume the Wallet presentation. Use the same synthetic
two-client harness and add the owner, non-owner, expiry and retry cases when
the interface exists. The physical iPhone handoff and provider log/retention
checks remain separate.
