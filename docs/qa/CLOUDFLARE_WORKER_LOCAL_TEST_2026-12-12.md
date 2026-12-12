# Cloudflare Worker bundle tests · 2026-12-12

Tested revision [`6f2a77a20d7586716b67bf707affa7cb5d924cf6`](https://github.com/Late-bloomer420/miTch/commit/6f2a77a20d7586716b67bf707affa7cb5d924cf6).
The [component guide](../../deploy/cloudflare-worker/README.md) gives the commands in execution order.

| Environment | Checks executed | Result |
| --- | --- | --- |
| Windows, Node 24.16.0, pnpm 10.34.9, existing workspace install | Build `@askmi/connect` and dependencies, typecheck the Worker, run `bundle.mjs`, run the Node smoke suite | Build and typecheck passed. Bundle was 33,769 bytes. All 11 tests passed, zero skipped. |
| Windows, Node 22.24.0, same checkout and dependencies | Rerun `bundle.mjs` and the Node smoke suite | Bundle built. All 11 tests passed, zero skipped. |
| GitHub Actions, Ubuntu, Node 22, pnpm 10.34.9 | Frozen install, dependency build, typecheck, bundle and smoke suite | All five steps passed in the [Worker CI job for this revision](https://github.com/Late-bloomer420/miTch/actions/runs/48933316268/job/150500597910). |

The suite confirmed the adult presentation, returned `NOT_ELIGIBLE` for the minor preset,
returned `UNVERIFIABLE` for the revoked preset, and returned `CANCELLED` on a nonce-verified
decline. A second submission in the same simulated session returned HTTP 409.
Other assertions exercised CORS, logging redaction, issuance input validation, signature
and claim checks, and malformed status references.

All three runs exercised the bundle under Node. The tests supplied in-memory KV and
synthetic deployment metadata. A Workers runtime run, hosted KV behavior across edge
locations, a hosted wallet flow, and the deployed version ID remain unverified by these runs.
