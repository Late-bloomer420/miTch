# QA: Demo verifier proxy and OAuth Token Status List comparison

**Date/base:** 2026-12-19, master [`cb92c12f7687e56ecadd1153980ca4a5ef28c8c1`](https://github.com/Late-bloomer420/miTch/commit/cb92c12f7687e56ecadd1153980ca4a5ef28c8c1). Isolated Linux/Node 24.24.0, ephemeral keys and fictional credentials only. No Cloudflare, public site, wallet deployment, or release-gate change.

## Demo: existing proxy, four checked outcomes

The [page runner](../../site/index.html) already talks to the [Worker's AskMI Connect routes](../../deploy/cloudflare-worker/src/handler.ts); no duplicate route or change to the QR entry point is needed. The [smoke test](../../deploy/cloudflare-worker/src/bundle-smoke.test.mjs) executes the actual page runner in Node VM and sends its requests to the rebuilt Worker bundle with a local Durable Object test double. This is not a real browser, physical QR scan or Cloudflare test.

| Synthetic case | Page verdict | Final Worker request |
| --- | --- | --- |
| 18+ | Bestätigt | Presentation, HTTP 200 |
| Under 18 | Nicht erfüllt | Presentation, HTTP 403 |
| Revoked demo credential | Nicht prüfbar | Presentation, HTTP 403 |
| Cancellation | Abgebrochen | Cancel, HTTP 200; no credential issue or presentation |

The confirmed response lists only `age_over_18`. An instrumented global `fetch` saw no outbound Worker calls in these four traces; page-to-Worker calls are tracked separately. The Worker uses a co-located fixed revocation fixture via [`checkStatusIndex`](../../deploy/cloudflare-worker/src/issuer.ts). The HTTP `/status-list/1` route is a demonstration endpoint returning VC-shaped JSON, not a signed OAuth Status List Token. The fixture decision is not evidence that the site can verify dynamic external revocation.

## Separate check: signed status-list formats and cache

[OAuth Token Status List draft -22](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-22) is an Internet-Draft, not an RFC. The [repository checker](../../src/packages/revocation-statuslist/src/index.ts) expects a VC-shaped signed list carrying `credentialSubject.encodedList`. Draft -22 JWT uses `typ=statuslist+jwt`, a list URI in `sub`, and the compressed list in `status_list.bits/lst`. Sending an Accept type does not imply support for that response format.

Two sequential high-risk checks, two different indices, one shared list URI, fresh checker for each format, mocked HTTP transport:

| Signed fixture sent to repository checker | Index 0 | Index 1 | Upstream fetches |
| --- | --- | --- | --- |
| Existing VC-shaped list | ALLOW | DENY / REVOKED, cache hit | 1 |
| Draft -22 JWT | DENY / STATUS_SOURCE_UNAVAILABLE | DENY / STATUS_SOURCE_UNAVAILABLE | 2; no usable cache |

The request contains the shared URI and an Accept header, not the individual index, holder information, or presentation body. A first fetch/revalidation can still expose timing and network metadata to a list host, and a per-credential URI would defeat shared-list privacy. Reusing the cache reduced callbacks in this fixture; it is not proof of no issuer observability. This experiment used no external status, issuer or key server.

## Reproduce

- Worker: `cd deploy/cloudflare-worker && pnpm test` (the same package test script executed locally via `npm test`: 40/40).
- From repository root on Node 24, run `node --experimental-transform-types docs/qa/evidence-reports/oauth-status-list-compare.mjs` to exercise the shared SD-JWT status resolver directly with two synthetic signed fixtures. No live HTTP endpoint or browser is exercised by this script.

**Next scoped change:** choose a concrete issuer/status-provider profile before enabling the draft format. When used in a real verifier, refresh a shared list independently of individual presentations where feasible; validate publisher trust and URI binding, cap cache reuse by the local policy and signed `exp` and `ttl`; keep revoked, suspended and unavailable distinct and deny when high-risk status cannot be established. The current checker derives ordinary cache lifetime from its local policy; this run neither changes that policy nor validates production egress, storage or retention.
