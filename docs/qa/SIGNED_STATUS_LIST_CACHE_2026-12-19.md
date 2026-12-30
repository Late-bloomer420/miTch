# QA: signed status-list freshness and batch fetches

**Base:** [`cb92c12f7687e56ecadd1153980ca4a5ef28c8c1`](https://github.com/Late-bloomer420/miTch/commit/cb92c12f7687e56ecadd1153980ca4a5ef28c8c1).
**Scope:** isolated Node 24.24 / pnpm 10.34.9, synthetic signed VC-shaped status list fixtures, no provider calls, no deployment.

The existing StatusList2021 checker bounds fresh reuse by the earliest of its local
cap, signed absolute expiry and signed TTL measured from fetch start, when present.
At the exact boundary the checker refreshes. If refresh fails, high risk denies;
the existing low-risk offline policy cannot cross either signed bound. A batch
waits on one fetch attempt per shared list URI, even when it fails. A zero TTL
on this existing format permits checking the just-fetched fixture, not reusing
it for another request.

- `pnpm --filter @askmi/revocation-statuslist build`: success.
- `pnpm --filter @askmi/revocation-statuslist test`: 40/40 across 4 files,
  including fake-clock tests at each bound and one failed refresh per batch.
- Re-ran the isolated [format comparison from PR #414](https://github.com/Late-bloomer420/miTch/pull/414)
  against the updated resolver: existing format still one GET for two checks,
  draft-22 JWT still denied as unavailable on both sequential checks.

This does not change the public demo Worker fixture, add native draft-22 JWT/CWT
support, validate the deployed caching/proxy path, or prevent list hosts from
seeing IP or timing. See [ADR-003](../03-architecture/mvp/ADR-003_Revocation_Strategy.md).
