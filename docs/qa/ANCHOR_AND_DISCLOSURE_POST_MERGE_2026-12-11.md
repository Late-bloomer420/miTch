# Post-merge verification: L2 anchor honest status and strict SD-JWT disclosure (2026-12-11)

> **Role:** dated evidence record. It re-checks, on `master`, two changes that merged on 2026-11-19, and it
> lists what is still open. It supplements [L2_ANCHOR_HONEST_STATUS_2026-11-18.md](L2_ANCHOR_HONEST_STATUS_2026-11-18.md),
> which stays unchanged. It is not a security PASS, not a closure of SECURE-1 F-05 / F-06, and not a release gate.
> Task state lives in [BACKLOG.md](../BACKLOG.md) and the linked issues, not here.

| Field | Value |
|---|---|
| Date | 2026-12-11 |
| Revision | `4696bcedc4afa552d6b6924bd44d5b04db1cfa88` (master, clean tree) |
| Runtime | Node v22.23.4, pnpm 10.34.9, Vitest 4.1.12 (Linux sandbox); `pnpm install --frozen-lockfile`, then `pnpm --filter "@askmi/audit-log..." --filter "@askmi/oid4vp..." build` |
| Components | `src/packages/audit-log/src/storage/l2-anchor-client.ts`; `src/packages/oid4vp/src/demo-flow.ts` (`validateSDJWTPresentation`); `src/packages/shared-crypto/src/sd-jwt-vc.ts` |
| Changes covered | PR #297 (`850818e`, L2A-01); PR #288 (`2fb593e`, strict disclosure validation incl. the review follow-ups below) |

## Claims checked (and nothing broader)

| Claim | Observation at `4696bce` | Result |
|---|---|---|
| The L2 anchor client labels mocked submissions `mocked` and unchecked verifications `unverifiable`; `verifyAnchor()` returns false for them on real networks | `npx vitest run src/storage/__tests__/l2-anchor-client.test.ts` in `audit-log`: 10 of 10 passed. Package suite: 6 files, 37 tests passed. `tsc --noEmit`: no errors | Holds for the tested paths |
| `validateSDJWTPresentation` rejects a disclosure whose name collides with a clear-text claim or a metadata key | `npx vitest run src/__tests__/real-presentation-e2e.test.ts` in `oid4vp`: 8 of 8 passed. Package suite: 8 files, 102 tests passed. `tsc --noEmit`: no errors | Holds for the tested paths |
| The collision tests detect the defect they are named for (mutation check) | Temporarily replaced the condition `METADATA_KEYS.has(k) \|\| Object.prototype.hasOwnProperty.call(payload, k)` at `demo-flow.ts:445` with `false`. Exactly the two collision tests failed (6 others passed). Restored the file; `git status` clean; 8 of 8 passed again | The tests are not vacuous |
| The lenient `extractDisclosedClaims` is gone and only the strict variant exists | Source search: no `export ... extractDisclosedClaims(` in `src`; `extractDisclosedClaimsStrict` is at `sd-jwt-vc.ts:417`. `src/packages/oid4vp-verifier/src/mdoc-verifier.ts` has an unrelated local function with the same name. `shared-crypto` `src/sd-jwt-vc.test.ts`: 5 of 5 passed | Holds |

## Removal of the lenient `extractDisclosedClaims` (reasoning, as of the removal)

The lenient variant skipped malformed or unmatched disclosures; RFC 9901 §7.1 requires rejecting such a presentation at a verifier boundary. It was removed because: no production caller remained; `extractDisclosedClaimsStrict` is the replacement; the published `@askmi/shared-crypto` 0.1.0 tarball (checked 2026-11-18, 134 files) contains neither function, so no released version exposed it and no published consumer could have used it. Its former two-claim happy-path test moved into the strict test, so coverage was kept. Dated records that mention the name (`BACKLOG.md` API-03 row, `compliance/EUDI_CIR_MATRIX.md`, `tasks/API_V2_ARCHITECTURE_PLAN_2026-11-03.md`, `qa/API_PROTOCOL_REALITY_AUDIT_2026-11-03.md`) describe the earlier state and were left unchanged. During review the removal was a separate commit (`8e5bb74` on the PR branch). #288 was squash-merged as `2fb593e`, so on master the removal is part of that single commit and is not separately revertable; undoing it means a new commit that restores the function.

## Known failure not caused by these changes

`shared-crypto` full suite at `4696bce`: 35 of 36 files and 349 of 351 tests passed. Two tests fail in `test/did.test.ts`: `DIDResolver > DENY on timeout (fail-closed)` and `DIDSignatureVerifier > DENY on network timeout`. They fail with `Test timed out in 5000ms` in 3 of 3 local runs, also at older revisions, and pass with `--testTimeout=10000`. In CI run 48699879602 on the same revision they pass at 5004 ms and 5007 ms. Both mock `fetch` with a rejection after 5000 ms that ignores the `AbortSignal`, so the 50 ms `fetchTimeoutMs` is not what makes them pass. Tracked in #377, including the open question whether `DIDResolver` should also enforce the timeout when `fetchFn` ignores the signal (public option; owner approval per `CLAUDE.md`).

## Known limits

- Scope is `audit-log`, `oid4vp` and `shared-crypto` with their built dependencies. Full-repo `pnpm test`, `pnpm lint` and the other CI jobs were not run for this record; CI on master at `4696bce` is the broader check.
- No real anchoring, contract, provider or verification exists. Nothing here supports an on-chain claim. F-05 / F-06 stay open as mitigated (#294).
- Approval trail of #297: the PR merged after one approval from a collaborator without a review comment, while the Entire Findings gate had errored because the review agent had no credit. The owner sign-off for the public API behavior change of `verifyAnchor()` required by `CLAUDE.md` is therefore not separately documented. It is open until the repository owner records it (suggested place: #294).
- At `4696bce` the L2A-01 row in `BACKLOG.md` still read "PR #297 open". A later backlog refresh on master corrected it (the row reads "#297 merged" when checked on 2026-12-21), so this record does not touch `BACKLOG.md`. PR #339 also edits that row; its edit is now redundant for L2A-01.

## Open work

| Item | Where | State |
|---|---|---|
| L2A-02 real anchoring (submit and verify, integration negatives) | #294 | Open; depends on the ADR decision |
| L2A-03 backend choice and `AnchorProvider` port | #295, [ADR-012](../compliance/ADR/ADR-012.md) | ADR drafted as Proposed; owner decision pending; port not implemented |
| L2A-04 `StateAnchorClient` labeling | #296; implemented in #301 (`21fc573`) | Close proposed in the backlog; owner confirmation pending |
| DID timeout tests racing the 5 s test timeout | #377 | Open; test-only fix or resolver change to be decided |
| Owner sign-off for the `verifyAnchor()` behavior change | #294 (to record) | Open |

## Provenance

Project-authored tests and code only. No new dependency, no third-party code, no change to a lockfile.
