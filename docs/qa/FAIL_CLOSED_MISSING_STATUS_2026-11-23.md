# Fail-closed on missing `status` claim — 2026-11-23

**Tracks:** issue #293 (active verifier path: credentials without a `status` claim skipped
revocation; status list unsigned — the unsigned-list half was already closed by #312/API-05c).
This change implements the fail-closed acceptance criterion of #293 and supersedes the interim
"document only" owner decision of 2026-11-18 for that criterion. **Base:** `master` @ `b00eb14`.
**Branch:** `vibe/293-fail-closed-missing-status-af4ab4`.
**Runtime:** Node v22.23.5, pnpm 10.34.9, Linux container.

## 1. What changed

- `src/packages/oid4vp/src/demo-flow.ts` — `validateSDJWTPresentation`: when `checkRevocation`
  is true, a credential **without** a `status` claim is now rejected
  (`Credential has no status claim — revocation cannot be verified (fail closed)`) instead of
  skipping the check silently. `buildSDJWTPresentation` gained `statusIdx` so tests can embed a
  non-revoked status claim (`revoked: true` still embeds idx 42).
- `src/apps/issuer-mock/src/index.ts` — `POST /credential` now issues SD-JWT VCs with
  `status.status_list = { idx: 0, uri: .../status-list/1 }`.
- `src/apps/verifier-demo/backend/src/app.ts` — the simulated `/wallet-present` flow embeds a
  status claim on every scenario (idx 42 for `revoked`, else 0).
- Tests: `e2e-flow.test.ts` (new negative test "missing status claim fails closed"; happy-path
  and negative KB tests now embed a signed, non-revoked status list via a `stubSignedStatusList`
  helper), `active-profile.test.ts`, `oid4vp-present.test.ts`, `connect-route.test.ts`,
  `session-binding.test.ts`, `issuer-kid-selection.test.ts`, `age-over-18-profile.test.ts`,
  `wallet-present.smoke.test.ts` (all now carry status claims + a stubbed status list; new shared
  helper `src/apps/verifier-demo/backend/src/__tests__/helpers/signed-status-list.ts`),
  `issuer-mock/src/index.test.ts` (asserts the issued credential carries the status claim).

## 2. Profile rule (per #293 acceptance criteria)

For the active profiles (`askmi-numeric-age-v0`, age_over_18 exploration / Profile C):
`status` is **required**; `exp` remains recommended (Profile C additionally requires a future
`exp`, covered by #298 tests). A missing `status` on the active path is rejected fail-closed.
Signed status-list verification (unsigned list, foreign key, tampered payload → DENY) was
already landed by #312 and remains covered in
`revocation-statuslist/src/__tests__/signed-status-list.test.ts`.

## 3. Commands and results

| Command | Result |
|---|---|
| `pnpm test` (turbo, 49 tasks) | 49/49 successful, 0 failed (oid4vp 102/102 incl. new negative test; verifier-backend 148/148; wallet-pwa 289/289; issuer-mock 14/14; connect 66/66; integration-tests 54/54) |
| `pnpm test:golden` | 32/32 passed |
| `pnpm lint` | 13/13 tasks; 7 pre-existing warnings in wallet-pwa, 0 errors |

Not a security PASS, no external review, no release or pilot gate moves. The status index
remains a correlation handle (documented trade-off of option 2 in #293); option 1/3
(short-lived credentials / combined) stay open for the owner decision.
