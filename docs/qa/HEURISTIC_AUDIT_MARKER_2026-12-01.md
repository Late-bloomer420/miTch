# Heuristic marker on audit-log identity events — #245

**Tracks:** issue #245 (mock `PrivacyAuditService` heuristics were written to the audit log as
`IDENTITY_ACCESS_DETECTED` without `detection.method` / `confidence`). **PR:** #344.
**Branch:** `vibe/245-heuristic-audit-marker-af4ab4`. **Verified at:** `901a305` on 2026-12-09
(the change itself was written 2026-12-01; the file name keeps the date linked from `CHANGELOG.md`).
**Runtime:** Node v22.23.5, pnpm 10.34.9, Linux container.

## 1. What changed

- `src/packages/shared-types/src/audit.ts` — `IdentityFirewallMetadata` gained two optional fields:
  `heuristic?: boolean` and `confidence?: number` (0–100).
- `src/apps/wallet-pwa/src/services/WalletService.ts` — `mapTrackingPointToIdentityMetadata`
  adds `heuristic: true` and `confidence` **only** when `tracker.detection.method === 'HEURISTIC'`.
  Any other detection method writes neither field.
- `src/apps/wallet-pwa/src/__tests__/WalletService.test.ts` — two regression tests:
  a heuristic detection is persisted with `{ heuristic: true, confidence: 99 }`; an `ACTIVE_TEST`
  detection carries no `heuristic` and no `confidence` property.

This is option B of #245 for the write path. The #245 acceptance line "no entry from heuristic data
without a persisted `heuristic` marker" holds for `recordIdentityFirewallEvents` as covered by the
tests below.

## 2. Commands and results

| Command | Result |
|---|---|
| `pnpm --filter @askmi/shared-types build` | success (type addition compiles) |
| `pnpm turbo run build --filter=@askmi/wallet-pwa^...` | 13/13 tasks successful |
| `npx vitest run src/__tests__/WalletService.test.ts` (in `src/apps/wallet-pwa`) | 1 file, 92/92 passed, incl. both new #245 tests |
| `npx tsc --noEmit -p .` (in `src/apps/wallet-pwa`) | no errors |
| GitHub Actions at `901a305` | all 9 jobs green: Build & Test, Evidence (ubuntu, windows), Dependency Security Audit, Layer Protection Validation, ci-security, container-smoke ×3 (issuer, wallet, verifier) |

Only the `WalletService` test file was run locally for this record. The full `pnpm test` graph and
`pnpm lint` were not re-run locally; the CI jobs above are the broader check at this revision.

## 3. CI incident on this branch (fixed)

The head `b9bc742` (merge of `master`) failed 9 of 13 checks within 7–20 s. Cause: the merge left
`cross-spawn@>=7.0.0 <7.1.0` twice in the `overrides` block of `package.json` (`^7.1.0` from this
branch, `>=7.1.0 <8` from `master` via #341) and of `pnpm-lock.yaml`. pnpm rejected the lockfile
(`ERR_PNPM_BROKEN_LOCKFILE: duplicated mapping key (42:3)`) in every install step, so no job reached
its tests or image build. Fix `901a305` keeps the `master` entry in both files. No test result at
`b9bc742` exists; the failure was at install, before any test ran.

## 4. Known limits (not covered here)

- **UI not verified.** #245 still lists whether the DataFlow / consent-manager views label these
  entries as heuristic as unverified, and this change does not touch them. Option B "end to end,
  including UI" is therefore not complete.
- **Existing log entries are not migrated.** Entries written before this change have no marker.
  The audit log is tamper-evident, so they stay as written.
- **The service is still a mock.** `PrivacyAuditService` still derives trackers from the
  user-agent string; this change labels them, it does not remove them (options A and C of #245 are
  not taken). The user-agent-derived claims about the OS vendor are still stored.
- **Export paths not traced.** Whether any export or report presents these entries as verified
  detections to third parties was not checked.
- Not a security PASS, no external review, no release or pilot gate moves. #245 should stay open
  until the UI labelling and the export question are decided; the reduced-assurance inventory entry
  A8 in `docs/security/REDUCED_ASSURANCE_MODES_2026-11-13.md` is a dated static record and is left
  unchanged.

## 5. Branch composition

This branch also carries the #342 change (fail closed on missing `status` claim, record
`FAIL_CLOSED_MISSING_STATUS_2026-11-23.md`), which is still open as its own PR. The tests above
ran on the combined tree.
