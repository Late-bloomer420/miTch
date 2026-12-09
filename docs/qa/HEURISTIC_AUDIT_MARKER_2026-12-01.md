# Heuristic marker on audit-log identity events — #245

**Tracks:** issue #245 (mock `PrivacyAuditService` heuristics were written to the audit log as
`IDENTITY_ACCESS_DETECTED` without `detection.method` / `confidence`). **PR:** #344.
**Branch:** `vibe/245-heuristic-audit-marker-af4ab4`. **Verified at:** `901a305` (write path) and
`b9ede52` (UI labelling), both on 2026-12-09. The write-path change was written 2026-12-01; the file
name keeps the date linked from `CHANGELOG.md`.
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

UI labelling (commit `b9ede52`, 2026-12-09) — every view that shows identity accesses now tells a
guess from an observed access:

- `src/packages/data-flow/src/labels.ts` — `eventLabel` returns
  `Identifier-Zugriff vermutet (Heuristik)` for an `IDENTITY_ACCESS_DETECTED` entry with
  `heuristic: true`; observed entries keep `Identifier-Zugriff erkannt`.
- `src/packages/data-flow/src/summary.ts` — summary points count observed accesses
  (`… sichtbar gemacht`) and heuristic ones (`… vermutet (Heuristik)`) separately.
- `src/apps/wallet-pwa/src/components/DataFlowPanel.tsx` — badge `n Identifier (Heuristik)` or
  `n Identifier (k Heuristik)`; the tag `Identifier sichtbar gemacht` appears only for observed
  accesses, heuristic ones get `Identifier vermutet (Heuristik)`.
- `src/apps/wallet-pwa/src/components/ConsentManagerPanel.tsx` — heuristic chips read
  `<actor> · heuristic`, the title carries the confidence.
- `src/apps/wallet-pwa/src/components/AuditReportPanel.tsx` — the live audit feed shows
  `HEURISTIC · n%` under the action of a heuristic entry.
- `wallet.css` — dashed outline for the heuristic variants.
- Tests: 2 in `data-flow/.../service.test.ts`, 2 in `summary.test.ts`, 1 in
  `DataFlowPanel.test.tsx`, 2 in `ConsentManagerPanel.test.tsx`, 2 in the new
  `AuditReportPanel.test.tsx` (heuristic marked, observed unmarked). All 7 heuristic cases failed
  before the change.

This is option B of #245, write path and UI. The #245 acceptance line "no entry from heuristic data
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
| `npx vitest run` in `src/packages/data-flow` at `b9ede52` | 6 files, 146/146 passed |
| `npx vitest run` in `src/apps/wallet-pwa` at `b9ede52` | 26 files, 315/315 passed |
| `npx tsc --noEmit -p .` in `data-flow` and `wallet-pwa` at `b9ede52` | no errors |
| `pnpm turbo run lint --filter=@askmi/wallet-pwa --filter=@askmi/data-flow` at `b9ede52` | 2/2 tasks, 0 errors, 7 pre-existing warnings in wallet-pwa |

The full `pnpm test` graph and `pnpm lint` over all packages were not re-run locally; CI on the
pushed head is the broader check.

**Export path (traced 2026-12-09, from code):** `WalletService.exportAuditReport` →
`AuditLog.exportReport` (`src/packages/audit-log/src/index.ts`) copies `entries` unchanged into the
signed report, so `heuristic` and `confidence` travel with each exported entry. The
`complianceSummary` counts no identity events. No export path presents these entries as verified
detections. Not executed; read from source.

## 3. CI incident on this branch (fixed)

The head `b9bc742` (merge of `master`) failed 9 of 13 checks within 7–20 s. Cause: the merge left
`cross-spawn@>=7.0.0 <7.1.0` twice in the `overrides` block of `package.json` (`^7.1.0` from this
branch, `>=7.1.0 <8` from `master` via #341) and of `pnpm-lock.yaml`. pnpm rejected the lockfile
(`ERR_PNPM_BROKEN_LOCKFILE: duplicated mapping key (42:3)`) in every install step, so no job reached
its tests or image build. Fix `901a305` keeps the `master` entry in both files. No test result at
`b9bc742` exists; the failure was at install, before any test ran.

## 4. Known limits (not covered here)

- **The service is still a mock.** `PrivacyAuditService` still derives trackers from the
  user-agent string; this change labels them, it does not remove them (options A and C of #245 are
  not taken). User-agent-derived claims about the OS vendor are still written to the audit log.
  Whether to keep writing them at all is a product decision, not decided here.
- **Existing log entries are not migrated.** Entries written before this change have no marker.
  The audit log is tamper-evident, so they stay as written and still display as observed.
- **No browser check.** The UI labels are covered by render tests (jsdom), not by a visual or
  browser smoke run.
- Not a security PASS, no external review, no release or pilot gate moves. The reduced-assurance
  inventory entry A8 in `docs/security/REDUCED_ASSURANCE_MODES_2026-11-13.md` is a dated static
  record and is left unchanged.

## 5. Branch composition

This branch also carries the #342 change (fail closed on missing `status` claim, record
`FAIL_CLOSED_MISSING_STATUS_2026-11-23.md`), which is still open as its own PR. The tests above
ran on the combined tree.
