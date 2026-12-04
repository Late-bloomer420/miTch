# SDK assurance level, nonce-skip guard, escrow upload status — 2026-12-04

**Base:** `master` @ `50a278a`. **Runtime:** Node 22.23.5, pnpm 10.34.9, Linux container.
**Issues:** #347 (A5/B7), #349 (A4). #348 (A6, mdoc trust default) is an owner decision and is **not** changed here.
**Input:** external review findings MIT-03, MIT-05, MIT-07; mapped against
[`../security/REDUCED_ASSURANCE_MODES_2026-11-13.md`](../security/REDUCED_ASSURANCE_MODES_2026-11-13.md), which stays unchanged.

## What changed

| Row | Path | Change | API impact |
|---|---|---|---|
| A5 | `oid4vp-verifier/src/response-verifier.ts` | Result gains `assurance: 'cryptographic' \| 'structural' \| 'none'` and `nonceReplayChecked` | Additive output fields |
| B7 | same | `skipNonceCheck: true` fails closed unless `NODE_ENV=test`, `ASKMI_TEST_MODE=1` or `MITCH_TEST_MODE=1` | Behaviour change on a test-only option; all in-repo callers are tests. **Owner approval requested** |
| A4 | `audit-log/src/storage/escrow-backup.ts` | New `createBackupWithStatus()` → `NOT_CONFIGURED \| UPLOADED \| VERIFIED`; `VERIFIED` only after read-back equality; mismatch throws. `AuditLog` logs the real state | Additive; `createBackup()` unchanged |
| — | `poc-hardened/src/api/webauthnVerifier.ts` | Header states that every mode, including `native`, is HMAC/allowlist, not WebAuthn | Comment only |

## Verification

- New tests: `oid4vp-verifier/src/__tests__/response-verifier.assurance.test.ts` (6), one assertion added to the crypto success case; `audit-log/test/escrow-backup.test.ts` (+5). All written first and observed failing (6 and 5 failures) before the change.
- `pnpm build`: 31/31 tasks. `pnpm test`: 49/49 tasks; `@askmi/oid4vp-verifier` 71/71, `@askmi/audit-log` 42/42. `pnpm lint`: 0 errors (7 pre-existing wallet-pwa warnings).

## Not established

- The default remains `verifyCredentialSignatures: false` (API-03d). Consumers must check `assurance === 'cryptographic'`; nothing enforces that.
- In structural mode the presentation's own nonce is still not compared with `expectedNonce`.
- No real escrow endpoint was exercised; `VERIFIED` means read-back equality from the same endpoint, not independent durable storage, retention or DPA key custody.
- No deployment inspected.
