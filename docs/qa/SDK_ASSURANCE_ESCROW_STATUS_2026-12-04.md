# SDK assurance level, nonce-skip guard, escrow upload status — 2026-12-04

**Base:** `master` @ `50a278a`. **Runtime:** Node 22.23.5, pnpm 10.34.9, Linux container.
**Issues:** #347 (A5/B7), #349 (A4). #348 (A6, mdoc trust default) is an owner decision and is **not** changed here.
**Input:** external review findings MIT-03, MIT-05, MIT-07; mapped against
[`../security/REDUCED_ASSURANCE_MODES_2026-11-13.md`](../security/REDUCED_ASSURANCE_MODES_2026-11-13.md), which stays unchanged.

## What changed

| Row | Path | Change | API impact |
|---|---|---|---|
| A5 | `oid4vp-verifier/src/response-verifier.ts` | Result gains `assurance: 'cryptographic' \| 'structural' \| 'none'` and `nonceReplayChecked` | Additive output fields |
| B7 | same | `skipNonceCheck: true` fails closed unless `NODE_ENV=test`, `ASKMI_TEST_MODE=1` or `MITCH_TEST_MODE=1`; `NODE_ENV=production` always fails closed, even with a test-mode switch set | Behaviour change on a test-only option; all in-repo callers are tests. **Approved by the owner on 2026-12-04 (keep the guard)** |
| — | same | Empty or whitespace `expectedNonce` is rejected (`expectedNonce is required`) on every path | Behaviour change: a missing nonce was accepted on the first structural call. No caller outside the package |
| A4 | `audit-log/src/storage/escrow-backup.ts` | New `createBackupWithStatus()` → `NOT_CONFIGURED \| UPLOADED \| VERIFIED`; `VERIFIED` only after read-back equality; mismatch throws. `AuditLog` logs the real state | Additive; `createBackup()` unchanged |
| — | `poc-hardened/src/api/webauthnVerifier.ts` | Header states that every mode, including `native`, is HMAC/allowlist, not WebAuthn | Comment only |

## Verification

- New tests: `oid4vp-verifier/src/__tests__/response-verifier.assurance.test.ts` (6) and `response-verifier.nonce.test.ts` (7, all without `skipNonceCheck`: missing nonce structural ×2 and crypto, KB-JWT bound to another nonce, replay of a nonce-bound presentation, structural never `cryptographic`, production plus test-mode switch fails closed); one assertion added to the crypto success case. Of the 7 nonce tests, 3 failed before the follow-up change (missing nonce structural ×2, production precedence); 4 already passed and pin existing behaviour; `audit-log/test/escrow-backup.test.ts` (+5). All written first and observed failing (6 and 5 failures) before the change.
- `pnpm build`: 31/31 tasks. `pnpm test`: 49/49 tasks; `@askmi/oid4vp-verifier` 78/78, `@askmi/audit-log` 42/42. `pnpm lint`: 0 errors (7 pre-existing wallet-pwa warnings).

## Not established

- The default remains `verifyCredentialSignatures: false` (API-03d). Consumers must check `assurance === 'cryptographic'`; nothing enforces that.
- In structural mode the presentation's own nonce is still not compared with `expectedNonce`. Such a result is `assurance: 'structural'` and must not authorize; the SDK reports this but cannot enforce what a consumer does with it.
- `verifyAuthorizationResponse` has no caller outside `oid4vp-verifier`; the active Connect and verifier-demo routes verify via `@askmi/shared-crypto` and are not changed by this record.
- No real escrow endpoint was exercised; `VERIFIED` means read-back equality from the same endpoint, not independent durable storage, retention or DPA key custody.
- No deployment inspected.
