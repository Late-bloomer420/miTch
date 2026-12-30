# `verifyCredentialSignatures` defaults to `true` — 2026-12-04

**Base:** written against PR #350's branch @ `c18cc9a`; re-verified on 2026-12-12 after #350 was squash-merged as `f580056`, and again on 2026-12-30 after `master` @ `dcdfd6e` was merged into this branch (see Verification). **Runtime:** Node 22.23.5, pnpm 10.34.9, Linux container.
**Issue:** #347 (inventory row A5 in [`../security/REDUCED_ASSURANCE_MODES_2026-11-13.md`](../security/REDUCED_ASSURANCE_MODES_2026-11-13.md); API-03d in [`API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md`](API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md)). Both records stay unchanged.
**Approval:** the owner requested this public behaviour change on 2026-12-04 (CLAUDE.md "No breaking changes").

## What changed

`@askmi/oid4vp-verifier` `verifyAuthorizationResponse()`:

| Call | Before | After |
|---|---|---|
| option omitted, no `resolveIssuerKey` | structural check, `valid: true`, `signaturesVerified: false` | `valid: false`, `assurance: 'none'` ("no issuer key resolver provided") |
| option omitted, resolver and `expectedAudience` given | structural only | issuer signature + KB-JWT (nonce, aud, `sd_hash`) verified → `assurance: 'cryptographic'` |
| `verifyCredentialSignatures: false` | structural | structural, unchanged → `assurance: 'structural'` |
| `verifyCredentialSignatures: true` | cryptographic | unchanged |

Migration for callers: pass `resolveIssuerKey` and `expectedAudience`, or opt into structural-only checks explicitly with `verifyCredentialSignatures: false`.

## Verification

- New `oid4vp-verifier/src/__tests__/response-verifier.default.test.ts` (4): 3 failed before the change (omitted option without resolver, unsigned token with resolver, signed presentation with resolver), 1 pinned the explicit-`false` path.
- 15 existing tests failed after the flip: they check unsigned tokens and relied on the old default. Each now passes `verifyCredentialSignatures: false` explicitly (35 call sites in 4 files); no assertion was changed.
- `pnpm build`: 31/31 tasks. `pnpm test`: 49/49 tasks; `@askmi/oid4vp-verifier` 82/82. `pnpm lint`: 0 errors. (2026-12-04, on `c18cc9a`.) Re-run on 2026-12-12 against `master` @ `f580056`: `pnpm build` 31/31, `pnpm test` 49/49 tasks (`@askmi/oid4vp-verifier` 82/82), `pnpm lint` 0 errors, `pnpm guard:capabilities` 21/21. Node 22.23.5, pnpm 10.34.9. Re-run on 2026-12-30 against `master` @ `dcdfd6e` (merge commit `f966be6`): `pnpm build` 32/32, `pnpm test` 50/50 tasks (`@askmi/oid4vp-verifier` 83/83), `pnpm lint` 0 errors, `pnpm guard:capabilities` 24/24. The merge only resolved append conflicts in `CHANGELOG.md` and `docs/qa/README.md`; the diff against `master` is still the same 10 files.

## Not established

- No caller outside `@askmi/oid4vp-verifier` exists in this repository; the active Connect and verifier-demo routes verify via `@askmi/shared-crypto` and are unaffected. External consumers were not inspected.
- The package version stays `0.1.0`; no release process was run.
- Structural mode still does not compare the presentation's own nonce; that path is now opt-in only.
