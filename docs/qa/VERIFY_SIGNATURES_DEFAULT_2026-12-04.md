# `verifyCredentialSignatures` defaults to `true` — 2026-12-04

**Runtime:** Node 22.23.5, pnpm 10.34.9, Linux container (all runs below).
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

Regression tests (written before the change):

- `src/packages/oid4vp-verifier/src/__tests__/response-verifier.default.test.ts` (4 tests): 3 failed before the default flip (omitted option without resolver, unsigned token with resolver, signed presentation with resolver); 1 pins the explicit-`false` path.
- 15 existing tests check unsigned tokens and relied on the old default. They now pass `verifyCredentialSignatures: false` explicitly (35 call sites in 4 files); no assertion was changed.

Commands: `pnpm build`, `pnpm test`, `pnpm lint`, `pnpm guard:capabilities`, run from the repository root at the listed revision.

| Date | Revision (base) | build | test (tasks / `@askmi/oid4vp-verifier`) | lint | guard:capabilities |
|---|---|---|---|---|---|
| 2026-12-04 | `e1c9229` (#350 head `c18cc9a`) | 31/31 | 49/49 / 82/82 | 0 errors | not run |
| 2026-12-12 | `3942475` (`master` `f580056`) | 31/31 | 49/49 / 82/82 | 0 errors | 21/21 |
| 2026-12-30 | `f966be6` (`master` `dcdfd6e`) | 32/32 | 50/50 / 83/83 | 0 errors | 24/24 |

## Not established

- No caller outside `@askmi/oid4vp-verifier` exists in this repository; the active Connect and verifier-demo routes verify via `@askmi/shared-crypto` and are unaffected. External consumers were not inspected.
- The package version stays `0.1.0`; no release process was run.
- Structural mode still does not compare the presentation's own nonce; that path is now opt-in only.
