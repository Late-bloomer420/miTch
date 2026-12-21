# @askmi/shared-crypto

**Status:** active — the shared crypto layer

## What it is

All crypto primitives: keys, signing (Ed25519/P-256), hashing, AES-256-GCM, JWE, WebAuthn, DIDs (pairwise, quorum resolution), crypto agility, PQC, SD-JWT VC (issue, disclose, present, validate, KB-JWT), status and trust-list resolvers.

## Entry point and main exports

- Entry: `src/index.ts` (re-exports every module)
- Exports: SD-JWT: `issueSDJWTVC`, `createSDJWTDisclosures`, `buildSdJwtPresentation`, `validateSDJWTVC`, `createKeyBindingJWT`, `validateKeyBindingJWT`; VC-JWT: `signVC`, `verifyVC`; resolvers: `statusResolver`, `trustListResolver`

## Used by

almost every package and all three apps

## Depends on

`@askmi/revocation-statuslist`, `@askmi/shared-types`

## Limits and open points

- Test helper `test/helpers/fake-authenticator.ts` duplicates the wallet's `fake-passkey.ts` (#358).

## Not for

Re-implementing any of these primitives elsewhere — reuse them.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- `sdjwt-vc-issue`
- `vc-jwt-sign`
- `wallet-sdjwt-present`
- `revocation-status`
- `fake-passkey`
