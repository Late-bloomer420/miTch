# @askmi/oid4vp-verifier

**Status:** unused by apps

## What it is

Verifier-side OID4VP: request builder, response verifier (SD-JWT VC + KB-JWT), mdoc verifier.

## Entry point and main exports

- Entry: `src/index.ts`
- Exports: `buildAuthorizationRequest`, `encodeAuthorizationRequest`, `verifyAuthorizationResponse`, `satisfiesConstraints`, mdoc verifier

## Used by

No app imports it; referenced by the `evidence` manifest (SECURE1-F14).

## Depends on

`@askmi/oid4vp`, `@askmi/shared-crypto`, `@askmi/mdoc`, `@askmi/shared-types`

## Limits and open points

- Signature verification is on by default (#347). Supply a trusted issuer key resolver,
  the expected audience and a fresh nonce; without a resolver the response fails closed.
  Structural-only checks need an explicit `verifyCredentialSignatures: false` and yield
  `assurance: 'structural'`. Require `assurance === 'cryptographic'` before evaluating
  the claims. A test that skips replay checking always receives `assurance: 'none'`.
- The caller must enforce claim policy on authenticated claims in the credential mapped
  to each descriptor. For an age gate, require the requested `credentialSubject.over18`
  to equal the boolean `true`. Deny access if the claim is missing or has another value.
  The exported `satisfiesConstraints` helper only checks input shape.
- Which verifier path is canonical is open (#363).

## Not for

Assuming it is what the demo verifier runs.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- `verifier-oid4vp-package`
