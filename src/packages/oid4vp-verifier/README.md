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

- Which verifier path is canonical is open (#363).

## Not for

Assuming it is what the demo verifier runs.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- `verifier-oid4vp-package`
