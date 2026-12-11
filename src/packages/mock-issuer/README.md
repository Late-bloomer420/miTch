# @askmi/mock-issuer

**Status:** unused by apps — second mock issuer

## What it is

Mock government issuer (`MockGovernmentIssuer`) that signs age credentials with `jose` (ES256) and includes `dateOfBirth`; helpers for age proofs.

## Entry point and main exports

- Entry: `src/index.ts`
- Exports: `MockGovernmentIssuer`, `computeAgeProof`, `extractBirthdate`, `createAgeProofPresentation`, types

## Used by

demo-liquor-store; tests in integration-tests and policy-engine

## Depends on

none (uses `jose`)

## Limits and open points

- Separate from the `issuer-mock` app the wallet uses; keep-or-merge is open (#363).

## Not for

New issuance code: reuse catalog `sdjwt-vc-issue`.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- `mock-issuer-package`
