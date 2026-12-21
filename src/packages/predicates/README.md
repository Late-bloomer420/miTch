# @askmi/predicates

**Status:** active — wallet, verifier backend, policy engine, verifier-sdk

## What it is

Predicate subsystem: evaluates predicates on-device and returns signed boolean results; verification, allowed-predicate sets and scoped nullifiers.

## Entry point and main exports

- Entry: `src/index.ts`
- Exports: `verifyPredicateResult` (`src/verify.ts`), `CommonPredicates`, `buildAllowedPredicateSet`, `generateNullifier`, `verifyNullifierScope`

## Used by

wallet-pwa, verifier-demo backend, policy-engine, verifier-sdk

## Depends on

`@askmi/shared-types`

## Limits and open points

- A predicate result is signed by the wallet, not the issuer (catalog `wallet-predicate-present`).

## Not for

Issuer-attested proofs.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- `verifier-predicate-check`
- `wallet-predicate-present`
