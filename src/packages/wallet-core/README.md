# @askmi/wallet-core

**Status:** partly used — the PWA imports only `ReputationSensor`

## What it is

Wallet-side modules: CRDT sync state, encrypted credential repository, policy evaluator, presentation-manager interface, a `WalletService` facade and `ReputationSensor`.

## Entry point and main exports

- Entry: `src/index.ts`
- Exports: `ReputationSensor`, `WalletService`, `EncryptedCredentialRepository`, `AskmiPolicyEvaluator`, sync modules

## Used by

wallet-pwa (`ReputationSensor` only)

## Depends on

`@askmi/audit-log`, `@askmi/policy-engine`, `@askmi/secure-storage`, `@askmi/shared-crypto`, `@askmi/shared-types`

## Limits and open points

- Its `WalletService` is not the one the PWA runs (catalog `wallet-service-core`); keep-or-remove is open (#363).

## Not for

Assuming changes here affect the wallet app.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- `wallet-service-core`
