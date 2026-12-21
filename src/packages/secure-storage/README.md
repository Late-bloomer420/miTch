# @askmi/secure-storage

**Status:** active — used by the wallet

## What it is

Encrypted storage for credentials: AES-256-GCM at rest with a master key, pluggable adapters (IndexedDB, in-memory).

## Entry point and main exports

- Entry: `src/index.ts`
- Exports: `SecureStorage`, `BrowserIndexedDBAdapter`, `InMemoryStorageAdapter`, `IStorageAdapter`

## Used by

wallet-pwa, wallet-core

## Depends on

`@askmi/shared-crypto`, `@askmi/shared-types`

## Limits and open points

- Deletion is logical (IndexedDB); bytes may remain on disk (see `docs/qa/WALLET_RESET_ISOLATION_2026-12-09.md` in #359).

## Not for

Holder private keys (the wallet keeps those in `mitch_holder_keys_v1`).

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- `secure-storage`
