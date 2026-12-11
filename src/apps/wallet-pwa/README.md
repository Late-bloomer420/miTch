# @askmi/wallet-pwa

**Status:** active — the wallet (React 18 + Vite PWA, port 5174)

## What it is

The holder wallet: stores credentials, keeps holder keys, evaluates requests with the policy engine, presents SD-JWT VCs and legacy predicate results, keeps an audit log and shows data flows and consent receipts.

## Entry point and main exports

- Entry: `src/main.tsx` → `src/App.tsx`; core logic in `src/services/WalletService.ts`
- Exports: `WalletService` (`src/services/`), credential pool and holder-key store (`src/utils/`), consent manager (`src/consent-manager/`), UI panels (`src/components/`)

## Used by

App; started by `pnpm dev:wallet` / `pnpm demo`

## Depends on

`@askmi/audit-log`, `@askmi/data-flow`, `@askmi/layer-resolver`, `@askmi/mdoc`, `@askmi/oid4vp`, `@askmi/policy-engine`, `@askmi/predicates`, `@askmi/secure-storage`, `@askmi/shared-crypto`, `@askmi/shared-types`, `@askmi/wallet-core` (only `ReputationSensor`)

## Limits and open points

- `WalletService.ts` is a large class; decomposition plan: `docs/03-architecture/mvp/ADR-013_WalletService_Monolith_Decomposition_Strategy.md`.
- Single-use presentation (#171) and reset isolation (#357/#359) are open on master.
- Tests run in jsdom with `fake-indexeddb` (see CLAUDE.md).

## Not for

Server-side use; it is a browser app.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- `wallet-service-pwa`
- `wallet-sdjwt-present`
- `wallet-predicate-present`
- `wallet-batch-pool`
- `wallet-holder-keys`
- `consent-receipts`
