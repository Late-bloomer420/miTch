# @askmi/audit-log

**Status:** active — used by the wallet

## What it is

Tamper-evident audit log: hash-chained, signed entries, verification, export; storage adapters and anchor/escrow clients.

## Entry point and main exports

- Entry: `src/index.ts`
- Exports: `AuditLog`, verification helpers (`./verify`), storage modules (`./storage`)

## Used by

wallet-pwa, wallet-core, benchmarks

## Depends on

`@askmi/shared-crypto`, `@askmi/shared-types`

## Limits and open points

- The wallet keeps its `AuditLog` in memory; durable storage/sink enforcement has open findings (CLAUDE.md).

## Not for

A server-side or legal-grade audit store.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- `audit-log`
