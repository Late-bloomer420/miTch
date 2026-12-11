# @askmi/data-flow

**Status:** active — used by the wallet UI

## What it is

Transaction transparency: records data-flow events, labels them, summarises a transaction and classifies identity-access evidence (heuristic / marked / unverified).

## Entry point and main exports

- Entry: `src/index.ts`
- Exports: `DataFlowService`, `eventLabel`, `summarizeTransaction`, `InsightAggregator`, `identityEvidence`, `countIdentityEvidence`

## Used by

wallet-pwa

## Depends on

`@askmi/layer-resolver`, `@askmi/shared-types`

## Limits and open points

- Identity-evidence semantics: `docs/qa/HEURISTIC_AUDIT_MARKER_2026-12-01.md` (#344).

## Not for

Enforcement; it describes flows, it does not block them.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- `identity-evidence`
