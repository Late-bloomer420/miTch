# @askmi/revocation-statuslist

**Status:** active — via shared-crypto `statusResolver`

## What it is

Status-list revocation checking (StatusList2021-style), fail-closed on fetch failure, whole-list fetch, multi-source resolver.

## Entry point and main exports

- Entry: `src/index.ts`
- Exports: `StatusListRevocationChecker`, multi-source resolver, types

## Used by

shared-crypto (`status-resolver.ts`); tests in integration-tests

## Depends on

none

## Limits and open points

- Missing-status behaviour: `docs/qa/FAIL_CLOSED_MISSING_STATUS_2026-11-23.md`.

## Not for

Issuer-side status list publishing (issuer-mock serves its own).

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- `revocation-status`
