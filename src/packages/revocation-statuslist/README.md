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

- Fresh reuse stops at the earliest of the local cache limit, the signed JWT `exp`, or the signed JWT top-level `ttl` (seconds from the start of the fetch), when present. A zero TTL disables fresh reuse but allows the current fetch result to be evaluated. High-risk checks fail closed if a refresh fails. Low-risk offline grace still follows local policy, but cannot extend past either signed bound.
- These bounds apply to the existing signed StatusList2021-style payload. They do not add support for the IETF Token Status List payload or change the Cloudflare demo's co-located status check.

- Missing-status behaviour: `docs/qa/FAIL_CLOSED_MISSING_STATUS_2026-11-23.md`.

## Not for

Issuer-side status list publishing (issuer-mock serves its own).

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- `revocation-status`
