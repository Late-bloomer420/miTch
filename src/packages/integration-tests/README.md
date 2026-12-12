# @askmi/integration-tests

**Status:** active — cross-package tests

## What it is

End-to-end tests across packages: full flow, fail-closed golden cases (`pnpm test:golden`), demo scenarios.

## Entry point and main exports

- Entry: `src/full-flow.test.ts`, `src/fail-closed-golden.test.ts`, `src/demo-scenarios.test.ts`
- Exports: None (tests only).

## Used by

Run by `pnpm test` and `pnpm test:golden`.

## Depends on

`@askmi/policy-engine`, `@askmi/oid4vp`, `@askmi/shared-crypto`, `@askmi/revocation-statuslist`, `@askmi/mock-issuer`, `@askmi/eid-issuer-connector`, `@askmi/layer-resolver`, `@askmi/webauthn-verifier`, `@askmi/shared-types`

## Limits and open points

- These tests use `@askmi/mock-issuer`, not the issuer-mock app; they do not exercise the wallet app.

## Not for

Evidence for the wallet/verifier demo path.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- none yet
