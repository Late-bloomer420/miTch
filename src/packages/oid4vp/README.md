# @askmi/oid4vp

**Status:** active — wallet, verifier backend and connect use it

## What it is

Repository OID4VP subset: presentation requests, VP tokens, response builder, policy bridge, SIOPv2, client attestation, HAIP helpers and the demo flow (`buildSDJWTPresentation`, `validateSDJWTPresentation`) used by the verifier-demo backend.

## Entry point and main exports

- Entry: `src/index.ts`
- Exports: Request/response types and builders, `demo-flow.ts` functions, SIOPv2 and HAIP helpers

## Used by

wallet-pwa, verifier-demo backend, connect, oid4vp-verifier

## Depends on

`@askmi/shared-crypto`, `@askmi/shared-types`

## Limits and open points

- Current OID4VP 1.0 / DCQL parity is unproven (CLAUDE.md).
- The active verifier path runs through `demo-flow.ts`.

## Not for

Claims of full OID4VP 1.0 conformance.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- `verifier-sdjwt-active`
