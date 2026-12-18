# @askmi/oid4vci

**Status:** unused — no importer outside its own package

## What it is

`OID4VCIIssuer`: an issuer-side OID4VCI service (credential and batch credential requests, fail-closed). CLAUDE.md lists it as wallet-side; the code is issuer-side.

## Entry point and main exports

- Entry: `src/index.ts`
- Exports: `OID4VCIIssuer`, request/response schemas in `./types`

## Used by

No import found in `src/` outside this package.

## Depends on

`@askmi/policy-engine`, `@askmi/shared-crypto`, `@askmi/shared-types`

## Limits and open points

- The issuer-mock app implements its own issuance routes instead (#363).

## Not for

Assuming it backs the demo issuer.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- none yet
