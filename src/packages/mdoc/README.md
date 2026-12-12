# @askmi/mdoc

**Status:** active — used by issuer-mock and the wallet

## What it is

Minimal ISO 18013-5 mdoc foundation: CBOR codec, COSE Sign1/Mac0, mdoc types, MSO, device auth, builder and parser.

## Entry point and main exports

- Entry: `src/index.ts`
- Exports: `encode`, `decode`, `decodeMdoc`, `createSign1`, `verifySign1`, `createMac0`, `verifyMac0`, plus builder/parser/MSO/x5chain modules

## Used by

issuer-mock, wallet-pwa, oid4vp-verifier

## Depends on

none (uses `cborg`)

## Limits and open points

- Scope per file header: minimal foundation; interoperability with other mdoc stacks is not shown here.

## Not for

Claims of ISO 18013-5 conformance.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- none yet
