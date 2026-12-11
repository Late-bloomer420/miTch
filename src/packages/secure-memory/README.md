# @askmi/secure-memory

**Status:** unused — no importer

## What it is

`EphemeralKey`: a crypto-shredding wrapper that produces a shred proof for owned buffers (Node `crypto`).

## Entry point and main exports

- Entry: `src/ephemeral_key.ts` (`main` in package.json)
- Exports: `EphemeralKey`, `ShredProof`

## Used by

No import found in `src/` outside this package.

## Depends on

`@askmi/shared-crypto` (dev)

## Limits and open points

- Runtime copies and timeout cancellation remain open (CLAUDE.md); browser JS cannot guarantee physical RAM wipe (evidence residual GAP-1).

## Not for

Claims that key material is erased from memory.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- none yet
