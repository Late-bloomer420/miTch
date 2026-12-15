# @askmi/anchor-service

**Status:** prototype — no importer outside its own package

## What it is

Batches hashes into a Merkle tree and submits the root to an anchor provider (`InMemoryAnchorService`). Providers: Ethereum L2 and transparency log.

## Entry point and main exports

- Entry: `src/index.ts`
- Exports: `InMemoryAnchorService`, Merkle helpers (`buildMerkleTree`, `getInclusionProof`), providers in `src/providers/`

## Used by

No import found in `src/` outside this package.

## Depends on

`@askmi/shared-types`

## Limits and open points

- `EthereumL2AnchorProvider` is a stub: it returns plausible receipts and makes no RPC calls (file header).
- Honest status: `docs/qa/L2_ANCHOR_HONEST_STATUS_2026-11-18.md`.

## Not for

Claims of on-chain anchoring.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- none yet
