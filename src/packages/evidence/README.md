# @askmi/evidence

**Status:** active — run via `pnpm evidence`; CI (`evidence-platforms`) tests the runner and typechecks it

## What it is

Security evidence harness: a manifest that maps security claims to test files, a runner and a report.

## Entry point and main exports

- Entry: `src/cli.ts` (`pnpm evidence`), `src/index.ts`
- Exports: `EVIDENCE_CLAIMS`, `validateManifest`, `runEvidence`, `generateReport`

## Used by

`pnpm evidence` (root script); CI job `evidence-platforms`.

## Depends on

none (runs other packages' tests by filter)

## Limits and open points

- Claim SECURE1-F14 points at `@askmi/oid4vp-verifier` tests, a package no app imports (catalog `verifier-oid4vp-package`).
- A passing claim means its mapped test passed, not that the property holds for every path.

## Not for

A security PASS for the product.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- `verifier-oid4vp-package`
