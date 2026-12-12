# @askmi/connect

**Status:** active — used by the verifier-demo backend

## What it is

AskMI Connect: a verifier-side session flow (create session, wallet hand-off, complete with a presentation) with named policies, an in-memory session store, an Express router and a browser hand-off helper.

## Entry point and main exports

- Entry: `src/index.ts`; Express router at `@askmi/connect/express`
- Exports: `createAskMIConnect`, `InMemoryAskMIConnectSessionStore`, `ageLiquorStorePolicy`, `lookupPolicy`, types `AskMIConnect*`

## Used by

verifier-demo backend

## Depends on

`@askmi/oid4vp`, `@askmi/shared-types`

## Limits and open points

- The only session store that ships in the package is in-memory (`InMemoryAskMIConnectSessionStore`).

## Not for

Persistent multi-instance session handling.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- none yet
