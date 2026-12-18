# verifier-demo (backend, frontend, legacy root server)

**Status:** active — `backend/` is the verifier the demo runs (port 3004)

## What it is

Demo verifier. `backend/` (package `verifier-backend`) is the Express verifier with the OID4VP, predicate and AskMI Connect routes. `frontend/` (package `verifier-frontend`) is its Vite UI. `src/index.ts` in this folder is a separate older verifier server on port 3001 that no script starts.

## Entry point and main exports

- Entry: `backend/src/index.ts` → `backend/src/app.ts` (routes); `backend/src/dev.ts` for `pnpm dev:verifier`
- Exports: Backend routes include `GET /authorize`, `POST /oid4vp-present`, `POST /present`, `POST /wallet-present`, `GET /status`, `GET /.well-known/did.json`, plus the AskMI Connect router

## Used by

wallet-pwa (over HTTP); started by `pnpm dev:verifier` / `pnpm demo`

## Depends on

backend: `@askmi/oid4vp`, `@askmi/shared-crypto`, `@askmi/predicates`, `@askmi/verifier-sdk`, `@askmi/connect`, `@askmi/shared-types`

## Limits and open points

- SD-JWT presentations are verified with `@askmi/oid4vp` `validateSDJWTPresentation`, not with `@askmi/oid4vp-verifier` (catalog `verifier-sdjwt-active`, #363).
- The root `src/index.ts` server (port 3001) is not wired into any script; keep or remove is open (#363).

## Not for

Production verification.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- `verifier-sdjwt-active`
- `verifier-predicate-check`
- `revocation-status`
