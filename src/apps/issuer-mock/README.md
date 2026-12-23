# @askmi/issuer-mock

**Status:** active — demo issuer the wallet talks to (port 3005)

## What it is

Express server that issues demo credentials: SD-JWT VC (`POST /credential`), mdoc (`POST /credential/mdoc`) and an age-credential batch (`POST /credential/batch`). Also serves issuer metadata, JWKS and status list 1.

## Entry point and main exports

- Entry: `src/index.ts` (server, routes), `src/batch.ts` (batch issuance)
- Exports: Routes: `GET /health`, `GET /.well-known/openid-credential-issuer`, `GET /.well-known/jwks.json`, `GET /status-list/1`, `POST /credential`, `POST /credential/mdoc`, `POST /credential/batch`

## Used by

wallet-pwa (over HTTP); started by `pnpm dev:issuer` / `pnpm demo`

## Depends on

`@askmi/shared-crypto`, `@askmi/mdoc`, `@askmi/shared-types`

## Limits and open points

- `/credential/batch` signs plain VC-JWTs with `dateOfBirth` and does not reuse the SD-JWT issuance (#171, ADR-013 in #360).
- Status URI base is `ISSUER_BASE_URL` (default `http://localhost:<PORT>`), see #342.
- `POST /credential/mdoc` requires an OID4VCI key proof (`proof.jwt`, ES256, audience = `credential_issuer`, at most 5 minutes old). There is no nonce, so a proof can be replayed within that time. Limited to 60 requests per minute and client address; behind a proxy, set `TRUST_PROXY_HOPS` (default: no proxy is trusted). `POST /credential` still takes a bare `proof.jwk`.
- Mock issuer: demo keys, no real identity proofing.

## Not for

Production issuance. A second mock issuer exists as `src/packages/mock-issuer` (see catalog entry `mock-issuer-package`).

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- `sdjwt-vc-issue`
- `age-batch-issue`
