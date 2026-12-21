# Fail-closed on missing `status` claim — 2026-11-23

**Tracks:** issue #293 (active verifier path: credentials without a `status` claim skipped
revocation; status list unsigned — the unsigned-list half was already closed by #312/API-05c).
This change implements the fail-closed acceptance criterion of #293 and supersedes the interim
"document only" owner decision of 2026-11-18 for that criterion. **Base:** `master` @ `b00eb14`.
**Branch:** `vibe/293-fail-closed-missing-status-af4ab4`.
**Runtime:** Node v22.23.5, pnpm 10.34.9, Linux container.

## 1. What changed

- `src/packages/oid4vp/src/demo-flow.ts` — `validateSDJWTPresentation`: when `checkRevocation`
  is true, a credential **without** a `status` claim is now rejected
  (`Credential has no status claim — revocation cannot be verified (fail closed)`) instead of
  skipping the check silently. `buildSDJWTPresentation` gained `statusIdx` so tests can embed a
  non-revoked status claim (`revoked: true` still embeds idx 42).
- `src/apps/issuer-mock/src/index.ts` — `POST /credential` now issues SD-JWT VCs with
  `status.status_list = { idx: 0, uri: .../status-list/1 }`.
- `src/apps/verifier-demo/backend/src/app.ts` — the simulated `/wallet-present` flow embeds a
  status claim on every scenario (idx 42 for `revoked`, else 0).
- Tests: `e2e-flow.test.ts` (new negative test "missing status claim fails closed"; happy-path
  and negative KB tests now embed a signed, non-revoked status list via a `stubSignedStatusList`
  helper), `active-profile.test.ts`, `oid4vp-present.test.ts`, `connect-route.test.ts`,
  `session-binding.test.ts`, `issuer-kid-selection.test.ts`, `age-over-18-profile.test.ts`,
  `wallet-present.smoke.test.ts` (all now carry status claims + a stubbed status list; new shared
  helper `src/apps/verifier-demo/backend/src/__tests__/helpers/signed-status-list.ts`),
  `issuer-mock/src/index.test.ts` (asserts the issued credential carries the status claim).

## 2. Profile rule (per #293 acceptance criteria)

For the active profiles (`askmi-numeric-age-v0`, age_over_18 exploration / Profile C):
`status` is **required**; `exp` remains recommended (Profile C additionally requires a future
`exp`, covered by #298 tests). A missing `status` on the active path is rejected fail-closed.
Signed status-list verification (unsigned list, foreign key, tampered payload → DENY) was
already landed by #312 and remains covered in
`revocation-statuslist/src/__tests__/signed-status-list.test.ts`.

## 3. Commands and results

| Command | Result |
|---|---|
| `pnpm test` (turbo, 49 tasks) | 49/49 successful, 0 failed (oid4vp 102/102 incl. new negative test; verifier-backend 148/148; wallet-pwa 289/289; issuer-mock 14/14; connect 66/66; integration-tests 54/54) |
| `pnpm test:golden` | 32/32 passed |
| `pnpm lint` | 13/13 tasks; 7 pre-existing warnings in wallet-pwa, 0 errors |

Not a security PASS, no external review, no release or pilot gate moves. The status index
remains a correlation handle (documented trade-off of option 2 in #293); option 1/3
(short-lived credentials / combined) stay open for the owner decision.

## 4. Addendum 2026-12-09 — issuer and verifier on separate hosts

**Base:** PR head `7ba66dd` (`7ba66dd` + fix). **Runtime:** Linux container, Node v22.23.5, pnpm 10.34.9,
`ASKMI_TRUST_MODE` unset (live: signed status list required). **Method:** issuer-mock started from
the built PR head; a probe script requested a real credential (`POST /credential` with a holder JWK),
built a holder presentation (`buildSdJwtPresentation`, KB-JWT) and validated it with
`validateSDJWTPresentation({ checkRevocation: true })` against the issuer JWKS. Separate hosts were
modelled with Linux network namespaces: the verifier ran in its own namespace (own `localhost`),
connected to the issuer only over a veth pair (`10.233.0.1`). No Docker daemon was available, so
the compose stack itself was **not** run.

**Finding (before the fix, `7ba66dd`):** issuer-mock embedded `http://localhost:${PORT}/status-list/1`
in every credential. Same host: `ok: true`. Verifier in a separate namespace: `ok: false`,
`STATUS_SOURCE_UNAVAILABLE`. In `docker-compose.yml` the verifier container's `localhost` is the
verifier itself, so every real credential would have been rejected (fail closed) in that topology.
The green container-smoke jobs start the services but run no credential flow, so they did not show this.

**Fix:** issuer-mock builds the status-list URI and the served list `id` from `ISSUER_BASE_URL`
(same variable and default as verifier-demo; default unchanged: `http://localhost:${PORT}`).
`docker-compose.yml` sets `ISSUER_BASE_URL=https://issuer.askmi.demo` for issuer-mock and
verifier-backend (the Caddy route for issuer-mock).

| Case | Result |
|---|---|
| A — before fix, same host | `ok: true` |
| B — before fix, verifier in separate namespace | `ok: false`, `STATUS_SOURCE_UNAVAILABLE` |
| C — after fix, `ISSUER_BASE_URL=http://10.233.0.1:4000`, verifier in separate namespace | `ok: true`; claim carries `http://10.233.0.1:4000/status-list/1` |
| D — after fix, verifier link down | `ok: false`, `STATUS_SOURCE_UNAVAILABLE` (still fail closed) |

| Command (at PR head with fix) | Result |
|---|---|
| `vitest run` issuer-mock | 32/32, incl. new `status-uri.test.ts` (fails on `7ba66dd`: 1 of 2) |
| `vitest run` oid4vp | 102/102 |
| `vitest run` verifier-backend (after building workspace deps) | 148/148 |
| `eslint` + `tsc --noEmit` issuer-mock | clean |

**Not covered:** compose/Caddy with real DNS and TLS; the revoked index over the network
(covered by unit tests only); the wallet-pwa issuance path. Pre-existing and out of scope here:
issuer-mock metadata still hard-codes `http://localhost:3005` (`credential_issuer`,
`credential_endpoint`), and issuer-mock ignores the `ISSUER_DID` set in `docker-compose.yml`
(it signs with `ASKMI_DEMO.issuerUri` since API-01.4). Not a security PASS; no gate moves.
