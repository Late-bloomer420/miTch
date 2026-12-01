# API-04 remainder: mdoc DeviceAuth end to end — 2026-12-01

**Tracks:** the open API-04 items listed in §4 of
[`API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md`](API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md)
(that record stays unchanged). Base: `master` @ `f203034`. Code head: `168f6a1` on
`claude/eloquent-fermi-xmfqun`. Runtime: Node v22.23.5, pnpm 10.34.9, Linux container,
headless Chromium 1243 for the browser check.
**Method:** code changes with tests; each new negative was also run against the previous code
where noted. Not a security PASS, not an interoperability claim against third-party wallets or
readers, and no gate moves.

## 1. Result per open item

| Open item (2026-11-20) | State | Commit | Proof |
|---|---|---|---|
| DeviceNameSpaces re-encoded from the parsed map | **fixed**: Tag 24 items remember their inner bytes; `parseDeviceResponse` keeps `deviceSigned.nameSpacesBytes`; `verifyMdocOffline` verifies over them | `080bae1` | `mdoc/test/handover-api04.test.ts`: a non-canonical DeviceNameSpaces encoding verifies as received and fails when re-encoded (the previous behaviour) |
| `OpenID4VPHandover` missing | **added**: `buildOpenID4VPHandover`, `buildOpenID4VPDCAPIHandover`, `openID4VPSessionTranscript` per OpenID4VP 1.0 Final (9 July 2025) Appendix B.2.6.1/B.2.6.2 — `[null, null, ["OpenID4VPHandover", sha256(CBOR([clientId, nonce, jwkThumbprint\|null, responseUri]))]]` | `080bae1` | same file: field binding, malformed-input rejection, a signature for one verifier fails for another |
| Wallet sends a mock `deviceSignature` (`0xdeadbeef`) | **fixed**: demo mDL built with `buildMdocDocument`, MSO bound to a non-extractable wallet device key; DeviceAuth is a detached COSE_Sign1 over `DeviceAuthenticationBytes`; DeviceNameSpaces sent as Tag 24; no key → no presentation | `168f6a1` | `wallet-pwa/src/__tests__/mdoc-device-auth.test.ts`: verifies against the key from the MSO, fails for another transcript, refuses without a key — both tests fail on the previous code |
| (found during the work) issuer-mock generated the device key itself and dropped the private half | **fixed**: `/credential/mdoc` binds the P-256 public JWK from `proof.jwk`; missing, non-P-256 or private JWK → 400 | `3fb5c01` | `issuer-mock/src/mdoc-issuance.test.ts`: issue → holder signs → `parseDeviceResponse` → `verifyMdocOffline` valid; another key fails the device-auth step |

The OpenID4VP structure was checked against the specification text
(<https://openid.net/specs/openid-4-verifiable-presentations-1_0.html>, "Status: Final", read
2026-12-01), not taken from memory.

## 2. Commands and results (head `168f6a1`)

| Command | Result |
|---|---|
| `pnpm build` | 31/31 tasks |
| `pnpm test` | 49/49 tasks, 2674 tests passed, 0 failed |
| `pnpm lint` | 13/13 tasks; 0 errors, 7 existing warnings in wallet-pwa |
| `pnpm demo` + `scripts/demo-wallet-smoke.mjs` (headless Chromium, `executablePath` instead of `channel: 'chrome'`, temporary copy deleted) | `PASS` |

## 3. Limits (not closed by this record)

- **Proximity transport:** `ProximityView` still passes `[null, null, null]` as SessionTranscript.
  The ISO/IEC 18013-5 proximity transcript (`DeviceEngagementBytes`, `EReaderKeyBytes`, Handover)
  needs the reader's ephemeral key from a real engagement; the current proximity channel is a
  simulation. The signature now binds whatever transcript is passed, so a real engagement can
  plug in without changing the signing code.
- **Demo issuer:** the seeded mDL is signed by an ephemeral demo key (`did:example` issuer). A
  verifier must not trust it; issuer trust for mdoc is not wired.
- **No active mdoc route** in verifier-demo or Connect; `@askmi/oid4vp-verifier`
  `verifyMdocPresentation` takes the SessionTranscript from its caller.
- **EMacKey / COSE_Mac0:** key derivation unchanged.
- **API surface:** additive only (`getEmbeddedCborBytes`, `EmbeddedCbor`, `embedCbor`,
  handover builders, `DeviceNameSpacesInput`, optional `DeviceSigned.nameSpacesBytes`).
  Behaviour change: issuer-mock `/credential/mdoc` now requires `proof.jwk`.
- **API-07** (OpenID4VP 1.0 request/response protocol: DCQL, Client ID prefixes, `response_uri`)
  is unchanged; the handover builder is a building block for it, not the migration itself.
