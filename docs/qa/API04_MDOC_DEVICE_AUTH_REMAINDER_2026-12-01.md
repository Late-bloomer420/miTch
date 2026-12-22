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
- **Issuance into the wallet:** no wallet flow calls issuer-mock `/credential/mdoc`.
  `addMdocCredential` can keep a matching device key (§4), but only tests call it. "End to end" in
  this record means the components verify each other's output in tests, not a user-facing flow.
- **No active mdoc route** in verifier-demo or Connect; `@askmi/oid4vp-verifier`
  `verifyMdocPresentation` takes the SessionTranscript from its caller.
- **EMacKey / COSE_Mac0:** key derivation unchanged.
- **API surface:** additive only (`getEmbeddedCborBytes`, `EmbeddedCbor`, `embedCbor`,
  handover builders, `DeviceNameSpacesInput`, optional `DeviceSigned.nameSpacesBytes`).
  Behaviour change: issuer-mock `/credential/mdoc` now requires `proof.jwk`.
- **API-07** (OpenID4VP 1.0 request/response protocol: DCQL, Client ID prefixes, `response_uri`)
  is unchanged; the handover builder is a building block for it, not the migration itself.

## 4. Review follow-up — 2026-12-22

Findings of the Entire review on head `4d870b5` (3 medium, 6 low), each checked against the code.
Each behaviour change has a negative test that was also run against the source at `4d870b5` and
failed there.

| Finding | Change | Proof |
|---|---|---|
| Two tabs can pair the demo mDL with the wrong device key; start-up only checked that a key exists | Seeding runs under a Web Lock and re-checks inside it. Start-up compares the held key with the MSO device key and re-seeds the demo mDL on a mismatch. Presentation refuses a key the MSO does not name | `wallet-pwa/src/__tests__/mdoc-device-auth.test.ts` |
| `verifyMdocOffline` fell back to a re-encoded map when DeviceNameSpaces had no Tag 24 | **Stricter:** missing `nameSpacesBytes` fails the device-auth step (owner approval 2026-12-22). `buildDeviceResponse` always emits Tag 24 | `mdoc/test/verifier.test.ts`, `oid4vp-verifier/src/__tests__/mdoc-verifier.test.ts` |
| `addMdocCredential` had no way to keep the device key | Optional `deviceKey` parameter; a key the MSO does not name is rejected before anything is stored | `mdoc-device-auth.test.ts` |
| Handover test asserted the CBOR library | Replaced by the example hashes of OpenID4VP 1.0 Appendix B.2.6.1 and B.2.6.2 | `mdoc/test/handover-api04.test.ts` |
| Type cast in the wallet, untyped issuer-mock test, two comments | Cleaned up, no behaviour change | — |
| Agent rules in `CLAUDE.md` | Moved to a separate PR | — |

Callers that build an `MdocDocument` in memory and pass it to `verifyMdocOffline` must now set
`deviceSigned.nameSpacesBytes`; `parseDeviceResponse` does so for a conformant response. Where Web
Locks are unavailable, seeding is not exclusive and the start-up check repairs a mismatch.

Results at `6663c69` (these fixes merged with `master` @ `3d5bfd7`; Node v22.24.0, pnpm 10.34.9,
Linux container, headless Chromium 1243):

| Command | Result |
|---|---|
| `pnpm build` | 32/32 tasks |
| `pnpm test` | 50/50 tasks, 2776 tests passed, 0 failed |
| `pnpm lint` | 14/14 tasks; 0 errors, 7 existing warnings in wallet-pwa |
| `pnpm demo` + `scripts/demo-wallet-smoke.mjs`, as committed | **fails**, on `master` @ `3d5bfd7` too: the script looks for two button labels the wallet no longer uses |
| Same script, temporary copy with the current labels ("Get age credential", "Credential ready") | `PASS` |

The two-tab case is tested with a simulated Web Lock, not with two real browser tabs. Not a
security PASS; no gate moves.

## 5. Second review follow-up — 2026-12-23

Entire review on `89c7dc7`: 3 medium, 1 low. Two of them concern the `deviceKey` parameter added in §4.

| Finding | Change | Proof (`wallet-pwa/src/__tests__/mdoc-device-auth.test.ts`) |
|---|---|---|
| Deleting a credential or resetting the wallet kept the mdoc private key | `deleteCredential` deletes the holder key first; `resetWallet` deletes every mdoc device key. The other holder keys on reset are #357 / PR #359 | "deleting a credential also deletes its private key", "resetting the wallet deletes every mdoc private key" |
| `addMdocCredential` could leave a credential without its key, or overwrite a usable one | Key is written first and removed again if the credential write fails; an ID that is already stored is rejected | "a failed key write…", "a failed credential write…", "refuses to overwrite…" |
| Two-tab seeding (raised on `4d870b5`, still open in Entire) | Fixed in §4, no further change | §4 |
| `validityInfo` passed through a type cast | The builder writes `Date` values as ISO strings, so callers pass real dates. Encoded bytes keep the same form | `mdoc/test/mdoc-builder.test.ts`, issuer-mock round trip |

Against the wallet source at `89c7dc7`, four of the five new tests fail. "A failed credential write
leaves no private key" passes there too, because the old order wrote the credential first; it guards
the new order.

Limits: if a wallet holds two credentials of the same docType, the policy engine authorizes only the
first by ID, so the other cannot be presented by proximity (existing behaviour, fail-closed). Entire's
Security review and the miTch Privacy & Protocol Guardian did **not** run on this PR: Entire reports
"Not included in the free plan". No specialist review evidence exists for this change.

Build 32/32, tests 50/50 tasks (2781 passed, 0 failed), lint 14/14 (0 errors, 7 existing warnings),
Node v22.24.0. The browser smoke check was not rerun for this follow-up. Not a security PASS.
