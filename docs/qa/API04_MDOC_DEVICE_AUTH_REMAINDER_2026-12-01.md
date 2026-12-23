# API-04 remainder: mdoc DeviceAuth end to end — 2026-12-01

**Tracks:** the open API-04 items listed in §4 of
[`API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md`](API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md)
(that record stays unchanged). **Scope of the commit references:** §1–§3 are the dated record of
2026-12-01, for base `master` @ `f203034` and code head `168f6a1`; they do not describe the final
head of PR #340. The branch now contains `master` @ `3d5bfd7`; §4–§9 name the head each later
review and test run refers to. Runtime of §1–§3: Node v22.23.5, pnpm 10.34.9, Linux container,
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
- **Linkability:** repeated presentations of one mdoc are linkable across verifiers through the
  device key, MSO, digests, salts and issuer signature. This does not meet ADR-001 ("No cross-RP
  stable identifiers in proof artifacts"). The fix is one device key
  and MSO per presentation (batch or single-use mdocs). Synthetic holders only. Real-person data remains prohibited for mdoc while this linkability is unresolved.
- **Wire format:** `issuerAuth` and `deviceSignature` are wrapped in byte strings and
  `IssuerSignedItem`s are not Tag 24. The parser rejects the inline COSE_Sign1 form, so third-party
  wallets and readers are not expected to interoperate (existed before this change).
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
`deviceSigned.nameSpacesBytes`; `parseDeviceResponse` does so when the response carries Tag 24. Where Web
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

## 6. Entire round 3 and separate review — 2026-12-23

**Entire on `eb4e4dd`: 2 medium, 2 low.**

| Finding | Assessment |
|---|---|
| Medium: if the credential delete fails after the key delete, the credential is unusable | **Order kept, accepted by the owner on 2026-12-23.** The user asked for deletion, sees the error and can retry. The other order could leave a private key behind unnoticed. Same for reset. **Superseded by §9:** the order stays, partial failure is now handled |
| Medium: two-tab seeding | Already fixed in §4 (lock, re-check, start-up repair, tests); the finding cites line numbers of `4d870b5` |
| Low: `parse5` override unrelated to the title | Kept; reason is in the PR description |
| Low: ticket ids in code comments | Removed |

**Separate review of `4f48ed6`.** Entire's Security review and Privacy & Protocol Guardian are not
available on the current plan. As a stand-in, a second Claude agent without access to the authoring
conversation reviewed the diff read-only. It is an AI review of AI-written code: weaker than an
outside review, and **not** the Entire specialist reviews. Result: no critical or high finding.

| Finding | Severity | Result |
|---|---|---|
| Repeated mdoc presentations are linkable; not stated anywhere for mdoc | medium | Documented in §3, BACKLOG API-04 and threat model I-9. Not solved |
| A request that matches no element still returned the signed MSO | low | Fixed: nothing is sent |
| A failing holder-key database blocked the whole wallet and was not retried | low | Fixed: the demo mDL is skipped, opening is retried |
| `addMdocCredential` accepted an extractable private key | low | Fixed: rejected |
| BACKLOG ARCH-02a outdated; wire-format gap not named | low | Corrected |

All four new tests in `mdoc-device-auth.test.ts` fail against the wallet source at `4f48ed6`.

**Found on `master`, not changed here; no route in use reaches them.** Release blockers for any
real-world mdoc deployment; each needs a negative regression test before it is closed:

- Issuer trust is self-asserted when neither `issuerPublicKey` nor `trustAnchorVerifier` is given
  (medium): [#348](https://github.com/Late-bloomer420/miTch/issues/348).
- A second verifier defect (medium), reported privately to the owner per `SECURITY.md`; a private
  security advisory is still to be filed.

Also open, not a blocker by itself: duplicate CBOR map keys are accepted, the last one wins (low).

Results for these fixes: build 32/32, tests 50/50 tasks (2785 passed, 0 failed), lint 14/14 (0 errors,
7 existing warnings), Node v22.24.0. Browser smoke check `PASS` in headless Chromium 1243 with a
temporary copy of the script using the current button labels (§4). Not a security PASS; no gate moves.

## 7. Final follow-up — 2026-12-23

**Entire on `793df7c`: 3 medium, 2 low.** Three were assessed in §6 (deletion order, two-tab seeding,
`parse5`). The other two:

| Finding | Change |
|---|---|
| Medium: a failed device-key write during demo seeding left the demo mDL without its key | Key is written first and removed again if the credential write fails. Test "a failed demo key write…" fails against the source at `793df7c`. Test "…no orphaned private key" passes there too; it guards the new order |
| Low: the issuer-mock comment overstated the key check | Comment now says that the mock does not check proof of possession |

**Review decision (owner, 2026-12-23).** The separate Claude review in §6 is accepted as compensating
evidence for this scoped development merge. It is not independent security assurance and not a
production approval. Entire's Security review and Privacy & Protocol Guardian did not run. Mandatory
repository checks are not bypassed.

Results for §7, run locally on the committed tree: build 32/32, tests 50/50 tasks (2787 passed, 0
failed), lint 14/14 (0 errors, 7 existing warnings), dependency audit 0 high / 0 critical, browser
smoke check `PASS` (headless Chromium 1243, script copy with current labels, §4). Node v22.24.0.

## 8. Delete and seed in two tabs — 2026-12-23

**Entire on `8122de9`: one new medium, one new low.**

| Finding | Change |
|---|---|
| Medium: a tab could delete the demo mDL between the key write and the credential write of another tab, which left a credential without its key | Seeding, `addMdocCredential`, `deleteCredential` and `resetWallet` now hold the same Web Lock. Tests "deleting the demo mDL during seeding…" and "resetting the wallet waits for a running import" fail against the source at `8122de9` |
| Low: the record header named the first code head only | Header now states which sections it covers |

The lock is simulated in the tests, not exercised with two real browser tabs. Without Web Locks the
operations are not exclusive; presentation then still refuses a missing or wrong key, and the next
start repairs the demo mDL. An imported credential is not repaired.

Results for §8, run locally on the changed tree before the commit: build 32/32, tests 50/50 tasks
(2789 passed, 0 failed), lint 14/14 (0 errors, 7 existing warnings), dependency audit 0 high / 0
critical, browser smoke check `PASS` (script copy with current labels, §4). Node v22.24.0. Not a
security PASS; no gate moves.

## 9. Interrupted deletion — 2026-12-23

**Owner decision (2026-12-23), replaces the acceptance in §6:** key-first deletion stays, but a
partial failure must be explicit, recoverable and retryable. Failing tests were written first.

| Case | Behaviour now | Before (`1f343fd`) |
|---|---|---|
| Key deletion fails | Error; key and credential are both still there; retry works | Same |
| Credential deletion fails after the key is gone | `DeletionIncompleteError`; the credential stays listed and cannot be presented; retry finishes it, also after a restart | Raw storage error |
| Storage transaction aborts after the delete request succeeded | Error | **Reported as success** (`BrowserIndexedDBAdapter.delete`) |
| Another tab used the key earlier | mdoc device keys are no longer cached in memory, so the deleted key is unusable there too | **The other tab could still present** |
| Reset fails, before or after the keys are deleted | The wallet is locked and its memory cleared before anything is deleted; retry works without unlocking | Wallet stayed open with its cached keys |
| Old demo mDL without a key, key write fails at start | Cannot be presented; the next start with a working store repairs it | Same |

The app shows a failed delete or reset in an alert, because the lock screen hides the log.
Tests: `wallet-pwa/src/__tests__/mdoc-device-auth.test.ts`, `secure-storage/test/delete-commit.test.ts`.
Five of the nine new tests fail against `1f343fd`; the others guard behaviour that already held.
The two alerts have no automated test.

Limits: an interrupted deletion is finished by repeating it, not automatically at the next start.
`BrowserIndexedDBAdapter.save` still reports success before its transaction commits (unchanged).
Browsers without Web Locks stay an open finding: no safe fallback and no explicit restriction yet.

`scripts/demo-wallet-smoke.mjs` now uses the current button labels, so no temporary copy is needed.
`SMOKE_BROWSER_PATH` selects a Chromium build other than the installed Chrome.

Results for §9, run locally on the changed tree before the commit: build 32/32, tests 50/50 tasks
(2798 passed, 0 failed), lint 14/14 (0 errors, 7 existing warnings), three guards pass, dependency
audit 0 high / 0 critical, `pnpm demo` + `pnpm demo:smoke` as committed `PASS` (headless Chromium
1243). Node v22.24.0. Not a security PASS; no gate moves.
