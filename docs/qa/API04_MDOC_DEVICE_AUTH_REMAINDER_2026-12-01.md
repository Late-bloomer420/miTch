# API-04 remainder: mdoc DeviceAuth end to end — 2026-12-01

**Tracks:** the open API-04 items listed in §4 of
[`API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md`](API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md)
(that record stays unchanged). **Scope:** §1–§3 are the dated record of 2026-12-01, for
base `master` @ `f203034` and code head `168f6a1`. §4 covers all later changes on the branch, which
now contains `master` @ `3d5bfd7`. Runtime of §1–§3: Node v22.23.5, pnpm 10.34.9, Linux container,
headless Chromium 1243 for the browser check.
**Method:** code changes with tests; each new negative was also run against the previous code
where noted. Not a security PASS, not an interoperability claim against third-party wallets or
readers, and no gate moves.

## 1. Result per open item

| Open item (2026-11-20) | State | Commit | Proof |
|---|---|---|---|
| DeviceNameSpaces re-encoded from the parsed map | **fixed**: Tag 24 items remember their inner bytes; `parseDeviceResponse` keeps `deviceSigned.nameSpacesBytes`; `verifyMdocOffline` verifies over them | `080bae1` | `mdoc/test/handover-api04.test.ts`: a non-canonical DeviceNameSpaces encoding verifies as received and fails when re-encoded (the previous behaviour) |
| `OpenID4VPHandover` missing | **added as library functions only** (no wallet or verifier flow calls them yet, see §3): `buildOpenID4VPHandover`, `buildOpenID4VPDCAPIHandover`, `openID4VPSessionTranscript` per OpenID4VP 1.0 Final (9 July 2025) Appendix B.2.6.1/B.2.6.2 — `[null, null, ["OpenID4VPHandover", sha256(CBOR([clientId, nonce, jwkThumbprint\|null, responseUri]))]]` | `080bae1` | same file: field binding, malformed-input rejection, a signature for one verifier fails for another |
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
  `addMdocCredential` can keep a matching device key, but only tests call it. "End to end" in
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
- **API-07** (OpenID4VP 1.0 request/response protocol: DCQL, Client ID prefixes, `response_uri`)
  is unchanged; the handover builder is a building block for it, not the migration itself.

## 4. Changes after review — 2026-12-22 and 2026-12-23

Current behaviour, merged with #340 (`d9d7b34`) or added by its follow-up PR (marked **F**). Every
behaviour change has a negative test that failed on the code before it.

| Topic | Behaviour |
|---|---|
| Credential and key in two databases | Seeding, import, deletion and reset hold one Web Lock; the key is written first |
| No Web Locks | mdoc import, presentation and single deletion are refused; other credentials and reset work |
| Interrupted deletion | The key is deleted first and replaced by a marker. `DeletionIncompleteError` is shown; deleting again or the next start finishes it (**F**) |
| Reset | Locks and clears memory, then deletes keys, vault, and keys again. Stops after 5 s with `ResetBlockedError` if another tab holds the lock; nothing is deleted then |
| After a failed reset | Without a registered passkey the lock screen offers the normal start-up; with one, only the passkey opens the wallet (**F**) |
| Passkey registration cannot be read | Treated as neither registered nor missing, at start-up too: the wallet stays locked and no new passkey is registered over an existing one (**F**) |
| Demo mDL | A failed key write is retried once. An unusable demo mDL is removed instead of staying listed. Start-up waits at most 5 s for another tab, then opens without it (**F**) |
| Presentation without the matching key | Refused, in person and online, without a success entry in the audit log |
| issuer-mock `/credential/mdoc` | Requires a signed key proof; a bare `proof.jwk` is refused (**F**). No nonce, so replay within 5 minutes is possible. 60 requests per minute and client address; `TRUST_PROXY_HOPS` names the trusted proxies |
| Storage writes | Success only after commit; a forced database close ends in an error |

**Not claimed:** the online key check happens inside the wallet only. It is not online mdoc DeviceAuth
and says nothing about interoperability.

**Known limits:** imports and single mdoc deletions still wait without limit for another tab
([#428](https://github.com/Late-bloomer420/miTch/issues/428)). A failed online presentation can leave a
success entry in the audit log ([#429](https://github.com/Late-bloomer420/miTch/issues/429)). A reset
that fails half-way has to be repeated by the user; it is not repeated by itself, because the vault is
never wiped without an explicit action.

**Reviews of #340.** Entire's Code review and Slop completed on `de43db7` and `3258fbb`; the runs on
`d613b99` were cancelled. Seven findings were open at the merge; the owner decision is
[recorded in #340](https://github.com/Late-bloomer420/miTch/pull/340#issuecomment-7993144925). The
follow-up PR addresses them. Entire's Security review and the miTch Privacy & Protocol Guardian never
ran. Separate Claude agents reviewed `4f48ed6`, `de43db7`, `d613b99` and `3258fbb` read-only.

**Release blockers for real-person use:** [#348](https://github.com/Late-bloomer420/miTch/issues/348),
#428, #429, linkability (§3), and a verifier defect handled privately per `SECURITY.md`. Not a security
PASS; no gate moves.

**Checks for #340** (`3258fbb`, same tree as `d9d7b34`), run locally on 2026-12-23 before the commit (Node v22.24.0, pnpm 10.34.9,
Linux container, headless Chromium 1243):

| Command | Result |
|---|---|
| `pnpm build` / `pnpm test` / `pnpm lint` | 32/32 tasks / 50/50 tasks, 2834 tests passed, 0 failed / 14/14 tasks, 0 errors, 7 existing warnings |
| `pnpm guard:rebrand`, `guard:archived-imports`, `guard:capabilities`; `pnpm audit` | pass; 0 high, 0 critical |
| `pnpm demo` + `pnpm demo:smoke` | `PASS` |
| `pnpm demo` + `pnpm demo:two-tab` | `PASS`, 5 scenarios: two real tabs with real Web Locks and IndexedDB; without the lock in deletion the check fails |
| Forced database close during a vault write (site data cleared over CDP, script not in the repository) | Adapter alone, 40 saves and 40 deletions: 12 hung before the fix, 0 after. Whole wallet, 15 mdoc imports and 15 deletions with the close timed just before the write: 30 hung with the lock held before, 0 after; lock free, no success entry |

The browser checks are run by hand, not in CI. Not a security PASS; no gate moves.

**Checks for the follow-up #430** (rows marked **F**), run locally on 2026-12-23, same runtime:

| Command | Result |
|---|---|
| `pnpm build` / `pnpm test --force` / `pnpm lint` | 32/32 tasks / 50/50 tasks, 2901 tests passed, 0 failed / 0 errors |
| `pnpm guard:rebrand`, `guard:archived-imports`, `guard:capabilities`; `pnpm audit` | pass; 0 high, 0 critical, 1 low |
| Deliberate faults in the new code | 19 of 19 caught by the tests, two of them only after a test was added |
| `pnpm demo` + `demo:smoke` / `demo:two-tab` | `PASS` / `PASS`, 5 scenarios |
| Reset blocked by a second tab, no passkey (script not in the repository) | Wallet reopened from the lock screen in about 1 s, 6 of 6 credentials listed, while the other tab still held the lock |
| Start with an unreadable passkey database (script not in the repository) | Wallet stays locked, no new account offered |

Not run: Firefox, Safari, a real passkey dialog, the forced database close again.
