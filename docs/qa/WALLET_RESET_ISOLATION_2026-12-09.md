# Wallet reset and cross-identity isolation — RC05-DEL-01 (#357)

**Date:** 2026-12-09 · **Baseline:** `50a278a415d15d9542c772ebbac24d9fbda915e9` (master) · **Fix branch:** `test/357-wallet-reset-isolation`
**Runtime:** Node v22.23.5, Vitest 4.1.12 (jsdom, `fake-indexeddb`), Playwright 1.58.2 with Chromium 158.0.8127.88 (headless), wallet-pwa via `vite --port 5174` (`ASKMI_DEV_HTTPS=0`), issuer-mock on port 3005.
**Documentation tier (#355):** Material — privacy data lifecycle of the holder wallet.

This record is evidence as of its date only. It is not a release, compliance or GDPR-erasure claim.

## 1. Question

After an explicit "Reset wallet", can the next identity enrolled in the same browser see or export data of the previous identity?

## 2. Method

- **Browser reproduction (before and after the fix).** A Playwright script drove the real wallet UI with a CDP WebAuthn virtual authenticator (CTAP2, internal, resident key, user verification). Identity A enrolled, then three canaries were planted:
  1. a synthetic consent receipt `CANARY-IDENTITY-A` in `sessionStorage`, in the same shape the app persists;
  2. audit events from the local "Prove Age" (liquor-store) request;
  3. five holder private keys from Tools → "Batch issue 5".

  The script then took an inventory of all stores, read the user-facing audit and consent exports, ran Settings → Reset, re-enrolled identity B in the same tab, reloaded, and repeated the inventory and exports. All data is synthetic, and no production or user data was touched.
- **Cancellation.** The same flow with the confirmation dialog dismissed.
- **Unit tests.** `src/apps/wallet-pwa/src/__tests__/wallet-reset-isolation.test.ts` (four tests). Three of them failed at the baseline before the fix was written.
- **Static inspection** of backup and cache paths (§4, rows marked *static*).

Scripts and raw output were kept outside the repository in the session scratchpad. The relevant values are quoted below.

## 3. Results

| # | Case | Baseline `50a278a` | After fix | Verdict |
|---|---|---|---|---|
| 1 | Consent receipt canary after reset, same tab (`sessionStorage`, UI, consent export) | present in all three | absent; export disabled (empty history) | **FAIL → PASS** |
| 2 | Consent receipt canary after reload | present | absent | **FAIL → PASS** |
| 3 | Holder private keys (`mitch_holder_keys_v1`) after reset, re-enrollment and reload | 5 → 5 → 5 | 5 → 0 → 0 | **FAIL → PASS** |
| 4 | Identity A's `POLICY_EVALUATED` / liquor-store verifier in identity B's signed audit export, same tab | present (9 entries, 8094 bytes) | absent (0 entries, 604 bytes) | **FAIL → PASS** |
| 5 | Same audit export after reload | absent (in-memory only) | absent | PASS (both) |
| 6 | Trace panel state ("1 item" / ALLOW) after reset | carried over | "Waiting" / "Idle" / "Nothing yet" | **FAIL → PASS** |
| 7 | Encrypted wallet DB `mitch_wallet_v1` | 12 → 7 | 12 → 7 | PASS. The 7 records after reset match a fresh `ensureSeeded()` demo seed on bootstrap. The 5 batch credentials are gone. Identity is inferred from the counts, not compared record by record. |
| 8 | Local passkey registration (`askmi_passkey_db`) | 1 → 0 → 1 (re-enrolled) | same | PASS |
| 9 | OS authenticator credential | 1 → 1 | 1 → 1 | Expected: reset does not remove OS passkeys. The dialog text now says so (§5). |
| 10 | Cancellation (dialog dismissed) | — | nothing cleared: receipt canary, 5 holder keys, 12 credentials and audit export all unchanged; no re-enrollment screen | **PASS** |
| 11 | Partial failure: holder-key shredding throws | — | `resetWallet()` rejects with "Wallet reset incomplete" after still dropping the wallet DB and the audit log; the UI shows "Reset failed" and leaves receipts and UI state for a retry | **PASS** (unit test; the UI path is static reading only, not reproduced in the browser) |
| 12 | `localStorage` | empty | empty | PASS |
| 13 | Unit suite wallet-pwa | — | 26 files, 312 tests passed; `tsc --noEmit` clean; ESLint 0 errors (3 existing `no-explicit-any` warnings in `App.tsx`) | PASS |
| 14 | Second open tab with its own `sessionStorage` | — | — | **NOT TESTED** |
| 15 | Physical erasure on disk (IndexedDB/LevelDB compaction) | — | — | **NOT TESTED** (see residuals) |

## 4. Data lifecycle inventory (wallet-pwa, holder side)

| Store | Content | Owner identity bound? | On reset (after fix) | Evidence |
|---|---|---|---|---|
| IndexedDB `mitch_wallet_v1` | encrypted credentials, policy | yes | deleted (`SecureStorage.reset`), then demo seed recreated | browser |
| IndexedDB `mitch_holder_keys_v1` / `holder_keys` | non-extractable holder private keys for single-use batch credentials | yes | **cleared** (`deleteAllKeys`, new) | browser + unit |
| IndexedDB `askmi_passkey_db` | local passkey registration (credential ID, public key) | yes | cleared (`WebAuthnService.clearRegistration`), recreated on re-enrollment | browser |
| `sessionStorage` `mitch_consent_receipt_history` + module memory | consent receipts (verifier, purpose, shared claims, outcome) | yes | **cleared** (`clearConsentReceiptHistory`, new) | browser + unit |
| In-memory `AuditLog('user-wallet-001')` | signed audit chain of this session | yes | **replaced by a new instance**; old records are dropped, not edited | browser + unit |
| React state (receipts, last receipt, request, OID4VP request, privacy consent, reputation reports, logs, evaluation) | session UI state | yes | **reset** in `handleResetWallet` | browser |
| OS / platform authenticator | passkey private key | yes | **not removed** (out of the web app's reach) | browser (virtual authenticator) |
| `localStorage` | — | — | empty in this flow | browser |
| Backups / Cache Storage | — | — | no backup path and no `caches` / service-worker cache usage in `wallet-pwa/src` | *static* |

## 5. Change summary

- `utils/crypto-db.ts`: new `deleteAllKeys()` clears the `holder_keys` store. It clears rather than deletes the database so an open connection cannot block the reset.
- `consent-manager/receipt-store.ts`: new `clearConsentReceiptHistory()`.
- `services/WalletService.ts` `resetWallet()`: also shreds holder keys and replaces the audit log instance. Every step is attempted, and any failure surfaces as `AggregateError('Wallet reset incomplete')` instead of a silent partial reset.
- `App.tsx` `handleResetWallet`: clears receipt history and the identity-bound React state listed in §4. The confirmation text now names holder keys, consent receipts and the activity log, and states that the OS passkey stays in the device's password manager.

No public package API changes. No new dependencies.

## 6. Provenance and licences

The code changes are original to this branch. Tooling used for evidence only, not shipped: Playwright 1.58.2 (Apache-2.0) and the Chromium DevTools Protocol WebAuthn domain; `fake-indexeddb` (Apache-2.0, already a dev dependency).

## 7. Residual risks and open decisions

1. **Audit retention at reset — decided by the owner on 2026-12-09: offer an export first.** See §9. The wallet itself keeps nothing after the reset; the copy, if any, is a file the user saved.
2. **Logical, not physical, erasure.** IndexedDB `clear()` and `deleteDatabase` remove records logically. The browser may keep bytes on disk until compaction. Holder keys are non-extractable `CryptoKey`s, which limits but does not remove this risk. No crypto-shredding claim is made.
3. **Other tabs.** `sessionStorage` is per tab. A second open wallet tab keeps its own receipt copy until it is closed. Not tested.
4. **OS passkey.** Remains until the user deletes it in the platform's password manager. The text now says so; the wallet does not claim removal.
5. **Tier-2/external outputs** (verifier-side records, anchors) are outside this check and tracked under #172.

## 8. Learning summary

- A "reset" is only as complete as the inventory behind it. The vault was cleared correctly, but three side stores added later (holder keys for batch issuance, the receipt store, the in-memory audit log) were never connected to the reset path. Each new identity-bound store needs a reset hook and a regression test when it is introduced.
- A reload hid one defect (the audit log) and not the others. Testing only "after reload" would have under-reported the problem. The same-tab path is the realistic one.
- Deleting data and destroying keys are different guarantees. The browser gives us logical deletion; anything stronger needs a key hierarchy designed for crypto-shredding.

## 9. Addendum (same day) — signed audit export offered before reset

Owner decision 2026-12-09: before the old identity's audit trail is discarded, the user is offered a local copy.

- After the reset is confirmed, and only if the audit log has entries, a second dialog asks: "Download your signed audit report before resetting?" OK saves the same signed report as the audit panel, as a file on the device; Cancel resets without a copy.
- If the user asked for a copy and the export fails, the reset is **not** started (fail-closed: no deletion without the copy the user wanted).
- `utils/download-json.ts` is now shared by the audit panel and the reset path, so both write the same format (no second copy of the download code).

| # | Case | Result | Verdict |
|---|---|---|---|
| 16 | Export accepted before reset (browser, same script as §3) | `mitch-audit-report-before-reset-….json` saved, 8069 bytes, contains identity A's `POLICY_EVALUATED` and the liquor-store verifier, the same size as identity A's own export; afterwards cases 1–8 unchanged from §3 (receipts 0, holder keys 0, identity B's export 604 bytes without A's entries) | **PASS** |
| 17 | Export declined (OK on reset, Cancel on export) | no file; reset completes, holder keys 0, receipts 0, identity B's audit view empty | **PASS** |
| 18 | Export fails | reset not started | **NOT TESTED** in the browser; read from source |
| 19 | wallet-pwa suite after this change | 27 files, 313 tests passed; `tsc --noEmit` clean | PASS |

## 10. Addendum 2026-12-10 — export never starts the reset (owner review on #359)

**Finding (owner review of `18cc582`).** `downloadJson()` only starts the browser download and returns. The §9 flow then logged "saved" and started the reset. A download that is blocked or cancelled afterwards would have lost the audit history without the copy the user asked for. §9 case 18 had not covered this.

**Change.** The two `window.confirm` dialogs are replaced by `components/ResetWalletDialog.tsx`:
- **Export signed audit report** starts the download and only reports "Download started. The wallet cannot confirm that the file was saved…". It never deletes anything.
- After an export: **File checked – reset now**, **Export again**, **Reset without export**, **Cancel**.
- Only **File checked – reset now** and the explicit **Reset without export** delete. Without audit history there is no export step, only **Reset wallet** and **Cancel**.
- The dialog text states that the export is an optional copy of the history, not a backup, and cannot restore the wallet.

**Browser acceptance (2026-12-10, same runtime as §1, synthetic data, Playwright `download.cancel()` for the blocked download):**

| # | Case | Result | Verdict |
|---|---|---|---|
| 20 | Export, download cancelled | status "Download started…"; no reset: receipts present, 5 holder keys, 12 credentials, passkey 1, no enrollment screen; "Export again" offered | **PASS** |
| 21 | Export again, saved | file read before any reset: 8069 bytes, contains identity A's `POLICY_EVALUATED`, the liquor-store verifier and the report signature; wallet still unchanged | **PASS** |
| 22 | "File checked – reset now" | reset runs: receipts 0, holder keys 0, credentials 12 → 7 (fresh demo seed), enrollment screen; identity B's audit export 604 bytes without A's entries, consent export empty | **PASS** |
| 23 | Cancel | dialog closed; receipts, 5 holder keys, 12 credentials and A's audit export (8069 bytes) unchanged | **PASS** |
| 24 | "Reset without export" | reset runs without a download: receipts 0, holder keys 0, enrollment screen | **PASS** |
| 25 | Unit / component | `ResetWalletDialog.test.tsx` (7 cases incl. failed export → nothing deleted, export still available), App test for export-without-reset, the three existing App reset tests moved to the dialog; wallet-pwa 29 files, 331 tests passed; `tsc --noEmit` clean | **PASS** |

§9 case 18 ("export fails → reset not started") is now covered by the component test; in the browser, a cancelled download (case 20) is the realistic form of it.

## 11. Addendum 2026-12-30 — merged with the #340 reset hardening

`master` gained a reworked `resetWallet()` in #340 (`d9d7b34`): the wipe runs under the credential key-pair Web Lock, a reset that cannot take the lock fails as `ResetBlockedError`, and a partial wipe fails as `DeletionIncompleteError` ("Reset the wallet again to finish"). Merging it into this branch changes two statements above; the earlier rows stay as recorded for their SHA.

- **Structure:** #340's lock and error handling are kept. This branch adds to it: the audit-log instance is replaced together with the in-memory key state, before anything is deleted, and `wipeStores()` shreds **every** holder key with `deleteAllKeys()` (before and after the vault reset), not only the mdoc device-key pool. The mdoc pool is still deleted first, outside the error wrapper, as #340 requires.
- **§3 row 11 / §5:** a failed holder-key shred now rejects with `DeletionIncompleteError`, not `AggregateError('Wallet reset incomplete')`, and the wipe stops at the first failure instead of attempting every step. The audit log is still dropped. `wallet-reset-isolation.test.ts` asserts the new error name.
- **Test adapted:** #340's `deletion-alerts.test.tsx` confirmed the reset with `window.confirm`; it now confirms in this branch's reset dialog. The assertions (alert text, locked wallet) are unchanged.
- **Evidence (local, merge of `98c9d5c` with master `d9d7b34`, Node 22):** wallet-pwa 37 files, 410 tests passed; `tsc --noEmit` clean. Browser reproduction not repeated.

## 12. Addendum 2026-12-30 — automated review findings

Nine findings of the Entire review of `c9cb0fa` were checked against the code. All nine describe real behavior; one was solved differently than proposed (passkey, below). This changes statements in §10 and §11; those rows stay as recorded for their SHA.

- **Audit log and blocked reset (§11 "Structure").** The audit log is no longer replaced before the lock is taken. `ResetBlockedError` now keeps it. It is dropped at the end of a started wipe, also when that wipe fails, so entries written during the wipe go too. `initialize()` keeps the signing key pair of a retained log; otherwise the kept entries would fail signature verification after the next unlock. That signing key therefore stays in memory while the wallet is locked after a blocked reset.
- **One key deletion before the vault, inside the error wrapper (§11).** The separate mdoc pool deletion is gone, because `deleteAllKeys()` covers it. Every failure of a started wipe is now a `DeletionIncompleteError`.
- **Failed wipe and session state.** The UI now clears consent receipts, credential list and the other session state also when the wipe fails. The passkey registration is deliberately kept in that case: without it, the next start would offer enrollment and open the credentials that are still stored to whoever enrolls. The alert says so. After `ResetBlockedError` nothing is cleared.
- **Late audit entries.** The dialog compares the newest audit entry with the one it offered or exported. If the history grew, it deletes nothing and asks again. "Reset without export" stays an unconditional choice once an export was offered.
- **Dialog.** Now a native modal `<dialog>`: the browser keeps the page behind it inert and shows it above the lock screen. Focus starts on Cancel and returns to the opener; Escape cancels, except while a reset runs. Height is limited to the viewport and the dialog scrolls.

**Evidence (changes on top of `c9cb0fa`, Node 22, Vitest 4.1.12, Chromium 159.0.8154.112 headless, virtual authenticator, synthetic data):**

| # | Case | Result | Verdict |
|---|---|---|---|
| 26 | wallet-pwa suite, `tsc --noEmit`, ESLint | 37 files, 418 tests passed; clean; 0 errors (7 existing `any` warnings) | **PASS** |
| 27 | New service and App tests against the sources of `c9cb0fa` | the 4 tests for kept log, entry during the wipe, first key deletion failing and failed-wipe cleanup fail there | **FAIL → PASS** |
| 28 | Browser: Tab ×8 and Shift+Tab ×5 in the dialog opened from Settings, Tab ×8 after an export | focus only on dialog controls or the browser's own UI, never on Settings controls | **PASS** |
| 29 | Browser: viewport 568×260, and 740×360 after an export | dialog ends inside the viewport; Cancel reachable by scrolling | **PASS** |
| 30 | Browser: Escape | dialog closed, focus back on "Reset device wallet" | **PASS** |
| 31 | Browser: lock held by a second tab, reset from the lock screen, then retry after closing that tab | alert "nothing was deleted" after 5 s; retry reaches enrollment | **PASS** |
| 32 | Browser: failed wipe, late audit entry | — | **NOT TESTED** in the browser; component and App tests only |

**Still open:** a non-mdoc credential whose write is already running does not take the reset lock (§11 covers mdoc only). Whether such a write can land after the wipe was not tested.

## 13. Addendum 2026-12-30 — issuance that is running during a reset

**Question left open in §12:** can a non-mdoc credential that is being issued while the wallet is reset end up in the next wallet? **Yes, at `534773e`.** `fetchAndStoreSdJwtVc()` and `fetchCredentialBatch()` wait for the issuer and then use the storage the service holds at that moment. If the reset and the following start finish first, that is the storage of the next identity. The credential, its holder key and an audit entry were stored there.

**Change.** `WalletService` counts started wipes. An issuance remembers the count when it begins and stops with `WalletWasResetError` before it stores a credential or key, or writes an audit entry, once a wipe has started. This covers SD-JWT VC, batch, `addIssuedCredential` and mdoc imports. A write that is already on its way to the deleted database is refused by IndexedDB, because the deletion closes that connection. Taking the reset lock for these writes was rejected: it would hold the lock during a network request and would make non-mdoc credentials depend on Web Locks.

| # | Case (`reset-during-issuance.test.ts`, `fake-indexeddb`) | `534773e` | After fix | Verdict |
|---|---|---|---|---|
| 33 | SD-JWT VC, issuer answers after the new wallet is open | credential stored in the new wallet | rejected; new wallet and audit log unchanged | **FAIL → PASS** |
| 34 | Batch of two, same timing | both stored | rejected; no credential, no key | **FAIL → PASS** |
| 35 | Batch, reset before the first credential is written | not stored; browser error | same | PASS (both) |
| 36 | Batch, reset after the first credential is written | second one stored in the new wallet | rejected; no credential, no key | **FAIL → PASS** |
| 37 | wallet-pwa suite, `tsc --noEmit`, ESLint | — | 38 files, 422 tests passed; clean; 0 errors | PASS |

**NOT TESTED:** the same timing in a real browser, a running mdoc import across a reset in the same tab beyond the existing lock tests, and an issuance in a second tab. In a second tab the deletion closes the storage connection, so its credential write should be refused (read from source); a holder key written in the short gap after a stored batch credential could remain.

## 14. Addendum 2026-12-31 — self-review of the whole change against master

A read-only pass for security and one for the privacy and protocol invariants, over the diff of #359 at `0fd10eb` against master and every session store, module state and running operation it touches. **This is a self-review by the same agent that wrote §12 and §13, not an independent review.** It found six gaps:

| # | Gap at `0fd10eb` | Change | Evidence |
|---|---|---|---|
| 38 | `sessionStorage` `askmi_webauthn_session`, missing in the inventory of §4, survived the reset. If the policy sets a consent timeout above 0, the next person could approve a disclosure with the previous person's cached biometric proof. | removed on every started wipe | App test **FAIL → PASS** |
| 39 | A presentation waiting for the verifier during the reset stored its consent receipt for the new identity and replaced the enrollment screen with the open wallet. | One `WalletApp` instance per identity: a reset replaces it with its state, refs and `WalletService`. The receipt store outlives it, so the receipt is checked separately. | App test **FAIL → PASS** |
| 40 | The `X-AskMI-Session-Id` sent to verifiers stayed the same, so a verifier could link the old and the new identity. The entered birth date and a pending request also stayed in memory. | new instance, see 39 | App test for the session id **FAIL → PASS**; the rest follows from the replaced instance |
| 41 | After a blocked reset (§12 keeps the audit log), the activity history could be exported from the lock screen without unlocking. | no export on the lock screen; the dialog says to unlock first | component test |
| 42 | A second tab kept receipts, cached proof and the audit log of the old identity in its own memory (§7.3). | a finished reset tells the other tabs (`BroadcastChannel`), which clear their session data and reload | App test **FAIL → PASS**; browser: second tab reloaded, receipt key gone |
| 43 | Work ending after a blocked reset replaced the lock screen with the wallet UI. | the lock and enrollment screens are left only by an unlock or enrollment | App test **FAIL → PASS** |

**Browser (Chromium 159.0.8154.112, virtual authenticator, synthetic data):** the case left open in §13 was run with a batch issuance whose answer was held back until the new identity was enrolled. Wallet and holder-key stores then held exactly the entries of a fresh wallet. **PASS**

**Suite:** 38 files, 428 tests passed; `tsc --noEmit` clean; ESLint 0 errors.

**Rejected alternative for 39:** a guard in every handler. Handlers created on the first render stay in use after a reset, so each would need its own check, and new ones could miss it.

**Remains open:**
- `WebAuthnService.clearRegistration()` swallows a failure to open its database, so the reset would report success although the passkey link remains. Shared package, unchanged here.
- A browser without `BroadcastChannel`, or a tab the browser has frozen, keeps its old session data until it is reloaded, closed or resumed.
- Read from source, not reproduced, and older than #359: with configured opener origins, a request from the opener starts evaluation even while the wallet UI is locked. It should wait for the unlock.

## 15. Addendum 2026-12-31 — follow-up to §14

Entire reported two findings in `App.tsx` at `17f4ba2`. Their text was not readable from this environment, so the change was re-read independently; whether the gaps below are the reported ones is not confirmed.

| # | Gap at `17f4ba2` | Change | Evidence |
|---|---|---|---|
| 44 | The guard of case 43 stopped at the unlock click: while the biometric prompt was showing, work ending late still opened the wallet without a completed unlock. | only startup, unlock, enrollment and reset can leave a lock status, including the status shown during the prompt | App test **FAIL → PASS** |
| 45 | If the wipe succeeded but removing the passkey link failed, this tab kept the credentials, receipts and log of the old identity in the UI, and the other tabs were not told. §14 introduced this. | the UI state is cleared before the passkey step; the other tabs are told after every started wipe | App test **FAIL → PASS** |
| 46 | A second tab reloaded with its request still in the URL, so a request to the old identity could be evaluated for the new one. | the request is removed from the URL before the reload | App test **FAIL → PASS** |
