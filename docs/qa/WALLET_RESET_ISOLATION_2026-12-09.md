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

1. **Owner decision — audit retention at reset.** The in-memory audit trail of identity A is now discarded at reset without an export prompt. That is the privacy-preferring default, but a user may want their own history first. Option: offer "Download signed audit report" in the reset dialog. Not implemented, because it is a retention decision (#357: "do not change retention silently").
2. **Logical, not physical, erasure.** IndexedDB `clear()` and `deleteDatabase` remove records logically. The browser may keep bytes on disk until compaction. Holder keys are non-extractable `CryptoKey`s, which limits but does not remove this risk. No crypto-shredding claim is made.
3. **Other tabs.** `sessionStorage` is per tab. A second open wallet tab keeps its own receipt copy until it is closed. Not tested.
4. **OS passkey.** Remains until the user deletes it in the platform's password manager. The text now says so; the wallet does not claim removal.
5. **Tier-2/external outputs** (verifier-side records, anchors) are outside this check and tracked under #172.

## 8. Learning summary

- A "reset" is only as complete as the inventory behind it. The vault was cleared correctly, but three side stores added later (holder keys for batch issuance, the receipt store, the in-memory audit log) were never connected to the reset path. Each new identity-bound store needs a reset hook and a regression test when it is introduced.
- A reload hid one defect (the audit log) and not the others. Testing only "after reload" would have under-reported the problem. The same-tab path is the realistic one.
- Deleting data and destroying keys are different guarantees. The browser gives us logical deletion; anything stronger needs a key hierarchy designed for crypto-shredding.
