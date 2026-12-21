# QA Evidence Records — Index

> **New scoped record:** [PCC_LEARNINGS_REPO_AUDIT_2026-10-14.md](PCC_LEARNINGS_REPO_AUDIT_2026-10-14.md) records open active HTTP, single-use, CI and evidence boundaries. Task status stays in the backlog/issues. The record supplements existing evidence; characterization acceptance does not prove a fix.

> **Rolle:** Dated, point-in-time **evidence records** (Beweis-Snapshots). Each file captures
> verification done *on its date* — they are **not** authoritative task-tracking and are not kept
> current. For "what is done / open" see [`../BACKLOG.md`](../BACKLOG.md); for the operational
> health snapshot see [`../../STATE.md`](../../STATE.md).
>
> **Reading rule:** treat every record as true *as of its date* only. Later evidence qualifies the same claim/path/profile where it differs; unrelated earlier results remain evidence for their recorded scope. Do not cite these as current state.

## Records

| File | Date | What it evidences |
|---|---|---|
| [`WALLET_RECOVERY_RC_2026-06-04.md`](WALLET_RECOVERY_RC_2026-06-04.md) | 2026-06-04 | Wallet recovery RC QA run (full-suite evidence baseline). |
| [`PILOT_FLOW_RERUN_2026-06-04.md`](PILOT_FLOW_RERUN_2026-06-04.md) | 2026-06-04 | Pilot demo flow re-run record. |
| [`MIT-10-demo-evidence.md`](MIT-10-demo-evidence.md) (+ `MIT-10-wallet.png`) | 2026-06-04 | MIT-10 local demo flow re-run, with wallet screenshot. |
| [`BIG_AUDIT_CONSTANTS_CONTRACTS_2026-06-04.md`](BIG_AUDIT_CONSTANTS_CONTRACTS_2026-06-04.md) | 2026-06-04 | Big-audit slice: constants & contracts review. |
| [`BIG_AUDIT_SCENARIO_FIXTURES_2026-06-04.md`](BIG_AUDIT_SCENARIO_FIXTURES_2026-06-04.md) | 2026-06-04 | Big-audit slice: demo-scenario fixtures (S2-04). |
| [`BIG_AUDIT_STATUSLIST_FIXTURES_2026-06-04.md`](BIG_AUDIT_STATUSLIST_FIXTURES_2026-06-04.md) | 2026-06-04 | Big-audit slice: StatusList test fixtures (S2-05). |
| [`CAPSULE_SIG_ROOTCAUSE_2026-06-18.md`](CAPSULE_SIG_ROOTCAUSE_2026-06-18.md) | 2026-06-18 | Root-cause + resolution of the "capsule signature verification failures" (AskMI↔miTch rebrand AAD drift, not a crypto defect). |
| [`SECURE_1_FINDINGS_REGISTER.md`](SECURE_1_FINDINGS_REGISTER.md) | 2026-07-13 | SECURE-1 sprint: full findings register (22 findings — 6 fix + F-14 real cred-sig verification + 7 documented-residual + 9 not-a-bug) with per-finding rationale and GAP-3 branching taxonomy. |
| [`SECURE_1_GAP_CLOSURE_2026-07-13.md`](SECURE_1_GAP_CLOSURE_2026-07-13.md) | 2026-07-13 | SECURE-1 gap-closure QA evidence: per-fix commits + tests, GAP-3 guard result + honesty boundary, GAP-2 reconciliation, verified final validation (46/46 turbo tasks, 0 errors/7 pre-existing warnings, guard passed). |
| [`ADOPT_0AB_LIVE_VERIFICATION_2026-07-17.md`](ADOPT_0AB_LIVE_VERIFICATION_2026-07-17.md) | 2026-07-17 | Live ADOPT-0a/0b real credential path verification: issuer-mock issues `vc+sd-jwt`, wallet presents stored credential with selective disclosure, verifier resolves issuer key via trust list/JWKS; records known gaps. |
| [`L2_ANCHOR_HONEST_STATUS_2026-11-18.md`](L2_ANCHOR_HONEST_STATUS_2026-11-18.md) | 2026-11-18 | Audit-log L2 anchor client reports mocked submissions as `mocked` and unchecked verifications as `unverifiable` (SECURE-1 F-05/F-06 mitigation, PR #297). Not a closure: no real anchoring exists; open work #294–#296. SECURE-1 records unchanged. |
| [`SECURITY_AUDIT_GATE_2026-11-20.md`](SECURITY_AUDIT_GATE_2026-11-20.md) | 2026-11-20 | High/critical audit gate at `8dd7f3e` with an empty exceptions file: 0 findings, 36/36 gate tests, synthetic high finding denied; stale npm lockfiles removed. Lists two supply-chain follow-ups; same-day addendum fixes them (pnpm pinned, Node 22 images, frozen install, CI guard) and gives the CRA reference. Not a release-readiness or compliance claim. |
| [`FULL_BUILD_TEST_DEV_2026-11-21.md`](FULL_BUILD_TEST_DEV_2026-11-21.md) | 2026-11-21 | Full uncached build (31/31), test (49/49; 2659 passed, 0 failed) and lint at `b00eb14`; issuer-mock, verifier-backend and wallet-pwa started and probed (health, metadata, fail-closed 400, JWKS without private key). Credential flow and browser smoke not re-run. Not an RC report. |
| [`AGE_VERIFIER_BASELINE_COMPARISON_2026-11-23.md`](AGE_VERIFIER_BASELINE_COMPARISON_2026-11-23.md) | 2026-11-23 | #326 baseline: EU age verification profile vs official EUDI verifier endpoint v0.12.0 vs IDV list prices vs miTch verifier-demo; local timings and registration-certificate probes. No full verified presentation; not buyer evidence. |
| [`SECURITY_AUDIT_CROSS_SPAWN_2026-12-01.md`](SECURITY_AUDIT_CROSS_SPAWN_2026-12-01.md) | 2026-12-01 | New critical `cross-spawn` advisory (GHSA-ghv9-86vm-4v8m, also on a production path) cleared by a `<8`-bounded override to 7.1.2; gate passes, MCP/evidence tests green. One moderate `glob` finding left open. |
| [`CONTAINER_IMAGES_2026-12-01.md`](CONTAINER_IMAGES_2026-12-01.md) | 2026-12-01 | First container-smoke run found three never-exercised image defects (workspace deps not built, runtime tree incomplete, extensionless ESM imports). Fixed in #310; builder stages replayed without Docker; issuer and verifier runtime trees start (health ok, fail-closed 400). CI image run authoritative. |
| [`SDK_ASSURANCE_ESCROW_STATUS_2026-12-04.md`](SDK_ASSURANCE_ESCROW_STATUS_2026-12-04.md) | 2026-12-04 | `oid4vp-verifier` returns a typed `assurance` level and refuses `skipNonceCheck` outside test mode (#347); escrow backup reports `NOT_CONFIGURED`/`UPLOADED`/`VERIFIED` (#349). Default crypto-off and mdoc trust default (#348) unchanged. |
| [`HEURISTIC_AUDIT_MARKER_2026-12-01.md`](HEURISTIC_AUDIT_MARKER_2026-12-01.md) | 2026-12-01 | #245 / PR #344: heuristic tracker detections are persisted on `IDENTITY_ACCESS_DETECTED` audit entries with `heuristic: true` + `confidence`; observed detections carry neither. UI labels heuristic entries as guesses in DataFlow, Consent Manager and audit feed (`b9ede52`; data-flow 146/146, wallet-pwa 315/315); export path traced from code. Records the lockfile CI incident. Service is still a mock; UA-derived entries are still written. |
| [`PRIVACY_AND_WORKFLOW_HARDENING_2026-12-20.md`](PRIVACY_AND_WORKFLOW_HARDENING_2026-12-20.md) | 2026-12-20 | Removed third-party Google Fonts CDN requests and unused CSP font origins from `site/index.html`, pinned remaining workflow actions in `ci-security.yml` and `container-smoke.yml` to 40-char commit SHAs, added repo-wide SHA pin + zero-CDN regression guards, Chromium outbound/CSP audit, and 3/3 mutation checks. |
| [`LEGACY_WALLET_DECOMMISSION_2026-12-19.md`](LEGACY_WALLET_DECOMMISSION_2026-12-19.md) (+ `LIVE_BROWSER_REVIEW_2026-12-19_confirmed.png`, `LEGACY_WALLET_DECOMMISSION_2026-12-19_cleanup.png`) | 2026-12-19 | Live browser review of Worker (`3f5fbfa`), dedicated Wallet (`askmi-wallet.pages.dev`), and Pages demo, plus decisions, local unit/Chromium/mutation verification for retiring legacy `/miTch/wallet/` on `github.io` (PR-D Part 2, S2). Post-merge live Pages run still required. |

| [`ANCHOR_AND_DISCLOSURE_POST_MERGE_2026-12-11.md`](ANCHOR_AND_DISCLOSURE_POST_MERGE_2026-12-11.md) | 2026-12-11 | Re-check on master `4696bce` of the L2 anchor honest status (#297) and strict SD-JWT disclosure validation (#288): audit-log 37, oid4vp 102 tests passed, collision tests mutation-checked, lenient `extractDisclosedClaims` gone. Lists the two failing `did.test.ts` tests (#377), the undocumented owner sign-off for `verifyAnchor()` and open anchor work. Not a closure of F-05 / F-06. |

_Sighting (H-10): index added 2026-06-24; all entries confirmed as dated evidence records, none acting as task-tracking._
