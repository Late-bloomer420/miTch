# Public demo Age Boolean QA — 2026-12-13

Scope: draft changes against master `7d3cb4771e5409a328121830380ac1d6e175cb98`; Linux/Node
24.24.0, pnpm 10.34.9, fictional data and throwaway keys only. The exact
remote head for these results is recorded in the accompanying PR.

- `pnpm --filter @askmi/live-api-worker test` (36 passed): real signatures through the
  bundled issuer, Connect and verifier in a local Worker harness. Adult
  confirmed; minor (signed false) not eligible; revoked, absent disclosure and
  legacy-profile proof not verifiable; cancel without credential. The signed
  issuer payload and sent disclosures were decoded, and structured log field
  names and removal of the issuance scenario code were asserted. The real
  public page proof runner was also run in a Node VM against the Worker for
  each of the four synthetic scenarios (no real browser or network).
- `pnpm --filter @askmi/connect test` (66 passed): compatibility/regression coverage.
- `pnpm --filter @askmi/wallet-pwa test` (336 passed): profile selection, removed fallback,
  and wallet credential intake/selection regressions. The Wallet service
  test uses a mock issuer reply; Worker signature checks are separate.
- `node --test site/tests/*.mjs` (11 passed): direct route preset/Boolean policy, cancellation,
  strict handoff origins, and explicit success evidence.
- `pnpm --filter @askmi/live-api-worker lint`, `pnpm guard:capabilities` and
  the dedicated-origin Wallet production configuration build.

Not established: hosted build pairing, live Worker rollout, live HTTP headers at
the dedicated Wallet origin, real-phone QR, platform logs, and government eID
interoperability. The Wallet address returned HTTP 503 from the check
environment and the GitHub Wallet deployment workflow had no runs.
No deploy, live handoff switch, or statement of production approval.

## Follow-up: Wallet window and browser simulation

On top of draft head `7ab55cb3be92877db1fa65eef029d9d6c2bf521c` (same
Node/pnpm runtime), the UI now separates a QR Wallet handoff from the
browser taking the Wallet's role. The Wallet labels only the current window.
Both paths use fictional data. The visible test report is not a trace of
network, proxy, or platform retention.

- Worker 36/36, including the four actual page-runner scenarios in the VM.
- Wallet 338/338, including window-mode inputs and manifest scope.
- Site 12/12, including test-report field disclosure; capability guard passed.
- Built both `/` and `/miTch/wallet/` production variants. Verified the manifest
  link and built manifest/icon artifact in each. Still not proof that iOS
  installs or routes the Camera scan to the standalone window.
- As checked externally, the dedicated Wallet returned 503 and the legacy
  Worker reported `9a7e0af`. No live change or physical phone test performed.

## Rollout order and compatibility gate

1. Deploy the dedicated Wallet from the merged revision. Confirm the canonical
   URL, served app and security headers; do not route sessions there before this.
2. Deploy the Worker. Only `age-over-18-v1` is routed to the dedicated Wallet.
   Numeric sessions from the old public frontend still point to the legacy
   Pages wallet during the transition. No proof is downgraded.
3. Deploy GitHub Pages last. The workflow refuses to publish unless the live
   Worker advertises the expected Boolean contract, session store and key status,
   and the dedicated Wallet advertises the same profile and passes its header
   checks. The gate uses read-only requests, not live proof/session identifiers.
4. Verify the served site and the four fictional verdicts. For a live regression,
   hold Pages publication; if the Worker already changed, use the previously
   approved Cloudflare deployment only if compatible with the storage migration.
   Do not roll back the database or disable protection rules.
5. The iPhone Camera test is a separate physical-device acceptance check.

The release guard was checked against matching and mismatched fixtures and
refused publication against the old live Worker even though /health was HTTP 200.
No new service or dependency is required.
