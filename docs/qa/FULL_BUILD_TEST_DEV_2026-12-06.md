# miTch master verification, 6 December 2026

Tested clean master `50a278a415d15d9542c772ebbac24d9fbda915e9` on Linux with Node 22.23.5, pnpm 10.34.9, Vitest 4.1.12, an 8 GiB cgroup memory limit and a two-CPU quota. The checkout included all 37 workspace projects. Build, test and lint used the repository's root scripts, which exclude `@askmi/poc-hardened`.

| Command | Observed result |
| --- | --- |
| `pnpm install --frozen-lockfile` | Completed in 8.4 seconds using a fresh checkout and a local pnpm store |
| `pnpm build --concurrency=2` | 31 of 31 Turbo tasks passed, zero cached |
| `pnpm test --concurrency=2` | 49 of 49 Turbo tasks passed, including 17 cached prerequisites. The 31 Vitest suite summaries reported 2,678 passed and one skipped in the evidence package. Wallet PWA passed 308 tests. |
| `pnpm lint --concurrency=2` | 13 of 13 tasks passed. Wallet ESLint reported seven warnings and zero errors. |

## Development servers

Each app ran through its filtered pnpm dev script. The probes ran sequentially, then stopped each process.

| App | Result |
| --- | --- |
| Issuer mock, port 3005 | Health reported OK with keys ready. Metadata contained the issuer, credential endpoint and supported credentials. JWKS contained one P-256 key without the private parameter `d`. |
| Verifier backend, port 3004 | Health reported OK. Posting to `/oid4vp-present` without a session returned HTTP 400 and `MISSING_SESSION_ID`. |
| Wallet PWA, port 5174 | HTTPS returned HTTP 200 and AskMI HTML. The probe trusted the locally generated Vite certificate. |

## Strict verifier binding

At the same SHA, `pnpm --filter @askmi/policy-engine exec vitest run src/__tests__/engine-security-paths.test.ts -t strictVerifierBinding` passed all 28 selected cases. The suite covers exact host and port, mismatched hosts and ports, encoded ports, DID paths, IDN normalization, uppercase and trailing-dot hosts, and rejection of non-web DIDs under strict mode. The full policy-engine suite also passed.

The fix for [#238](https://github.com/Late-bloomer420/miTch/issues/238) shipped in [#275](https://github.com/Late-bloomer420/miTch/pull/275) at `0316d57`. Authenticated verifier identity remains tracked in [#183](https://github.com/Late-bloomer420/miTch/issues/183). Legacy URL intake, endpoint/verifier binding and explicit user consent remain tracked in [#239](https://github.com/Late-bloomer420/miTch/issues/239).

These observations cover the development configuration at the stated master revision. The paired VeriCred pilot runs on separate draft branches. Physical iPhone scans and real proximity DeviceAuth require device evidence.
