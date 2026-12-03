# ARCH-02 wallet authorization verification, 3 December 2026

The local candidate was tested at commit `24d538ee31d135797f961277d06ebbf69aa0a940`, based on master `262f56357199af93f7879e153aa6e5e96fcbc81e`. Runtime was Node `v24.22.3`, pnpm `10.34.9`, and Vitest `4.1.12` in the wallet PWA's jsdom test environment.

| Case | Online SD-JWT raw reads / builder calls | Proximity mdoc raw reads / builder calls |
| --- | --- | --- |
| DENY | 0 / 0 | 0 / 0 |
| Unresolved PROMPT | 0 / 0 | 0 / 0 |
| Missing selection | 0 / 0 | 0 / 0 |
| Empty selection | 0 / 0 | 0 / 0 |
| Empty selected ID | 0 / 0 | 0 / 0 |
| Credential-ID mismatch | 0 / 0 | 0 / 0 |
| Verifier mismatch | 0 / 0 | 0 / 0 |
| Nonce mismatch | 0 / 0 | 0 / 0 |
| ALLOW with matching selection | 1 / 1 | 1 / 1 |

On ALLOW, the online path read only `arch02-sdjwt` and passed its stored token, the authorized `isOver18` claim name, holder key, verifier, and nonce to the SD-JWT builder. The proximity path read only `mdoc-mdl-001` and passed its mdoc with only the authorized `family_name` element to the DeviceResponse builder. A separate online PROMPT test recorded zero reads and zero calls for approval of the wrong decision ID, then one selected read and one builder call after approval of the matching decision.

The 19 boundary cases spy on `SecureStorage.load` and both presentation builder entry points. They use synthetic decision capsules and replace the builders to inspect their inputs. Existing tests also exercise proximity's policy routing and audit, and the online authorized-claim intersection with the real policy engine and SD-JWT implementation. The blocked proximity case produces a policy audit event and rejects the presentation.

## Verification results

- `corepack pnpm install --frozen-lockfile` succeeded.
- `corepack pnpm --filter '@askmi/wallet-pwa^...' -r --workspace-concurrency=2 build` succeeded for wallet dependencies.
- `corepack pnpm --filter @askmi/wallet-pwa test` passed 308 tests across 25 files.
- `corepack pnpm --filter @askmi/wallet-pwa test src/__tests__/WalletService.test.ts src/__tests__/authorized-disclosure.test.ts --reporter=verbose` passed 93 tests, including the 19 boundary cases.
- `corepack pnpm --filter @askmi/wallet-pwa build` succeeded. Vite reported the existing mdoc dynamic import and bundle size warnings.

This is candidate evidence. The portfolio outcome requires a dated rerun of both flows on one identified master commit. Browser E2E and real proximity device authentication require separate verification.

[ARCH-02 and global acceptance](../03-architecture/ARCHITECTURE_DECOUPLING.md)
