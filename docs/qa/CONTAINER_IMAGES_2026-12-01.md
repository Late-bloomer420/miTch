# App container images build and start — 2026-12-01

PR #310 branch, head `04b4009` plus the changes below. Linux cloud container, Node `v22.22.0`,
pnpm `10.34.9`. No Docker daemon is available here, so each Dockerfile's builder stage was
replayed step by step in a fresh directory. The directory held only the files the Dockerfile
copies, without `node_modules` or `dist`. The runtime tree was then started with plain `node`.
The `container-smoke` workflow added in #310 is the authoritative image check.

## What the first CI run showed

The first `container-smoke` run (2026-12-01, head `04b4009`) failed for all three images.

- **Not the cause:** the pnpm pin. `corepack prepare pnpm@10.34.9` and `pnpm install
--frozen-lockfile` succeeded in each image ("Done in 2.7s using pnpm v10.34.9").
- **The cause:** older defects that had never been exercised, because no CI job had built these
  images before.

| #   | Defect                                                                                                                                                              | Effect                                                                              |
| --- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| 1   | Images built only the app (`pnpm --filter <app> build`), not the workspace packages it imports                                                                      | `tsc`: "Cannot find module '@askmi/shared-crypto'" (and others) in all three images |
| 2   | Runtime stage copied only the root `node_modules`; workspace packages and the app's own dependency links were missing                                               | The service could not load its workspace packages at start                          |
| 3   | Extensionless relative ESM imports in issuer-mock, verifier-backend and five packages they load (`connect`, `oid4vp`, `predicates`, `shared-types`, `verifier-sdk`) | `node dist/index.js` → `ERR_MODULE_NOT_FOUND`                                       |

## Changes

1. **Build with dependencies:** `pnpm --filter "<app>..." build` builds the app together with its
   workspace dependencies (all three Dockerfiles).
2. **Self-contained runtime tree:** `pnpm --filter <app> deploy --prod --legacy /prod` creates the
   production dependencies plus the built workspace packages (their `dist`, per each package's
   `files`). The runtime stage copies `/prod/node_modules`, `/prod/package.json` and the app's
   `dist` (issuer-mock, verifier-backend). The wallet still serves static files through nginx.
3. **Valid ESM imports:** 70 relative import specifiers now carry an explicit `.js` (or
   `/index.js`): 63 in the five packages, 7 in the two apps. Test files are unchanged. The repo
   made the same correction earlier for `shared-crypto` and `revocation-statuslist`. This changes
   no exported API.

## Verification

| Check                                                          | Result                                                                                                                |
| -------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| issuer-mock builder replay                                     | install, `…build` and `deploy` ok                                                                                     |
| issuer-mock runtime `node dist/index.js` (PORT 14000)          | `GET /health` → `{"status":"ok","keysReady":true}`                                                                    |
| verifier-backend builder replay                                | install, `…build` and `deploy` ok                                                                                     |
| verifier-backend runtime (PORT 13000, `ASKMI_TRUST_MODE=live`) | `GET /health` → `status: ok`; `POST /oid4vp-present` without a session → **400**                                      |
| wallet-pwa builder replay                                      | `tsc && vite build` ok; `dist/index.html` produced                                                                    |
| Repository, uncached                                           | `pnpm build --force` ok; `pnpm test --force` 49/49 tasks, 2659 passed, 0 failed; `pnpm lint` 13/13 (7 known warnings) |
| Guards                                                         | toolchain and audit gate tests 40/40, `guard:rebrand`, `guard:archived-imports`                                       |

## Limits

- **Not run here:** `docker build` and `docker run`. The `container-smoke` job in CI must confirm
  the images, including the nginx and Alpine runtime stages.
- **Known warning:** verifier-backend's `package.json` has no `"type"`. Node 22 detects the ESM
  syntax and prints a `MODULE_TYPELESS_PACKAGE_JSON` warning; startup is not affected.
- **No claims:** this is not a production, release or compliance claim. The images are
  development/evaluation artifacts.
