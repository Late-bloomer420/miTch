# AskMI repository ecosystem

First recorded 2026-08-19 on the #141 branch; carried to `master` on 2026-10-25. The related-repository roles below are intended dispositions, not completed actions.

## Canonical repository

[`Late-bloomer420/miTch`](https://github.com/Late-bloomer420/miTch) is the canonical active AskMI implementation and source of truth for product code, packages, current documentation, security fixes, and releases.

The repository name remains `miTch` for compatibility. The canonical product and package brand is **AskMI** / `@askmi/*`.

## Related repositories

Related repositories are not automatically production components of AskMI. Their README should point here and state one of these roles before reuse:

| Repository | Intended disposition |
|---|---|
| `M.I.T.C.H.` | Historical concept/agent-orchestration exploration; archive or mark historical after salvaging unique design material. |
| `mitch-temp` | Historical predecessor; archive and redirect to the canonical repository. |
| `miTch-Transparency-Layer` | Separate experimental browser-extension prototype; keep separate only with an explicit experimental integration contract. |
| `miTch---Policy-Enforcement-Layer` | Placeholder/historical repository; archive and redirect. |
| `mi.login` | Private scratch/orphan repository; review privately, then either migrate unique work or archive. |
| `askmi-dev/vericred` | Active, separately released credential issuer (OID4VCI, SD-JWT VC, Token Status List, `did:web`). Keep separate. It overlaps functionally with `oid4vci`, `mock-issuer` and `revocation-statuslist` here but shares no files. Its `package.json` declares `@askmi/shared-crypto`, `@askmi/shared-types` and `@askmi/revocation-statuslist`, yet nothing in its `src/` imports them (observed 2026-12-16): either consume them or drop the declarations. |
| `askmi-dev/askmi-control` | Operations dashboard that watches this repository and VeriCred through the GitHub API. Keep separate; it is tooling, not a product component. |
| `askmi-dev/askmi-workspace` | Private coordination workspace (routing of work items to miTch or VeriCred). Keep separate and private so private context stays out of public repositories. |
| `askmi-dev/ssi-sdk` | Unmodified fork of the unmaintained Go `ssi-sdk`; reference only, no shared code. Candidate to archive or delete. |
| `Late-bloomer420/mitch-conductor` | Empty repository without commits (observed 2026-12-16). Delete or record its purpose here. |

Two GitHub owners are involved: `Late-bloomer420` (this repository, `M.I.T.C.H.`, `miTch-Transparency-Layer`, `mitch-conductor`) and `askmi-dev` (VeriCred, AskMI Control, the workspace and the `ssi-sdk` fork). Roles in one line: VeriCred issues, AskMI (this repository) mediates and presents, the Transparency Layer observes, AskMI Control monitors.

The rows for VeriCred, AskMI Control, askmi-workspace, `ssi-sdk` and `mitch-conductor` record a read-only look at those repositories' default branches on 2026-12-16 (file lists, READMEs, manifests, blob-hash comparison with this repository). They are observations about other repositories at that date, not verifiable from this repository; re-check the repository itself before relying on a row. At that date no tracked file besides `LICENSE` was byte-identical to one here.

Archiving, changing descriptions, or closing repositories is an external action and must be performed only after maintainer review.

## Open-PR disposition (historical)

The open-PR disposition recorded here on 2026-08-19 (#141) is mostly settled: #105 and #139 are closed, #130 and #138 are merged, and #141's code hardening landed through #195. #129 and #140 were still open on 2026-10-25. Current PR state lives on GitHub, not in this file.

## Consolidation rule

New AskMI product work belongs in the canonical monorepo unless it has an explicit reason to be independently versioned, released, secured, and maintained. Design experiments should be labelled experimental and must not create competing product truth sources.
