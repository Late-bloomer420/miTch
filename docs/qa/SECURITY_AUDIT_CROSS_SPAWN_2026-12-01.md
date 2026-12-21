# Critical cross-spawn advisory cleared — 2026-12-01

Base `f203034` (master after #320). Linux cloud container, Node `v22.22.0`, pnpm `10.34.9`.

## Finding

On 2026-12-01 the audit gate failed on PR #310. The cause was a newly published advisory, not that PR's change:

| Advisory            | Package             | Severity | Affected         | Path                                                                                               |
| ------------------- | ------------------- | -------- | ---------------- | -------------------------------------------------------------------------------------------------- |
| GHSA-ghv9-86vm-4v8m | `cross-spawn` 7.0.6 | critical | `>=7.0.0 <7.1.0` | `eslint>cross-spawn` (dev) and `mcp-server>@modelcontextprotocol/sdk>cross-spawn` (**production**) |

The advisory describes command injection on Windows when batch files are spawned. Because the
production-only audit also reports it, no exception may apply; the gate correctly denied.

## Change

The `pnpm.overrides` entry `"cross-spawn@>=7.0.0 <7.1.0": ">=7.1.0 <8"` resolves both paths to
`cross-spawn@7.1.2`. The lockfile diff touches only `cross-spawn`. The `<8` bound avoids a major
version jump.

## Verification

| Check                                         | Result                                 |
| --------------------------------------------- | -------------------------------------- |
| `pnpm audit --json`                           | critical 0, high 0; 1 moderate (below) |
| `pnpm audit --prod --json`                    | 0 findings                             |
| `node scripts/check-security-audit.mjs …`     | gate exit 0                            |
| `pnpm build`, `pnpm lint`                     | build ok; lint 13/13 tasks             |
| `@askmi/mcp-server` tests (uses the MCP SDK)  | 11/11                                  |
| `@askmi/evidence` tests (spawns subprocesses) | 38 passed, 1 skipped                   |

## Open (not gating)

- GHSA-qxr8-q827-836c, `glob` 14.0.2, moderate. The existing override pins `glob` to exactly
  14.0.2, and the patched release is 14.0.6. Moderate findings stay visible and do not block the gate.
  A separate dependency PR should raise the pin.

Audit counts are dated registry output. This is not a release-readiness claim.

## Follow-up — same day

The moderate `glob` finding above was cleared in a separate PR. The override
`"glob@>=9.0.0 <14.0.6": ">=14.0.6 <15"` resolves to 14.0.7. Afterwards both audits report
0 findings at every level; `rimraf` (the only consumer) still works, and build, test (49/49 tasks)
and lint (13/13) pass. The original observations above stay as recorded.
