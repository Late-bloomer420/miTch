# Reference — what code we have and what to reuse

Our other docs answer *what was decided* (ADRs, specs) and *what was checked* (`docs/qa/`, `CHANGELOG.md`).
This folder answers **what code exists, where it lives, who uses it, and which implementation to reuse**.
It is the reference layer in the sense of Diátaxis-style project docs (tutorials, how-to, reference, explanation).

Tracking issue: [#363](https://github.com/Late-bloomer420/miTch/issues/363).

## `capabilities.yaml`

One entry per capability. Every path and symbol was checked against the `verified_at` commit.
The catalog records facts about code. It does not certify security, completeness or standards
conformance. For that, follow the `evidence` and `decisions` links.

| Field | Meaning |
|---|---|
| `id` | Stable key; other entries refer to it (`use_instead`, `counterpart`) |
| `area` | `issuance`, `presentation`, `verification`, `keys-storage`, `policy`, `audit`, `test-helpers` |
| `status` | see below |
| `does` | What the code does, in one or two sentences, observed from the source |
| `code` | Defining file and symbol (function, class, const or method) |
| `used_by` | Files that call it outside tests (for test helpers: test files) |
| `tests` | Test files that exercise it (a list, not a coverage claim) |
| `decisions` / `evidence` | ADRs and plans / dated QA records |
| `history` | PRs that introduced or changed it |
| `use_instead` | The entry to reuse when this one is a second implementation |
| `open` | Linked issues or PRs; open questions stay marked as open |

| `status` | Meaning |
|---|---|
| `active` | Called from an app or a package an app uses |
| `divergent` | Active, but re-implements something another entry already does (see `use_instead`) |
| `unused` | Not imported by any app's production code (may still be used by tests, demos or other packages) |
| `prototype` | Confined to a prototype/PoC package |
| `test-helper` | Test-only code |

## Rules

1. **Before adding code**, search the catalog (and the code) for the capability. If an entry exists, reuse it or
   say in the PR why not.
2. **When you add, move or rename a capability**, update its entry in the same PR and set `verified_at` to the
   commit you checked.
3. The catalog does not decide which of two implementations survives. That is its own decision, linked under `open`.
4. CI runs `pnpm guard:capabilities` (`scripts/check-capability-catalog.mjs`). It fails when a listed file is gone,
   a `symbol` is no longer defined in its file, a `used_by` file no longer references the capability, or an entry
   breaks the schema above. Run it locally before pushing a catalog change. It checks code locations, not behaviour.

The first pass covers the core paths only (issuance, presentation, verification, keys and storage, revocation,
policy, audit, consent, test helpers). Package READMEs are step 3 of #363.
