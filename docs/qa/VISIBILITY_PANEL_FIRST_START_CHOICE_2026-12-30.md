# Visibility panel: first-start choice and persisted answer — #403

**Tracks:** #220 (visibility panel, merged in #346). **PR:** #403.
**Branch:** `feat/visibility-panel-consent`. **Verified at:** `3305e2f` on 2026-12-30.
**Runtime:** Node v22.23.5, pnpm 10.34.9, Linux container, vitest with jsdom.

## 1. What changed

- On the start screens the panel first asks "Show it on the start screens?" with two equal buttons.
  Nothing is read before the answer. Settings never asks.
- **New persisted value:** `localStorage` key `askmi.visibilityPanelChoice`, value `shown` or `hidden`.
  Nothing else is written. The signal values are never persisted.
- **Legacy fallback:** if the new key is absent, `askmi.visibilityPanelDismissed === '1'` is read as
  `hidden`. The legacy key is never written any more. If storage is blocked, the panel asks again on
  each start and reads nothing before the answer.
- `utils/visible-signals.ts`: separate `short` user-agent field; `sensitive` on the display row only
  when reduced motion or more contrast is on. No new browser signal is read.
- Design note updated: `docs/superpowers/specs/2026-10-27-pre-login-visibility-panel-design.md` (G1, G5).

## 2. Commands and results (at `3305e2f`)

| Command                                                                                                        | Result                            |
| -------------------------------------------------------------------------------------------------------------- | --------------------------------- |
| `npx vitest run` in `src/apps/wallet-pwa`                                                                      | 34 files, 404/404 passed          |
| `npx vitest run src/__tests__/VisibilityPanel.test.tsx src/__tests__/visible-signals.test.ts src/App.test.tsx` | 3 files, 66/66 passed             |
| `npx tsc --noEmit -p .` in `src/apps/wallet-pwa`                                                               | no errors                         |
| `npx eslint src/apps/wallet-pwa/src`                                                                           | 0 errors, 7 pre-existing warnings |
| `pnpm --filter wallet-pwa build`                                                                               | success                           |
| `pnpm guard:capabilities`                                                                                      | 24 catalog entries match the code |

Covered by tests: question shown before anything is read and no storage written; equal buttons;
yes and no are remembered across a remount; the legacy dismissed flag suppresses the question;
Settings never asks, even after no; no network call; `sensitive` only with an accessibility
preference; `short` without the full user-agent string.

## 3. Not verified

- No real browser run (Playwright) and no reload check of the stored choice outside jsdom.
- No test with blocked `localStorage` in a real private-mode browser; the jsdom tests only cover the
  code path that catches the error.
- No test with real users. Whether the question is understood is untested.
- No full `pnpm test` / `pnpm lint` over all packages; CI is the record for those.
- This is not a security PASS: it records that the changed paths behave as tested, in jsdom.
