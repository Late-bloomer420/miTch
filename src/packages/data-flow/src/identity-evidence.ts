/**
 * #245 / #344: how an IDENTITY_ACCESS_DETECTED entry may be presented.
 *
 * - `heuristic`: the entry carries `heuristic: true` — a guess (e.g. UA sniffing), not an observation.
 * - `marked`: the entry carries an explicit `heuristic: false` — written after #245 by a
 *   non-heuristic detection method; shown with the established wording.
 * - `unverified`: no marker at all. Entries recorded before #245 look like this; they may be
 *   heuristic guesses, so they must not be presented as observed accesses. Signed historical
 *   entries are classified at display time only, never rewritten.
 */
export type IdentityEvidence = 'heuristic' | 'marked' | 'unverified';

export function identityEvidence(metadata: { heuristic?: unknown } | null | undefined): IdentityEvidence {
  if (metadata?.heuristic === true) return 'heuristic';
  if (metadata?.heuristic === false) return 'marked';
  return 'unverified';
}

export function countIdentityEvidence(
  accesses: ReadonlyArray<{ heuristic?: unknown }> | null | undefined
): Record<IdentityEvidence, number> {
  const counts: Record<IdentityEvidence, number> = { heuristic: 0, marked: 0, unverified: 0 };
  for (const access of accesses ?? []) counts[identityEvidence(access)] += 1;
  return counts;
}
