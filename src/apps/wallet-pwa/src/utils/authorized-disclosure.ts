import type { DecisionCapsule } from '@askmi/shared-types';

/**
 * API-02: the claim names a presentation may disclose.
 *
 * The policy engine's DecisionCapsule is the only authority for disclosure.
 * The verifier's request may ask for more; those extra claims are never
 * disclosed. The result is the union of `allowed_claims` over all authorized
 * requirements, intersected with what the verifier actually requested
 * (never disclose something nobody asked for).
 *
 * Fail-closed: a missing capsule, a DENY verdict or an empty intersection
 * returns an empty list, and the caller must not present.
 */
export function authorizedDisclosureClaims(
  capsule: Pick<DecisionCapsule, 'verdict' | 'authorized_requirements'> | null | undefined,
  requestedClaimNames: readonly string[]
): string[] {
  if (!capsule || (capsule.verdict !== 'ALLOW' && capsule.verdict !== 'PROMPT')) return [];
  const allowed = new Set(
    (capsule.authorized_requirements ?? []).flatMap((req) => req.allowed_claims ?? [])
  );
  const out: string[] = [];
  for (const name of requestedClaimNames) {
    if (allowed.has(name) && !out.includes(name)) out.push(name);
  }
  return out;
}

/**
 * Fields every SD-JWT presentation carries in the clear: registered claims of
 * the issuer JWT and of the Key Binding JWT. Selective disclosure cannot
 * withhold them once the issuer put them there.
 */
const ALWAYS_VISIBLE_FIELDS: ReadonlySet<string> = new Set([
  'iss', 'sub', 'aud', 'exp', 'nbf', 'iat', 'jti', 'vct', 'vct#integrity', 'cnf', 'status',
  '_sd', '_sd_alg', 'nonce', 'sd_hash',
]);

/** Top-level field a requested claim path points into: `status.status_list` → `status`. */
function topLevelField(path: string): string {
  return path.replace(/^\$?\.?(\[['"]?)?/, '').split(/[.[\]'"]/)[0];
}

/**
 * Claim names the verifier asked for as raw values and does not get: requested,
 * but neither allowed for disclosure nor answered by a proof, in any requirement.
 * Display only. Where we cannot be sure, we say nothing: a requirement without
 * `requested_claims` contributes nothing, and always-visible credential fields
 * are never reported as held back.
 */
export function heldBackClaims(
  capsule: Pick<DecisionCapsule, 'authorized_requirements'>
): string[] {
  const requirements = capsule.authorized_requirements ?? [];
  const disclosed = new Set(requirements.flatMap((req) => req.allowed_claims ?? []));
  const proven = new Set(requirements.flatMap((req) => req.proven_claims ?? []));
  const requested = requirements.flatMap((req) => req.requested_claims ?? []);
  return [...new Set(requested)].filter((name) => {
    const field = topLevelField(name);
    return (
      !disclosed.has(name) &&
      !disclosed.has(field) &&
      !proven.has(name) &&
      !ALWAYS_VISIBLE_FIELDS.has(field)
    );
  });
}

/** Authorize a single stored credential for this presentation before opening its payload. */
export function authorizeStoredPresentation(
  capsule: DecisionCapsule | null | undefined,
  request: {
    credentialId: string;
    verifierId: string;
    nonce: string;
    requestedClaims: readonly string[];
    approvedDecisionId?: string;
    presenceProof?: string;
  }
): string[] {
  if (
    !capsule ||
    !request.credentialId.trim() ||
    !request.verifierId ||
    !request.nonce ||
    capsule.verifier_did !== request.verifierId ||
    capsule.nonce !== request.nonce ||
    !(Date.parse(capsule.expires_at) > Date.now()) ||
    (capsule.verdict !== 'ALLOW' &&
      (capsule.verdict !== 'PROMPT' ||
        !request.approvedDecisionId ||
        request.approvedDecisionId !== capsule.decision_id)) ||
    ((capsule.requires_presence || capsule.risk_level === 'HIGH') && !request.presenceProof)
  ) {
    return [];
  }
  const requirements = capsule.authorized_requirements ?? [];
  if (
    requirements.length === 0 ||
    requirements.some((requirement) => requirement.selected_credential_id !== request.credentialId)
  ) {
    return [];
  }
  return authorizedDisclosureClaims(capsule, request.requestedClaims);
}
