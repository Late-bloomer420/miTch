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

/** Claims the decision allows or answers with a proof, for any of its credentials. */
export function approvedClaims(
  capsule: Pick<DecisionCapsule, 'authorized_requirements'> | null | undefined
): string[] {
  return [
    ...new Set(
      (capsule?.authorized_requirements ?? []).flatMap((r) => [
        ...(r.allowed_claims ?? []),
        ...(r.proven_claims ?? []),
      ])
    ),
  ];
}

/**
 * Requested claims the decision does not approve, for display.
 *
 * This is a statement about the decision, not about what reaches the verifier: fields such
 * as the issuer are part of every credential, and a value can occur under another name.
 */
export function unapprovedClaims(
  capsule: Pick<DecisionCapsule, 'authorized_requirements'>
): string[] {
  const approved = new Set(approvedClaims(capsule));
  const requested = (capsule.authorized_requirements ?? []).flatMap(
    (r) => r.requested_claims ?? []
  );
  return [...new Set(requested)].filter((claim) => !approved.has(claim));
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
