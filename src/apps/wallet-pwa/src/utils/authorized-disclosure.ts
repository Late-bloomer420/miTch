import type { AuthorizationRequest } from '@askmi/oid4vp';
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

/** Claim names per requested field. Several names in one field are alternatives: any one answers it. */
export function requestedFields(request: AuthorizationRequest): string[][] {
  return request.presentation_definition.input_descriptors.flatMap(
    (d) => d.constraints?.fields?.map((f) => f.path.map((p) => p.replace('$.', ''))) ?? []
  );
}

/**
 * Requested claims the decision does not approve, for display.
 *
 * With `fields`, a name goes to `alternatives` instead of `extra` when every field that offers
 * it is already answered by an approved name: the verifier named it, but did not ask for it on
 * top. A name that is only proven (`age` next to `age >= 18`) stays in
 * the list, because its value was asked for and is not approved.
 *
 * A decision can ask for consent without authorizing any requirement, for example when the
 * verifier fingerprint does not match. Then `fields` is the only record of the request and
 * nothing in it is approved.
 *
 * This is a statement about the decision, not about what reaches the verifier: fields such
 * as the issuer are part of every credential, and a value can occur under another name.
 */
export function unapprovedClaims(
  capsule: Pick<DecisionCapsule, 'authorized_requirements'>,
  fields: readonly (readonly string[])[] = []
): { extra: string[]; alternatives: string[] } {
  const approved = new Set(approvedClaims(capsule));
  const requirements = capsule.authorized_requirements ?? [];
  const requested = requirements.length
    ? requirements.flatMap((r) => r.requested_claims ?? [])
    : fields.flat();
  const answered = new Set<string>();
  const open = new Set<string>();
  for (const field of fields) {
    const target = field.some((claim) => approved.has(claim)) ? answered : open;
    field.forEach((claim) => target.add(claim));
  }
  const extra: string[] = [];
  const alternatives: string[] = [];
  for (const claim of new Set(requested)) {
    if (approved.has(claim)) continue;
    (answered.has(claim) && !open.has(claim) ? alternatives : extra).push(claim);
  }
  return { extra, alternatives };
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
