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

/** `$.status.status_list` → `['status', 'status_list']`; `$` (the whole credential) → `[]`. */
function pathSegments(path: string): string[] {
  return path.split(/[.[\]'"]+/).filter((segment) => segment !== '' && segment !== '$');
}

/** Same claim, or one is a part of the other. `*` matches any name. */
function overlaps(a: string, b: string): boolean {
  if (a === b) return true;
  const [x, y] = [pathSegments(a), pathSegments(b)];
  return x
    .slice(0, y.length)
    .every((segment, i) => segment === y[i] || segment === '*' || y[i] === '*');
}

/** Whether `path` names something that `fields` really holds (own properties only). */
function holds(fields: unknown, path: string): boolean {
  let nodes: unknown[] = [fields];
  if (Object.prototype.hasOwnProperty.call(fields ?? {}, path)) return true;
  for (const segment of pathSegments(path)) {
    nodes = nodes.flatMap((node) => {
      if (typeof node !== 'object' || node === null) return [];
      if (segment === '*') return Object.values(node);
      return Object.prototype.hasOwnProperty.call(node, segment)
        ? [(node as Record<string, unknown>)[segment]]
        : [];
    });
  }
  return nodes.length > 0;
}

/**
 * Claim names the verifier asked for as raw values and does not get: requested,
 * but neither allowed for disclosure, nor answered by a proof, nor readable
 * anyway because the presented credentials carry it in the clear.
 * Display only. A requirement without `requested_claims` contributes nothing, so
 * an unknown request never turns into a statement.
 *
 * @param clearFields what each selected credential reveals whenever it is presented
 *   (for an SD-JWT VC: the issuer JWT payload). Read from the real credential, see
 *   `WalletService.getHeldBackClaims`; never a guess from a list of field names.
 */
export function heldBackClaims(
  capsule: Pick<DecisionCapsule, 'authorized_requirements'>,
  clearFields: readonly Record<string, unknown>[]
): string[] {
  const requirements = capsule.authorized_requirements ?? [];
  const disclosed = requirements.flatMap((req) => req.allowed_claims ?? []);
  const proven = new Set(requirements.flatMap((req) => req.proven_claims ?? []));
  const requested = requirements.flatMap((req) => req.requested_claims ?? []);
  return [...new Set(requested)].filter(
    (name) =>
      !proven.has(name) &&
      !disclosed.some((claim) => overlaps(claim, name)) &&
      !clearFields.some((fields) => holds(fields, name))
  );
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
