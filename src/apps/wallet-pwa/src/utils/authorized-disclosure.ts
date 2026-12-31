import type { DecisionCapsule } from '@askmi/shared-types';
import type { AuthorizationRequest } from '@askmi/oid4vp';
import { translateClaim } from './i18n';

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

/** A requested claim that the verifier does not get. */
export interface HeldBackClaim {
  /** As the verifier wrote it; empty when it asked for the whole credential (`$`, `*`). */
  name: string;
  /** `part`: only the rest is held back. `unclear`: we cannot rule out that it is sent. */
  received: 'nothing' | 'part' | 'unclear';
}

/** Held-back claims of one selected credential. */
export interface HeldBackGroup {
  credentialId: string;
  credentialType: string;
  claims: HeldBackClaim[];
}

/**
 * Requested claim names per field of an OID4VP request. Several paths in one field are
 * alternatives for the same value (DIF Presentation Exchange), not separate requests.
 */
export function requestedFields(request: AuthorizationRequest): string[][] {
  return request.presentation_definition.input_descriptors.flatMap(
    (d) => d.constraints?.fields?.map((f) => f.path.map((p) => p.replace('$.', ''))) ?? []
  );
}

/** W3C credential field names and the SD-JWT VC (JWT) fields that carry the same value. */
const W3C_FIELD_NAMES = new Map<string, readonly string[]>([
  ['issuer', ['iss']],
  ['type', ['vct']],
  ['id', ['sub']],
  ['credentialStatus', ['status']],
  ['issuanceDate', ['nbf', 'iat']],
  ['validFrom', ['nbf', 'iat']],
  ['expirationDate', ['exp']],
  ['validUntil', ['exp']],
]);

/** Names that may stand for the same value. Used only to avoid a wrong "not shared". */
const RELATED_NAMES = [
  ['issuer', 'iss'],
  ['type', 'vct', 'credentialType'],
  // The holder key identifies the person as well as an id does.
  ['id', 'sub', 'jti', 'holder', 'cnf', 'publicKey'],
  ['credentialStatus', 'status'],
  ['issuanceDate', 'issuedAt', 'validFrom', 'nbf', 'iat'],
  ['expirationDate', 'expiryDate', 'validUntil', 'exp'],
  ['dateOfBirth', 'birthDate'],
].map((names) => names.map(comparable));

/** Sent with the token itself, outside the credential payload. */
const TOKEN_FIELDS = ['alg', 'kid', 'typ', 'aud', 'nonce', 'sd_hash'];

/** Longer names are not interpreted: comparing them could take a hostile verifier's time. */
const MAX_NAME_LENGTH = 256;

/** Spelling variants (`dateOfBirth`, `date_of_birth`, `Date of Birth`) compare equal. */
function comparable(name: string): string {
  return name
    .normalize('NFKC')
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]/gu, '');
}

function hasOwn(node: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(node, key);
}

/**
 * JSONPath segments of a requested claim: `$.status.uri` → `['status', 'uri']`,
 * `$['https://a.example/x']` → one segment, `$` (the whole credential) → `[]`.
 * null for anything else (`..`, unions, slices, filters, escapes, stray characters).
 */
function pathSegments(path: string): string[] | null {
  const token =
    /\.?(?:\['([^'\\]*)'\]|\["([^"\\]*)"\]|\[(\d+|\*)\])|(?:^|\.)([\p{L}\p{N}_-]+|\*)|^\$(?=$|[.[])/uy;
  const segments: string[] = [];
  if (path.startsWith('.')) return null;
  while (token.lastIndex < path.length) {
    const match = token.exec(path);
    if (!match) return null;
    const segment = match[1] ?? match[2] ?? match[3] ?? match[4];
    if (segment !== undefined) segments.push(segment);
  }
  return segments;
}

function isPrefix(prefix: readonly string[], path: readonly string[]): boolean {
  return prefix.length <= path.length && prefix.every((segment, i) => segment === path[i]);
}

/** Everything `segments` points at in `root`: own properties only, `*` means any. */
function resolvePath(root: unknown, segments: readonly string[]): unknown[] {
  let nodes = [root];
  for (const segment of segments) {
    nodes = nodes.flatMap((node) => {
      if (typeof node !== 'object' || node === null) return [];
      if (segment === '*') return Object.values(node);
      return hasOwn(node, segment) ? [(node as Record<string, unknown>)[segment]] : [];
    });
  }
  return nodes;
}

/** SD-JWT placeholders (`_sd`, `{"...": digest}`): something in here is not readable. */
function hasUndisclosedPart(node: unknown): boolean {
  if (typeof node !== 'object' || node === null) return false;
  return Object.entries(node).some(
    ([key, value]) => key === '_sd' || key === '...' || hasUndisclosedPart(value)
  );
}

function collectKeys(node: unknown, keys: Set<string>): void {
  if (typeof node !== 'object' || node === null) return;
  for (const [key, value] of Object.entries(node)) {
    if (!Array.isArray(node)) keys.add(comparable(key));
    collectKeys(value, keys);
  }
}

type Requirement = NonNullable<DecisionCapsule['authorized_requirements']>[number];

/** How much of a requested name one credential gives away; null when all of it. */
function receivedPart(
  answered: readonly string[],
  clear: Record<string, unknown>,
  values: Record<string, unknown>
): (name: string) => HeldBackClaim | null {
  const exact = new Set(answered);
  // A disclosed name is one flat name in an SD-JWT, but may also describe a path.
  const answeredPaths = [...exact]
    .flatMap((claim) => [[claim], pathSegments(claim) ?? []])
    .filter((claim) => claim.length > 0);
  const sent = new Set(
    [...TOKEN_FIELDS, ...answeredPaths.flat(), ...[...exact].map((c) => translateClaim(c))].map(
      comparable
    )
  );
  collectKeys(clear, sent);
  for (const claim of exact) if (hasOwn(values, claim)) collectKeys(values[claim], sent);
  const maybeSent = (segment: string) => {
    // `address_city` may be the `city` in a shared `address`.
    return [segment, ...segment.split(/[^\p{L}\p{N}]+/u)].some((part) => {
      const name = comparable(part);
      if (name === '') return false;
      const related = RELATED_NAMES.find((names) => names.includes(name)) ?? [name];
      return related.some((other) => sent.has(other));
    });
  };
  const inClear = (name: string, path: string[]): HeldBackClaim | null =>
    resolvePath(clear, path).some(hasUndisclosedPart) ? { name, received: 'part' } : null;

  return (name) => {
    if (exact.has(name)) {
      const partly = hasOwn(values, name) && hasUndisclosedPart(values[name]);
      return partly ? { name, received: 'part' } : null;
    }
    if (name.length > MAX_NAME_LENGTH) return { name, received: 'unclear' };
    if (hasOwn(clear, name)) return inClear(name, [name]);
    const written = pathSegments(name);
    if (!written) return { name, received: 'unclear' };

    let path = written;
    if (path[0] === 'vc' && !hasOwn(clear, 'vc')) path = path.slice(1);
    const ofSubject = path[0] === 'credentialSubject' && !hasOwn(clear, 'credentialSubject');
    if (ofSubject) path = path.slice(1);

    if (path.length === 0 || path[0] === '*') {
      const some = answered.length > 0 || Object.keys(clear).length > 0;
      return { name: '', received: some ? 'part' : 'nothing' };
    }
    if (answeredPaths.some((claim) => isPrefix(claim, written) || isPrefix(claim, path))) {
      return null;
    }
    // `credentialSubject.status` is a statement about the person, not the JWT field `status`.
    const isJwtField = RELATED_NAMES.some((names) => names.includes(comparable(path[0])));
    if (!ofSubject || !isJwtField || path[0] === 'id') {
      const alias = W3C_FIELD_NAMES.get(path[0])?.find((field) => hasOwn(clear, field));
      if (path.length === 1 && alias) return inClear(name, [alias]);
      const wildcard = path.indexOf('*');
      if (resolvePath(clear, path).length > 0) {
        return inClear(name, wildcard === -1 ? path : path.slice(0, wildcard));
      }
    }
    if (answeredPaths.some((claim) => isPrefix(path, claim))) return { name, received: 'part' };
    const named = path.filter((segment) => !/^(\d+|\*)$/.test(segment));
    return { name, received: named.some(maybeSent) ? 'unclear' : 'nothing' };
  };
}

/**
 * What the verifier asked for as raw values and does not get, per credential.
 *
 * A claim counts as received when the same credential discloses it, answers it with
 * a proof, or carries it in the clear. Another credential that happens to share a claim
 * of the same name does not count. Display only. A requirement without
 * `requested_claims` contributes nothing, so an unknown request never turns into a
 * statement. "Nothing" is said only when no part of the requested name, nor another
 * name for it, occurs in what is sent; everything in between is `unclear`.
 *
 * @param clearFields what a selected credential reveals whenever it is presented
 *   (for an SD-JWT VC: the issuer JWT payload), read from the real credential in
 *   `WalletService.getHeldBackClaims`.
 * @param claimValues the values of a selected credential's claims, by name. Only the keys
 *   inside the disclosed ones are looked at.
 * @param fields alternatives from `requestedFields`: a field that got one of its paths is
 *   answered, otherwise its first path stands for it.
 */
export function heldBackClaims(
  capsule: Pick<DecisionCapsule, 'authorized_requirements'>,
  clearFields: (requirement: Requirement) => Record<string, unknown>,
  claimValues: (requirement: Requirement) => Record<string, unknown> = () => ({}),
  fields: readonly (readonly string[])[] = []
): HeldBackGroup[] {
  const requirements = capsule.authorized_requirements ?? [];
  const groups: HeldBackGroup[] = [];
  const fieldsByPath = new Map<string, (readonly string[])[]>();
  for (const paths of fields) {
    for (const path of paths) {
      const containing = fieldsByPath.get(path);
      if (containing) containing.push(paths);
      else fieldsByPath.set(path, [paths]);
    }
  }

  for (const requirement of requirements) {
    const sameCredential = requirements.filter(
      (other) => other.selected_credential_id === requirement.selected_credential_id
    );
    const check = receivedPart(
      sameCredential.flatMap((r) => [...(r.allowed_claims ?? []), ...(r.proven_claims ?? [])]),
      clearFields(requirement),
      claimValues(requirement)
    );
    const missing = new Map<string, HeldBackClaim>();
    for (const path of new Set(requirement.requested_claims ?? [])) {
      const claim = check(path);
      if (claim) missing.set(path, claim);
    }
    const claims = [...missing]
      .filter(([path]) => {
        const containing = fieldsByPath.get(path);
        return (
          !containing ||
          containing.some((paths) => paths[0] === path && paths.every((p) => missing.has(p)))
        );
      })
      .map(([, claim]) => claim);
    if (claims.length === 0) continue;

    const credentialId = requirement.selected_credential_id ?? '';
    const group = groups.find((g) => g.credentialId === credentialId);
    const names = new Set(group?.claims.map((claim) => claim.name));
    const added = claims.filter(({ name }) => !names.has(name) && names.add(name));
    if (group) group.claims.push(...added);
    else {
      groups.push({ credentialId, credentialType: requirement.credential_type, claims: added });
    }
  }
  return groups;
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
