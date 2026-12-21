
export * from './types.js';
export * from './VerifierSDK.js';

// Claim/Predicate Contract — ingress validator + re-exported contract for external verifiers
export { validateClaimRequest } from './claim-validation.js';
export type { ClaimRequestValidation } from './claim-validation.js';
export {
    CLAIM_CONTRACT_VERSION,
    CLAIM_CONTRACT_SCHEMA_V1,
    CANONICAL_CLAIMS,
    resolveClaim,
    getFormatBinding,
    UnknownClaimError,
} from '@askmi/shared-types';
export type { CanonicalClaim, CredentialFormatId, ClaimFormatBinding } from '@askmi/shared-types';

// Ad-Tech Blind Provider
export type { NullifierStore } from './ad-nullifier-store.js';
export { InMemoryNullifierStore, RedisNullifierStore } from './ad-nullifier-store.js';
export type { AdTechVerifierConfig, CreateAdRequestOptions, AdVerificationResult } from './ad-verifier.js';
export { AdTechVerifier, verifyAdResponse } from './ad-verifier.js';
