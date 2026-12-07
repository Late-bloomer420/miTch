/**
 * @askmi/predicates
 * 
 * Predicate subsystem for AskMI identity infrastructure.
 * Enables "Structural Non-Existence" by evaluating predicates on-device
 * and returning only cryptographically bound boolean results.
 */

// Types
export type {
    PredicateOp,
    PredicateValueType,
    PredicateClause,
    PredicateExpression,
    Predicate,
    PredicateRequest
} from './canonical.js';

export type {
    PredicateErrorCode,
    PredicateEvaluation,
    PredicateResult,
    PredicateVerificationResult
} from './types.js';

// Canonical hashing
export {
    canonicalizePredicate,
    canonicalizeRequest,
    hashPredicate,
    hashRequest,
    sha256,
    hashPredicateAsync,
    hashRequestAsync,
    sha256Async
} from './canonical.js';

// Wallet-side evaluation
export {
    evaluatePredicates,
    CommonPredicates
} from './evaluate.js';

// Canonical age predicate (contract-bound, deterministic via injected asOf)
export {
    computeAgeOnDate,
    evaluateAgeOver18,
    buildAgeOver18Predicate
} from './age-contract.js';

// Verifier-side validation
export {
    verifyPredicateResult,
    extractAndVerifyPredicates,
    buildAllowedPredicateSet
} from './verify.js';

// Ad-Tech Nullifier (ADR-ADTECH-001)
export type { NullifierInput, NullifierOutput } from './nullifier.js';
export { generateNullifier, verifyNullifierScope } from './nullifier.js';
