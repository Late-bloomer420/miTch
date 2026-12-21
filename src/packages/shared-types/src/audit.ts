/**
 * Audit Log Type Definitions
 * Defines what events are logged and how they form a hash chain
 */

import { DID } from './vc.js';

/**
 * Types of auditable events in the AskMI system
 */
export type AuditEventType =
    | 'KEY_CREATED'          // Ephemeral key generated
    | 'KEY_USED'             // Key used for operation
    | 'KEY_DESTROYED'        // Key shredded (crypto-shredding)
    | 'VC_IMPORTED'          // Credential received from issuer
    | 'VC_DELETED'           // Credential removed
    | 'VP_GENERATED'         // Presentation created
    | 'VP_SENT'              // Presentation sent to verifier
    | 'POLICY_EVALUATED'     // Policy check performed
    | 'POLICY_BLOCKED'       // Request blocked by policy
    | 'USER_CONSENT_GRANTED' // User approved credential sharing
    | 'USER_CONSENT_DENIED'  // User denied credential sharing
    | 'IDENTITY_ACCESS_DETECTED' // Identifier/tracker surface observed
    | 'ERASURE_REQUESTED'    // Data erasure request sent to RP (CIR 2024/2982 I9)
    | 'REPORT_SENT';         // Suspicious RP reported to authority (CIR 2024/2982 Art. 7)

export type IdentityAccessType =
    | 'cookie'
    | 'storage'
    | 'browser_api'
    | 'network_metadata'
    | 'tracker_domain'
    | 'fingerprinting_signal';

export type IdentityAccessSurface =
    | 'document.cookie'
    | 'localStorage'
    | 'sessionStorage'
    | 'navigator.userAgent'
    | 'network'
    | 'unknown';

export type IdentityFieldClass = 'identifier' | 'tracking' | 'fingerprint' | 'metadata';

export type IdentityPersistence = 'session' | 'device' | 'cloud' | 'unknown';

export type IdentityLinkability = 'none' | 'session' | 'cross_session' | 'cross_context';

export type IdentitySeverity = 'info' | 'warning' | 'critical';

/**
 * PII-minimal metadata for Identity Firewall transparency events.
 * Must not contain raw cookie values, IP addresses, user-agent strings,
 * device IDs, credential IDs, or full URLs with path/query/fragment.
 */
export interface IdentityFirewallMetadata {
    decision_id: string;
    verifier_did?: DID;
    access_type: IdentityAccessType;
    surface: IdentityAccessSurface;
    actor_label: string;
    field_class: IdentityFieldClass;
    persistence: IdentityPersistence;
    linkability: IdentityLinkability;
    severity: IdentitySeverity;
    blocked: false;
    source: 'privacy_audit_service' | 'wallet_runtime';
    /**
     * True only when this entry derives from a heuristic guess (e.g. UA sniffing).
     * Writers set an explicit `false` for non-heuristic methods; an absent value means the
     * entry predates the marker (#245) and is presented as unverified, never as observed.
     */
    heuristic?: boolean;
    /** Heuristic confidence 0-100; persisted only together with `heuristic: true`. */
    confidence?: number;
}

/**
 * Layer-2 visibility (G-140): the disclosure decision for a single verifier request,
 * logged on EVERY verdict (ALLOW / PROMPT / DENY) so the user can see the full
 * "Hin und Her" — what was requested vs. what was actually authorized.
 *
 * PII-minimal: carries claim NAMES only (e.g. "age"), NEVER claim values. Making the
 * raw requested set visible is the point — it surfaces over-asking instead of letting
 * the policy silently strip it. Neutral facts only; no scoring (see data-flow/summary).
 */
export interface DisclosureDecisionMetadata {
    decision_id: string;
    /** Ephemeral, non-semantic transaction correlation ID for trace grouping. */
    correlation_id?: string;
    verifier_did?: DID;
    verdict: 'ALLOW' | 'DENY' | 'PROMPT';
    /** ALL claims the verifier requested, raw, before policy (names only). */
    requested_claims: string[];
    /** Claims the policy authorized for disclosure (allowed + proven). */
    authorized_claims: string[];
    /** Honest withheld set = requested − authorized (over-asking becomes visible). */
    denied_claims: string[];
    reason_codes: string[];
    source: 'policy_engine';
    /**
     * Per requested-claim protection layer, resolved at decision time
     * (G-140 surfacing). Value is a ProtectionLayer (0=WELT, 1=GRUNDVERSORGUNG,
     * 2=VULNERABLE); null = unclassified (claim not in the layer map). Raw layer
     * kept here for audit; the UI projects it onto a neutral low/medium/high view.
     * Optional → backward-compatible. Names only, never values.
     */
    requested_claim_layers?: Record<string, number | null>;
}

/**
 * Audit log entry with hash chain
 * Forms an immutable, verifiable log
 */
export interface AuditLogEntry {
    /**
     * Unique identifier for this entry
     */
    id: string;

    /**
     * ISO 8601 timestamp of event
     */
    timestamp: string;

    /**
     * Type of event
     */
    action: AuditEventType;

    /**
     * Optional identifier of subject (e.g., credential ID, key ID)
     * Should be pseudonymous or hashed if sensitive
     */
    subjectId?: string;

    /**
     * Optional verifier DID (for presentation events)
     */
    verifierId?: DID;

    /**
     * SHA-256 hash of previous log entry
     * Forms the chain linking
     */
    previousHash: string;

    /**
     * SHA-256 hash of this entry
     * Computed as: Hash(timestamp + action + subjectId + previousHash + metadata)
     */
    currentHash: string;

    /**
     * Cryptographic signature of currentHash by the wallet's internal Audit Key
     * Proves that the entry was generated by the authentic wallet software.
     */
    signature?: string;

    /**
     * Algorithm used for signing (e.g. 'ECDSA_P256_SHA256')
     */
    sigAlg?: string;

    /**
     * Key Identifier used for signing (Truth Anchor ID)
     */
    kid?: string;

    /**
     * Version of the entry schema
     */
    version?: string;

    /**
     * Optional additional metadata (hashed, not raw data)
     */
    metadata?: Record<string, unknown>;
}

/**
 * Audit log export structure
 * Used for GDPR "right to data portability"
 */
export interface AuditLogExport {
    /**
     * Version of export format
     */
    version: string;

    /**
     * When this export was created
     */
    exportedAt: string; // ISO 8601

    /**
     * DID of the user whose log this is
     */
    owner: DID;

    /**
     * All log entries
     */
    entries: AuditLogEntry[];

    /**
     * Verification result
     */
    chainIntegrity: {
        valid: boolean;
        brokenAtIndex?: number;
    };

    /**
     * SHA-256 hash of the entire entries array (canonical)
     */
    reportHash: string;

    /**
     * Optional compliance summary for auditors
     */
    complianceSummary?: {
        totalEvents: number;
        shreddingCount: number;
        dataMinimizationEvents: number;
        averageShreddingLatencyMs: number;
        policyComplianceStatus: 'EXCELLENT' | 'GOOD' | 'ATTENTION';
    };

    /**
     * Optional cryptographic anchors on Layer 2
     */
    anchors?: L2AnchorReceipt[];

    /**
     * Cryptographic signature of reportHash
     */
    signature?: string;
}

/**
 * Proof of state placement on a Distributed Ledger (L2)
 */
export interface L2AnchorReceipt {
    stateRoot: string;
    l2TransactionId: string;
    blockHeight: number;
    timestamp: string;
    network: string;
    /**
     * Status of the anchor transaction
     * - 'pending': Queued for batching
     * - 'confirmed': Successfully anchored on L2
     * - 'failed': Anchoring failed
     * - 'mocked': Synthetic receipt — NO on-chain transaction was sent (F-06)
     */
    status?: 'pending' | 'confirmed' | 'failed' | 'mocked';
}


/**
 * Crypto-shredding event metadata
 * Specific to key destruction events
 */
export interface ShreddingEventMetadata {
    /**
     * Type of key that was shredded
     */
    keyType: 'ephemeral' | 'session' | 'presentation';

    /**
     * How long the key existed (in milliseconds)
     */
    keyLifetimeMs: number;

    /**
     * What the key was used for
     */
    purpose: string;

    /**
     * Verification that shredding was successful
     */
    shreddingVerified: boolean;
}

/**
 * Presentation event metadata
 */
export interface PresentationEventMetadata {
    /**
     * Which credential types were presented
     */
    credentialTypes: string[];

    /**
     * Which claims were shared
     */
    claimsShared: string[];

    /**
     * Whether Zero-Knowledge Proof was used
     */
    usedZKP: boolean;

    /**
     * Policy decision that allowed this
     */
    policyDecision: 'ALLOW' | 'WARN';
}
