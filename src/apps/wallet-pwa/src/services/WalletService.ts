import { PolicyEngine, type EvaluationContext } from '@askmi/policy-engine';
import { resolveLayerForData } from '@askmi/layer-resolver';
import { SecureStorage, BrowserIndexedDBAdapter } from '@askmi/secure-storage';
import { identityUserHandle, isDemoRuntime, walletDatabaseName } from '../runtime';
import { AuditLog } from '@askmi/audit-log';
import {
  PolicyManifest,
  VerifierRequest,
  PolicyEvaluationResult,
  DecisionCapsule,
  AuditLogEntry,
  AuditLogExport,
  StoredCredentialMetadata,
  IdentityFirewallMetadata,
  DisclosureDecisionMetadata,
  IdentityPersistence,
  IdentityLinkability,
  IdentitySeverity,
  ASKMI_STORAGE_KEYS,
  resolveCorrelationId,
} from '@askmi/shared-types';
import {
  EphemeralKey,
  deriveKeyFromPassword,
  generateKeyPair,
  canonicalStringify,
  RecoveryService,
  WebAuthnService,
  verifyIdentityAssertion,
  IdentityKeyGuardian,
  KeyProtectionLevel,
  signData,
  sha256,
  DIDResolver,
  detectKeyAlgorithm,
  generateHolderBinding,
  createKeyBindingJWT,
  validateSDJWTVC,
  buildSdJwtPresentation,
  type HolderBinding,
  type JWK,
} from '@askmi/shared-crypto';

import {
  decodeMdoc as mdocDecodeMdoc,
  encode as mdocEncode,
  buildMdocDocument,
  buildDeviceAuthenticationBytes,
  createSign1,
  decodeCoseSign1,
  importCoseKey,
  MDL_DOCTYPE,
  MDL_NAMESPACE,
} from '@askmi/mdoc';
import {
  authorizeStoredPresentation,
  heldBackClaims,
  type HeldBackGroup,
} from '../utils/authorized-disclosure';
import { CONFIG } from '../config';
import {
  isPublicDemoAgeCredential,
  PUBLIC_DEMO_AGE_CLAIM,
  PUBLIC_DEMO_AGE_POLICY_ID,
  PUBLIC_DEMO_ISSUER,
} from '../utils/connect-handoff';
import { DEMO_POLICY } from '../data/DemoPolicy';
import { ISOLATED_DEMO_POLICY } from '../data/IsolatedDemoPolicy';
import {
  isSingleUsePresentation,
  needsConsumption,
  markConsumed,
  selectablePresentationCredentials,
} from '../utils/single-use';
import { selectPoolMembersForPresentation } from '../utils/credential-pool';
import { createProofToken, type ProofTokenSigner } from '../utils/proof-token';
import { putKey as putHolderKeyDb, getKey as getHolderKeyDb, deleteKey as deleteHolderKeyDb, deletePoolKeys as deleteHolderKeyPoolDb } from '../utils/crypto-db';
import { ProofOfExistence } from './DocumentService';
import { evaluatePredicates, CommonPredicates, type PredicateRequest } from '@askmi/predicates';
import type { TrackingPoint } from './PrivacyAuditService';

// ─── mdoc base64 helpers ──────────────────────────────────────────────────
function uint8ArrayToBase64(data: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < data.length; i++) binary += String.fromCharCode(data[i]);
  return btoa(binary);
}

function base64ToUint8Array(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function decodeBase64urlJson(encoded: string): unknown {
  const bytes = base64ToUint8Array(encoded.replace(/-/g, '+').replace(/_/g, '/'));
  return JSON.parse(new TextDecoder().decode(bytes));
}

/** Payload of a compact JWT, without checking its signature. Throws on malformed input. */
function decodeJwtPayload(jwt: string): Record<string, unknown> {
  return decodeBase64urlJson(jwt.split('.')[1] ?? '') as Record<string, unknown>;
}

const LEGACY_POLICY_STORAGE_KEY = ASKMI_STORAGE_KEYS.walletPolicy;
const POLICY_STORAGE_ID = ASKMI_STORAGE_KEYS.policyManifestDocument;

// Default Policy for the PoC (Now persistent)
const DEFAULT_POLICY: PolicyManifest = isDemoRuntime ? ISOLATED_DEMO_POLICY : DEMO_POLICY;

function sanitizeIdentityActorLabel(actor: string | undefined): string {
  const fallback = 'Unknown actor';
  const raw = (actor ?? '').trim();
  if (!raw) return fallback;

  try {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
      const parsed = new URL(raw);
      return parsed.hostname.substring(0, 80) || fallback;
    }
  } catch {
    // Fall through to conservative string cleanup.
  }

  const withoutQuery = raw.replace(/[?#].*$/, '');
  const withoutPath =
    withoutQuery.includes('/') && withoutQuery.includes('.')
      ? withoutQuery.split('/')[0]
      : withoutQuery;
  return (withoutPath.trim() || fallback).substring(0, 80);
}

function mapRiskLevel(riskLevel: TrackingPoint['riskLevel']): IdentitySeverity {
  if (riskLevel === 'HIGH') return 'critical';
  if (riskLevel === 'MEDIUM') return 'warning';
  return 'info';
}

function mapPersistence(tracker: TrackingPoint): IdentityPersistence {
  const persistences = tracker.dataExposed.map((d) => d.persistence);
  if (persistences.includes('CLOUD')) return 'cloud';
  if (persistences.includes('DEVICE')) return 'device';
  if (persistences.includes('SESSION')) return 'session';
  return 'unknown';
}

function mapLinkability(tracker: TrackingPoint): IdentityLinkability {
  const linkable = tracker.dataExposed.filter((d) => d.linkable);
  if (linkable.length === 0) return 'none';
  if (linkable.some((d) => d.persistence === 'CLOUD')) return 'cross_context';
  if (linkable.some((d) => d.persistence === 'DEVICE')) return 'cross_session';
  return 'session';
}

function mapTrackingPointToIdentityMetadata(
  decisionId: string,
  verifierDid: string | undefined,
  tracker: TrackingPoint
): IdentityFirewallMetadata {
  const base = {
    decision_id: decisionId,
    ...(verifierDid ? { verifier_did: verifierDid } : {}),
    actor_label: sanitizeIdentityActorLabel(tracker.actor),
    persistence: mapPersistence(tracker),
    linkability: mapLinkability(tracker),
    severity: mapRiskLevel(tracker.riskLevel),
    blocked: false as const,
    source: 'privacy_audit_service' as const,
    // #245: a heuristic guess must stay distinguishable from an observed
    // access in the tamper-evident log — persist the marker, not just the guess.
    // #344: non-heuristic methods write an explicit `false`, so entries without any
    // marker (recorded before #245) stay distinguishable and are shown as unverified.
    ...(tracker.detection.method === 'HEURISTIC'
      ? { heuristic: true as const, confidence: tracker.detection.confidence }
      : { heuristic: false as const }),
  };

  switch (tracker.layer) {
    case 'BROWSER':
      return {
        ...base,
        access_type: 'browser_api',
        surface: 'navigator.userAgent',
        field_class: 'fingerprint',
      };
    case 'NETWORK':
      return {
        ...base,
        access_type: 'network_metadata',
        surface: 'network',
        field_class: 'metadata',
      };
    case 'OS':
      return {
        ...base,
        access_type: 'fingerprinting_signal',
        surface: 'unknown',
        field_class: 'fingerprint',
      };
    case 'SDK':
    case 'SERVER':
      return {
        ...base,
        access_type: 'tracker_domain',
        surface: 'unknown',
        field_class: 'tracking',
      };
  }
}

const SEED_CREDENTIAL = {
  id: 'vc-age-789',
  issuer: 'did:example:gov-issuer',
  type: ['VerifiableCredential', 'AgeCredential'],
  issuedAt: new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString(),
  claims: ['birthDate', 'age'],
  renderMethod: [
    {
      id: 'http://localhost:3005/templates/age-credential.svg',
      type: 'TemplateRenderMethod',
      format: 'svg-mustache',
    },
  ],
  payload: {
    birthDate: '2000-01-01',
    age: 24, // Raw PII in Secure Storage (demo only)
  },
};

const MALICIOUS_CREDENTIAL = {
  id: 'vc-fake-999',
  issuer: 'did:example:malicious-hacker',
  type: ['VerifiableCredential', 'AgeCredential'],
  issuedAt: new Date().toISOString(),
  claims: ['age'],
  payload: {
    age: 25,
  },
};

const EMPLOYMENT_CREDENTIAL = {
  id: 'vc-emp-456',
  issuer: 'did:example:st-mary-hospital',
  type: ['VerifiableCredential', 'EmploymentCredential'],
  issuedAt: new Date(Date.now() - 100 * 24 * 60 * 60 * 1000).toISOString(),
  claims: ['employer', 'role', 'licenseId'],
  payload: {
    employer: 'St. Mary Hospital',
    role: 'Surgeon',
    licenseId: 'MED-998877',
  },
};

// EHDS Sample Credentials defined here for seeding
const EHDS_PATIENT_SUMMARY = {
  id: 'vc-ehds-summary-001',
  issuer: 'did:example:ehealth-authority',
  type: ['VerifiableCredential', 'HealthRecord', 'PatientSummary'], // Polymorphic types
  issuedAt: new Date().toISOString(),
  claims: ['bloodGroup', 'allergies', 'activeProblems', 'emergencyContacts'],
  payload: {
    resourceType: 'PatientSummary',
    status: 'final',
    effectiveDateTime: new Date().toISOString(),
    performer: { display: 'Seven Bridges Genomics', reference: 'did:example:ehealth-authority' },
    content: {
      bloodGroup: 'A+',
      allergies: [
        { code: '91936005', display: 'Penicillin', criticality: 'high' },
        { code: '227493005', display: 'Cashew nuts', criticality: 'low' },
      ],
      activeProblems: ['Asthma'],
      emergencyContacts: [{ relation: 'Mother', phone: '+49-151-555-0100' }],
    },
  },
};

const EHDS_PRESCRIPTION = {
  id: 'vc-ehds-rx-999',
  issuer: 'did:example:ehealth-authority',
  type: ['VerifiableCredential', 'HealthRecord', 'Prescription'],
  issuedAt: new Date().toISOString(),
  claims: ['medication', 'dosageInstruction', 'refillsRemaining'],
  payload: {
    resourceType: 'Prescription',
    status: 'final',
    effectiveDateTime: new Date().toISOString(),
    performer: { display: 'Dr. House', reference: 'did:example:st-mary-hospital' },
    content: {
      medication: { code: '372665008', display: 'Amoxicillin 500mg' },
      dosageInstruction: 'Take 1 tablet every 8 hours for 7 days',
      quantity: 21,
      refillsRemaining: 0,
    },
  },
};
// End T-30 definitions

// ISO 18013-5 mdoc mDL Seed Credential
// Metadata only: the credential is built, signed and device-bound in seedDeviceBoundMdl().
const MDOC_MDL_CREDENTIAL = {
  id: 'mdoc-mdl-001',
  issuer: 'did:example:gov-transport',
  docType: 'org.iso.18013.5.1.mDL',
  claims: [
    'family_name',
    'given_name',
    'birth_date',
    'age_over_18',
    'age_over_21',
    'issuing_country',
  ],
};

// ... (other imports)

// DID Resolution Cache
// Map<DID, { key: CryptoKey, expires: number }>
const keyCache = new Map<string, { key: CryptoKey; expires: number }>();
const CACHE_TTL_MS = 15 * 60 * 1000; // 15 Minutes

// did:askmi documents come from the verifier this build is configured to use.
const verifierDidResolver = new DIDResolver({
  didAskmiDocumentUrl: new URL('/did.json', CONFIG.VERIFIER_ENDPOINT).href,
  fetchFn: (...args) => fetch(...args),
});

// Node-safe localStorage shim for non-browser environments (validation script)
const localStoreShim: Storage = (() => {
  try {
    if (typeof localStorage !== 'undefined') return localStorage;
  } catch (_: unknown) {
    /* no localStorage — fallback to in-memory */
  }
  const mem = new Map<string, string>();
  return {
    getItem: (k: string) => (mem.has(k) ? mem.get(k)! : null),
    setItem: (k: string, v: string) => {
      mem.set(k, v);
    },
    removeItem: (k: string) => {
      mem.delete(k);
    },
    clear: () => {
      mem.clear();
    },
    key: (i: number) => Array.from(mem.keys())[i] ?? null,
    get length() {
      return mem.size;
    },
  } as unknown as Storage;
})();

// Helper for typed crypto access
const getSubtle = () => (globalThis.crypto?.subtle ?? crypto.subtle) as SubtleCrypto;

function constantTimeCompare(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return result === 0;
}

// Map a JWK to a WebCrypto import algorithm (Phase 0 minimal)
function mapJwkToAlgorithm(jwk: JsonWebKey): AlgorithmIdentifier | RsaHashedImportParams {
  if (jwk.kty === 'RSA') {
    const hash = jwk.alg && jwk.alg.toUpperCase().includes('256') ? 'SHA-256' : 'SHA-256';
    return { name: 'RSA-OAEP', hash };
  }
  throw new Error(
    `UNSUPPORTED_EPHEMERAL_KEY: Expected RSA JWK for ephemeral_key, got kty=${jwk.kty || 'unknown'}`
  );
}

/**
 * Fetch Verifier Public Key (Now with Real Universal Resolver)
 */
async function fetchVerifierPublicKey(did: string): Promise<CryptoKey> {
  // 1. Check Cache
  const cached = keyCache.get(did);
  if (cached && cached.expires > Date.now()) {
    return cached.key;
  }

  // 2. Resolve (Real Resolver from shared-crypto)
  // Supports did:web (HTTPS) and did:askmi (Demo)
  const didDocument = await verifierDidResolver.resolve(did);

  // 3. Extract Key (First Verification Method)
  const vm = didDocument.verificationMethod?.[0];
  if (!vm || !vm.publicKeyJwk) {
    throw new Error(`DID_DOCUMENT_INVALID: Missing publicKeyJwk in ${did}`);
  }

  // 4. Import Key (WebCrypto)
  // Detect algorithm from JWK (RSA/EC)
  const algorithm = detectKeyAlgorithm(vm.publicKeyJwk as JsonWebKey);

  // For encryption, we need RSA-OAEP (or EC-ECDH in future)
  const algoName = typeof algorithm === 'string' ? algorithm : algorithm.name;

  if (algoName === 'RSA-OAEP' && (vm.publicKeyJwk as JsonWebKey).kty !== 'RSA') {
    // Sanity check
    throw new Error('KEY_TYPE_MISMATCH: Expected RSA JWK for RSA-OAEP algorithm');
  }

  const key = await getSubtle().importKey(
    'jwk',
    vm.publicKeyJwk,
    algorithm,
    true,
    ['encrypt', 'wrapKey'] // Verifier keys are for Encryption (confidentiality)
  );

  // 5. Update Cache
  keyCache.set(did, { key, expires: Date.now() + CACHE_TTL_MS });
  console.log(`🔑 Cached public key for ${did} (expires in ${CACHE_TTL_MS / 60000} min)`);

  return key;
}

export type RecoveryKeyProvider = () => string | Promise<string>;

export interface WalletServiceOptions {
  /** Explicitly injected for demos/tests only. Production recovery key access is not implemented. */
  recoveryKeyProvider?: RecoveryKeyProvider;
}

/** Thrown when a signed request needs the device passkey but none is registered. */
export class IdentityKeyRequiredError extends Error {
  readonly code = 'IDENTITY_KEY_REQUIRED';
  constructor() {
    super(
      'IDENTITY_KEY_REQUIRED: WebAuthn is available, but no device passkey is registered.'
    );
    this.name = 'IdentityKeyRequiredError';
  }
}

function isIdentityKeyRequired(err: unknown): boolean {
  if (err instanceof IdentityKeyRequiredError) return true;
  const message = err instanceof Error ? err.message : String(err);
  return /^(IDENTITY_KEY_NOT_REGISTERED|HARDWARE_IDENTITY_REQUIRED)/.test(message);
}

const PASSKEY_REQUIRED_MESSAGE =
  'This request has to be signed with your device passkey, and none is set up on this device. ' +
  'Set up the passkey, then try again.';

/** Pool id of every mdoc device key in the holder-key store. */
const MDOC_DEVICE_KEY_POOL = 'mdoc-device-keys';

/**
 * An mdoc and its device key live in two databases, so no transaction covers both. Every
 * operation that writes or deletes such a pair holds this lock, or another tab could split it.
 * `addCredential` is for other credential types and does not: never pass it the ID of an mdoc.
 */
const CREDENTIAL_KEY_PAIR_LOCK = `${walletDatabaseName}:credential-key-pair`;

/**
 * Deletion stopped half-way: private keys are deleted, but stored credential data is not.
 * Repeating the same deletion finishes it.
 */
export class DeletionIncompleteError extends Error {
  constructor(
    message: string,
    readonly cause: unknown
  ) {
    super(message);
    this.name = 'DeletionIncompleteError';
  }
}

/** A reset waits this long for an mdoc operation in another tab, then asks to close that tab. */
const RESET_LOCK_WAIT_MS = 5000;

/** The browser cannot keep an mdoc and its key consistent across tabs, so mdoc is refused. */
export class WebLocksRequiredError extends Error {
  constructor() {
    super(
      'mdoc credentials need the Web Locks API, which this browser does not provide. ' +
        'Other credentials and a full wallet reset still work.'
    );
    this.name = 'WebLocksRequiredError';
  }
}

/** The reset did not start, because it could not get the lock. Nothing is deleted. */
export class ResetBlockedError extends Error {
  constructor(readonly cause: unknown) {
    super(
      'Another wallet tab is still working, so nothing was deleted. The wallet stays locked. ' +
        'Close all other wallet tabs, then reset again.'
    );
    this.name = 'ResetBlockedError';
  }
}

/** Web Locks of this browser. Only mdoc operations and the reset use them. */
function webLocks(): LockManager | undefined {
  return globalThis.navigator?.locks;
}

function requireWebLocks(): LockManager {
  const locks = webLocks();
  if (!locks) throw new WebLocksRequiredError();
  return locks;
}

/** Runs an mdoc write or delete exclusively across tabs. Refuses without Web Locks. */
async function withCredentialKeyPairLock<T>(task: () => Promise<T>): Promise<T> {
  return (await requireWebLocks().request(CREDENTIAL_KEY_PAIR_LOCK, task)) as T;
}

/** True if `privateKey` is the private half of the device key named in the credential's MSO. */
async function isMdocDeviceKey(privateKey: CryptoKey, mdocCbor: Uint8Array): Promise<boolean> {
  try {
    const { payload } = decodeCoseSign1(
      mdocDecodeMdoc<Map<string, Uint8Array>>(mdocCbor).get('issuerAuth')!
    );
    const mso = mdocDecodeMdoc<Map<string, Map<string, unknown>>>(payload!);
    const deviceKey = mso.get('deviceKeyInfo')!.get('deviceKey') as Map<number, unknown>;
    const publicKey = await importCoseKey(deviceKey);
    const probe = crypto.getRandomValues(new Uint8Array(32));
    const algorithm = { name: 'ECDSA', hash: 'SHA-256' };
    const signature = await crypto.subtle.sign(algorithm, privateKey, probe);
    return await crypto.subtle.verify(algorithm, publicKey, signature, probe);
  } catch {
    return false;
  }
}

export class WalletService {
  private storage: SecureStorage | null = null;
  private auditLog: AuditLog;
  private policyEngine: PolicyEngine | null = null;
  private policyPublicKey: CryptoKey | null = null;
  private identityKeyGuardian = new IdentityKeyGuardian();
  private policyManifest: PolicyManifest | null = null;
  private initialized = false;
  private initPromise: Promise<void> | null = null;
  /**
   * Session-scoped holder keypairs for batch-issued single-use members
   * (Increment 2 / C2). Keyed by credential id; private keys are
   * non-extractable. Durable persistence lands with C1 (presentation use).
   */
  private holderKeys = new Map<string, CryptoKeyPair>();
  private readonly recoveryKeyProvider?: RecoveryKeyProvider;

  constructor(options: WalletServiceOptions = {}) {
    this.recoveryKeyProvider = options.recoveryKeyProvider;
    this.auditLog = new AuditLog('user-wallet-001');
  }

  async initialize(pin: string, saltString: string = 'random-salt-per-user-v1'): Promise<void> {
    if (this.initialized) return;
    if (this.initPromise) return this.initPromise;

    this.initPromise = (async () => {
      let retried = false;
      const run = async (): Promise<void> => {
        let step = 'start';
        const formatError = (err: unknown) => {
          if (err instanceof Error) return `${err.name}: ${err.message}`;
          return String(err);
        };
        try {
          // Secure Storage & Key Persistence
          console.log('🔐 Initializing Wallet with Secure Storage...');

          // 1. Derive Master Key from PIN (PBKDF2)
          // In prod, salt should be random (loaded from local storage) and stored.
          step = 'deriveMasterKey';
          const salt = new TextEncoder().encode(saltString);
          const masterKey = await deriveKeyFromPassword(pin, salt);

          // 2. Initialize Encrypted Storage
          step = 'initSecureStorage';
          this.storage = await SecureStorage.init(
            masterKey,
            new BrowserIndexedDBAdapter(walletDatabaseName)
          );

          // Initialize Audit Keys (Truth Anchor) — persisted via SecureStorage
          step = 'initAuditKeys';
          const AUDIT_KEY_STORAGE_ID = '__mitch_audit_keys_v1';
          // Try to load persisted audit keys
          try {
            const storedAuditKeys = await this.storage!.load<{ created: string }>(
              AUDIT_KEY_STORAGE_ID
            );
            if (storedAuditKeys) {
              // Keys exist in storage — regenerate from same session
              // Note: WebCrypto non-extractable keys can't be serialized.
              // For PoC, we generate fresh keys but persist a marker.
              // Production would use key wrapping (wrapKey/unwrapKey).
              console.log('📦 Audit key marker found in storage (generating session keys)');
            }
          } catch (_: unknown) {
            // Storage error or first run — will generate fresh keys
          }

          const auditKeys = await generateKeyPair();
          this.auditLog.setAuditKeys(auditKeys.privateKey, auditKeys.publicKey);

          // Persist audit key marker (for future key-wrapping implementation)
          try {
            await this.storage!.save(
              AUDIT_KEY_STORAGE_ID,
              { created: new Date().toISOString() },
              {
                issuer: 'did:askmi:self',
                type: ['SystemKey', 'AuditKey'],
                claims: ['created'],
                issuedAt: new Date().toISOString(),
              }
            );
          } catch (_: unknown) {
            console.warn('⚠️ Failed to persist audit key marker');
          }

          // 3. Identity Keys. Hardware-bound WebAuthn is the real root of trust.
          // Software is created only for Node/test runtimes where WebAuthn cannot run.
          const hasHardwareIdentity = await WebAuthnService.isIdentityRegistered();
          const hardwareAvailable = await this.identityKeyGuardian.isHardwareAvailable?.();

          if (hasHardwareIdentity) {
            console.log('🛡️ Hardware-bound Identity Key detected (LoA High)');
            this.policyPublicKey = null; // WebAuthn assertion verification is not a local ECDSA verify.
          } else if (hardwareAvailable) {
            this.policyPublicKey = null;
            console.info(
              'ℹ️ Hardware identity key not yet registered. Register the platform passkey before signing policy decisions.'
            );
          } else {
            console.log('✨ Creating NODE/TEST software Identity Keypair (RAM only)...');
            await this.identityKeyGuardian.ensureSoftwareKey();
            this.policyPublicKey = await this.identityKeyGuardian.getSoftwarePublicKey();
          }

          // Initialize Policy Engine
          step = 'initPolicyEngine';
          this.policyEngine = new PolicyEngine(async (capsule: DecisionCapsule) => {
            const level = await this.identityKeyGuardian.getLevel();
            const hardwareAvailable = await this.identityKeyGuardian.isHardwareAvailable?.();
            if (level !== KeyProtectionLevel.HARDWARE_BOUND && hardwareAvailable) {
              throw new Error(
                'HARDWARE_IDENTITY_REQUIRED: WebAuthn is available, but no hardware identity key is registered.'
              );
            }

            const hardware = level === KeyProtectionLevel.HARDWARE_BOUND;
            capsule.wallet_attestation_method = hardware ? 'webauthn' : 'software-fallback';
            capsule.wallet_attestation_protection = level;
            capsule.wallet_attestation_encoding = hardware ? 'webauthn-assertion' : 'hex';

            const {
              wallet_attestation: _wallet_attestation,
              wallet_attestation_assertion: _wallet_attestation_assertion,
              ...toSign
            } = capsule;
            const payload = canonicalStringify(toSign);

            if (hardware) {
              // Keep the full assertion so the capsule can be verified (#218).
              const assertion = await WebAuthnService.signWithIdentityKeyAssertion(payload);
              capsule.wallet_attestation_assertion = assertion;
              return assertion.signature;
            }

            const attestation = await this.identityKeyGuardian.signIdentityPayload(payload);
            capsule.wallet_attestation_method = attestation.method;
            capsule.wallet_attestation_protection = attestation.level;
            capsule.wallet_attestation_encoding = attestation.encoding;
            return attestation.signature;
          });

          step = 'seedCredentials';
          this.initialized = true;
          await this.ensureSeeded();
          step = 'initPolicy';
          await this.ensurePolicyInitialized();
        } catch (err) {
          throw new Error(`INIT_FAILED@${step}: ${formatError(err)}`);
        }
      };

      try {
        await run();
      } catch (err) {
        if (!retried) {
          retried = true;
          // Model A: NEVER auto-wipe the vault on a transient init failure — that
          // silently destroys the user's credentials. Retry without reset; the vault
          // is only ever cleared via an explicit user action (resetWallet()).
          console.warn('[WalletService] Init failed. Retrying without wiping storage...', err);
          await run();
          return;
        }
        throw err;
      }
    })();

    try {
      await this.initPromise;
    } finally {
      this.initPromise = null;
    }
  }

  private async ensurePolicyInitialized() {
    if (!this.storage) throw new Error('Storage not ready');

    let stored = await this.storage.load<PolicyManifest>(POLICY_STORAGE_ID);
    const legacyPolicy = this.loadLegacyPolicy();
    if (legacyPolicy) {
      if (!stored) stored = legacyPolicy;
      localStoreShim.removeItem(LEGACY_POLICY_STORAGE_KEY);
    }
    const normalized = this.normalizePolicy(stored ?? DEFAULT_POLICY);
    // Migrate only the legacy built-in Cloudflare demo allowlist; do not
    // loosen a custom rule or reset the visitor's other wallet preferences.
    const policy = CONFIG.ISSUER_ENDPOINT === PUBLIC_DEMO_ISSUER
      ? {
          ...normalized,
          rules: normalized.rules.map((rule) =>
            rule.id === 'rule-age-proof-live-cf-01' &&
            rule.verifierPattern === 'did:web:askmi-live-api.askmi.workers.dev:verifier' &&
            rule.allowedClaims.length === 1 && rule.allowedClaims[0] === 'age'
              ? { ...rule, allowedClaims: [PUBLIC_DEMO_AGE_CLAIM], deniedClaims: [
                  ...new Set([...(rule.deniedClaims ?? []), 'age', 'dateOfBirth', 'birthDate', 'birth_date']),
                ] }
              : rule
          ),
        }
      : normalized;
    this.policyManifest = policy;
    await this.persistPolicy(policy);
  }

  private loadLegacyPolicy(): PolicyManifest | null {
    const existing = localStoreShim.getItem(LEGACY_POLICY_STORAGE_KEY);
    if (!existing) return null;

    try {
      return JSON.parse(existing) as PolicyManifest;
    } catch {
      localStoreShim.removeItem(LEGACY_POLICY_STORAGE_KEY);
      return null;
    }
  }

  private normalizePolicy(stored: PolicyManifest): PolicyManifest {
    const currentVer = parseFloat(stored.version || '1.0');
    const newVer = parseFloat(DEFAULT_POLICY.version);
    if (currentVer < newVer) {
      console.log(`Migrating Policy from ${currentVer} to ${newVer}`);
      return DEFAULT_POLICY;
    }

    // Safe Policy Migration: Merge new rules, don't overwrite user preferences
    if (stored.version !== DEFAULT_POLICY.version) {
      console.log(
        `[WalletService] Policy version mismatch (${stored.version} → ${DEFAULT_POLICY.version}). Merging...`
      );

      // 1. Keep user's existing rules
      const userRuleIds = new Set(stored.rules.map((r) => r.id));

      // 2. Add new default rules that user doesn't have
      const newRules = DEFAULT_POLICY.rules.filter((r) => !userRuleIds.has(r.id));
      if (newRules.length > 0) {
        console.log(
          `[WalletService] Adding ${newRules.length} new rules: ${newRules.map((r) => r.id).join(', ')}`
        );
      }

      // 3. Add new trusted issuers
      const userIssuerDids = new Set(stored.trustedIssuers.map((i) => i.did));
      const newIssuers = DEFAULT_POLICY.trustedIssuers.filter((i) => !userIssuerDids.has(i.did));

      // 4. Merge: User rules + New rules, User issuers + New issuers
      const mergedPolicy: PolicyManifest = {
        ...stored,
        version: DEFAULT_POLICY.version, // Upgrade version
        rules: [...stored.rules, ...newRules],
        trustedIssuers: [...stored.trustedIssuers, ...newIssuers],
        globalSettings: { ...DEFAULT_POLICY.globalSettings, ...stored.globalSettings },
      };

      return mergedPolicy;
    }

    return stored;
  }

  private async persistPolicy(policy: PolicyManifest): Promise<void> {
    if (!this.storage) throw new Error('Storage not ready');
    await this.storage.save(POLICY_STORAGE_ID, policy, {
      issuer: 'did:askmi:self',
      type: ['SystemPolicy', 'PolicyManifest'],
      claims: ['rules', 'trustedIssuers', 'globalSettings'],
      issuedAt: new Date().toISOString(),
    });
  }

  getPolicy(): PolicyManifest {
    return this.policyManifest ?? DEFAULT_POLICY;
  }

  async savePolicy(policy: PolicyManifest): Promise<void> {
    if (this.storage) {
      await this.persistPolicy(policy); // throws on failure → caller learns
    }
    // no persistent storage (ephemeral session) — in-memory only
    this.policyManifest = policy; // only after a successful (or no-storage) persist
  }

  private async ensureSeeded() {
    if (!this.storage) throw new Error('Storage not ready');
    const metas = await this.storage.getAllMetadata();

    // 1. Initial Seed (Ensure Core Credential exists)
    const seedMeta = metas.find((m) => m.id === SEED_CREDENTIAL.id);
    if (!seedMeta) {
      console.log('Seeding initial minimized credentials...');
      await this.storage.save(SEED_CREDENTIAL.id, SEED_CREDENTIAL.payload, {
        issuer: SEED_CREDENTIAL.issuer,
        type: SEED_CREDENTIAL.type,
        claims: SEED_CREDENTIAL.claims,
        issuedAt: SEED_CREDENTIAL.issuedAt,
      });
    } else {
      try {
        const existing = await this.storage.load<Record<string, unknown>>(SEED_CREDENTIAL.id);
        if (existing && !('birthDate' in existing)) {
          await this.storage.save(SEED_CREDENTIAL.id, SEED_CREDENTIAL.payload, {
            issuer: SEED_CREDENTIAL.issuer,
            type: SEED_CREDENTIAL.type,
            claims: SEED_CREDENTIAL.claims,
            issuedAt: SEED_CREDENTIAL.issuedAt,
          });
          console.log('Updated age credential to include birthDate for ZKP predicates.');
        }
      } catch (e) {
        // If decryption failed, let init retry/reset handle it.
        console.warn('Seed check failed for age credential.', e);
      }
    }

    // 2. Progressive Seeding
    if (!metas.find((m) => m.id === EMPLOYMENT_CREDENTIAL.id)) {
      console.log('Seeding Employment Credential...');
      await this.storage.save(EMPLOYMENT_CREDENTIAL.id, EMPLOYMENT_CREDENTIAL.payload, {
        issuer: EMPLOYMENT_CREDENTIAL.issuer,
        type: EMPLOYMENT_CREDENTIAL.type,
        claims: EMPLOYMENT_CREDENTIAL.claims,
        issuedAt: EMPLOYMENT_CREDENTIAL.issuedAt,
      });
    }

    // 3. EHDS Credentials (If missing)
    if (!metas.find((m) => m.id === EHDS_PATIENT_SUMMARY.id)) {
      console.log('Seeding EHDS Patient Summary...');
      const summaryPayload = {
        ...EHDS_PATIENT_SUMMARY.payload,
        ...EHDS_PATIENT_SUMMARY.payload.content,
      };
      await this.storage.save(EHDS_PATIENT_SUMMARY.id, summaryPayload, {
        issuer: EHDS_PATIENT_SUMMARY.issuer,
        type: EHDS_PATIENT_SUMMARY.type,
        claims: EHDS_PATIENT_SUMMARY.claims,
        issuedAt: EHDS_PATIENT_SUMMARY.issuedAt,
      });
    }

    if (!metas.find((m) => m.id === EHDS_PRESCRIPTION.id)) {
      console.log('Seeding EHDS Prescription...');
      const rxPayload = { ...EHDS_PRESCRIPTION.payload, ...EHDS_PRESCRIPTION.payload.content };
      await this.storage.save(EHDS_PRESCRIPTION.id, rxPayload, {
        issuer: EHDS_PRESCRIPTION.issuer,
        type: EHDS_PRESCRIPTION.type,
        claims: EHDS_PRESCRIPTION.claims,
        issuedAt: EHDS_PRESCRIPTION.issuedAt,
      });
    }

    // 4. mdoc mDL Credential (ISO 18013-5)
    // The demo mDL is a real issuerSigned structure whose MSO binds a device key held
    // by this wallet, so proximity presentations carry a real DeviceAuth signature. The issuer
    // key is an ephemeral demo key (did:example issuer): verifiers must not trust it. A seed
    // without the device key its MSO names (older version, interrupted write) is replaced.
    // Demo data only: a failing holder-key store must not lock the user out of the other
    // credentials. Without its key the demo mDL is not disclosed, in person or online.
    try {
      await this.ensureDemoMdl();
    } catch (error) {
      console.warn('[WalletService] Demo mDL not available:', error);
    }
  }

  private async ensureDemoMdl(): Promise<void> {
    if (!webLocks()) return; // no mdoc in this browser, see WebLocksRequiredError
    if (await this.isDemoMdlUsable()) return;
    await withCredentialKeyPairLock(async () => {
      // Another tab may have seeded while this one waited: re-check against durable state.
      if (await this.isDemoMdlUsable()) return;
      console.log('Seeding mdoc mDL Credential (device-bound)...');
      await this.seedDeviceBoundMdl();
    });
  }

  /** True if the demo mDL is stored together with the private key its MSO names. */
  private async isDemoMdlUsable(): Promise<boolean> {
    if (!this.storage || !(await this.storage.has(MDOC_MDL_CREDENTIAL.id))) return false;
    const deviceKey = await this.resolveHolderKey(MDOC_MDL_CREDENTIAL.id);
    if (!deviceKey) return false;
    let stored: { cborBase64: string } | null;
    try {
      stored = await this.storage.load(MDOC_MDL_CREDENTIAL.id);
    } catch {
      // Undecryptable entry: leave it in place so the integrity error surfaces on use.
      return true;
    }
    return !!stored && isMdocDeviceKey(deviceKey, base64ToUint8Array(stored.cborBase64));
  }

  private async seedDeviceBoundMdl(): Promise<void> {
    if (!this.storage) throw new Error('Storage not ready');
    const es256 = { name: 'ECDSA', namedCurve: 'P-256' } as const;
    const demoIssuer = await crypto.subtle.generateKey(es256, false, ['sign', 'verify']);
    // Device private key is non-extractable and never leaves this wallet.
    const device = await crypto.subtle.generateKey(es256, false, ['sign', 'verify']);
    const now = new Date();
    const { document } = await buildMdocDocument({
      docType: MDL_DOCTYPE,
      nameSpaces: {
        [MDL_NAMESPACE]: {
          family_name: 'Mustermann',
          given_name: 'Erika',
          birth_date: '1990-05-15',
          age_over_18: true,
          age_over_21: true,
          issuing_country: 'DE',
        },
      },
      issuerPrivateKey: demoIssuer.privateKey,
      devicePublicKey: device.publicKey,
      validityInfo: {
        signed: now,
        validFrom: now,
        validUntil: new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000),
      },
    });
    const mdocCbor = mdocEncode({
      nameSpaces: document.issuerSigned.nameSpaces,
      issuerAuth: document.issuerSigned.issuerAuth,
    });
    // Key first: a failed key write leaves no credential without a key. If the credential write
    // fails, the new key is removed again; an older credential is then re-seeded at next start.
    await this.saveMdocDeviceKey(MDOC_MDL_CREDENTIAL.id, device);
    try {
      await this.storage.save(
        MDOC_MDL_CREDENTIAL.id,
        { _mdoc: true, docType: MDOC_MDL_CREDENTIAL.docType, cborBase64: uint8ArrayToBase64(mdocCbor) },
        {
          issuer: MDOC_MDL_CREDENTIAL.issuer,
          type: ['VerifiableCredential', MDOC_MDL_CREDENTIAL.docType],
          issuedAt: now.toISOString(),
          claims: MDOC_MDL_CREDENTIAL.claims,
          format: 'mso_mdoc',
        }
      );
    } catch (error) {
      await this.discardUnusedHolderKey(MDOC_MDL_CREDENTIAL.id);
      throw error;
    }
  }

  /** Stored only, never cached: a key deleted by another tab must not stay usable in this one. */
  private async saveMdocDeviceKey(credentialId: string, deviceKey: CryptoKeyPair): Promise<void> {
    await putHolderKeyDb({
      credentialId,
      poolId: MDOC_DEVICE_KEY_POOL,
      publicKeyJwk: await crypto.subtle.exportKey('jwk', deviceKey.publicKey),
      privateKey: deviceKey.privateKey,
      createdAt: Date.now(),
    });
  }

  /** Cleanup after a failed credential write. Never throws: the caller reports the write error. */
  private async discardUnusedHolderKey(credentialId: string): Promise<void> {
    try {
      await this.deleteHolderKey(credentialId);
    } catch (error) {
      console.warn('[WalletService] Unused mdoc device key not removed:', error);
    }
  }

  private async deleteHolderKey(credentialId: string): Promise<void> {
    this.holderKeys.delete(credentialId);
    await deleteHolderKeyDb(credentialId);
  }

  async seedMalicious() {
    if (!this.storage) throw new Error('Storage not ready');
    await this.storage.save(MALICIOUS_CREDENTIAL.id, MALICIOUS_CREDENTIAL.payload, {
      issuer: MALICIOUS_CREDENTIAL.issuer,
      type: MALICIOUS_CREDENTIAL.type,
      claims: MALICIOUS_CREDENTIAL.claims,
      issuedAt: MALICIOUS_CREDENTIAL.issuedAt,
    });
  }

  /**
   * Stress Test - Corrupt a credential in storage to test integrity detection.
   */
  async corruptCredential() {
    if (!this.storage) throw new Error('Storage not ready');
    // Corrupt the 'vc-age-789' entry in the underlying storage (simulated bypass)
    (this.storage as unknown as { corruptEntry: (id: string) => void }).corruptEntry(
      SEED_CREDENTIAL.id
    );
  }

  /**
   * Stress Test - Evaluate against 500 complex rules.
   */
  async evaluateAgainstExplosion(
    request: VerifierRequest,
    context: EvaluationContext
  ): Promise<PolicyEvaluationResult> {
    if (!this.storage || !this.policyEngine) throw new Error('Wallet locked');

    // Fail-closed non-reuse: consumed single-use credentials are invisible, and each
    // batch-issued pool is narrowed to a single presentable member (oldest unused) so a
    // per-member holder binding cannot leak across verifiers (Proof-Randomization, U-12).
    const credentials = selectPoolMembersForPresentation(
      selectablePresentationCredentials(await this.storage.getAllMetadata())
    );
    const basePolicy = this.getPolicy();

    const explodedRules = Array.from({ length: 500 }).map((_, i) => ({
      id: `rule-explosion-${i}`,
      verifierPattern: `service-${i}.com`,
      allowedClaims: ['email'],
      priority: 1,
    }));

    const stormPolicy: PolicyManifest = {
      ...basePolicy,
      rules: [...basePolicy.rules, ...explodedRules],
    };

    return this.policyEngine.evaluate(request, context, credentials, stormPolicy);
  }

  async splitMasterKey(): Promise<string[]> {
    if (!this.recoveryKeyProvider) {
      throw new Error('Recovery setup unavailable: no recovery key provider configured');
    }

    const recoveryKey = await this.recoveryKeyProvider();
    if (typeof recoveryKey !== 'string' || recoveryKey.length === 0) {
      throw new Error('Recovery setup unavailable: recovery key provider returned no key');
    }
    if (recoveryKey.length > 4096) {
      throw new Error('Recovery setup unavailable: recovery key exceeds safe size limit');
    }
    return RecoveryService.splitMasterKey(recoveryKey);
  }

  async recoverFromFragments(fragments: string[]): Promise<void> {
    await RecoveryService.recover(fragments);
    // In prod, this would re-initialize SecureStorage
  }

  async evaluateRequest(
    request: VerifierRequest,
    context: EvaluationContext,
    format?: StoredCredentialMetadata['format'],
    selectedCredentialId?: string
  ): Promise<PolicyEvaluationResult> {
    if (!this.storage || !this.policyEngine) throw new Error('Wallet locked');

    // Fail-closed non-reuse: consumed single-use credentials are invisible, and each
    // batch-issued pool is narrowed to a single presentable member (oldest unused) so a
    // per-member holder binding cannot leak across verifiers (Proof-Randomization, U-12).
    const credentials = selectPoolMembersForPresentation(
      selectablePresentationCredentials(
        (await this.storage.getAllMetadata()).filter((meta) =>
          (!format || meta.format === format) &&
          (selectedCredentialId === undefined || meta.id === selectedCredentialId)
        )
      )
    );

    const result = await this.policyEngine.evaluate(
      request,
      context,
      credentials,
      this.getPolicy()
    );

    // Layer-2 visibility (G-140 PR1): log the disclosure decision on EVERY verdict so the
    // full requested-vs-authorized picture — including over-asked claims — is captured.
    await this.logDisclosureDecision(request, result);

    return result;
  }

  /** All claims the verifier asked for, raw (requirements + legacy fields, names only). */
  private collectRequestedClaims(request: VerifierRequest): string[] {
    const fromRequirements = (request.requirements ?? []).flatMap((r) => [
      ...(r.requestedClaims ?? []),
      ...(r.requestedProvenClaims ?? []),
    ]);
    const legacy = [...(request.requestedClaims ?? []), ...(request.requestedProvenClaims ?? [])];
    return Array.from(new Set([...fromRequirements, ...legacy]));
  }

  /** Claims the policy actually authorized (allowed + proven), from the decision capsule. */
  private collectAuthorizedClaims(result: PolicyEvaluationResult): string[] {
    const reqs = result.decisionCapsule?.authorized_requirements ?? [];
    return Array.from(
      new Set(reqs.flatMap((r) => [...(r.allowed_claims ?? []), ...(r.proven_claims ?? [])]))
    );
  }

  /**
   * Layer-2 visibility (G-140 PR1): append a neutral, PII-minimal disclosure-decision
   * event for every verdict. Best-effort — must never break the fail-closed eval path.
   */
  private async logDisclosureDecision(
    request: VerifierRequest,
    result: PolicyEvaluationResult
  ): Promise<void> {
    try {
      const requested = this.collectRequestedClaims(request);
      const authorized = this.collectAuthorizedClaims(result);
      const denied = requested.filter((claim) => !authorized.includes(claim));
      const decisionId =
        result.decisionCapsule?.decision_id ?? `eval-${request.nonce ?? crypto.randomUUID()}`;

      // G-140 surfacing: resolve each raw requested claim to its protection layer
      // (visibility path — null = unclassified, never a false WELT/low default).
      const requestedClaimLayers: Record<string, number | null> = {};
      for (const claim of requested) {
        requestedClaimLayers[claim] = resolveLayerForData(claim) ?? null;
      }
      const correlationId = resolveCorrelationId({
        correlationId: result.originalRequest?.correlation_id ?? request.correlation_id,
        nonce: request.nonce ?? result.decisionCapsule?.nonce ?? decisionId,
      });

      const metadata: DisclosureDecisionMetadata = {
        decision_id: decisionId,
        correlation_id: correlationId,
        verifier_did: request.verifierId,
        verdict: result.verdict,
        requested_claims: requested,
        authorized_claims: authorized,
        denied_claims: denied,
        reason_codes: result.reasonCodes ?? [],
        source: 'policy_engine',
        requested_claim_layers: requestedClaimLayers,
      };

      await this.auditLog.append(
        'POLICY_EVALUATED',
        decisionId,
        metadata as unknown as Record<string, unknown>
      );
    } catch (e) {
      // Visibility logging is observability, not the security path — never let it throw.
      console.warn('[Layer-2] Failed to log disclosure decision', e);
    }
  }

  /**
   * Verify the entire audit log chain integrity live.
   */
  async verifyAuditChain(): Promise<{ valid: boolean; error?: string }> {
    return this.auditLog.verifyChain();
  }

  async parseDeepLinkRequest(url: string): Promise<VerifierRequest | null> {
    try {
      const parsed = new URL(url);
      if (parsed.protocol !== 'mitch:') return null;

      const verifierDid = parsed.searchParams.get('verifier') || 'did:askmi:unknown';
      const nonce = parsed.searchParams.get('nonce') || crypto.randomUUID();
      const pubKeyB64 = parsed.searchParams.get('pub');

      const req: VerifierRequest = {
        verifierId: verifierDid,
        nonce,
        requirements: [
          {
            credentialType: 'VerifiableCredential',
            requestedClaims: ['age'],
            requestedProvenClaims: ['age >= 18'],
          },
        ],
      };

      if (pubKeyB64) {
        // T-88: Hydrate Ephemeral Key
        try {
          const jwk = JSON.parse(atob(pubKeyB64));
          // Use helper to import safely
          const alg = mapJwkToAlgorithm(jwk);
          const key = await getSubtle().importKey('jwk', jwk, alg, true, ['encrypt', 'wrapKey']);
          req.ephemeralResponseKey = key;
          console.log('⚡ Hydrated Ephemeral Key from Deep Link');
        } catch (e) {
          console.warn('Failed to hydrate ephemeral key from URL', e);
        }
      }

      return req;
    } catch (e) {
      console.error('Deep Link Parse Error', e);
      return null;
    }
  }

  /**
   * Check a passkey-signed capsule (#218) against this device's own registration —
   * never against the rpId written inside the assertion. Returns the log line.
   * - registration with a stored public key: the assertion must verify, else throw
   * - legacy registration without a public key: cannot be checked → "unverified"
   *   (proceeds, with a re-register hint); never logged as verified
   * - no passkey registration, or assertion missing while a key exists: throw
   */
  private async verifyHardwareCapsuleAttestation(
    capsule: DecisionCapsule,
    payload: string,
    assertion: DecisionCapsule['wallet_attestation_assertion']
  ): Promise<string> {
    if (capsule.wallet_attestation_method !== 'webauthn') {
      throw new Error('SECURITY ALERT: Hardware capsule attestation metadata is inconsistent.');
    }
    const key = await WebAuthnService.getIdentityVerificationKey();
    if (!key) {
      throw new Error(
        'SECURITY ALERT: Capsule claims a device passkey signature, but no passkey is registered on this device.'
      );
    }

    if (!key.publicKeyJwk) {
      if (
        capsule.wallet_attestation_encoding !== 'webauthn-assertion' &&
        capsule.wallet_attestation_encoding !== 'base64'
      ) {
        throw new Error('SECURITY ALERT: Hardware capsule attestation metadata is inconsistent.');
      }
      return (
        '⚠️ Capsule signed with the device passkey, but not verifiable on this device: ' +
        'the passkey was set up before the wallet stored its public key. ' +
        'Re-register the passkey to make these signatures verifiable.'
      );
    }

    if (!assertion || capsule.wallet_attestation_encoding !== 'webauthn-assertion') {
      throw new Error(
        'SECURITY ALERT: Hardware capsule carries no verifiable passkey assertion. Policy Decision may be forged.'
      );
    }
    if (capsule.wallet_attestation !== assertion.signature) {
      throw new Error('SECURITY ALERT: Hardware capsule attestation metadata is inconsistent.');
    }
    const result = await verifyIdentityAssertion({
      data: payload,
      assertion,
      publicKeyJwk: key.publicKeyJwk,
      expectedRpId: key.rpId,
    });
    if (!result.valid) {
      throw new Error(
        `SECURITY ALERT: Capsule passkey signature verification FAILED (${result.reason}). Policy Decision may be forged.`
      );
    }
    return '✅ Capsule Attestation Verified (device passkey)';
  }

  /**
   * True when a passkey is registered but its public key was never stored
   * (registered before #219), so its signatures can't be verified.
   */
  async passkeyNeedsReRegistration(): Promise<boolean> {
    const key = await WebAuthnService.getIdentityVerificationKey();
    return key !== null && key.publicKeyJwk === null;
  }

  async generatePresentation(
    capsule: DecisionCapsule,
    agentTargetPubKey?: CryptoKey // Force encryption to this key (Lufthansa) instead of DID resolution
  ): Promise<{ encryptedVp: string; auditLog: string[] }> {
    if (!this.storage) throw new Error('Wallet locked');
    const logs: string[] = [];

    // 1. Validate Capsule Integrity
    if (!capsule.decision_id || !capsule.nonce) {
      throw new Error('SECURITY ALERT: Invalid Decision Capsule. Replay Attack Possible.');
    }

    const verifierDID = capsule.verifier_did;
    if (!verifierDID) throw new Error('SECURITY ALERT: Capsule not bound to a verifier.');

    if (capsule.audience && capsule.audience !== 'askmi-wallet-pwa') {
      throw new Error(`SECURITY ALERT: Capsule intended for different app (${capsule.audience}).`);
    }

    // Identity Signature Verification (Phase 0)
    if (!capsule.wallet_attestation) {
      throw new Error('SECURITY ALERT: Capsule contains no attestation (Unsigned).');
    }
    const {
      wallet_attestation,
      wallet_attestation_assertion: assertion,
      ...toVerify
    } = capsule;
    const payload = canonicalStringify(toVerify);

    if (capsule.wallet_attestation_protection === KeyProtectionLevel.HARDWARE_BOUND) {
      logs.push(await this.verifyHardwareCapsuleAttestation(capsule, payload, assertion));
    } else {
      if (
        capsule.wallet_attestation_method !== 'software-fallback' ||
        capsule.wallet_attestation_encoding !== 'hex'
      ) {
        throw new Error('SECURITY ALERT: Software capsule attestation metadata is inconsistent.');
      }
      if (!this.policyPublicKey) {
        throw new Error('Wallet not initialized properly (Missing software Policy Key).');
      }
      const signatureBytes = new Uint8Array(
        wallet_attestation.match(/.{1,2}/g)!.map((byte) => parseInt(byte, 16))
      );

      const validSignature = await crypto.subtle.verify(
        { name: 'ECDSA', hash: { name: 'SHA-256' } },
        this.policyPublicKey,
        signatureBytes,
        new TextEncoder().encode(payload)
      );

      if (!validSignature) {
        throw new Error(
          'SECURITY ALERT: Capsule signature verification FAILED. Policy Decision may be forged.'
        );
      }
      logs.push('✅ Capsule Signature Verified (Signed by Software Identity Key)');
    }

    logs.push(`✅ Capsule Integrity Verified (Ref: ${capsule.decision_id} -> ${verifierDID})`);

    if (agentTargetPubKey) {
      logs.push(`🤖 AUTOMATION FIREWALL: Encrypting for Target, not Requestor.`);
    }

    // Cryptographic Presence Binding
    if (capsule.requires_presence) {
      logs.push('👤 Biometric Presence Required. Triggering WebAuthn Ceremony...');
      const presenceProof = await WebAuthnService.provePresence(capsule.decision_id);
      capsule.presence_proof = presenceProof;
      logs.push('✅ WebAuthn Signature Bound to Decision ID');
    }

    // 2. Generate Ephemeral Proof Key (Asymmetric ECDSA)
    const proofKeys = await generateKeyPair();
    const proofPublicJWK = await globalThis.crypto.subtle.exportKey('jwk', proofKeys.publicKey);

    await this.auditLog.append('KEY_CREATED', 'ephemeral-proof-key', {
      alg: 'ECDSA-P256',
      decision_id: capsule.decision_id,
    });
    logs.push('⚡ Ephemeral Proof Key Created (ECDSA-P256)');

    // 2. Multi-VC Pipelining
    const bundles: Array<{
      credentialType: string;
      disclosure: Record<string, unknown>;
      provenClaims: Record<string, boolean>;
      zkpProofs?: Record<string, unknown>; // Full cryptographic proofs
      // Per-member holder Proof-of-Possession (C1): KB-JWT signed by the member's
      // holder key + its did:jwk `sub` so the verifier can resolve the cnf key.
      holderBinding?: { kb_jwt: string; sub: string };
      // credentialId removed to prevent discovery
    }> = [];

    // Metadata of the credentials actually presented — drives the honest
    // single_use_credential flag and post-presentation consumption.
    const presentedMetas: StoredCredentialMetadata[] = [];

    // Normalize requirements (support legacy if authorized_requirements is missing)
    const requirements = capsule.authorized_requirements || [
      {
        credential_type: '*',
        allowed_claims: capsule.allowed_claims || [],
        proven_claims: capsule.proven_claims || [],
        selected_credential_id: capsule.selected_credential_id,
        issuer_trust_refs: capsule.issuer_trust_refs || [],
      },
    ];

    const selectedIds = requirements.flatMap((r) => r.selected_credential_id ?? []);
    await this.requirePresentable(selectedIds);

    // Written only after every credential of the request is confirmed: a refusal must not leave a
    // success entry for another one.
    const usageEntries: Array<Parameters<AuditLog['append']>> = [];
    const noteUsage = (...entry: Parameters<AuditLog['append']>) => usageEntries.push(entry);

    for (const req of requirements) {
      const selectedId = req.selected_credential_id;
      if (!selectedId) continue;

      const credMeta = (await this.storage.getAllMetadata()).find((c) => c.id === selectedId);
      if (!credMeta) throw new Error(`Credential ${selectedId} not found.`);
      presentedMetas.push(credMeta);

      // Load & Decrypt
      let credentialData: Record<string, unknown> | null;
      try {
        credentialData = await this.storage.load<Record<string, unknown>>(selectedId);
      } catch {
        await this.ensureSeeded();
        credentialData = await this.storage.load<Record<string, unknown>>(selectedId);
      }

      if (!credentialData) {
        throw new Error(`Failed to load credential data for ${selectedId}`);
      }

      noteUsage('KEY_USED', selectedId, {
        context: 'CREDENTIAL_DECRYPTION',
        decision_id: capsule.decision_id,
        requirement_type: req.credential_type,
      });
      logs.push(`🔓 VC [${req.credential_type}] Decrypted`);

      // ── mdoc credential path ────────────────────────────────────
      if (credMeta.format === 'mso_mdoc' && credentialData._mdoc) {
        const mdocPayload = credentialData as { _mdoc: true; docType: string; cborBase64: string };
        const mdocClaims = this.extractMdocClaims(mdocPayload.cborBase64);

        const disclosure: Record<string, unknown> = {};
        for (const claim of req.allowed_claims) {
          if (mdocClaims[claim] !== undefined) disclosure[claim] = mdocClaims[claim];
        }

        bundles.push({
          credentialType: req.credential_type,
          disclosure,
          provenClaims: {},
          zkpProofs: {},
        });

        logs.push(
          `📄 mdoc [${mdocPayload.docType}] selective disclosure: ${Object.keys(disclosure).join(', ')}`
        );

        noteUsage('VP_GENERATED', selectedId, {
          context: 'MDOC_PRESENTATION',
          decision_id: capsule.decision_id,
          claims_shared: Object.keys(disclosure),
          claims_requested: req.allowed_claims,
          single_use_credential: credMeta.singleUse === true,
        });
        continue;
      }

      // ── SD-JWT credential path (default) ────────────────────────
      // Selective Disclosure & ZKP
      const disclosure: Record<string, unknown> = {};
      const provenClaims: Record<string, boolean> = {};
      const zkpProofs: Record<string, unknown> = {};

      for (const claim of req.allowed_claims) {
        if (credentialData[claim] !== undefined) disclosure[claim] = credentialData[claim];
      }

      for (const predicate of req.proven_claims) {
        if (predicate.startsWith('age >=')) {
          // Upgrade to ZKP Predicate Engine
          const matches = predicate.match(/age >= (\d+)/);
          const ageLimit = matches ? parseInt(matches[1], 10) : 18;

          const predicateTimestamp = new Date().toISOString();
          const predReq: PredicateRequest = {
            verifierDid: verifierDID,
            nonce: capsule.nonce || `nonce-${Date.now()}`,
            purpose: 'Age Verification',
            timestamp: predicateTimestamp,
            predicates: [CommonPredicates.ageAtLeast(ageLimit)],
          };

          const signFn = async (d: string) => signData(d, proofKeys.privateKey);

          try {
            const rawSubject =
              (credentialData as Record<string, unknown>).credentialSubject &&
              typeof (credentialData as Record<string, unknown>).credentialSubject === 'object'
                ? {
                    ...((credentialData as Record<string, unknown>).credentialSubject as Record<
                      string,
                      unknown
                    >),
                  }
                : { ...(credentialData as Record<string, unknown>) };

            if (typeof rawSubject.dateOfBirth !== 'string') {
              if (typeof rawSubject.birthDate === 'string') {
                rawSubject.dateOfBirth = rawSubject.birthDate;
              } else if (typeof rawSubject.birth_date === 'string') {
                rawSubject.dateOfBirth = rawSubject.birth_date;
              }
            }

            const predicateCredential = { credentialSubject: rawSubject };
            const result = await evaluatePredicates(predicateCredential, predReq, signFn);

            zkpProofs[predicate] = {
              ...result,
              publicKeyJwk: proofPublicJWK,
            };

            if (result.proof.allPassed) {
              provenClaims[predicate] = true;
              logs.push(
                '[ZKP] Proof generated: ' +
                  result.proof.decisionId +
                  ' (' +
                  result.proof.binding.requestHash.substring(0, 8) +
                  '...)'
              );
            } else {
              provenClaims[predicate] = false;
              logs.push(
                '[ZKP] Proof failed: ' + (result.proof.evaluations[0]?.reasonCode ?? 'UNKNOWN')
              );
            }
          } catch (e) {
            console.error('ZKP Evaluation Error:', e);
            provenClaims[predicate] = false;
            logs.push('[ZKP] Error: ' + String(e));
          }
        }
      }

      // C1 — Presentation-time Proof of Possession: if this credential is a
      // batch-issued pool member, sign a Key-Binding JWT with its holder key so
      // the verifier can cryptographically confirm the holder controls the cnf.
      let holderBinding: { kb_jwt: string; sub: string } | undefined;
      const holderPriv = await this.resolveHolderKey(selectedId);
      const holderSub = (credentialData as Record<string, unknown>)?.id as string | undefined;
      if (holderPriv && holderSub) {
        const kb_jwt = await createKeyBindingJWT(
          { aud: verifierDID, nonce: capsule.nonce ?? '', sdJwtWithDisclosures: holderSub },
          holderPriv
        );
        holderBinding = { kb_jwt, sub: holderSub };
        logs.push('🔑 Key-Binding JWT minted (holder proof-of-possession)');
      }

      bundles.push({
        credentialType: req.credential_type,
        disclosure,
        provenClaims,
        zkpProofs,
        ...(holderBinding ? { holderBinding } : {}),
        // credentialId intentionally omitted to prevent discovery
      });
    }

    // A credential or its device key may have been deleted since it was read, e.g. in another tab.
    await this.requirePresentable(selectedIds);
    for (const entry of usageEntries) await this.auditLog.append(...entry);

    logs.push(`✅ Presentation Bundle Prepared (${bundles.length} VCs)`);

    // Log what was shared (Data Transparency Foundation)
    await this.auditLog.append('VP_GENERATED', capsule.decision_id, {
      decision_id: capsule.decision_id,
      correlation_id: resolveCorrelationId({
        correlationId: capsule.correlation_id,
        nonce: capsule.nonce ?? capsule.decision_id,
      }),
      verifier_did: verifierDID,
      credential_types: bundles.map((b) => b.credentialType),
      claims_shared: bundles.flatMap((b) => Object.keys(b.disclosure)),
      claims_requested: requirements.flatMap((r) => r.requested_claims ?? []),
      proven_claims: bundles.flatMap((b) =>
        Object.keys(b.provenClaims).filter((k) => b.provenClaims[k])
      ),
      used_zkp: bundles.some((b) => Object.keys(b.zkpProofs || {}).length > 0),
      single_use_credential: isSingleUsePresentation(presentedMetas),
    });

    // Consume single-use credentials: mark them spent so selection can never
    // present them again (fail-closed non-reuse). Reusable credentials and
    // already-consumed ones are left untouched (markConsumed is idempotent).
    const consumedAt = new Date().toISOString();
    for (const presented of presentedMetas) {
      if (!needsConsumption(presented)) continue;
      const payload = await this.storage.load<Record<string, unknown>>(presented.id);
      if (!payload) continue;
      const { id: _id, ...rest } = markConsumed(presented, consumedAt);
      await this.storage.save(presented.id, payload, rest);
      // Shred-on-burn: destroy the holder key so a spent member can never sign again.
      this.holderKeys.delete(presented.id);
      await deleteHolderKeyDb(presented.id);
      logs.push(`🔥 Single-use credential consumed + holder key shredded`);
    }

    const vpPayload = {
      metadata: {
        type: 'VerifiablePresentationBundle',
        decision_id: capsule.decision_id,
        timestamp: Date.now(),
        // Replay Protection (Short Lived)
        validUntil: Date.now() + 60000,
        nonce: capsule.nonce,
        // Issuer references are now opaque (from authorized_requirements)
        issuer_trust_refs: requirements.flatMap((r) => r.issuer_trust_refs || []),
      },
      presentations: bundles.map((b) => ({
        type: b.credentialType,
        disclosure: b.disclosure,
        proven_claims: b.provenClaims,
        zkp_proofs: b.zkpProofs, // Include proofs in VP
        ...(b.holderBinding ? { holder_binding: b.holderBinding } : {}),
      })),
    };

    // 4. Sign the Payload
    const payloadString = canonicalStringify(vpPayload);
    const signature = await globalThis.crypto.subtle.sign(
      { name: 'ECDSA', hash: { name: 'SHA-256' } },
      proofKeys.privateKey,
      new TextEncoder().encode(payloadString)
    );
    const signatureHex = Array.from(new Uint8Array(signature))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');

    // 5. Create Proof Artifact (Structure must match VerifierSDK expectations)
    const proofArtifact = {
      vp: vpPayload, // SDK expects 'vp', not 'bundle'
      proof: {
        alg: 'ES256',
        signature: signatureHex,
        public_key: proofPublicJWK,
        presence_proof: capsule.presence_proof,
      },
    };

    // 6. Encrypt for Verifier (Isolate Automated Actors)
    const ephemeralKey = await EphemeralKey.create();

    let targetPubKey: CryptoKey;
    const transportDid = verifierDID.startsWith('did:')
      ? verifierDID
      : 'did:askmi:verifier-liquor-store';
    if (transportDid !== verifierDID) {
      logs.push(`⚠️ Non-DID verifier id (${verifierDID}). Using demo DID for encryption.`);
    }
    if (agentTargetPubKey) {
      // Key Injection Protection (MITM Check)
      // Note: Keys are opaque handles in WebCrypto. We export to JWK for inspection.
      // We use a constant-time comparison helper to prevent timing side-channels.
      const officialKey = await fetchVerifierPublicKey(transportDid);
      const providedJWK = await getSubtle().exportKey('jwk', agentTargetPubKey);
      const officialJWK = await getSubtle().exportKey('jwk', officialKey);

      const nMatch = constantTimeCompare(providedJWK.n || '', officialJWK.n || '');
      const eMatch = constantTimeCompare(providedJWK.e || '', officialJWK.e || '');

      if (!nMatch || !eMatch) {
        logs.push(`⚠️ SECURITY ALERT: Actor provided a FAKE Key for ${verifierDID}! Blocking.`);
        throw new Error(
          'MITM ATTACK DETECTED: The provided encryption key does not belong to the target identity.'
        );
      }

      logs.push(`✅ Key Binding Verified: Actor provided the correct key for ${transportDid}.`);
      targetPubKey = agentTargetPubKey;
    } else if (capsule.ephemeral_key) {
      // T-88: Ephemeral Session Mode (Zero-Backend)
      logs.push('⚡ Using Ephemeral Session Key from Decision Capsule.');

      try {
        const alg = mapJwkToAlgorithm(capsule.ephemeral_key as JsonWebKey);
        targetPubKey = await getSubtle().importKey('jwk', capsule.ephemeral_key, alg, true, [
          'encrypt',
          'wrapKey',
        ]);
      } catch (e) {
        throw new Error(`EPHEMERAL_KEY_IMPORT_FAILED: ${(e as Error).message}`);
      }
    } else {
      // Standard Mode: We resolve the DID to get the key.
      targetPubKey = await fetchVerifierPublicKey(transportDid);
    }

    await this.auditLog.append('KEY_CREATED', 'ephemeral-session-key', {
      alg: 'AES-GCM-256',
      decision_id: capsule.decision_id,
    });
    logs.push('🔐 Ephemeral Session Key Created (AES-GCM-256)');

    const aad = new TextEncoder().encode(
      canonicalStringify({
        decision_id: capsule.decision_id,
        nonce: capsule.nonce,
        verifier_did: verifierDID,
      })
    );

    const ciphertext = await ephemeralKey.encrypt(JSON.stringify(proofArtifact), aad);
    const encryptedKey = await ephemeralKey.sealToRecipient(targetPubKey);

    const transportPackage = JSON.stringify({
      ciphertext,
      aad_context: {
        decision_id: capsule.decision_id,
        nonce: capsule.nonce,
        verifier_did: verifierDID,
      },
      recipient: {
        header: { kid: `${verifierDID}#key-1` },
        encrypted_key: encryptedKey,
      },
    });

    // 7. Crypto-Shredding (Double Shred)
    ephemeralKey.shred();
    (proofKeys as unknown as { privateKey: CryptoKey | null }).privateKey = null;

    await this.auditLog.append('KEY_DESTROYED', 'ephemeral-session-key', {
      decision_id: capsule.decision_id,
      verified: true,
      reason: 'Session terminal',
    });
    await this.auditLog.append('KEY_DESTROYED', 'ephemeral-proof-key', {
      decision_id: capsule.decision_id,
      verified: true,
      reason: 'Presentation complete',
    });

    logs.push('♻️ Ephemeral key references dropped (best-effort). Non-extractable keys used.');
    logs.push('✅ VP Bundle Signed & Encrypted');

    return { encryptedVp: transportPackage, auditLog: logs };
  }

  /**
   * Store a credential received from an OID4VCI issuer.
   * Call after parsing the JWT credential response from POST /credential.
   */
  async addIssuedCredential(
    id: string,
    subject: Record<string, unknown>,
    issuerDid: string,
    renderMethod?: Array<{ id: string; type: string; format?: string; digestMultibase?: string }>,
    /**
     * Mint this credential as single-use (Proof-Randomization U-12): the
     * single-use constraint is fixed at issuance, not mutated in-wallet.
     */
    singleUse = false,
    /** Batch pool id (Increment 2): groups batch-issued single-use members. */
    poolId?: string
  ): Promise<void> {
    await this.ensureSeeded();
    if (!this.storage) throw new Error('Wallet locked');
    const meta: StoredCredentialMetadata = {
      id,
      issuer: issuerDid,
      type: ['VerifiableCredential', 'AgeCredential'],
      issuedAt: new Date().toISOString(),
      claims: Object.keys(subject),
      renderMethod,
      ...(singleUse ? { singleUse: true } : {}),
      ...(poolId ? { poolId } : {}),
    };
    await this.storage.save(id, subject, meta);
    await this.auditLog.append('KEY_USED', id, { context: 'OID4VCI_ISSUANCE', issuer: issuerDid });
  }

  /**
   * Decode the credentialSubject claims from a signed VC-JWT (header.payload.sig).
   * Tolerates both `payload.vc.credentialSubject` (JWT-VC) and a top-level
   * `credentialSubject`. Returns a plain claims object for storage.
   */
  private decodeVcSubject(jwt: string): Record<string, unknown> {
    if (!jwt.includes('.')) throw new Error('Invalid VC-JWT format');
    const payload = decodeJwtPayload(jwt);
    const vc = payload['vc'] as Record<string, unknown> | undefined;
    return (vc?.credentialSubject ?? payload['credentialSubject'] ?? {}) as Record<string, unknown>;
  }

  /**
   * Batch issuance with ephemeral holder binding (Proof-Randomization Increment 2 / C2).
   *
   * Wallet-generates / issuer-binds: mints `count` non-extractable P-256 holder
   * keypairs locally, sends only their PUBLIC JWKs to the issuer's batch endpoint,
   * and stores the returned credentials as one logical single-use pool — each
   * member bound to a distinct holder key. Private keys never leave the wallet;
   * their handles are retained in-memory keyed by member id (durable key
   * persistence lands with C1, when the keys are consumed at presentation).
   */
  async fetchCredentialBatch(
    count: number,
    issuerEndpoint = 'http://localhost:3005/credential/batch'
  ): Promise<{ poolId: string; credentialIds: string[] }> {
    if (!this.storage) throw new Error('Wallet locked');
    if (!Number.isInteger(count) || count < 1) throw new Error('Batch count must be a positive integer.');

    // 1. Wallet-generates: N non-extractable holder keypairs (private keys stay here).
    const bindings: HolderBinding[] = [];
    for (let i = 0; i < count; i++) {
      bindings.push(await generateHolderBinding());
    }

    // 2. Send only PUBLIC holder JWKs to the issuer.
    const body = {
      requests: bindings.map((b) => ({
        credential_definition: { type: ['VerifiableCredential', 'AgeCredential'] },
        holder_binding: { type: 'jwk', jwk: b.cnf.jwk },
      })),
    };
    const res = await fetch(issuerEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!res.ok) throw new Error(`Batch issuance failed: ${res.status}`);
    const data = (await res.json()) as { credentials?: string[] };
    if (!Array.isArray(data.credentials) || data.credentials.length !== count) {
      throw new Error('Batch response size mismatch (fail-closed).');
    }

    // 3. Map each returned VC back to its holder key; store as a single-use pool.
    const poolId = `pool-${Date.now()}`;
    const credentialIds: string[] = [];
    for (let i = 0; i < data.credentials.length; i++) {
      const subject = this.decodeVcSubject(data.credentials[i]);
      const credId = `vc-${poolId}-${i}`;
      await this.addIssuedCredential(
        credId,
        subject,
        'did:web:localhost%3A3005',
        undefined,
        true,
        poolId
      );
      this.holderKeys.set(credId, bindings[i].keyPair);
      // Durably persist the holder key handle (survives reload; consumed at presentation).
      await putHolderKeyDb({
        credentialId: credId,
        poolId,
        publicKeyJwk: bindings[i].cnf.jwk as JsonWebKey,
        privateKey: bindings[i].keyPair.privateKey,
        createdAt: Date.now(),
      });
      credentialIds.push(credId);
    }
    return { poolId, credentialIds };
  }

  /**
   * Resolve a member's holder key pair: session cache first, then the durable
   * IndexedDB store (so a presentation works after a page reload).
   */
  private async resolveHolderKey(credentialId: string): Promise<CryptoKey | undefined> {
    const cached = this.holderKeys.get(credentialId);
    if (cached) return cached.privateKey;
    const stored = await getHolderKeyDb(credentialId);
    return stored?.privateKey;
  }

  /** Throws unless all these credentials are stored and the mdocs among them have their key. */
  private async requirePresentable(ids: string[]): Promise<void> {
    if (!this.storage) throw new Error('Wallet locked');
    const stored = await this.storage.getAllMetadata();
    for (const id of ids) {
      const meta = stored.find((m) => m.id === id);
      if (!meta) throw new Error(`Credential ${id} not found.`);
      if (meta.format !== 'mso_mdoc') continue;
      const mdoc = await this.storage.load<{ cborBase64?: string }>(id);
      await this.requireMdocDeviceKey(id, mdoc?.cborBase64);
    }
  }

  /**
   * The device key of a stored mdoc. Throws if it is missing or not the one its MSO names. On the
   * online path this is a check inside the wallet only: no DeviceAuth is sent, so the verifier
   * gets no proof of the key.
   */
  private async requireMdocDeviceKey(id: string, cborBase64?: string): Promise<CryptoKey> {
    requireWebLocks();
    const deviceKey = await this.resolveHolderKey(id);
    if (!deviceKey) throw new Error('mdoc device key unavailable — credential is not device-bound');
    if (!cborBase64 || !(await isMdocDeviceKey(deviceKey, base64ToUint8Array(cborBase64)))) {
      throw new Error('mdoc device key does not match the key named in the credential');
    }
    return deviceKey;
  }

  /** Retained holder keypair for a batch member (session-scoped; consumed at presentation in C1). */
  getHolderKey(credentialId: string): CryptoKeyPair | undefined {
    return this.holderKeys.get(credentialId);
  }

  /**
   * Store an mdoc credential (ISO 18013-5) received via OID4VCI.
   *
   * The credential is stored as a JSON-serializable wrapper containing
   * the raw CBOR bytes (base64-encoded), docType, and extracted claims.
   * Format is tagged as 'mso_mdoc' in metadata.
   *
   * @param mdocCborBytes - CBOR of `{ nameSpaces, issuerAuth }` (the IssuerSigned part)
   * @param deviceKey - the key pair the credential was issued for. Rejected if the MSO names
   *   another key or the private key is extractable. Without it the credential is stored, but
   *   never disclosed, in person or online.
   * @throws if `id` is already stored: replacing it could destroy a usable credential.
   */
  async addMdocCredential(
    id: string,
    mdocCborBytes: Uint8Array,
    docType: string,
    issuerDid: string,
    claimNames: string[],
    deviceKey?: CryptoKeyPair
  ): Promise<void> {
    requireWebLocks();
    await this.ensureSeeded();
    if (!this.storage) throw new Error('Wallet locked');
    if (deviceKey?.privateKey.extractable) {
      throw new Error('mdoc device key must be non-extractable');
    }
    if (deviceKey && !(await isMdocDeviceKey(deviceKey.privateKey, mdocCborBytes))) {
      throw new Error('mdoc device key does not match the key named in the credential');
    }

    // Store as JSON wrapper with base64-encoded CBOR for SecureStorage compatibility
    const payload = {
      _mdoc: true,
      docType,
      cborBase64: uint8ArrayToBase64(mdocCborBytes),
    };

    const meta: StoredCredentialMetadata = {
      id,
      issuer: issuerDid,
      type: ['VerifiableCredential', docType],
      issuedAt: new Date().toISOString(),
      claims: claimNames,
      format: 'mso_mdoc',
    };

    const storage = this.storage;
    await withCredentialKeyPairLock(async () => {
      if (await storage.has(id)) throw new Error(`Credential already stored: ${id}`);
      // Key first: a failed key write leaves no credential, a failed credential write no key.
      if (deviceKey) await this.saveMdocDeviceKey(id, deviceKey);
      try {
        await storage.save(id, payload, meta);
      } catch (error) {
        if (deviceKey) await this.discardUnusedHolderKey(id);
        throw error;
      }
    });
    await this.auditLog.append('KEY_USED', id, {
      context: 'MDOC_ISSUANCE',
      issuer: issuerDid,
      docType,
    });
  }

  /**
   * ADOPT-0a: Fetch a single SD-JWT VC from the issuer with a fresh holder PoP.
   *
   * Generates a single-use extractable P-256 holder key pair, POSTs its public
   * JWK as `proof.jwk` to the issuer endpoint, and stores the returned raw
   * SD-JWT VC string together with the holder private JWK via `addSdJwtVc`.
   * Returns the storage id of the newly stored credential.
   */
  async fetchAndStoreSdJwtVc(
    issuerEndpoint = `${CONFIG.ISSUER_ENDPOINT}/credential`,
    opts: {
      singleUse?: boolean;
      dateOfBirth?: string;
      profile?: 'adult' | 'minor' | 'revoked';
      policyId?: 'age-over-18-v1';
    } = {}
  ): Promise<string> {
    // Generate an extractable holder key pair so the private JWK can be serialised
    // and durably stored (unlike the non-extractable batch-binding keys).
    const holderKeyPair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true, // extractable — needed to serialise privateJwk for storage
      ['sign', 'verify']
    );
    const publicJwk = await crypto.subtle.exportKey('jwk', holderKeyPair.publicKey);
    const privateJwk = await crypto.subtle.exportKey('jwk', holderKeyPair.privateKey);

    const requestBody: Record<string, unknown> = {
      proof: { jwk: publicJwk },
      credential_definition: { type: ['VerifiableCredential', 'AgeCredential'] },
    };
    if (opts.policyId) requestBody.policyId = opts.policyId;
    else if (opts.dateOfBirth) requestBody.dateOfBirth = opts.dateOfBirth;
    if (opts.profile) requestBody.profile = opts.profile;

    const res = await fetch(issuerEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(requestBody),
    });
    if (!res.ok) throw new Error(`Issuer returned ${res.status}`);
    const data = (await res.json()) as { credential?: string; error?: string };
    if (!data.credential) throw new Error(data.error ?? 'No credential in response');
    if (opts.policyId === PUBLIC_DEMO_AGE_POLICY_ID && !isPublicDemoAgeCredential(data.credential)) {
      throw new Error('Issuer did not return an age_over_18-only test credential');
    }

    const id = `vc-sdjwt-${crypto.randomUUID()}`;
    await this.addSdJwtVc(id, data.credential, privateJwk, {
      singleUse: opts.singleUse ?? true,
      ...(opts.policyId ? { claimProfile: opts.policyId } : {}),
    });
    return id;
  }

  /**
   * Store a full SD-JWT VC string together with the holder private key
   * (ADOPT-0a: "real storage" — not just the decoded claims).
   *
   * The credential data is `{ sdJwtVc, holderPrivateJwk }` so
   * `getSdJwtVc` can reconstruct the exact issuer token for presentation.
   */
  async addSdJwtVc(
    id: string,
    sdJwtVc: string,
    holderPrivateJwk: JsonWebKey,
    opts: { singleUse?: boolean; poolId?: string; claimProfile?: 'age-over-18-v1' } = {}
  ): Promise<void> {
    await this.ensureSeeded();
    if (!this.storage) throw new Error('Wallet locked');
    let resolvedIssuer = 'did:web:localhost%3A3005';
    try {
      const { iss } = decodeJwtPayload(sdJwtVc.split('~')[0]);
      if (typeof iss === 'string' && iss) resolvedIssuer = iss;
    } catch {
      // fallback to default local issuer DID
    }
    const meta: StoredCredentialMetadata = {
      id,
      issuer: resolvedIssuer,
      type: ['VerifiableCredential', 'AgeCredential'],
      issuedAt: new Date().toISOString(),
      claims: opts.claimProfile === PUBLIC_DEMO_AGE_POLICY_ID
        ? [PUBLIC_DEMO_AGE_CLAIM]
        : ['age', 'dateOfBirth', 'isOver18'],
      format: 'sd-jwt-vc',
      ...(opts.singleUse ? { singleUse: true } : {}),
      ...(opts.poolId ? { poolId: opts.poolId } : {}),
    };
    await this.storage.save(id, { sdJwtVc, holderPrivateJwk }, meta);
    await this.auditLog.append('KEY_USED', id, {
      context: 'OID4VCI_ISSUANCE_SDJWT',
      issuer: meta.issuer,
    });
  }

  /**
   * Retrieve a stored SD-JWT VC and its holder private key.
   * Returns null if the credential is not found or is not an SD-JWT VC.
   */
  async getSdJwtVc(
    id: string
  ): Promise<{ sdJwtVc: string; holderPrivateJwk: JsonWebKey } | null> {
    if (!this.storage) throw new Error('Wallet locked');
    const data = (await this.storage.load(id)) as
      | { sdJwtVc?: string; holderPrivateJwk?: JsonWebKey }
      | null;
    if (!data?.sdJwtVc || !data.holderPrivateJwk) return null;
    return { sdJwtVc: data.sdJwtVc, holderPrivateJwk: data.holderPrivateJwk };
  }

  /**
   * What the verifier asked for and does not get, for the consent screen. Compares the
   * request with what the presentation will really carry, read from the credentials the
   * decision selected. Only claim names and types leave this method, nothing is stored.
   *
   * @param oid4vpFields `requestedFields()` of an OID4VP request, which is answered by
   *   presentStoredSdJwtVc(). Without it the answer comes from generatePresentation().
   * @throws if a selected credential cannot be read: then no statement is possible.
   */
  async getHeldBackClaims(
    capsule: DecisionCapsule,
    oid4vpFields?: string[][]
  ): Promise<HeldBackGroup[]> {
    const clearFields = new Map<string, Record<string, unknown>>();
    const claimValues = new Map<string, Record<string, unknown>>();
    for (const req of capsule.authorized_requirements ?? []) {
      const id = req.selected_credential_id;
      const data = id ? await this.storage?.load<Record<string, unknown>>(id) : null;
      if (!id || !data) throw new Error('Selected credential unavailable');
      if (oid4vpFields) {
        // The whole issuer JWT is sent.
        if (typeof data.sdJwtVc !== 'string') throw new Error('Selected credential unavailable');
        const [issuerJwt, ...rest] = data.sdJwtVc.split('~');
        clearFields.set(id, decodeJwtPayload(issuerJwt));
        // Every disclosure with an allowed name is sent, so keep all values of a name.
        const values = new Map<string, unknown[]>();
        for (const disclosure of rest.filter((part) => part && !part.includes('.'))) {
          const [, name, value] = decodeBase64urlJson(disclosure) as [string, string, unknown];
          values.set(name, [...(values.get(name) ?? []), value]);
        }
        claimValues.set(id, Object.fromEntries(values));
      } else {
        // Type and issuer are named next to the disclosed claims, and the subject id (a
        // did:jwk, so also the holder key) when the credential has its own holder key.
        const subject = data.id && (await this.resolveHolderKey(id)) ? data.id : undefined;
        clearFields.set(id, {
          vct: req.credential_type,
          iss: req.issuer_trust_refs,
          ...(subject ? { sub: subject, cnf: subject } : {}),
        });
        claimValues.set(
          id,
          data._mdoc ? this.extractMdocClaims(data.cborBase64 as string) : data
        );
      }
    }
    return heldBackClaims(
      capsule,
      (req) => clearFields.get(req.selected_credential_id!)!,
      (req) => claimValues.get(req.selected_credential_id!)!,
      oid4vpFields
    );
  }

  /**
   * ADOPT-0b: Build a real SD-JWT presentation from a stored SD-JWT VC.
   *
   * Loads the stored SD-JWT VC + holder private JWK via `getSdJwtVc`, imports
   * the holder key as a non-extractable signing key, and delegates to
   * `buildSdJwtPresentation` (Task 1) to perform selective disclosure and
   * append the Key Binding JWT.
   *
   * Returns null if the decision does not authorize this credential and its
   * claims, or if the selected SD-JWT VC is missing.
   */
  async presentStoredSdJwtVc(
    credentialId: string,
    requestedClaimNames: string[],
    opts: { aud: string; nonce: string; approvedDecisionId?: string; presenceProof?: string },
    capsule?: DecisionCapsule | null
  ): Promise<{ vpToken: string; disclosedClaims: Record<string, unknown> } | null> {
    const claims = authorizeStoredPresentation(capsule, {
      credentialId,
      verifierId: opts.aud,
      nonce: opts.nonce,
      requestedClaims: requestedClaimNames,
      approvedDecisionId: opts.approvedDecisionId,
      presenceProof: opts.presenceProof,
    });
    if (claims.length === 0) return null;
    const metadata = await this.getCredentials();
    if (!metadata.some((meta) => meta.id === credentialId && meta.format === 'sd-jwt-vc')) {
      return null;
    }
    const stored = await this.getSdJwtVc(credentialId);
    if (!stored) return null;
    const holderKey = await crypto.subtle.importKey(
      'jwk',
      stored.holderPrivateJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign']
    );
    return buildSdJwtPresentation(stored.sdJwtVc, claims, holderKey, {
      aud: opts.aud,
      nonce: opts.nonce,
    });
  }

  /**
   * ADOPT-0a: Validate the stored SD-JWT VC's issuer signature using a caller-supplied
   * key resolver (trust-list injection point).
   *
   * Loads the credential via getSdJwtVc, extracts the issuer JWT (everything before
   * the first `~`), decodes the `iss` claim from the JWT payload, resolves the issuer
   * public key via `resolveIssuerKey`, and verifies the signature with validateSDJWTVC.
   * Returns true only if the signature check succeeds (fail-closed).
   */
  async validateStoredIssuerSignature(
    id: string,
    resolveIssuerKey: (iss: string) => Promise<CryptoKey | JWK | null>
  ): Promise<boolean> {
    const stored = await this.getSdJwtVc(id);
    if (!stored) return false;
    try {
      const issuerJwt = stored.sdJwtVc.split('~')[0];
      const iss = decodeJwtPayload(issuerJwt).iss as string;
      const key = await resolveIssuerKey(iss);
      if (!key) return false;
      const r = await validateSDJWTVC(issuerJwt, key as CryptoKey | JWK);
      return r.ok === true;
    } catch {
      return false;
    }
  }

  /**
   * Record PII-minimal Identity Firewall transparency events for a proof flow.
   */
  async recordIdentityFirewallEvents(
    decisionId: string | undefined,
    verifierDid: string | undefined,
    trackers: TrackingPoint[]
  ): Promise<AuditLogEntry[]> {
    if (!decisionId) return [];

    const entries: AuditLogEntry[] = [];
    for (const tracker of trackers) {
      const metadata = mapTrackingPointToIdentityMetadata(decisionId, verifierDid, tracker);
      const entry = await this.auditLog.append(
        'IDENTITY_ACCESS_DETECTED',
        `identity-firewall:${metadata.access_type}`,
        metadata as unknown as Record<string, unknown>
      );
      entries.push(entry);
    }

    return entries;
  }

  /**
   * Get recent logs for the UI.
   */
  getRecentAuditLogs(limit: number = 5): AuditLogEntry[] {
    return this.auditLog.getRecentEntries(limit);
  }

  /**
   * Export a signed report of all wallet activities.
   * This is the "Beweislast-Umkehr" (Reverse Onus of Proof) artifact.
   */
  async exportAuditReport(): Promise<AuditLogExport> {
    return this.auditLog.exportReport();
  }

  async syncAuditToL2() {
    return this.auditLog.syncToL2();
  }

  /**
   * Register a hardware-bound identity key (LoA High).
   */
  async registerIdentityKey(): Promise<void> {
    await WebAuthnService.registerIdentityKey(undefined, identityUserHandle);
    console.log('✅ Hardware-bound Identity Key registered.');
    // Re-initialize policy engine to use the new key
    this.initialized = false;
    await this.initialize('123456'); // Reuse pin for demo
  }

  /**
   * Get the persistent identity public key for device engagement.
   */
  getIdentityPublicKey(): CryptoKey | null {
    const auditLogInternal = this.auditLog as unknown as { auditPublicKey?: CryptoKey };
    return auditLogInternal.auditPublicKey || null;
  }

  /**
   * Log a successful presentation transmission with compliance metadata.
   */
  async logVpSent(decisionId: string, metadata: Record<string, unknown>) {
    await this.auditLog.append('VP_SENT', decisionId, metadata);
  }

  /**
   * Generate an ISO 18013-5 DeviceResponse for proximity presentation.
   *
   * G-140 PR4: proximity mdoc is now policy-routed before disclosure. The
   * policy decision supplies the transaction anchor and authorized claim set;
   * the VP_SENT remains the proximity-specific presentation event.
   */
  async generateProximityResponse(
    credId: string,
    requestedElements: { ns: string; element: string }[],
    sessionTranscript: import('@askmi/mdoc').SessionTranscript,
    decision?: { decisionId?: string; correlationId?: string; verifierDid?: string }
  ): Promise<Uint8Array> {
    if (!this.storage) throw new Error('Wallet locked');
    requireWebLocks();

    const requestNonce = decision?.decisionId ?? `proximity-${crypto.randomUUID()}`;
    const correlationId = resolveCorrelationId({
      correlationId: decision?.correlationId,
      nonce: requestNonce,
    });
    const verifierDid = decision?.verifierDid ?? 'did:askmi:proximity-reader';

    const candidate = (await this.getCredentials()).find(
      (meta) => meta.id === credId && meta.format === 'mso_mdoc'
    );
    const docType = candidate?.type.find((type) => type !== 'VerifiableCredential');
    if (!docType) throw new Error('No matching mdoc metadata');

    const requestedClaimNames = Array.from(new Set(requestedElements.map((e) => e.element)));
    const policyResult = await this.evaluateRequest(
      {
        verifierId: verifierDid,
        nonce: requestNonce,
        correlation_id: correlationId,
        requirements: [
          {
            credentialType: docType,
            requestedClaims: requestedClaimNames,
          },
        ],
      },
      {
        timestamp: Date.now(),
        userDID: 'did:askmi:wallet-holder',
      },
      'mso_mdoc'
    );
    const decisionId = policyResult.decisionCapsule?.decision_id ?? `eval-${requestNonce}`;
    const authorizedClaimSet = new Set(
      authorizeStoredPresentation(policyResult.decisionCapsule, {
        credentialId: credId,
        verifierId: verifierDid,
        nonce: requestNonce,
        requestedClaims: requestedClaimNames,
      })
    );
    if (policyResult.verdict !== 'ALLOW' || authorizedClaimSet.size === 0) {
      throw new Error('Proximity presentation not authorized');
    }

    const credData = await this.storage.load<{ _mdoc: true; docType: string; cborBase64: string }>(
      credId
    );
    if (!credData?._mdoc || credData.docType !== docType) throw new Error('Not a matching mdoc');
    const mdoc = mdocDecodeMdoc<any>(base64ToUint8Array(credData.cborBase64));

    // 1. Filter elements (Selective Disclosure). Track which requested elements the
    //    credential could actually satisfy AND the policy authorized.
    const issuerNamespaces = mdoc.get('nameSpaces') as Map<string, any[]>;
    const filteredNamespaces = new Map<string, any[]>();
    const disclosedElements: string[] = [];
    const disclosedElementSet = new Set<string>();

    for (const req of requestedElements) {
      if (!authorizedClaimSet.has(req.element) || disclosedElementSet.has(req.element)) continue;

      const items = issuerNamespaces.get(req.ns);
      if (!items) continue;

      if (!filteredNamespaces.has(req.ns)) filteredNamespaces.set(req.ns, []);
      const item = items.find(
        (i) => (i instanceof Map ? i.get('elementIdentifier') : i.elementIdentifier) === req.element
      );
      if (item) {
        filteredNamespaces.get(req.ns)!.push(item);
        disclosedElementSet.add(req.element);
        disclosedElements.push(req.element);
      }
    }

    // Send nothing if no element is disclosed: the MSO alone would already make this
    // credential recognizable to the reader.
    if (disclosedElements.length === 0) throw new Error('No authorized element available');

    // 2. Device Authentication (DeviceSigned), ISO/IEC 18013-5 §9.1.3:
    //    detached COSE_Sign1 by the MSO-bound device key over DeviceAuthenticationBytes.
    //    No device key, or not the one the MSO names → no presentation (fail-closed).
    const deviceKey = await this.requireMdocDeviceKey(credId, credData.cborBase64);
    const deviceNameSpacesBytes = mdocEncode(new Map());
    const deviceAuth: import('@askmi/mdoc').DeviceAuth = {
      deviceSignature: await createSign1({
        payload: buildDeviceAuthenticationBytes(
          sessionTranscript,
          credData.docType,
          deviceNameSpacesBytes
        ),
        privateKey: deviceKey,
        detachedPayload: true,
      }),
    };

    const deviceSigned: import('@askmi/mdoc').DeviceSigned = {
      nameSpaces: new Map(),
      nameSpacesBytes: deviceNameSpacesBytes,
      deviceAuth,
    };

    const document: import('@askmi/mdoc').MdocDocument = {
      docType: credData.docType,
      issuerSigned: {
        nameSpaces: filteredNamespaces,
        issuerAuth: mdoc.get('issuerAuth'),
      },
      deviceSigned,
    };

    const responseCbor = (await import('@askmi/mdoc')).buildDeviceResponse([document]);

    await this.auditLog.append('VP_SENT', decisionId, {
      decision_id: decisionId,
      correlation_id: resolveCorrelationId({
        correlationId: policyResult.decisionCapsule?.correlation_id,
        nonce: requestNonce,
      }),
      context: 'PROXIMITY_PRESENTATION',
      docType: credData.docType,
      verifier_did: verifierDid,
      // Raw requested set (element NAMES only, namespace-stripped) so over-asking stays
      // visible; disclosed = what was both policy-authorized and present in the credential.
      claims_requested: requestedClaimNames,
      claims_shared: disclosedElements,
      status: 'SUCCESS',
    });

    return responseCbor;
  }

  /**
   * POST a signed request token to an external RP/authority endpoint.
   *
   * Fail-closed: never throws and never assumes success — returns a structured
   * result the caller uses to decide whether the outward action actually
   * completed. Only an HTTP 2xx counts as delivered.
   */
  private async postSignedRequest(
    endpoint: string,
    proofToken: string
  ): Promise<{ ok: true } | { ok: false; reason: string; httpStatus?: number }> {
    try {
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: proofToken }),
      });
      if (!response.ok) {
        return { ok: false, reason: `HTTP ${response.status}`, httpStatus: response.status };
      }
      return { ok: true };
    } catch (err) {
      return { ok: false, reason: err instanceof Error ? err.message : String(err) };
    }
  }

  /**
   * Request the erasure of personal data from a Relying Party (CIR 2024/2982 I9).
   * This is a wallet-initiated flow that sends an authenticated deletion request.
   */
  async requestDataErasure(decisionId: string): Promise<{ success: boolean; message: string }> {
    // 1. Find the transaction in the audit log
    const entries = this.auditLog.getRecentEntries(100);
    const vpSent = entries.find(
      (e) => e.action === 'VP_SENT' && e.metadata?.decision_id === decisionId
    );

    if (!vpSent) throw new Error('Transaction not found in audit log');

    const verifierId = vpSent.verifierId;
    const erasureEndpoint = vpSent.metadata?.erasure_endpoint as string | undefined;

    if (!erasureEndpoint) {
      throw new Error(`Verifier ${verifierId} does not support automated erasure requests.`);
    }

    // 2. Prepare the authenticated erasure request
    // In a real EUDI Wallet, this would be an OID4VP flow where the wallet is the requester.
    // For this PoC, we simulate the signed request.
    const erasureRequest = {
      type: 'erasure_request',
      decision_id: decisionId,
      timestamp: new Date().toISOString(),
      purpose: 'Data Erasure Request under GDPR Article 17',
      verifier_id: verifierId,
      transaction_type: 'data_erasure',
    };

    const content = canonicalStringify(erasureRequest);

    // Sign with the identity key (passkey where available)
    let proofToken: string;
    try {
      ({ proofToken } = await this.signData({
        type: 'ProofOfExistence',
        hash: await sha256(content),
        hashAlg: 'SHA-256',
        description: `Data Erasure Request for decision ${decisionId}`,
        mediaType: 'application/json',
        createdAt: new Date().toISOString(),
        byteLength: new TextEncoder().encode(content).length,
      }));
    } catch (err) {
      if (!isIdentityKeyRequired(err)) throw err;
      await this.auditLog.append('ERASURE_REQUESTED', decisionId, {
        verifier_id: verifierId,
        endpoint: erasureEndpoint,
        status: 'FAILED',
        delivery_error: 'IDENTITY_KEY_REQUIRED',
      });
      return { success: false, message: PASSKEY_REQUIRED_MESSAGE };
    }

    console.info(`[WalletService] Sending Erasure Request to: ${erasureEndpoint}`);

    // 3. POST the signed request to the verifier's erasure endpoint. Fail-closed:
    // only report success once the endpoint confirms receipt (HTTP 2xx).
    const delivery = await this.postSignedRequest(erasureEndpoint, proofToken);

    if (!delivery.ok) {
      await this.auditLog.append('ERASURE_REQUESTED', decisionId, {
        verifier_id: verifierId,
        endpoint: erasureEndpoint,
        status: 'FAILED',
        delivery_error: delivery.reason,
        ...(delivery.httpStatus !== undefined ? { http_status: delivery.httpStatus } : {}),
      });
      return {
        success: false,
        message: `Erasure request for ${verifierId} could not be delivered: ${delivery.reason}.`,
      };
    }

    await this.auditLog.append('ERASURE_REQUESTED', decisionId, {
      verifier_id: verifierId,
      endpoint: erasureEndpoint,
      status: 'SENT',
      proof_token: proofToken,
    });

    return {
      success: true,
      message: `Erasure request for ${verifierId} has been sent successfully.`,
    };
  }

  /**
   * Report a suspicious Relying Party to the Supervisory Authority (CIR 2024/2982 Art. 7).
   */
  async reportRelyingParty(
    decisionId: string,
    reason: string
  ): Promise<{ success: boolean; message: string }> {
    const entries = this.auditLog.getRecentEntries(100);
    const vpSent = entries.find(
      (e) => e.action === 'VP_SENT' && e.metadata?.decision_id === decisionId
    );

    const verifierId = vpSent?.verifierId || 'unknown';
    const reportEndpoint =
      (vpSent?.metadata?.report_endpoint as string | undefined) ||
      'https://authority.eudi.eu/report';

    const report = {
      type: 'suspicious_rp_report',
      decision_id: decisionId,
      verifier_id: verifierId,
      reason,
      timestamp: new Date().toISOString(),
      metadata: vpSent?.metadata,
    };

    const content = canonicalStringify(report);
    let proofToken: string;
    try {
      ({ proofToken } = await this.signData({
        type: 'ProofOfExistence',
        hash: await sha256(content),
        hashAlg: 'SHA-256',
        description: `Suspicious RP Report: ${verifierId}`,
        mediaType: 'application/json',
        createdAt: new Date().toISOString(),
        byteLength: new TextEncoder().encode(content).length,
      }));
    } catch (err) {
      if (!isIdentityKeyRequired(err)) throw err;
      await this.auditLog.append('REPORT_SENT', decisionId, {
        verifier_id: verifierId,
        reason,
        endpoint: reportEndpoint,
        status: 'FAILED',
        delivery_error: 'IDENTITY_KEY_REQUIRED',
      });
      return { success: false, message: PASSKEY_REQUIRED_MESSAGE };
    }

    console.info(`[WalletService] Sending RP Report to: ${reportEndpoint}`);

    // POST the signed report to the authority endpoint. Fail-closed: only report
    // success once the endpoint confirms receipt (HTTP 2xx).
    const delivery = await this.postSignedRequest(reportEndpoint, proofToken);

    if (!delivery.ok) {
      await this.auditLog.append('REPORT_SENT', decisionId, {
        verifier_id: verifierId,
        reason,
        endpoint: reportEndpoint,
        status: 'FAILED',
        delivery_error: delivery.reason,
        ...(delivery.httpStatus !== undefined ? { http_status: delivery.httpStatus } : {}),
      });
      return {
        success: false,
        message: `Report for ${verifierId} could not be submitted: ${delivery.reason}.`,
      };
    }

    await this.auditLog.append('REPORT_SENT', decisionId, {
      verifier_id: verifierId,
      reason,
      endpoint: reportEndpoint,
      status: 'SENT',
      proof_token: proofToken,
    });

    return {
      success: true,
      message: `Report for ${verifierId} has been submitted to the authorities.`,
    };
  }

  /**
   * Handle Recovery Actions triggered by Policy Denial
   */
  async handleAction(
    action: import('@askmi/shared-types').DenialAction
  ): Promise<{ success: boolean; message: string }> {
    console.log(`[Action Handler] Processing: ${action.type}`);

    switch (action.type) {
      case 'LOAD_CREDENTIAL':
        // Simulate launching OID4VCI (dependency)
        console.log(`[OID4VCI] Launching wizard for target: ${action.target}`);
        return { success: true, message: 'OID4VCI Wizard Started' };

      case 'OVERRIDE_WITH_CONSENT':
        // In a real app, this would grant temporary permission
        console.log(`[Override] User accepted risk for action: ${action.id}`);
        await this.auditLog.append('POLICY_EVALUATED', action.id, {
          result: 'OVERRIDE',
          context: 'USER_CONSENT_GRANTED',
        });
        return { success: true, message: 'Policy Override Granted' };

      case 'CONTACT_VERIFIER':
        console.log(`[Contact] Opening support channel for ${action.target}`);
        // window.open('mailto:support@verifier.com');
        return { success: true, message: 'Support Channel Opened' };

      case 'LEARN_MORE':
        console.log(`[Learn] Navigating to: ${action.target}`);
        // window.open(action.target, '_blank');
        return { success: true, message: 'Documentation Opened' };

      case 'REPORT_ISSUE':
        console.log('[Report] Logging issue to support queue.');
        return { success: true, message: 'Issue Reported' };

      default:
        console.warn(`[Handler] Unknown action type: ${action.type}`);
        return { success: false, message: 'Action not realized' };
    }
  }

  /**
   * Add a credential to the wallet (persisted encrypted in SecureStorage).
   */
  async addCredential(
    id: string,
    payload: Record<string, unknown>,
    metadata: {
      issuer: string;
      type: string[];
      claims: string[];
      issuedAt: string;
      /** Mark as single-use: present once, then consumed (Proof-Randomization U-12). */
      singleUse?: boolean;
    }
  ): Promise<void> {
    if (!this.storage) throw new Error('Wallet locked');
    await this.storage.save(id, payload, metadata);
  }

  /**
   * Delete a credential and its holder private key from the wallet.
   * Returns true if the credential existed and was removed, false otherwise.
   * @throws DeletionIncompleteError if the key is deleted but the credential is still stored.
   *   Any other error means that nothing was deleted. Both can be retried.
   * @throws WebLocksRequiredError for an mdoc in a browser without Web Locks.
   */
  async deleteCredential(id: string): Promise<boolean> {
    if (!this.storage) throw new Error('Wallet locked');
    const storage = this.storage;
    const remove = async (): Promise<boolean> => {
      // Key first: a failure must never leave a private key behind unnoticed.
      await this.deleteHolderKey(id);
      try {
        return await storage.delete(id);
      } catch (error) {
        throw new DeletionIncompleteError(
          'The credential is still stored. Any private key for it is already deleted. ' +
            'Delete it again to finish.',
          error
        );
      }
    };
    const stored = (await storage.getAllMetadata()).find((meta) => meta.id === id);
    // An ID that is not stored may be an mdoc that another tab is writing right now.
    const needsLock = stored ? stored.format === 'mso_mdoc' : webLocks() !== undefined;
    return needsLock ? withCredentialKeyPairLock(remove) : remove();
  }

  /**
   * Explicit, user-initiated wallet reset — the ONLY sanctioned way to wipe the
   * vault (init never auto-wipes; see Model A). Clears the encrypted store and
   * resets in-memory state so a subsequent initialize() re-seeds from a clean slate.
   * The device passkey/identity meta is cleared separately at the UI layer
   * (WebAuthnService.clearRegistration) so the next start re-enrolls.
   * A failed reset leaves the wallet locked; it can be retried without unlocking.
   * Also works without Web Locks, where no tab can write an mdoc.
   * @throws ResetBlockedError if another tab holds the lock for too long. Nothing is deleted.
   * @throws DeletionIncompleteError if only part of the data is deleted.
   */
  async resetWallet(): Promise<void> {
    // Before anything is deleted: a reset that fails must not leave keys usable in memory.
    this.storage = null;
    this.policyEngine = null;
    this.policyManifest = null;
    this.policyPublicKey = null;
    this.identityKeyGuardian = new IdentityKeyGuardian();
    this.holderKeys.clear();
    this.initPromise = null;
    this.initialized = false;

    const locks = webLocks();
    if (!locks) return this.wipeStores();

    // With Web Locks, never wipe without the lock: an operation in another tab could otherwise
    // fail for its caller and still be stored, or lose its key.
    let started = false;
    const giveUp = new AbortController();
    const timer = setTimeout(() => giveUp.abort(), RESET_LOCK_WAIT_MS);
    try {
      await locks.request(CREDENTIAL_KEY_PAIR_LOCK, { signal: giveUp.signal }, () => {
        started = true;
        return this.wipeStores();
      });
    } catch (error) {
      throw started ? error : new ResetBlockedError(error);
    } finally {
      clearTimeout(timer);
    }
  }

  private async wipeStores(): Promise<void> {
    // Keys first, for the same reason as in deleteCredential().
    await deleteHolderKeyPoolDb(MDOC_DEVICE_KEY_POOL);
    try {
      await SecureStorage.reset(new BrowserIndexedDBAdapter(walletDatabaseName));
      // Again, for browsers without Web Locks: a tab with an older wallet version may have
      // stored a key in the meantime.
      await deleteHolderKeyPoolDb(MDOC_DEVICE_KEY_POOL);
    } catch (error) {
      throw new DeletionIncompleteError(
        'Some wallet data may still be stored. Reset the wallet again to finish.',
        error
      );
    }
  }

  /**
   * Get all credential metadata (without decrypting payloads).
   */
  async getCredentials(): Promise<StoredCredentialMetadata[]> {
    if (!this.storage) throw new Error('Wallet locked');
    const metadata = await this.storage.getAllMetadata();
    return metadata.filter((item) => item.id !== POLICY_STORAGE_ID);
  }

  /** Return the newest stored SD-JWT VC ID for inventory, if one exists. */
  async getLatestSdJwtVcId(): Promise<string | null> {
    if (!this.storage) throw new Error('Wallet locked');
    const metadata = await this.storage.getAllMetadata();
    const sdJwtVcs = metadata
      .filter((m) => m.format === 'sd-jwt-vc')
      .sort((a, b) => new Date(b.issuedAt).getTime() - new Date(a.issuedAt).getTime());
    return sdJwtVcs.length > 0 ? sdJwtVcs[0].id : null;
  }

  /**
   * Load a specific credential's decrypted payload.
   */
  async loadCredential<T = Record<string, unknown>>(id: string): Promise<T | null> {
    if (!this.storage) throw new Error('Wallet locked');
    return this.storage.load<T>(id);
  }

  /**
   * Extract claims from an mdoc credential's CBOR payload.
   * Flattens all namespace elements into a single Record for
   * compatibility with the existing selective disclosure pipeline.
   */
  private extractMdocClaims(cborBase64: string): Record<string, unknown> {
    const cborBytes = base64ToUint8Array(cborBase64);
    const decoded = mdocDecodeMdoc<Map<string, unknown>>(cborBytes);

    const claims: Record<string, unknown> = {};

    // mdoc stores data in nameSpaces → IssuerSignedItem[]
    // We flatten all namespace elements into a single claims map
    const nameSpaces = decoded.get('nameSpaces') as Map<string, unknown[]> | undefined;
    if (nameSpaces instanceof Map) {
      for (const [_ns, items] of nameSpaces) {
        if (!Array.isArray(items)) continue;
        for (const item of items) {
          if (item instanceof Map) {
            const id = item.get('elementIdentifier') as string;
            const value = item.get('elementValue');
            if (id) claims[id] = value;
          } else if (item && typeof item === 'object') {
            const obj = item as Record<string, unknown>;
            if (obj.elementIdentifier) {
              claims[obj.elementIdentifier as string] = obj.elementValue;
            }
          }
        }
      }
    }

    return claims;
  }

  /**
   * Get raw encrypted document for a credential (test/debug only).
   */
  async getRawCredentialDocument(id: string) {
    if (!this.storage) throw new Error('Wallet locked');
    return this.storage.getRawDocument(id);
  }

  /**
   * Pick the identity key for proof tokens. The audit key is never used here.
   * - passkey registered → hardware assertion (verifiable)
   * - WebAuthn available but no passkey → refuse (no silent software downgrade)
   * - no WebAuthn (Node, tests, old browsers) → software session key
   */
  private async proofTokenSigner(): Promise<ProofTokenSigner> {
    if (await WebAuthnService.isIdentityRegistered()) {
      return {
        key: 'hardware-passkey',
        kid: 'did:askmi:user-wallet-001#passkey-identity-key',
        sign: (input) => WebAuthnService.signWithIdentityKeyAssertion(input),
      };
    }
    if (await WebAuthnService.isAvailable()) {
      throw new IdentityKeyRequiredError();
    }
    await this.identityKeyGuardian.ensureSoftwareKey();
    return {
      key: 'software-session',
      kid: 'did:askmi:user-wallet-001#software-identity-key',
      sign: (input) =>
        this.identityKeyGuardian.sign({ keyId: '', challenge: new TextEncoder().encode(input) }),
    };
  }

  /**
   * Sign arbitrary data (e.g., document hashes) using the persistent Identity Key.
   * This differs from ephemeral VP signing - these signatures are meant to persist.
   *
   * Returns a v2 proof token (utils/proof-token.ts): labelled, covers its header,
   * and verifiable — with the passkey public key (hardware) or the session key
   * (software, only where WebAuthn is unavailable). Throws IdentityKeyRequiredError
   * when WebAuthn is available but no passkey is registered.
   */
  async signData(payload: ProofOfExistence): Promise<{ proofToken: string; auditLog: string[] }> {
    if (!this.storage) throw new Error('Wallet locked');

    const logs: string[] = [];
    const signer = await this.proofTokenSigner();
    const proofToken = await createProofToken(payload, signer);

    await this.auditLog.append('KEY_USED', payload.hash, {
      context: 'DOCUMENT_SIGNING',
      description: payload.description,
      type: payload.mediaType,
    });

    logs.push(`✅ Document Signed: ${payload.description}`);
    logs.push(`📝 Hash: ${payload.hash.substring(0, 8)}...`);
    logs.push(
      signer.key === 'hardware-passkey'
        ? '🔑 Key: device passkey (verifiable with its public key)'
        : '🔑 Key: software session key (no WebAuthn on this device)'
    );

    return { proofToken, auditLog: logs };
  }
}