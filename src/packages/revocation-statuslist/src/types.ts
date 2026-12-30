/**
 * @package @askmi/revocation-statuslist
 * @description Type definitions for StatusList2021 revocation
 */

export interface StatusListCredential {
  '@context': string[];
  id: string;
  type: string[];
  issuer: string;
  issuanceDate: string;
  credentialSubject: {
    id: string;
    type: 'StatusList2021';
    statusPurpose: 'revocation' | 'suspension';
    encodedList: string; // Base64-encoded bitstring
  };
}

export interface StatusListEntry {
  id: string; // Status list URL
  type: 'StatusList2021Entry';
  statusPurpose: 'revocation' | 'suspension';
  statusListIndex: string; // Index in bitstring
  statusListCredential: string; // URL to StatusListCredential
}

export type RevocationDecision = 'ALLOW' | 'DENY';

export interface RevocationCheckResult {
  decision: RevocationDecision;
  revoked: boolean;
  reason?: string;
  denyCode?: string;
  checkedAt: number;
  listUrl?: string;
  fromCache?: boolean;
  graceMode?: boolean;
}

export interface StatusListCache {
  url: string;
  credential: StatusListCredential;
  fetchedAt: number;
  expiresAt: number;
  /** Hard deadline from the authenticated JWT, if supplied; even grace cannot cross it. */
  signedExpiresAt?: number;
  /** Deadline derived from the authenticated JWT TTL, if supplied. */
  signedTtlExpiresAt?: number;
}

/**
 * Risk tier determines offline grace period behavior.
 * - 'high': no grace period — fail-closed immediately (Layer 1+)
 * - 'low': configurable grace period with cached data
 */
export type RiskTier = 'high' | 'low';

export interface StatusListResolverOptions {
  /** Cache TTL in milliseconds (default: 5 minutes) */
  cacheTtlMs?: number;
  /** Fetch timeout in milliseconds (default: 10 seconds) */
  fetchTimeoutMs?: number;
  /** Offline grace period for low-risk in ms (default: 1 hour). High-risk is always 0. */
  offlineGraceMsLowRisk?: number;
  /** Custom fetch function (for testing) */
  fetchFn?: typeof fetch;
  /**
   * API-05: `live` (default) accepts only a status list signed as a compact JWS
   * (`typ: vc+jwt` or `statuslist+jwt`, ES256) whose issuer key `resolveStatusListKey`
   * returns. `dev` additionally accepts unsigned JSON for local mocks and tests.
   * Defaults to `ASKMI_TRUST_MODE` (same switch as the trust list): `dev` → dev, else live.
   */
  statusListMode?: StatusListMode;
  /** Resolve the status-list issuer's verification key; null → reject (fail-closed). */
  resolveStatusListKey?: StatusListKeyResolver;
}

export type StatusListMode = 'live' | 'dev';

export type StatusListKeyResolver = (issuer: string, kid?: string) => Promise<CryptoKey | null>;
