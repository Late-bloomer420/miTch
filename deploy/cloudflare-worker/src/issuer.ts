import { createSdDisclosures, signEs256Jwt } from './webcrypto-sdjwt';

export const ACTIVE_ISSUER_KID = 'key-2026-12';
const REVOKED_STATUS_INDEX = 42;
const VALID_STATUS_INDEX = 0;
export const AGE_VCT = 'https://askmi.demo/vct/age-credential';
const SELF_TEST_MESSAGE = new TextEncoder().encode('askmi-issuer-key-self-test');

export type DemoCredentialProfile = 'adult' | 'minor' | 'revoked';
export type StatusIndexCheck = 'valid' | 'revoked' | 'invalid_status_reference';

export interface LoadedIssuerKeys {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicJwk: {
    kty: 'EC';
    crv: 'P-256';
    x: string;
    y: string;
  };
}

export type LoadIssuerKeysResult =
  | { ok: true; keys: LoadedIssuerKeys }
  | { ok: false; code: 'issuer_key_unavailable' };

export function hasIssuerSecretConfigured(rawSecret: string | undefined): boolean {
  return typeof rawSecret === 'string' && rawSecret.trim().length > 0;
}

/**
 * Loads the ECDSA P-256 issuer signing key strictly from the Worker secret (`ISSUER_PRIVATE_JWK`)
 * and derives the sanitized public JWK (never exposing `d`). Fails closed on missing/invalid input.
 */
export async function loadIssuerKeysFromSecret(
  rawSecret: string | undefined
): Promise<LoadIssuerKeysResult> {
  if (!hasIssuerSecretConfigured(rawSecret)) {
    return { ok: false, code: 'issuer_key_unavailable' };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawSecret!);
  } catch {
    return { ok: false, code: 'issuer_key_unavailable' };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, code: 'issuer_key_unavailable' };
  }

  const candidate = parsed as Record<string, unknown>;
  if (
    candidate.kty !== 'EC' ||
    candidate.crv !== 'P-256' ||
    typeof candidate.x !== 'string' ||
    !candidate.x ||
    typeof candidate.y !== 'string' ||
    !candidate.y ||
    typeof candidate.d !== 'string' ||
    !candidate.d
  ) {
    return { ok: false, code: 'issuer_key_unavailable' };
  }

  const sanitizedPrivateJwk: JsonWebKey = {
    kty: 'EC',
    crv: 'P-256',
    x: candidate.x,
    y: candidate.y,
    d: candidate.d,
  };
  const derivedPublicJwk: { kty: 'EC'; crv: 'P-256'; x: string; y: string } = {
    kty: 'EC',
    crv: 'P-256',
    x: candidate.x,
    y: candidate.y,
  };

  try {
    const privateKey = await crypto.subtle.importKey(
      'jwk',
      sanitizedPrivateJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign']
    );
    const publicKey = await crypto.subtle.importKey(
      'jwk',
      derivedPublicJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['verify']
    );
    const verifiedPub = await crypto.subtle.exportKey('jwk', publicKey);
    if (
      verifiedPub.kty !== 'EC' ||
      verifiedPub.crv !== 'P-256' ||
      typeof verifiedPub.x !== 'string' ||
      typeof verifiedPub.y !== 'string'
    ) {
      return { ok: false, code: 'issuer_key_unavailable' };
    }
    const selfTestSig = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      privateKey,
      SELF_TEST_MESSAGE
    );
    const selfTestOk = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      selfTestSig,
      SELF_TEST_MESSAGE
    );
    if (!selfTestOk) {
      return { ok: false, code: 'issuer_key_unavailable' };
    }
    return {
      ok: true,
      keys: {
        privateKey,
        publicKey,
        publicJwk: {
          kty: 'EC',
          crv: 'P-256',
          x: verifiedPub.x,
          y: verifiedPub.y,
        },
      },
    };
  } catch {
    return { ok: false, code: 'issuer_key_unavailable' };
  }
}

export async function buildJwksResponse(
  rawSecret: string | undefined
): Promise<
  | { ok: true; body: { keys: Array<Record<string, unknown>> } }
  | { ok: false; code: 'issuer_key_unavailable' }
> {
  const loaded = await loadIssuerKeysFromSecret(rawSecret);
  if (!loaded.ok) return loaded;
  return {
    ok: true,
    body: {
      keys: [
        {
          ...loaded.keys.publicJwk,
          kid: ACTIVE_ISSUER_KID,
          use: 'sig',
          alg: 'ES256',
        },
      ],
    },
  };
}

export async function buildDidDocument(
  issuerDid: string,
  rawSecret: string | undefined
): Promise<
  { ok: true; body: Record<string, unknown> } | { ok: false; code: 'issuer_key_unavailable' }
> {
  const loaded = await loadIssuerKeysFromSecret(rawSecret);
  if (!loaded.ok) return loaded;
  const keyId = `${issuerDid}#${ACTIVE_ISSUER_KID}`;
  return {
    ok: true,
    body: {
      '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/suites/jws-2020/v1'],
      id: issuerDid,
      verificationMethod: [
        {
          id: keyId,
          type: 'JsonWebKey2020',
          controller: issuerDid,
          publicKeyJwk: {
            ...loaded.keys.publicJwk,
            kid: ACTIVE_ISSUER_KID,
            use: 'sig',
            alg: 'ES256',
          },
        },
      ],
      assertionMethod: [keyId],
      authentication: [keyId],
    },
  };
}

function buildStatusBitstring(): Uint8Array {
  const bitstring = new Uint8Array(64);
  bitstring[Math.floor(REVOKED_STATUS_INDEX / 8)] = 1 << (7 - (REVOKED_STATUS_INDEX % 8));
  return bitstring;
}

export function checkStatusIndex(idx: number): StatusIndexCheck {
  const bitstring = buildStatusBitstring();
  if (!Number.isInteger(idx) || idx < 0) return 'invalid_status_reference';
  const byteIndex = Math.floor(idx / 8);
  if (byteIndex >= bitstring.length) return 'invalid_status_reference';
  const bitMask = 1 << (7 - (idx % 8));
  return (bitstring[byteIndex] & bitMask) !== 0 ? 'revoked' : 'valid';
}

export function buildStatusListCredential(
  baseUrl: string,
  issuerDid: string
): Record<string, unknown> {
  const bitstring = buildStatusBitstring();
  let binary = '';
  for (const b of bitstring) binary += String.fromCharCode(b);
  return {
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    id: `${baseUrl}/status-list/1`,
    type: ['VerifiableCredential', 'StatusList2021Credential'],
    issuer: issuerDid,
    issuanceDate: new Date().toISOString(),
    credentialSubject: {
      id: `${baseUrl}/status-list/1#list`,
      type: 'StatusList2021',
      statusPurpose: 'revocation',
      encodedList: btoa(binary),
    },
  };
}

function claimsForProfile(profile: DemoCredentialProfile): {
  age: number;
  dateOfBirth: string;
  isOver18: boolean;
} {
  if (profile === 'minor') {
    return { age: 16, dateOfBirth: '2010-01-01', isOver18: false };
  }
  return { age: 24, dateOfBirth: '2000-01-01', isOver18: true };
}

export async function issueDemoSdJwtCredential(opts: {
  rawSecret: string | undefined;
  baseUrl: string;
  issuerDid: string;
  holderJwk: JsonWebKey;
  profile: DemoCredentialProfile;
  ageOver18Only?: boolean;
}): Promise<
  | {
      ok: true;
      body: {
        format: 'vc+sd-jwt';
        credential: string;
        c_nonce: string;
        c_nonce_expires_in: number;
        profile: DemoCredentialProfile;
        issuerDid: string;
      };
    }
  | { ok: false; code: 'issuer_key_unavailable' | 'invalid_holder_jwk' }
> {
  const { rawSecret, baseUrl, issuerDid, holderJwk, profile } = opts;
  const loaded = await loadIssuerKeysFromSecret(rawSecret);
  if (!loaded.ok) return loaded;

  let cnfJwk: JsonWebKey;
  try {
    // Validate holder JWK cryptographically via WebCrypto before binding into cnf
    const holderPub = await crypto.subtle.importKey(
      'jwk',
      holderJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['verify']
    );
    const exportedHolderJwk = await crypto.subtle.exportKey('jwk', holderPub);
    cnfJwk = {
      kty: exportedHolderJwk.kty,
      crv: exportedHolderJwk.crv,
      x: exportedHolderJwk.x,
      y: exportedHolderJwk.y,
      alg: 'ES256',
    };
  } catch {
    return { ok: false, code: 'invalid_holder_jwk' };
  }

  const claims = opts.ageOver18Only
    ? { age_over_18: profile !== 'minor' }
    : claimsForProfile(profile);
  const { _sd, disclosures } = await createSdDisclosures(claims);
  const nowSec = Math.floor(Date.now() / 1000);
  // Fixed synthetic presets: all carry an issuer-signed status reference.
  const status = {
    status_list: {
      idx: profile === 'revoked' ? REVOKED_STATUS_INDEX : VALID_STATUS_INDEX,
      uri: `${baseUrl}/status-list/1`,
    },
  };

  const issuerJwt = await signEs256Jwt(
    { alg: 'ES256', typ: 'vc+sd-jwt', kid: ACTIVE_ISSUER_KID },
    {
      _sd_alg: 'sha-256',
      iss: issuerDid,
      vct: AGE_VCT,
      iat: nowSec,
      exp: nowSec + 3600,
      cnf: { jwk: cnfJwk },
      status,
      _sd,
    },
    loaded.keys.privateKey
  );

  return {
    ok: true,
    body: {
      format: 'vc+sd-jwt',
      credential: `${issuerJwt}~${disclosures.join('~')}~`,
      c_nonce: crypto.randomUUID(),
      c_nonce_expires_in: 3600,
      profile,
      issuerDid,
    },
  };
}
