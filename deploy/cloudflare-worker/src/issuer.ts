import { createSdDisclosures, signEs256Jwt } from './webcrypto-sdjwt';
import type { KVLike } from './kv-store';

export const ACTIVE_ISSUER_KID = 'key-1';
const ISSUER_KEY_KV_ID = `issuer:ecdsa-p256:${ACTIVE_ISSUER_KID}`;
const REVOKED_STATUS_INDEX = 42;
export const AGE_VCT = 'https://askmi.demo/vct/age-credential';

export type DemoCredentialProfile = 'adult' | 'minor' | 'revoked';
export type StatusIndexCheck = 'valid' | 'revoked' | 'invalid_status_reference';

interface StoredIssuerKeys {
  privateJwk: JsonWebKey;
  publicJwk: JsonWebKey;
}

export interface LoadedIssuerKeys {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicJwk: JsonWebKey;
}

export async function getOrCreateIssuerKeys(kv: KVLike): Promise<LoadedIssuerKeys> {
  const existing = await kv.get(ISSUER_KEY_KV_ID);
  let stored: StoredIssuerKeys;

  if (existing) {
    stored = JSON.parse(existing) as StoredIssuerKeys;
  } else {
    const generated = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    )) as CryptoKeyPair;
    const privateJwk = await crypto.subtle.exportKey('jwk', generated.privateKey);
    const publicJwk = await crypto.subtle.exportKey('jwk', generated.publicKey);
    stored = { privateJwk, publicJwk };
    await kv.put(ISSUER_KEY_KV_ID, JSON.stringify(stored));
  }

  const privateKey = await crypto.subtle.importKey(
    'jwk',
    stored.privateJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
  const publicKey = await crypto.subtle.importKey(
    'jwk',
    stored.publicJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify']
  );

  return { privateKey, publicKey, publicJwk: stored.publicJwk };
}

export async function buildJwksResponse(
  kv: KVLike
): Promise<{ keys: Array<Record<string, unknown>> }> {
  const { publicJwk } = await getOrCreateIssuerKeys(kv);
  return {
    keys: [
      {
        ...publicJwk,
        kid: ACTIVE_ISSUER_KID,
        use: 'sig',
        alg: 'ES256',
      },
    ],
  };
}

export async function buildDidDocument(
  issuerDid: string,
  kv: KVLike
): Promise<Record<string, unknown>> {
  const { publicJwk } = await getOrCreateIssuerKeys(kv);
  const keyId = `${issuerDid}#${ACTIVE_ISSUER_KID}`;
  return {
    '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/suites/jws-2020/v1'],
    id: issuerDid,
    verificationMethod: [
      {
        id: keyId,
        type: 'JsonWebKey2020',
        controller: issuerDid,
        publicKeyJwk: {
          ...publicJwk,
          kid: ACTIVE_ISSUER_KID,
          use: 'sig',
          alg: 'ES256',
        },
      },
    ],
    assertionMethod: [keyId],
    authentication: [keyId],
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
  kv: KVLike;
  baseUrl: string;
  issuerDid: string;
  holderJwk: JsonWebKey;
  profile: DemoCredentialProfile;
}): Promise<{
  format: 'vc+sd-jwt';
  credential: string;
  c_nonce: string;
  c_nonce_expires_in: number;
  profile: DemoCredentialProfile;
  issuerDid: string;
}> {
  const { kv, baseUrl, issuerDid, holderJwk, profile } = opts;
  const { privateKey } = await getOrCreateIssuerKeys(kv);

  // Validate holder JWK cryptographically via WebCrypto before binding into cnf
  const holderPub = await crypto.subtle.importKey(
    'jwk',
    holderJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify']
  );
  const exportedHolderJwk = await crypto.subtle.exportKey('jwk', holderPub);
  const cnfJwk: JsonWebKey = {
    kty: exportedHolderJwk.kty,
    crv: exportedHolderJwk.crv,
    x: exportedHolderJwk.x,
    y: exportedHolderJwk.y,
    alg: 'ES256',
  };

  const claims = claimsForProfile(profile);

  const { _sd, disclosures } = await createSdDisclosures(claims);
  const nowSec = Math.floor(Date.now() / 1000);
  const status =
    profile === 'revoked'
      ? { status_list: { idx: REVOKED_STATUS_INDEX, uri: `${baseUrl}/status-list/1` } }
      : undefined;

  const issuerJwt = await signEs256Jwt(
    { alg: 'ES256', typ: 'vc+sd-jwt', kid: ACTIVE_ISSUER_KID },
    {
      _sd_alg: 'sha-256',
      iss: issuerDid,
      vct: AGE_VCT,
      iat: nowSec,
      exp: nowSec + 3600,
      cnf: { jwk: cnfJwk },
      ...(status ? { status } : {}),
      _sd,
    },
    privateKey
  );

  return {
    format: 'vc+sd-jwt',
    credential: `${issuerJwt}~${disclosures.join('~')}~`,
    c_nonce: crypto.randomUUID(),
    c_nonce_expires_in: 3600,
    profile,
    issuerDid,
  };
}
