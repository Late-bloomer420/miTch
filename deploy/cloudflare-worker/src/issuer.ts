import { createSdDisclosures, signEs256Jwt } from './webcrypto-sdjwt';
import type { KVLike } from './kv-store';

const ISSUER_KEY_KV_ID = 'issuer:ecdsa-p256:key-1';
const REVOKED_STATUS_INDEX = 42;
const AGE_VCT = 'https://askmi.demo/vct/age-credential';

export type DemoCredentialProfile = 'adult' | 'minor' | 'revoked';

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

export async function buildJwksResponse(kv: KVLike): Promise<{ keys: Array<Record<string, unknown>> }> {
  const { publicJwk } = await getOrCreateIssuerKeys(kv);
  return {
    keys: [
      {
        ...publicJwk,
        kid: 'key-1',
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
  const keyId = `${issuerDid}#key-1`;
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
          kid: 'key-1',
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

export function isStatusIndexRevoked(idx: number): boolean {
  if (!Number.isInteger(idx) || idx < 0) return true;
  const bitstring = buildStatusBitstring();
  const byteIndex = Math.floor(idx / 8);
  if (byteIndex >= bitstring.length) return false;
  const bitMask = 1 << (7 - (idx % 8));
  return (bitstring[byteIndex] & bitMask) !== 0;
}

export function buildStatusListCredential(baseUrl: string, issuerDid: string): Record<string, unknown> {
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

function parseBirthDateClaims(
  dateOfBirth: unknown,
  profile: DemoCredentialProfile
): { age: number; dateOfBirth: string; isOver18: boolean } {
  if (typeof dateOfBirth === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(dateOfBirth)) {
    const [yStr, mStr, dStr] = dateOfBirth.split('-');
    const y = Number(yStr);
    const m = Number(mStr);
    const d = Number(dStr);
    const now = new Date();
    const curY = now.getUTCFullYear();
    const curM = now.getUTCMonth() + 1;
    const curD = now.getUTCDate();
    if (y >= 1900 && y <= curY && m >= 1 && m <= 12 && d >= 1 && d <= 31) {
      let age = curY - y;
      if (curM < m || (curM === m && curD < d)) age -= 1;
      if (age >= 0 && age <= 130) {
        return { age, dateOfBirth, isOver18: age >= 18 };
      }
    }
  }
  return profile === 'minor'
    ? { age: 16, dateOfBirth: '2010-01-01', isOver18: false }
    : { age: 24, dateOfBirth: '2000-01-01', isOver18: true };
}

export async function issueDemoSdJwtCredential(opts: {
  kv: KVLike;
  baseUrl: string;
  issuerDid: string;
  holderJwk: JsonWebKey;
  profile: DemoCredentialProfile;
  dateOfBirth?: string;
}): Promise<{
  format: 'vc+sd-jwt';
  credential: string;
  c_nonce: string;
  c_nonce_expires_in: number;
  profile: DemoCredentialProfile;
  issuerDid: string;
}> {
  const { kv, baseUrl, issuerDid, holderJwk, profile, dateOfBirth } = opts;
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

  const claims = parseBirthDateClaims(dateOfBirth, profile);

  const { _sd, disclosures } = await createSdDisclosures(claims);
  const nowSec = Math.floor(Date.now() / 1000);
  const status =
    profile === 'revoked'
      ? { status_list: { idx: REVOKED_STATUS_INDEX, uri: `${baseUrl}/status-list/1` } }
      : undefined;

  const issuerJwt = await signEs256Jwt(
    { alg: 'ES256', typ: 'vc+sd-jwt', kid: 'key-1' },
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
