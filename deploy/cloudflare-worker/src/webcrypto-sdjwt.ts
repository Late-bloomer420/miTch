/**
 * Pure WebCrypto ES256 SD-JWT VC (draft-ietf-oauth-sd-jwt-vc-11) & KB-JWT (typ: kb+jwt).
 * Zero external runtime dependencies — runs natively on Cloudflare Workers WebCrypto.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function base64urlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64urlDecode(input: string): Uint8Array<ArrayBuffer> {
  const norm = input.replace(/-/g, '+').replace(/_/g, '/');
  const padded = norm.padEnd(norm.length + ((4 - (norm.length % 4)) % 4), '=');
  const binary = atob(padded);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export function decodeJsonBase64url<T = Record<string, unknown>>(segment: string): T | null {
  try {
    return JSON.parse(textDecoder.decode(base64urlDecode(segment))) as T;
  } catch {
    return null;
  }
}

export async function sha256Base64url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', textEncoder.encode(input));
  return base64urlEncode(new Uint8Array(digest));
}

export async function signEs256Jwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: CryptoKey
): Promise<string> {
  const h = base64urlEncode(textEncoder.encode(JSON.stringify(header)));
  const p = base64urlEncode(textEncoder.encode(JSON.stringify(payload)));
  const signingInput = `${h}.${p}`;
  const sigBuf = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    textEncoder.encode(signingInput)
  );
  return `${signingInput}.${base64urlEncode(new Uint8Array(sigBuf))}`;
}

export async function verifyEs256Jwt(
  jwt: string,
  publicKey: CryptoKey,
  expectedTyp?: string
): Promise<
  | { ok: true; header: Record<string, unknown>; payload: Record<string, unknown> }
  | { ok: false; error: string }
> {
  const parts = jwt.split('.');
  if (parts.length !== 3) return { ok: false, error: 'Malformed JWT structure' };
  const [hSeg, pSeg, sSeg] = parts;
  const header = decodeJsonBase64url<Record<string, unknown>>(hSeg);
  const payload = decodeJsonBase64url<Record<string, unknown>>(pSeg);
  if (!header || !payload) return { ok: false, error: 'Malformed JWT JSON' };
  if (header.alg !== 'ES256') return { ok: false, error: 'Unsupported alg' };
  if (expectedTyp && header.typ !== expectedTyp) {
    return { ok: false, error: 'Unexpected typ' };
  }
  try {
    const sigBytes = base64urlDecode(sSeg);
    const valid = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      sigBytes,
      textEncoder.encode(`${hSeg}.${pSeg}`)
    );
    if (!valid) return { ok: false, error: 'ECDSA signature verification failed' };
    return { ok: true, header, payload };
  } catch {
    return {
      ok: false,
      error: 'ECDSA signature verification error',
    };
  }
}

export async function createSdDisclosures(
  claims: Record<string, unknown>
): Promise<{ _sd: string[]; disclosures: string[] }> {
  const _sd: string[] = [];
  const disclosures: string[] = [];
  for (const [name, value] of Object.entries(claims)) {
    const salt = base64urlEncode(crypto.getRandomValues(new Uint8Array(16)));
    const disclosure = base64urlEncode(textEncoder.encode(JSON.stringify([salt, name, value])));
    disclosures.push(disclosure);
    _sd.push(await sha256Base64url(disclosure));
  }
  return { _sd, disclosures };
}

export type StatusCheckOutcome = 'valid' | 'revoked' | 'invalid_status_reference';

export async function verifySdJwtPresentationWebCrypto(opts: {
  vpTokenString: string;
  issuerPublicKey: CryptoKey;
  expectedAud: string;
  expectedNonce: string;
  expectedVct: string;
  expectedKid: string;
  expectedStatusListUri: string;
  checkRevocation: boolean;
  checkStatusIndex: (idx: number) => StatusCheckOutcome;
}): Promise<{
  ok: boolean;
  disclosedClaims?: Record<string, unknown>;
  failureReason?: 'invalid_status_reference' | 'revoked';
  errors: string[];
}> {
  const parts = opts.vpTokenString.split('~');
  if (parts.length < 2) {
    return { ok: false, errors: ['VP token must contain SD-JWT VC and KB-JWT separated by ~'] };
  }
  const kbJwt = parts[parts.length - 1];
  if (!kbJwt) {
    return { ok: false, errors: ['Missing Key Binding JWT (kb+jwt)'] };
  }
  const sdJwtPart = parts[0];
  const disclosureSegments = parts.slice(1, parts.length - 1).filter(Boolean);
  const sdJwtWithDisclosures = parts.slice(0, parts.length - 1).join('~') + '~';

  // 1. Verify Issuer ES256 signature, kid, vct, and mandatory exp on SD-JWT VC
  const vcVerify = await verifyEs256Jwt(sdJwtPart, opts.issuerPublicKey, 'vc+sd-jwt');
  if (!vcVerify.ok) {
    return { ok: false, errors: [`Signature verification failed: ${vcVerify.error}`] };
  }
  if (vcVerify.header.kid !== opts.expectedKid) {
    return { ok: false, errors: ['Unexpected or missing issuer kid'] };
  }
  const payload = vcVerify.payload;
  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.iss !== 'string' || !payload.iss) {
    return { ok: false, errors: ['Missing iss claim'] };
  }
  if (payload.vct !== opts.expectedVct) {
    return { ok: false, errors: ['Unexpected credential vct'] };
  }
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
    return { ok: false, errors: ['Missing or invalid exp claim'] };
  }
  if (payload.exp <= nowSec) {
    return { ok: false, errors: ['Credential expired'] };
  }
  if (typeof payload.nbf === 'number' && payload.nbf > nowSec + 30) {
    return { ok: false, errors: ['Credential not yet valid'] };
  }

  // 2. Status check (StatusList2021) — fail-closed; out-of-range index yields invalid_status_reference
  if (opts.checkRevocation || payload.status !== undefined) {
    const statusObj =
      payload.status && typeof payload.status === 'object'
        ? (payload.status as { status_list?: { idx?: unknown; uri?: unknown } })
        : undefined;
    const statusList = statusObj?.status_list;
    if (
      !statusList ||
      typeof statusList !== 'object' ||
      statusList.uri !== opts.expectedStatusListUri ||
      typeof statusList.idx !== 'number'
    ) {
      return {
        ok: false,
        failureReason: 'invalid_status_reference',
        errors: ['invalid_status_reference'],
      };
    }
    const statusOutcome = opts.checkStatusIndex(statusList.idx);
    if (statusOutcome === 'invalid_status_reference') {
      return {
        ok: false,
        failureReason: 'invalid_status_reference',
        errors: ['invalid_status_reference'],
      };
    }
    if (statusOutcome === 'revoked') {
      return {
        ok: false,
        failureReason: 'revoked',
        errors: ['Credential revoked'],
      };
    }
  }

  // 3. Extract cnf.jwk & verify Holder Key-Binding JWT (kb+jwt)
  const cnf = payload.cnf as { jwk?: JsonWebKey } | undefined;
  const holderJwk = cnf?.jwk;
  if (!holderJwk || holderJwk.kty !== 'EC' || holderJwk.crv !== 'P-256') {
    return { ok: false, errors: ['Missing cnf.jwk — holder key binding not possible'] };
  }
  let holderKey: CryptoKey;
  try {
    holderKey = await crypto.subtle.importKey(
      'jwk',
      holderJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
  } catch {
    return { ok: false, errors: ['Holder cnf.jwk could not be imported'] };
  }

  const kbVerify = await verifyEs256Jwt(kbJwt, holderKey, 'kb+jwt');
  if (!kbVerify.ok) {
    return { ok: false, errors: [`KB-JWT verification failed: ${kbVerify.error}`] };
  }
  const kbPayload = kbVerify.payload;
  if (kbPayload.aud !== opts.expectedAud) {
    return { ok: false, errors: [`aud mismatch: expected ${opts.expectedAud}`] };
  }
  if (kbPayload.nonce !== opts.expectedNonce) {
    return { ok: false, errors: ['nonce mismatch'] };
  }
  if (
    typeof kbPayload.iat !== 'number' ||
    nowSec - kbPayload.iat > 600 ||
    kbPayload.iat > nowSec + 30
  ) {
    return { ok: false, errors: ['kb+jwt iat invalid or expired'] };
  }
  const expectedSdHash = await sha256Base64url(sdJwtWithDisclosures);
  if (kbPayload.sd_hash !== expectedSdHash) {
    return { ok: false, errors: ['sd_hash does not match SD-JWT'] };
  }

  // 4. Verify selective disclosures against issuer-signed `_sd` digests (fail-closed)
  const sdDigests = new Set(Array.isArray(payload._sd) ? (payload._sd as string[]) : []);
  const seenSegments = new Set<string>();
  const seenClaimNames = new Set<string>();
  const disclosedClaims: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const seg of disclosureSegments) {
    if (seenSegments.has(seg)) {
      return { ok: false, errors: ['Duplicate SD-JWT disclosure segment'] };
    }
    seenSegments.add(seg);
    const digest = await sha256Base64url(seg);
    if (!sdDigests.has(digest)) {
      return { ok: false, errors: ['Disclosed claim digest not present in issuer-signed _sd'] };
    }
    const decoded = decodeJsonBase64url<unknown[]>(seg);
    if (!Array.isArray(decoded) || decoded.length !== 3 || typeof decoded[1] !== 'string') {
      return { ok: false, errors: ['Malformed SD-JWT disclosure tuple'] };
    }
    const claimName = decoded[1];
    if (claimName === '__proto__' || claimName === 'constructor' || claimName === 'prototype') {
      return { ok: false, errors: ['Disallowed claim name in SD-JWT disclosure'] };
    }
    if (seenClaimNames.has(claimName)) {
      return { ok: false, errors: ['Duplicate claim name in SD-JWT disclosures'] };
    }
    seenClaimNames.add(claimName);
    disclosedClaims[claimName] = decoded[2];
  }

  return { ok: true, disclosedClaims, errors: [] };
}
