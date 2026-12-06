import { VERICRED_AGE_PILOT } from '@askmi/shared-types';
import {
  createCredentialIssuanceProof,
  computeDPoPThumbprint,
  extractDisclosedClaimsStrict,
  readSdJwtHeader,
  validateSDJWTVC,
  type JWK,
} from '@askmi/shared-crypto';

const grant = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';
const type = 'AgeCredential';
const { vct } = VERICRED_AGE_PILOT;

export interface VeriCredPilotIssuer {
  url: string;
  did: string;
  /** Same-origin proxy prefix when the browser is served separately. */
  proxyPrefix?: string;
}

export function configuredVeriCredPilot() {
  const url = import.meta.env?.VITE_VERICRED_PILOT_ISSUER_URL;
  const did = import.meta.env?.VITE_VERICRED_PILOT_ISSUER_DID;
  const verifierEndpoint = import.meta.env?.VITE_VERICRED_PILOT_VERIFIER_URL;
  return import.meta.env?.DEV && url && did && verifierEndpoint
    ? { url, did, proxyPrefix: '/vericred-pilot', verifierEndpoint }
    : null;
}

/** Redeem a synthetic age offer only at the deployment configured for the pilot. */
export async function redeemVeriCredPilotOffer(offerUri: string, issuer: VeriCredPilotIssuer) {
  const uri = new URL(offerUri);
  const encoded = uri.searchParams.get('credential_offer');
  if (uri.protocol !== 'openid-credential-offer:' || !encoded || encoded.length > 4096) {
    throw new Error('Invalid VeriCred pilot offer');
  }
  const offer = JSON.parse(encoded);
  const code = offer.grants?.[grant]?.['pre-authorized_code'];
  if (
    offer.credential_issuer !== issuer.url ||
    offer.credential_configuration_ids?.length !== 1 ||
    offer.credential_configuration_ids[0] !== type ||
    typeof code !== 'string' || !code ||
    offer.grants?.[grant]?.tx_code || offer.grants?.[grant]?.user_pin_required === true
  ) {
    throw new Error('Offer does not match the configured pilot issuer');
  }

  async function json(path: string, init?: RequestInit) {
    const response = await fetch((issuer.proxyPrefix ?? issuer.url) + path, {
      ...init,
      redirect: 'error',
      credentials: 'omit',
      cache: 'no-store',
      signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) throw new Error(`Pilot issuer returned HTTP ${response.status} for ${path}`);
    return response.json();
  }

  const metadata = await json('/.well-known/openid-credential-issuer');
  if (
    metadata.credential_issuer !== issuer.url ||
    metadata.token_endpoint !== issuer.url + '/token' ||
    metadata.credential_endpoint !== issuer.url + '/credentials' ||
    metadata.credential_configurations_supported?.[type]?.vct !== vct ||
    metadata.credential_configurations_supported?.[type]?.format !== 'dc+sd-jwt'
  ) {
    throw new Error('Unexpected VeriCred issuer metadata');
  }

  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const holderPublicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey) as JWK;
  const holderPrivateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const options = { method: 'POST', headers: { 'Content-Type': 'application/json' } };
  const token = await json('/token', {
    ...options,
    body: JSON.stringify({ grant_type: grant, 'pre-authorized_code': code }),
  });
  if (typeof token.access_token !== 'string' || typeof token.c_nonce !== 'string') {
    throw new Error('Pilot issuer did not return token and nonce');
  }
  const proof = await createCredentialIssuanceProof(issuer.url, token.c_nonce, holderPublicJwk, pair.privateKey);
  const issued = await json('/credentials', {
    ...options,
    headers: { ...options.headers, Authorization: `Bearer ${token.access_token}` },
    body: JSON.stringify({ format: 'dc+sd-jwt', proof: { proof_type: 'jwt', jwt: proof } }),
  });
  if (typeof issued.credential !== 'string') throw new Error('Pilot credential missing');
  const sdJwtVc: string = issued.credential;
  const [signature, ...disclosures] = sdJwtVc.split('~');
  const header = readSdJwtHeader(signature);
  const jwks = await json('/.well-known/jwks.json');
  const keys: JWK[] = Array.isArray(jwks.keys) && typeof header.kid === 'string'
    ? jwks.keys.filter((key: JWK) => key?.kid === header.kid && key.kty === 'EC' &&
        key.crv === 'P-256' && !('d' in key))
    : [];
  if (keys.length !== 1) throw new Error('Pilot issuer signing key unavailable');
  const issuerKey = await crypto.subtle.importKey(
    'jwk', keys[0], { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']
  );
  const { ok, payload } = await validateSDJWTVC(signature, issuerKey);
  if (!ok || !payload) throw new Error('Pilot issuer signature or credential claims invalid');
  if (payload.iss !== issuer.did || payload.vct !== vct) throw new Error('Pilot issuer or VCT mismatch');
  if (payload.cnf?.jkt !== await computeDPoPThumbprint(holderPublicJwk)) {
    throw new Error('Pilot holder key thumbprint mismatch');
  }
  if (!payload.status || !payload.exp) throw new Error('Pilot credential missing status or expiry');
  const claims = await extractDisclosedClaimsStrict(disclosures.filter(Boolean), payload._sd ?? []);
  if (typeof claims.age_over_18 !== 'boolean') throw new Error('Pilot age claim missing');
  return { sdJwtVc, holderPrivateJwk, holderPublicJwk, payload };
}
