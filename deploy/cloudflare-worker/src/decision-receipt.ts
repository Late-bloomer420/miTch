import { loadIssuerKeysFromSecret, type LoadedIssuerKeys } from './issuer';
import { base64urlEncode, sha256Base64url, signEs256Jwt } from './webcrypto-sdjwt';

export interface DecisionReceipt {
  verified: true;
  receipt_hash: string;
  receipt_jws: string;
}

/** Prepare an opaque receipt candidate. The caller must release it only on a confirmed verdict. */
export async function prepareDecisionReceipt(
  rawKey: string | undefined,
  kid: string | undefined,
  issuerPublicJwk: LoadedIssuerKeys['publicJwk']
): Promise<DecisionReceipt | null> {
  if (!kid || !/^[A-Za-z0-9._-]{1,64}$/.test(kid)) return null;
  try {
    // Reuse the Worker P-256 import and pair self-test, with a separate secret.
    const loaded = await loadIssuerKeysFromSecret(rawKey);
    if (!loaded.ok) return null;
    const { x, y } = loaded.keys.publicJwk;
    if (x === issuerPublicJwk.x && y === issuerPublicJwk.y) return null;

    // Not a digest of a proof, credential, session, or client-provided input.
    const randomReceiptId = base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
    const fields = { verified: true as const, receipt_hash: await sha256Base64url(randomReceiptId) };
    const receipt_jws = await signEs256Jwt(
      { alg: 'ES256', typ: 'askmi-decision-receipt+jwt', kid },
      fields,
      loaded.keys.privateKey
    );
    return { ...fields, receipt_jws };
  } catch {
    return null;
  }
}
