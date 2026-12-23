/** OID4VCI key proof (`proof_type: "jwt"`) for the demo mdoc endpoint. */

const PROOF_TYP = 'openid4vci-proof+jwt';
const MAX_AGE_SECONDS = 300;
const ES256 = { name: 'ECDSA', namedCurve: 'P-256' } as const;

/** A proof from an unusable key gets `device_key_required`, any other defect `invalid_proof`. */
export class HolderProofError extends Error {
    constructor(readonly code: 'device_key_required' | 'invalid_proof') {
        super(code);
        this.name = 'HolderProofError';
    }
}

function decodeJson(part: string): Record<string, unknown> {
    const value: unknown = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
    if (typeof value !== 'object' || value === null) throw new Error('not an object');
    return value as Record<string, unknown>;
}

/**
 * Checks that the sender holds the private key of the P-256 key in the proof header, and that the
 * proof is meant for `audience` and at most five minutes old. Returns that public key.
 * Demo limit: there is no nonce, so a proof can be sent again within these five minutes.
 */
export async function verifyHolderProof(jwt: unknown, audience: string): Promise<CryptoKey> {
    if (typeof jwt !== 'string') throw new HolderProofError('device_key_required');
    const parts = jwt.split('.');
    if (parts.length !== 3) throw new HolderProofError('invalid_proof');
    let header: Record<string, unknown>;
    let payload: Record<string, unknown>;
    try {
        header = decodeJson(parts[0]);
        payload = decodeJson(parts[1]);
    } catch {
        throw new HolderProofError('invalid_proof');
    }

    const jwk = header.jwk as JsonWebKey | undefined;
    if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || 'd' in jwk) {
        throw new HolderProofError('device_key_required');
    }
    const now = Math.floor(Date.now() / 1000);
    const { aud, iat } = payload;
    if (
        header.typ !== PROOF_TYP ||
        header.alg !== 'ES256' ||
        aud !== audience ||
        typeof iat !== 'number' ||
        Math.abs(now - iat) > MAX_AGE_SECONDS
    ) {
        throw new HolderProofError('invalid_proof');
    }

    let valid = false;
    let publicKey: CryptoKey;
    try {
        publicKey = await crypto.subtle.importKey(
            'jwk',
            { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y },
            ES256,
            true,
            ['verify'],
        );
        valid = await crypto.subtle.verify(
            { name: 'ECDSA', hash: 'SHA-256' },
            publicKey,
            Buffer.from(parts[2], 'base64url'),
            new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
        );
    } catch {
        throw new HolderProofError('invalid_proof');
    }
    if (!valid) throw new HolderProofError('invalid_proof');
    return publicKey;
}
