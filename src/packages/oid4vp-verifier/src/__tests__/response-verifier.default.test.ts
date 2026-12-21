/**
 * #347 — cryptographic verification is the default; structural-only needs an
 * explicit `verifyCredentialSignatures: false`.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { verifyAuthorizationResponse } from '../response-verifier';
import { issueSDJWTVC, createKeyBindingJWT, buildCNFClaim } from '@askmi/shared-crypto';
import type { PresentationDefinition, AuthorizationResponse } from '@askmi/oid4vp';

const DEFINITION: PresentationDefinition = {
    id: 'age-pd',
    input_descriptors: [
        { id: 'age-descriptor', constraints: { fields: [{ path: ['$.credentialSubject.over18'] }] } },
    ],
};
const AUD = 'https://verifier.askmi.demo';
const UNSIGNED_TOKEN = 'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.sig';

let issuer: CryptoKeyPair;
let holder: CryptoKeyPair;
const genKey = () =>
    crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);

function resp(vpToken: string): AuthorizationResponse {
    return {
        vp_token: vpToken,
        presentation_submission: {
            id: 'sub-default',
            definition_id: 'age-pd',
            descriptor_map: [{ id: 'age-descriptor', format: 'sd-jwt', path: '$' }],
        },
        state: 'st-default',
    };
}

async function presentation(nonce: string): Promise<string> {
    const cnf = await buildCNFClaim(holder.publicKey);
    const now = Math.floor(Date.now() / 1000);
    const issuerJwt = await issueSDJWTVC(
        {
            iss: 'https://issuer.askmi.demo',
            vct: 'https://credentials.askmi.demo/age',
            iat: now,
            exp: now + 3600,
            sub: 'did:example:holder',
            cnf: cnf as { jwk: JsonWebKey },
        },
        issuer.privateKey
    );
    const kb = await createKeyBindingJWT(
        { aud: AUD, nonce, sdJwtWithDisclosures: `${issuerJwt}~` },
        holder.privateKey
    );
    return `${issuerJwt}~${kb}`;
}

let n = 0;
const fresh = () => `nonce-default-${Date.now()}-${++n}`;

beforeAll(async () => {
    issuer = await genKey();
    holder = await genKey();
});

describe('verifyCredentialSignatures defaults to true (#347)', () => {
    it('fails closed when the option is omitted and no issuer key resolver is given', async () => {
        const result = await verifyAuthorizationResponse({
            response: resp(UNSIGNED_TOKEN),
            expectedNonce: fresh(),
            expectedState: 'st-default',
            definition: DEFINITION,
        });
        expect(result.valid).toBe(false);
        expect(result.assurance).toBe('none');
        expect(result.errors.some((e) => e.includes('no issuer key resolver'))).toBe(true);
    });

    it('rejects an unsigned token when the option is omitted, even with a resolver', async () => {
        const result = await verifyAuthorizationResponse({
            response: resp(UNSIGNED_TOKEN),
            expectedNonce: fresh(),
            expectedState: 'st-default',
            definition: DEFINITION,
            resolveIssuerKey: async () => issuer.publicKey,
            expectedAudience: AUD,
        });
        expect(result.valid).toBe(false);
        expect(result.assurance).toBe('none');
    });

    it('verifies cryptographically when the option is omitted and a resolver is given', async () => {
        const nonce = fresh();
        const result = await verifyAuthorizationResponse({
            response: resp(await presentation(nonce)),
            expectedNonce: nonce,
            expectedState: 'st-default',
            definition: DEFINITION,
            resolveIssuerKey: async () => issuer.publicKey,
            expectedAudience: AUD,
        });
        expect(result.valid).toBe(true);
        expect(result.signaturesVerified).toBe(true);
        expect(result.assurance).toBe('cryptographic');
    });

    it('keeps structural-only verification behind an explicit false', async () => {
        const result = await verifyAuthorizationResponse({
            response: resp(UNSIGNED_TOKEN),
            expectedNonce: fresh(),
            expectedState: 'st-default',
            definition: DEFINITION,
            verifyCredentialSignatures: false,
        });
        expect(result.valid).toBe(true);
        expect(result.signaturesVerified).toBe(false);
        expect(result.assurance).toBe('structural');
    });
});
