/**
 * #347 — nonce is mandatory; bypass only in an isolated test runtime.
 * These tests run WITHOUT skipNonceCheck so the production path is exercised.
 */
import { describe, it, expect, beforeAll, afterEach, vi } from 'vitest';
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
const STRUCTURAL_TOKEN = 'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.sig';

let issuer: CryptoKeyPair;
let holder: CryptoKeyPair;

const genKey = () =>
    crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);

function resp(vpToken: string): AuthorizationResponse {
    return {
        vp_token: vpToken,
        presentation_submission: {
            id: 'sub-nonce',
            definition_id: 'age-pd',
            descriptor_map: [{ id: 'age-descriptor', format: 'sd-jwt', path: '$' }],
        },
        state: 'st-nonce',
    };
}

async function presentation(kbNonce: string): Promise<string> {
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
        { aud: AUD, nonce: kbNonce, sdJwtWithDisclosures: `${issuerJwt}~` },
        holder.privateKey
    );
    return `${issuerJwt}~${kb}`;
}

const cryptoOpts = (vpToken: string, expectedNonce: string) => ({
    response: resp(vpToken),
    expectedNonce,
    expectedState: 'st-nonce',
    definition: DEFINITION,
    verifyCredentialSignatures: true,
    resolveIssuerKey: async () => issuer.publicKey,
    expectedAudience: AUD,
});

let n = 0;
const fresh = () => `nonce-mandatory-${Date.now()}-${++n}`;

beforeAll(async () => {
    issuer = await genKey();
    holder = await genKey();
});

afterEach(() => {
    vi.unstubAllEnvs();
});

describe('nonce is mandatory (#347)', () => {
    it.each(['', '   '])('rejects a missing expectedNonce (%j) on the structural path', async (nonce) => {
        const result = await verifyAuthorizationResponse({
            response: resp(STRUCTURAL_TOKEN),
            expectedNonce: nonce,
            expectedState: 'st-nonce',
            definition: DEFINITION,
            verifyCredentialSignatures: false,
        });
        expect(result.valid).toBe(false);
        expect(result.assurance).toBe('none');
        expect(result.errors.some((e) => e.includes('expectedNonce'))).toBe(true);
    });

    it('rejects a missing expectedNonce on the cryptographic path', async () => {
        const result = await verifyAuthorizationResponse(cryptoOpts(await presentation(''), ''));
        expect(result.valid).toBe(false);
        expect(result.assurance).toBe('none');
    });

    it('rejects a KB-JWT bound to a different nonce', async () => {
        const result = await verifyAuthorizationResponse(
            cryptoOpts(await presentation('nonce-of-another-session'), fresh())
        );
        expect(result.valid).toBe(false);
        expect(result.signaturesVerified).toBe(false);
        expect(result.assurance).toBe('none');
    });

    it('accepts a nonce-bound presentation once and rejects its replay', async () => {
        const nonce = fresh();
        const vp = await presentation(nonce);

        const first = await verifyAuthorizationResponse(cryptoOpts(vp, nonce));
        expect(first.assurance).toBe('cryptographic');
        expect(first.nonceReplayChecked).toBe(true);

        const replay = await verifyAuthorizationResponse(cryptoOpts(vp, nonce));
        expect(replay.valid).toBe(false);
        expect(replay.assurance).toBe('none');
        expect(replay.errors).toContain('Nonce replay detected');
    });

    it('never reports a structurally valid, non-nonce-bound presentation as cryptographic', async () => {
        const result = await verifyAuthorizationResponse({
            response: resp(STRUCTURAL_TOKEN),
            expectedNonce: fresh(),
            expectedState: 'st-nonce',
            definition: DEFINITION,
            verifyCredentialSignatures: false,
        });
        expect(result.valid).toBe(true);
        expect(result.assurance).toBe('structural');
        expect(result.assurance).not.toBe('cryptographic');
    });
});

describe('skipNonceCheck cannot be enabled in production (#347)', () => {
    it('fails closed under NODE_ENV=production even with ASKMI_TEST_MODE=1', async () => {
        vi.stubEnv('NODE_ENV', 'production');
        vi.stubEnv('ASKMI_TEST_MODE', '1');
        vi.stubEnv('MITCH_TEST_MODE', '1');
        const nonce = fresh();
        const result = await verifyAuthorizationResponse({
            ...cryptoOpts(await presentation(nonce), nonce),
            skipNonceCheck: true,
        });
        expect(result.valid).toBe(false);
        expect(result.assurance).toBe('none');
        expect(result.errors.some((e) => e.includes('skipNonceCheck'))).toBe(true);
    });
});
