/**
 * #347 — typed assurance level and skipNonceCheck guard (MIT-03; inventory rows A5/B7).
 * The nonce-bound cryptographic success case is covered in response-verifier.nonce.test.ts.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { verifyAuthorizationResponse } from '../response-verifier';
import type { PresentationDefinition, AuthorizationResponse } from '@askmi/oid4vp';

const DEFINITION: PresentationDefinition = {
    id: 'age-pd',
    input_descriptors: [
        { id: 'age-descriptor', constraints: { fields: [{ path: ['$.credentialSubject.over18'] }] } },
    ],
};

function buildResponse(state = 'st-assurance'): AuthorizationResponse {
    return {
        vp_token: 'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.sig',
        presentation_submission: {
            id: 'sub-1',
            definition_id: 'age-pd',
            descriptor_map: [{ id: 'age-descriptor', format: 'sd-jwt', path: '$' }],
        },
        state,
    };
}

let n = 0;
const freshNonce = () => `nonce-assurance-${Date.now()}-${++n}`;

afterEach(() => {
    vi.unstubAllEnvs();
});

describe('assurance level (#347)', () => {
    it('reports structural when signatures were not verified', async () => {
        const result = await verifyAuthorizationResponse({
            response: buildResponse(),
            expectedNonce: freshNonce(),
            expectedState: 'st-assurance',
            definition: DEFINITION,
            verifyCredentialSignatures: false,
        });
        expect(result.valid).toBe(true);
        expect(result.signaturesVerified).toBe(false);
        expect(result.assurance).toBe('structural');
        expect(result.nonceReplayChecked).toBe(true);
    });

    it('reports none when the response is invalid', async () => {
        const result = await verifyAuthorizationResponse({
            response: buildResponse('wrong-state'),
            expectedNonce: freshNonce(),
            expectedState: 'st-assurance',
            definition: DEFINITION,
            verifyCredentialSignatures: false,
        });
        expect(result.valid).toBe(false);
        expect(result.assurance).toBe('none');
    });

    it('reports none when crypto was requested but failed', async () => {
        const result = await verifyAuthorizationResponse({
            response: buildResponse(),
            expectedNonce: freshNonce(),
            expectedState: 'st-assurance',
            definition: DEFINITION,
            verifyCredentialSignatures: true,
            resolveIssuerKey: async () => null,
        });
        expect(result.valid).toBe(false);
        expect(result.signaturesVerified).toBe(false);
        expect(result.assurance).toBe('none');
    });
});

describe('skipNonceCheck guard (#347)', () => {
    it('is honoured under NODE_ENV=test and reported as not replay-checked', async () => {
        vi.stubEnv('NODE_ENV', 'test');
        const result = await verifyAuthorizationResponse({
            response: buildResponse(),
            expectedNonce: 'fixed',
            expectedState: 'st-assurance',
            definition: DEFINITION,
            verifyCredentialSignatures: false,
            skipNonceCheck: true,
        });
        expect(result.valid).toBe(true);
        expect(result.nonceReplayChecked).toBe(false);
        expect(result.assurance).toBe('none');
    });

    it('is honoured with ASKMI_TEST_MODE=1 outside NODE_ENV=test', async () => {
        vi.stubEnv('NODE_ENV', 'development');
        vi.stubEnv('ASKMI_TEST_MODE', '1');
        const result = await verifyAuthorizationResponse({
            response: buildResponse(),
            expectedNonce: 'fixed',
            expectedState: 'st-assurance',
            definition: DEFINITION,
            verifyCredentialSignatures: false,
            skipNonceCheck: true,
        });
        expect(result.valid).toBe(true);
    });

    it('fails closed outside test mode', async () => {
        vi.stubEnv('NODE_ENV', 'production');
        vi.stubEnv('ASKMI_TEST_MODE', '');
        vi.stubEnv('MITCH_TEST_MODE', '');
        const result = await verifyAuthorizationResponse({
            response: buildResponse(),
            expectedNonce: freshNonce(),
            expectedState: 'st-assurance',
            definition: DEFINITION,
            verifyCredentialSignatures: false,
            skipNonceCheck: true,
        });
        expect(result.valid).toBe(false);
        expect(result.assurance).toBe('none');
        expect(result.errors.some((e) => e.includes('skipNonceCheck'))).toBe(true);
    });
});
