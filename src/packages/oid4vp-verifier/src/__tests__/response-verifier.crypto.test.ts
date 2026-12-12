/**
 * Cryptographic credential signature verification tests (F-14 / SECURE-1)
 *
 * RED phase: these tests assert the NEW async behaviour and signaturesVerified field.
 * They FAIL before the implementation is wired.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { verifyAuthorizationResponse } from '../response-verifier';
import {
    issueSDJWTVC,
    createKeyBindingJWT,
    buildCNFClaim,
} from '@askmi/shared-crypto';
import type { PresentationDefinition, AuthorizationResponse, PresentationSubmission } from '@askmi/oid4vp';

// ─── Key generation helper ────────────────────────────────────────────────────

/** Generate an extractable ECDSA P-256 key pair for test use. */
async function generateTestKeyPair(): Promise<CryptoKeyPair> {
    return crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        true, // extractable so we can pass the private key to issueSDJWTVC
        ['sign', 'verify']
    );
}

// ─── Shared fixtures ──────────────────────────────────────────────────────────

const DEFINITION: PresentationDefinition = {
    id: 'age-pd',
    input_descriptors: [
        {
            id: 'age-descriptor',
            constraints: {
                limit_disclosure: 'required',
                fields: [{ path: ['$.credentialSubject.over18'] }],
            },
        },
    ],
};

const VERIFIER_AUD = 'https://verifier.askmi.demo';
const NONCE = `crypto-test-nonce-${Date.now()}`;

let issuerKeyPair: CryptoKeyPair;
let wrongKeyPair: CryptoKeyPair;
let holderKeyPair: CryptoKeyPair;

/** A minimal valid SD-JWT VC payload per draft-11 */
function vcPayload(cnf?: { jwk: JsonWebKey }) {
    return {
        iss: 'https://issuer.askmi.demo',
        vct: 'https://credentials.askmi.demo/age',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
        sub: 'did:example:holder',
        ...(cnf ? { cnf } : {}),
    };
}

function buildSub(defId = 'age-pd'): PresentationSubmission {
    return {
        id: 'sub-crypto-1',
        definition_id: defId,
        descriptor_map: [{ id: 'age-descriptor', format: 'sd-jwt', path: '$' }],
    };
}

function buildResp(vpToken: string, nonce = NONCE): AuthorizationResponse {
    return {
        vp_token: vpToken,
        presentation_submission: buildSub(),
        state: 'state-crypto',
    };
    void nonce; // nonce passed as opts.expectedNonce
}

beforeAll(async () => {
    issuerKeyPair = await generateTestKeyPair();
    wrongKeyPair = await generateTestKeyPair();
    holderKeyPair = await generateTestKeyPair();
});

// ─── Test 1: valid signed credential + correct resolver → signaturesVerified:true ─

describe('verifyAuthorizationResponse — crypto verification', () => {
    it('1) valid signed, holder-bound SD-JWT VC + correct issuer key → valid:true, signaturesVerified:true', async () => {
        const cnf = await buildCNFClaim(holderKeyPair.publicKey);
        const issuerJwt = await issueSDJWTVC(vcPayload(cnf as { jwk: JsonWebKey }), issuerKeyPair.privateKey);
        const nonce = `nonce-valid-${Date.now()}`;
        const kbJwt = await createKeyBindingJWT(
            { aud: VERIFIER_AUD, nonce, sdJwtWithDisclosures: `${issuerJwt}~` },
            holderKeyPair.privateKey
        );
        const credential = `${issuerJwt}~${kbJwt}`;

        const result = await verifyAuthorizationResponse({
            response: buildResp(credential),
            expectedNonce: nonce,
            expectedState: 'state-crypto',
            definition: DEFINITION,
            skipNonceCheck: true,
            verifyCredentialSignatures: true,
            resolveIssuerKey: async (_iss: string) => issuerKeyPair.publicKey,
            expectedAudience: VERIFIER_AUD,
        });

        expect(result.valid).toBe(true);
        expect(result.signaturesVerified).toBe(true);
        expect(result.nonceReplayChecked).toBe(false);
        expect(result.assurance).toBe('none');
        expect(result.errors).toHaveLength(0);
    });

    it('API-03d) holder-bound VC presented with trailing "~" (no KB-JWT) → fail-closed', async () => {
        const cnf = await buildCNFClaim(holderKeyPair.publicKey);
        const issuerJwt = await issueSDJWTVC(vcPayload(cnf as { jwk: JsonWebKey }), issuerKeyPair.privateKey);
        const result = await verifyAuthorizationResponse({
            response: buildResp(`${issuerJwt}~`),
            expectedNonce: `nonce-nokb-${Date.now()}`,
            expectedState: 'state-crypto',
            definition: DEFINITION,
            skipNonceCheck: true,
            verifyCredentialSignatures: true,
            resolveIssuerKey: async (_iss: string) => issuerKeyPair.publicKey,
            expectedAudience: VERIFIER_AUD,
        });
        expect(result.valid).toBe(false);
        expect(result.signaturesVerified).toBe(false);
        expect(result.errors.join(' ')).toMatch(/KB-JWT required/);
    });

    it('API-03d) VC without cnf and without KB-JWT → fail-closed (nonce cannot be bound)', async () => {
        const issuerJwt = await issueSDJWTVC(vcPayload(), issuerKeyPair.privateKey);
        const result = await verifyAuthorizationResponse({
            response: buildResp(`${issuerJwt}~`),
            expectedNonce: `nonce-nocnf-${Date.now()}`,
            expectedState: 'state-crypto',
            definition: DEFINITION,
            skipNonceCheck: true,
            verifyCredentialSignatures: true,
            resolveIssuerKey: async (_iss: string) => issuerKeyPair.publicKey,
            expectedAudience: VERIFIER_AUD,
        });
        expect(result.valid).toBe(false);
        expect(result.signaturesVerified).toBe(false);
    });

    it('2a) wrong issuer key → fail-closed (valid:false, signaturesVerified:false)', async () => {
        const issuerJwt = await issueSDJWTVC(vcPayload(), issuerKeyPair.privateKey);
        const credential = `${issuerJwt}~`;

        const result = await verifyAuthorizationResponse({
            response: buildResp(credential),
            expectedNonce: `nonce-wrongkey-${Date.now()}`,
            expectedState: 'state-crypto',
            definition: DEFINITION,
            skipNonceCheck: true,
            verifyCredentialSignatures: true,
            // resolver returns the WRONG public key
            resolveIssuerKey: async (_iss: string) => wrongKeyPair.publicKey,
            expectedAudience: VERIFIER_AUD,
        });

        expect(result.valid).toBe(false);
        expect(result.signaturesVerified).toBe(false);
        expect(result.errors.length).toBeGreaterThan(0);
    });

    it('2b) resolver returns null → fail-closed (valid:false, signaturesVerified:false)', async () => {
        const issuerJwt = await issueSDJWTVC(vcPayload(), issuerKeyPair.privateKey);
        const credential = `${issuerJwt}~`;

        const result = await verifyAuthorizationResponse({
            response: buildResp(credential),
            expectedNonce: `nonce-nullkey-${Date.now()}`,
            expectedState: 'state-crypto',
            definition: DEFINITION,
            skipNonceCheck: true,
            verifyCredentialSignatures: true,
            resolveIssuerKey: async (_iss: string) => null,
            expectedAudience: VERIFIER_AUD,
        });

        expect(result.valid).toBe(false);
        expect(result.signaturesVerified).toBe(false);
        expect(result.errors.some((e) => e.includes('no key'))).toBe(true);
    });

    it('3) verifyCredentialSignatures:true, no resolveIssuerKey → fail-closed', async () => {
        const issuerJwt = await issueSDJWTVC(vcPayload(), issuerKeyPair.privateKey);
        const credential = `${issuerJwt}~`;

        const result = await verifyAuthorizationResponse({
            response: buildResp(credential),
            expectedNonce: `nonce-noResolver-${Date.now()}`,
            expectedState: 'state-crypto',
            definition: DEFINITION,
            skipNonceCheck: true,
            verifyCredentialSignatures: true,
            // no resolveIssuerKey
            expectedAudience: VERIFIER_AUD,
        });

        expect(result.valid).toBe(false);
        expect(result.signaturesVerified).toBe(false);
        expect(result.errors.some((e) => e.includes('no issuer key resolver'))).toBe(true);
    });

    it('4) KB-JWT segment present + valid holder binding → signaturesVerified:true', async () => {
        const cnf = await buildCNFClaim(holderKeyPair.publicKey);
        const issuerJwt = await issueSDJWTVC(vcPayload(cnf as { jwk: JsonWebKey }), issuerKeyPair.privateKey);
        // SD-JWT with one fake disclosure and a KB-JWT appended
        const sdJwtWithDisclosures = `${issuerJwt}~fakedisc~`;
        const kbJwt = await createKeyBindingJWT(
            { aud: VERIFIER_AUD, nonce: NONCE, sdJwtWithDisclosures },
            holderKeyPair.privateKey
        );
        const credential = `${sdJwtWithDisclosures}${kbJwt}`;

        const result = await verifyAuthorizationResponse({
            response: buildResp(credential, NONCE),
            expectedNonce: NONCE,
            expectedState: 'state-crypto',
            definition: DEFINITION,
            skipNonceCheck: true,
            verifyCredentialSignatures: true,
            resolveIssuerKey: async (_iss: string) => issuerKeyPair.publicKey,
            expectedAudience: VERIFIER_AUD,
        });

        expect(result.valid).toBe(true);
        expect(result.signaturesVerified).toBe(true);
        expect(result.errors).toHaveLength(0);
    });

    it('5) KB-JWT signed by wrong holder key → fail-closed', async () => {
        const cnf = await buildCNFClaim(holderKeyPair.publicKey);
        const issuerJwt = await issueSDJWTVC(vcPayload(cnf as { jwk: JsonWebKey }), issuerKeyPair.privateKey);
        const sdJwtWithDisclosures = `${issuerJwt}~`;
        // KB-JWT signed by a WRONG key
        const kbJwt = await createKeyBindingJWT(
            { aud: VERIFIER_AUD, nonce: NONCE, sdJwtWithDisclosures },
            wrongKeyPair.privateKey  // WRONG key
        );
        const credential = `${sdJwtWithDisclosures}${kbJwt}`;

        const result = await verifyAuthorizationResponse({
            response: buildResp(credential, NONCE),
            expectedNonce: NONCE,
            expectedState: 'state-crypto',
            definition: DEFINITION,
            skipNonceCheck: true,
            verifyCredentialSignatures: true,
            resolveIssuerKey: async (_iss: string) => issuerKeyPair.publicKey,
            expectedAudience: VERIFIER_AUD,
        });

        expect(result.valid).toBe(false);
        expect(result.signaturesVerified).toBe(false);
    });

    it('6) verifyCredentialSignatures:false → structural behaviour preserved, signaturesVerified:false', async () => {
        // Simple JWT-like token (not crypto-verified)
        const credential = 'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.sig';

        const result = await verifyAuthorizationResponse({
            response: buildResp(credential),
            expectedNonce: `nonce-noverify-${Date.now()}`,
            expectedState: 'state-crypto',
            definition: DEFINITION,
            skipNonceCheck: true,
            verifyCredentialSignatures: false,
        });

        // Structural checks still apply (credential is non-empty → valid)
        expect(result.valid).toBe(true);
        expect(result.signaturesVerified).toBe(false);
    });

    // ─── F-14: throwing resolveIssuerKey must NOT reject the outer promise ────

    it('F-14a) resolveIssuerKey throws → RESOLVES to {valid:false, signaturesVerified:false}, does NOT reject', async () => {
        const issuerJwt = await issueSDJWTVC(vcPayload(), issuerKeyPair.privateKey);
        const credential = `${issuerJwt}~`;

        // This resolver throws instead of returning null — must be caught fail-closed
        const throwingResolver = async (_iss: string): Promise<never> => {
            throw new Error('DNS resolution failed');
        };

        // Must RESOLVE (not reject) — this is the critical fail-closed assertion
        const result = await verifyAuthorizationResponse({
            response: buildResp(credential),
            expectedNonce: `nonce-f14a-${Date.now()}`,
            expectedState: 'state-crypto',
            definition: DEFINITION,
            skipNonceCheck: true,
            verifyCredentialSignatures: true,
            resolveIssuerKey: throwingResolver,
            expectedAudience: VERIFIER_AUD,
        });

        expect(result.valid).toBe(false);
        expect(result.signaturesVerified).toBe(false);
        expect(result.errors.some((e) => e.includes('crypto verification error'))).toBe(true);
    });

    it('F-14b) validateSDJWTVC throws (simulated via bad credential shape) → RESOLVES fail-closed', async () => {
        // A resolver that returns a key but the credential is shaped to make validateSDJWTVC throw
        // We simulate this by returning a key from a different pair so an internal jose error may surface
        const badCredential = 'eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5hc2ttaS5kZW1vIn0.badsig~';

        const result = await verifyAuthorizationResponse({
            response: buildResp(badCredential),
            expectedNonce: `nonce-f14b-${Date.now()}`,
            expectedState: 'state-crypto',
            definition: DEFINITION,
            skipNonceCheck: true,
            verifyCredentialSignatures: true,
            resolveIssuerKey: async (_iss: string) => issuerKeyPair.publicKey,
            expectedAudience: VERIFIER_AUD,
        });

        // Must resolve fail-closed regardless of the internal error type
        expect(result.valid).toBe(false);
        expect(result.signaturesVerified).toBe(false);
    });

    // ─── F-14c: KB-JWT present but no expectedAudience → explicit fail-closed ─

    it('F-14c) KB-JWT present but expectedAudience not provided → fail-closed with clear error', async () => {
        const cnf = await buildCNFClaim(holderKeyPair.publicKey);
        const issuerJwt = await issueSDJWTVC(vcPayload(cnf as { jwk: JsonWebKey }), issuerKeyPair.privateKey);
        const sdJwtWithDisclosures = `${issuerJwt}~`;
        const kbJwt = await createKeyBindingJWT(
            { aud: VERIFIER_AUD, nonce: NONCE, sdJwtWithDisclosures },
            holderKeyPair.privateKey
        );
        const credential = `${sdJwtWithDisclosures}${kbJwt}`;

        const result = await verifyAuthorizationResponse({
            response: buildResp(credential, NONCE),
            expectedNonce: NONCE,
            expectedState: 'state-crypto',
            definition: DEFINITION,
            skipNonceCheck: true,
            verifyCredentialSignatures: true,
            resolveIssuerKey: async (_iss: string) => issuerKeyPair.publicKey,
            // expectedAudience intentionally omitted
        });

        expect(result.valid).toBe(false);
        expect(result.signaturesVerified).toBe(false);
        expect(result.errors.some((e) => e.includes('expectedAudience'))).toBe(true);
    });
});
