import cors from 'cors';
import express, { type Express } from 'express';
import rateLimit from 'express-rate-limit';
import {
    generateKeyPair,
    buildCNFClaim,
    createSDJWTDisclosures,
    issueSDJWTVC,
} from '@askmi/shared-crypto';
import { buildMdocDocument, MDL_DOCTYPE, MDL_NAMESPACE, MDL_ELEMENTS } from '@askmi/mdoc';
import { ASKMI_DEMO, newCorrelationId } from '@askmi/shared-types';
import type { CredentialResponse } from '@askmi/shared-types';
import { assertValidBatch, issueAgeCredentialBatch } from './batch.js';
import { HolderProofError, verifyHolderProof } from './holder-proof.js';

export const app: Express = express();

/** Number of trusted proxies in front of this server (TRUST_PROXY_HOPS). None unless configured. */
export function trustedProxyHops(value: string | undefined): number {
    return value !== undefined && /^\d+$/.test(value) ? Number(value) : 0;
}
// The request limit is per client address, which behind a proxy only the proxy knows.
app.set('trust proxy', trustedProxyHops(process.env.TRUST_PROXY_HOPS));

const allowedOrigins = new Set([
    'http://localhost:5184',
    'http://localhost:5173',
    'http://localhost:5174',
    'http://localhost:5175',
    'http://127.0.0.1:5173',
    'http://127.0.0.1:5174',
    'http://127.0.0.1:5175',
    // Wallet PWA dev server serves over HTTPS (self-signed) — allow the secure-context origins too.
    'https://localhost:5173',
    'https://localhost:5174',
    'https://localhost:5175',
    'https://127.0.0.1:5173',
    'https://127.0.0.1:5174',
    'https://127.0.0.1:5175',
]);
// Restrictive CORS for local wallet development only
app.use(cors({
    origin(origin, callback) {
        if (!origin || allowedOrigins.has(origin)) {
            return callback(null, true);
        }
        // Deny cleanly (fail-closed) without throwing — a disallowed origin simply
        // gets no CORS headers, rather than surfacing as a request-level error.
        console.warn(`⛔ CORS: origin not allowed: ${origin}`);
        return callback(null, false);
    }
}));
app.use(express.json());
app.use(express.static('public'));

// Global Issuer KeyPair (In-Memory for PoC)
let issuerKeys: CryptoKeyPair | null = null;
// API-01.4: same constant the verifier trusts by default (did:web, ':' encoded as %3A).
const ISSUER_DID = ASKMI_DEMO.issuerUri;
/** Credential issuer identifier in the metadata, and the audience of holder proofs. */
const CREDENTIAL_ISSUER = 'http://localhost:3005';

// Initialize keys on startup — resolved before any request is handled.
// Exported as `ready` so tests can await key initialisation without binding a port.
async function initKeys() {
    console.log('🔑 Generating Issuer Keys...');
    issuerKeys = await generateKeyPair();
    console.log('✅ Issuer Keys Ready (ECDSA P-256)');
}

export const ready: Promise<void> = initKeys();

app.get('/health', (req, res) => {
    res.json({
        status: 'ok',
        service: 'issuer-mock',
        keysReady: !!issuerKeys
    });
});

app.get('/', (req, res) => {
    res.send('AskMI Issuer Mock Service (Port 3005) - OID4VCI Ready');
});

// OID4VCI Metadata Endpoint
// OID4VCI Metadata Endpoint
app.get('/.well-known/openid-credential-issuer', (req, res) => {
    res.json({
        credential_issuer: CREDENTIAL_ISSUER,
        credential_endpoint: 'http://localhost:3005/credential',
        credentials_supported: [
            {
                id: 'AgeCredential',
                format: 'jwt_vc_json',
                types: ['VerifiableCredential', 'AgeCredential'],
                cryptographic_binding_methods_supported: ['did:key'],
                credential_signing_alg_values_supported: ['ES256']
            },
            {
                id: 'mDL',
                format: 'mso_mdoc',
                types: [MDL_DOCTYPE],
                cryptographic_binding_methods_supported: ['cose_key'],
                credential_signing_alg_values_supported: ['ES256']
            }
        ]
    });
});

/** Key id published in the JWKS and set in every issued SD-JWT VC header. */
const ISSUER_KID = 'key-1';

// JWKS Endpoint (for Verifier to fetch public key)
app.get('/.well-known/jwks.json', async (req, res) => {
    if (!issuerKeys) return res.status(503).json({ error: 'keys_not_ready' });

    // Export public key to JWK
    const jwk = await crypto.subtle.exportKey('jwk', issuerKeys.publicKey);

    res.json({
        keys: [
            {
                ...jwk,
                kid: ISSUER_KID, // Key ID matches 'verificationMethod' in VC
                use: 'sig',
                alg: 'ES256'
            }
        ]
    });
});

app.get('/status-list/1', async (req, res) => {
    const bitstring = new Uint8Array(64);
    bitstring[5] = 0b00100000; // StatusList2021 index 42 is revoked (MSB-first)

    const statusList = {
        '@context': ['https://www.w3.org/2018/credentials/v1'],
        id: `${ISSUER_BASE_URL}/status-list/1`,
        type: ['VerifiableCredential', 'StatusList2021Credential'],
        issuer: ISSUER_DID,
        issuanceDate: new Date().toISOString(),
        credentialSubject: {
            id: `${ISSUER_BASE_URL}/status-list/1#list`,
            type: 'StatusList2021',
            statusPurpose: 'revocation',
            encodedList: Buffer.from(bitstring).toString('base64'),
        },
    };

    // API-05: verifiers in live mode accept only a signed status list (VC-JWT, ES256,
    // same issuer key and kid as the credentials). Plain JSON stays for dev tooling.
    if (String(req.headers.accept ?? '').includes('application/vc+jwt')) {
        if (!issuerKeys) return res.status(503).json({ error: 'keys_not_ready' });
        const b64u = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
        const json = (value: unknown) => b64u(new TextEncoder().encode(JSON.stringify(value)));
        const signingInput = `${json({ alg: 'ES256', typ: 'vc+jwt', kid: ISSUER_KID })}.${json({
            iss: ISSUER_DID,
            iat: Math.floor(Date.now() / 1000),
            vc: statusList,
        })}`;
        const signature = await crypto.subtle.sign(
            { name: 'ECDSA', hash: 'SHA-256' },
            issuerKeys.privateKey,
            new TextEncoder().encode(signingInput),
        );
        const jws = `${signingInput}.${b64u(new Uint8Array(signature))}`;
        return res.type('application/vc+jwt').send(jws);
    }
    return res.json(statusList);
});

// Every request costs signature operations.
const mdocLimiter = rateLimit({
    windowMs: 60_000,
    limit: 60,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'too_many_requests' },
});

// mdoc (ISO 18013-5) Credential Issuance Endpoint
app.post('/credential/mdoc', mdocLimiter, async (req, res) => {
    if (!issuerKeys) {
        return res.status(503).json({ error: 'keys_not_initialized' });
    }

    const correlationId = req.headers['x-correlation-id']?.toString() ?? newCorrelationId();
    res.setHeader('x-correlation-id', correlationId);

    console.log('📝 Received mdoc Credential Request');
    console.log(`🔗 Correlation ID: ${correlationId}`);

    // The MSO names the key from the proof header (DeviceKeyInfo). Fail-closed: no credential
    // unless the sender proves that it holds the private key.
    let devicePublicKey: CryptoKey;
    try {
        devicePublicKey = await verifyHolderProof(req.body?.proof?.jwt, CREDENTIAL_ISSUER);
    } catch (error) {
        const code = error instanceof HolderProofError ? error.code : 'invalid_proof';
        return res.status(400).json({ error: code });
    }

    const now = new Date();
    const validFrom = now;
    const validUntil = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000);

    try {
        const result = await buildMdocDocument({
            docType: MDL_DOCTYPE,
            nameSpaces: {
                [MDL_NAMESPACE]: {
                    [MDL_ELEMENTS.FAMILY_NAME]: 'Mustermann',
                    [MDL_ELEMENTS.GIVEN_NAME]: 'Erika',
                    [MDL_ELEMENTS.BIRTH_DATE]: '1990-01-01',
                    [MDL_ELEMENTS.AGE_OVER_18]: true,
                    [MDL_ELEMENTS.AGE_OVER_21]: true,
                    [MDL_ELEMENTS.ISSUING_COUNTRY]: 'DE',
                    [MDL_ELEMENTS.ISSUING_AUTHORITY]: 'Bundesdruckerei GmbH',
                },
            },
            issuerPrivateKey: issuerKeys.privateKey,
            devicePublicKey,
            validityInfo: {
                signed: validFrom,
                validFrom,
                validUntil,
            },
        });

        // Base64url-encode the CBOR document for JSON transport
        let binary = '';
        for (let i = 0; i < result.documentCbor.length; i++) {
            binary += String.fromCharCode(result.documentCbor[i]);
        }
        const credentialBase64 = btoa(binary)
            .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

        const response: CredentialResponse = {
            format: 'mso_mdoc',
            credential: credentialBase64,
            c_nonce: crypto.randomUUID(),
            c_nonce_expires_in: 86400,
        };

        console.log('✅ mdoc mDL Credential Issued');
        return res.json(response);

    } catch (error) {
        console.error('mdoc issuance failed:', error);
        return res.status(500).json({ error: 'server_error' });
    }
});

// Credential Issuance Endpoint
app.post('/credential', async (req, res) => {
    if (!issuerKeys) {
        return res.status(503).json({ error: 'keys_not_initialized' });
    }

    const correlationId = req.headers['x-correlation-id']?.toString() ?? newCorrelationId();
    res.setHeader('x-correlation-id', correlationId);

    console.log('📝 Received Credential Request');
    console.log(`🔗 Correlation ID: ${correlationId}`);

    // Fail-closed: a holder proof with a valid JWK is required.
    const holderJwk = (req.body?.proof?.jwk) as JsonWebKey | undefined;
    if (!holderJwk || !holderJwk.kty) {
        return res.status(400).json({ error: 'holder_proof_required' });
    }

    try {
        const holderPub = await crypto.subtle.importKey(
            'jwk',
            holderJwk,
            { name: 'ECDSA', namedCurve: 'P-256' },
            true,
            ['verify'],
        );
        const cnf = await buildCNFClaim(holderPub);
        // Disclose `age` (what the demo liquor-store presentation_definition
        // requests: $.age) alongside dateOfBirth/isOver18, so a real presentation
        // can selectively disclose the requested claim.
        const { _sd, disclosures } = await createSDJWTDisclosures({
            age: 24,
            dateOfBirth: '2000-01-01',
            isOver18: true,
        });
        const issuerJwt = await issueSDJWTVC(
            {
                iss: ISSUER_DID,
                vct: 'https://askmi.demo/vct/age-credential',
                iat: Math.floor(Date.now() / 1000),
                cnf,
                // #293: every issued credential carries a status claim so the
                // active verifier path can revocation-check it (fail closed).
                status: {
                    status_list: { idx: 0, uri: `${ISSUER_BASE_URL}/status-list/1` },
                },
                _sd,
            },
            issuerKeys.privateKey,
            { kid: ISSUER_KID },
        );
        const credential = `${issuerJwt}~${disclosures.join('~')}~`;

        const response: CredentialResponse = {
            format: 'vc+sd-jwt',
            credential,
            c_nonce: crypto.randomUUID(),
            c_nonce_expires_in: 86400,
        };

        console.log('✅ SD-JWT VC Issued (holder-bound, cnf key binding)');
        return res.json(response);

    } catch (error) {
        console.error('Signing failed:', error);
        return res.status(500).json({ error: 'server_error' });
    }
});

// OID4VCI Batch Issuance with Holder Binding (Proof-Randomization Increment 2 / C2)
// Wallet-generates / issuer-binds: the wallet sends N PUBLIC holder JWKs; we bind
// each into a distinct credential (did:jwk subject + cnf) and sign. No private keys.
app.post('/credential/batch', async (req, res) => {
    if (!issuerKeys) {
        return res.status(503).json({ error: 'keys_not_initialized' });
    }
    let batch;
    try {
        batch = assertValidBatch(req.body);
    } catch (e) {
        // Fail-closed: a single malformed member rejects the whole batch.
        return res.status(400).json({ error: 'invalid_batch_request', details: (e as Error).message });
    }
    try {
        const credentials = await issueAgeCredentialBatch(batch, issuerKeys.privateKey, ISSUER_DID);
        console.log(`✅ Batch Issued: ${credentials.length} holder-bound credentials`);
        return res.json({ credentials });
    } catch (error) {
        console.error('Batch signing failed:', error);
        return res.status(500).json({ error: 'server_error' });
    }
});

const PORT = process.env.PORT || 3005;

// #293: base URL under which verifiers reach this issuer (status list). Must be the issuer's
// public origin when issuer and verifier run on separate hosts/containers; a `localhost` URI
// embedded in a credential resolves to the verifier itself there and every check fails closed.
// Same variable and default as verifier-demo's ISSUER_BASE_URL.
const ISSUER_BASE_URL = (process.env.ISSUER_BASE_URL || `http://localhost:${PORT}`).replace(/\/+$/, '');

// Start server only when running directly (not during Vitest test execution).
// Tests import `app` + `ready` directly and use supertest — no port binding needed.
if (!process.env.VITEST && process.env.NODE_ENV !== 'test') {
    ready.then(() => {
        app.listen(PORT, () => {
            console.log(`Issuer Mock listening on http://localhost:${PORT}`);
        });
    });
}
