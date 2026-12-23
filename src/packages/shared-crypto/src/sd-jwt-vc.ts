/**
 * SD-JWT VC Compliance — draft-ietf-oauth-sd-jwt-vc-11
 * https://drafts.oauth.net/oauth-sd-jwt-vc/draft-ietf-oauth-sd-jwt-vc.html
 *
 * Implements:
 * - vct (Verifiable Credential Type) claim
 * - cnf (Confirmation) claim — Key Binding
 * - status claim (StatusList2021 reference)
 * - Strict iss/iat/exp/nbf validation
 * - Key Binding JWT (kb+jwt) compliance
 */

import { SignJWT, jwtVerify, importJWK, exportJWK, decodeProtectedHeader, calculateJwkThumbprint } from 'jose';
import type { JWK } from 'jose';

// ─── Types ────────────────────────────────────────────────────────────────────

export interface SDJWTVCHeader {
    typ: 'vc+sd-jwt';
    alg: string;
}

export interface CNFClaim {
    /** JSON Web Key — holder's public key for Key Binding */
    jwk?: JWK;
    jkt?: string;
}

export interface StatusClaim {
    status_list: {
        idx: number;
        uri: string;
    };
}

/** Core SD-JWT VC payload per draft-11 */
export interface SDJWTVCPayload {
    /** Issuer — MUST be a URI */
    iss: string;
    /** Verifiable Credential Type URI */
    vct: string;
    /** Issued at (seconds since epoch) */
    iat: number;
    /** Expiry (seconds since epoch) — RECOMMENDED */
    exp?: number;
    /** Not before (seconds since epoch) — OPTIONAL */
    nbf?: number;
    /** Subject — holder's identifier */
    sub?: string;
    /** Confirmation — Key Binding public key */
    cnf?: CNFClaim;
    /** Status — StatusList2021 reference */
    status?: StatusClaim;
    /** 
     * Visual Rendering Methods (§3.1 W3C VC-Render)
     * Hints for how to display the credential.
     */
    renderMethod?: RenderMethod[];
    /** Selectively disclosable claims hashes */
    _sd?: string[];
    /** SD-JWT algorithm */
    _sd_alg?: string;
    /** Additional claims */
    [key: string]: unknown;
}

export interface RenderMethod {
    /** URI of the rendering resource/template */
    id: string;
    /** Rendering type, e.g., "TemplateRenderMethod" */
    type: string;
    /** Specific format, e.g., "svg-mustache" or "html" */
    format?: string;
    /** Integrity hash of the rendering resource */
    digestMultibase?: string;
}

/** Key Binding JWT payload (typ: kb+jwt) */
export interface KeyBindingJWTPayload {
    /** Audience — verifier's client_id */
    aud: string;
    /** Nonce from verifier */
    nonce: string;
    /** Issued at */
    iat: number;
    /** SHA-256 hash of the SD-JWT (header.payload~disclosures~) */
    sd_hash: string;
}

export interface SDJWTVCValidationResult {
    ok: boolean;
    payload?: SDJWTVCPayload;
    errors: string[];
}

export interface KeyBindingValidationResult {
    ok: boolean;
    payload?: KeyBindingJWTPayload;
    errors: string[];
}

// ─── SD-JWT VC Issuance ───────────────────────────────────────────────────────

/**
 * Issue an SD-JWT VC with all required claims per draft-11.
 * Returns the compact JWT (without disclosures — caller appends ~disclosure~).
 */
export async function issueSDJWTVC(
    payload: Omit<SDJWTVCPayload, '_sd_alg'> & { vct: string; iss: string },
    issuerPrivateKey: CryptoKey,
    options?: { kid?: string }
): Promise<string> {
    validateIssuerClaims(payload);

    const fullPayload = {
        _sd_alg: 'sha-256',
        ...payload,
    } as SDJWTVCPayload;

    return new SignJWT(fullPayload as unknown as Record<string, unknown>)
        .setProtectedHeader({
            alg: 'ES256',
            typ: 'vc+sd-jwt',
            ...(options?.kid ? { kid: options.kid } : {}),
        })
        .sign(issuerPrivateKey);
}

// ─── SD-JWT VC Validation ─────────────────────────────────────────────────────

/** Accepted SD-JWT VC media types: `dc+sd-jwt` (current) and `vc+sd-jwt` (legacy). */
const SD_JWT_VC_TYPES: ReadonlySet<string> = new Set(['dc+sd-jwt', 'vc+sd-jwt']);
/** Accepted issuer signature algorithms (asymmetric only). */
export const SD_JWT_VC_ALGORITHMS = ['ES256', 'ES384', 'ES512', 'EdDSA'] as const;

/**
 * Validate an SD-JWT VC against draft-11 requirements.
 * Verifies signature and all mandatory claims.
 */
export async function validateSDJWTVC(
    sdJwtVc: string,
    issuerPublicKey: CryptoKey | JWK
): Promise<SDJWTVCValidationResult> {
    const errors: string[] = [];

    // Strip disclosures (SD-JWT format: jwt~d1~d2~)
    const parts = sdJwtVc.split('~');
    const jwtPart = parts[0];

    let payload: SDJWTVCPayload;
    try {
        const key = issuerPublicKey instanceof CryptoKey
            ? issuerPublicKey
            : await importJWK(issuerPublicKey as JWK);
        // Bypass jose's time checks — we validate exp/nbf ourselves for clear error messages.
        // API-03 / RFC 9901 + SD-JWT VC: restrict to asymmetric algorithms (no `none`, no HMAC).
        const result = await jwtVerify(jwtPart, key, {
            clockTolerance: Number.MAX_SAFE_INTEGER,
            algorithms: [...SD_JWT_VC_ALGORITHMS],
        });
        payload = result.payload as unknown as SDJWTVCPayload;
        // API-03: the protected header `typ` MUST identify an SD-JWT VC.
        const typ = result.protectedHeader.typ;
        if (typeof typ !== 'string' || !SD_JWT_VC_TYPES.has(typ.toLowerCase())) {
            return {
                ok: false,
                errors: [`Invalid typ header: expected dc+sd-jwt or vc+sd-jwt, got ${String(typ)}`],
            };
        }
    } catch (e: unknown) {
        return {
            ok: false,
            errors: [`Signature verification failed: ${e instanceof Error ? e.message : String(e)}`],
        };
    }

    // Mandatory: iss — MUST be URI
    if (!payload.iss) {
        errors.push('Missing required claim: iss');
    } else if (!isURI(payload.iss)) {
        errors.push(`iss must be a URI, got: ${payload.iss}`);
    }

    // Mandatory: vct — MUST be URI
    if (!payload.vct) {
        errors.push('Missing required claim: vct');
    } else if (!isURI(payload.vct)) {
        errors.push(`vct must be a URI, got: ${payload.vct}`);
    }

    // Mandatory: iat
    if (payload.iat === undefined || payload.iat === null) {
        errors.push('Missing required claim: iat');
    } else if (typeof payload.iat !== 'number') {
        errors.push('iat must be a number (seconds since epoch)');
    }

    // Optional but validated: exp
    const now = Math.floor(Date.now() / 1000);
    if (payload.exp !== undefined) {
        if (typeof payload.exp !== 'number') {
            errors.push('exp must be a number');
        } else if (payload.exp < now) {
            errors.push(`Credential expired at ${new Date(payload.exp * 1000).toISOString()}`);
        }
    }

    // Optional but validated: nbf
    if (payload.nbf !== undefined) {
        if (typeof payload.nbf !== 'number') {
            errors.push('nbf must be a number');
        } else if (payload.nbf > now + 30) {
            errors.push(`Credential not yet valid (nbf: ${new Date(payload.nbf * 1000).toISOString()})`);
        }
    }

    // cnf: if present, must have jwk with kty
    if (payload.cnf !== undefined) {
        if (typeof payload.cnf !== 'object' || payload.cnf === null) {
            errors.push('cnf must be an object');
        } else if (payload.cnf.jwk !== undefined) {
            if (!payload.cnf.jwk.kty) {
                errors.push('cnf.jwk must have kty');
            }
        }
    }

    // status: if present, must have status_list.idx and uri
    if (payload.status !== undefined) {
        const sl = payload.status.status_list;
        if (!sl || typeof sl.idx !== 'number' || typeof sl.uri !== 'string') {
            errors.push('status.status_list must have numeric idx and string uri');
        }
    }

    // _sd_alg: if present, must be 'sha-256'
    if (payload._sd_alg !== undefined && payload._sd_alg !== 'sha-256') {
        errors.push(`Unsupported _sd_alg: ${payload._sd_alg} (only sha-256 supported)`);
    }

    return {
        ok: errors.length === 0,
        payload: errors.length === 0 ? payload : undefined,
        errors,
    };
}

export function readSdJwtHeader(jwt: string) {
    return decodeProtectedHeader(jwt);
}

export async function createCredentialIssuanceProof(
    audience: string, nonce: string, publicJwk: JWK, privateKey: CryptoKey
): Promise<string> {
    return new SignJWT({ aud: audience, nonce, iat: Math.floor(Date.now() / 1000) })
        .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk: publicJwk })
        .sign(privateKey);
}

// ─── Key Binding JWT ──────────────────────────────────────────────────────────

/**
 * Create a Key Binding JWT (typ: kb+jwt) for SD-JWT VC presentation.
 * The holder signs over the SD-JWT hash to prove possession of the binding key.
 */
export async function createKeyBindingJWT(
    opts: {
        aud: string;
        nonce: string;
        sdJwtWithDisclosures: string;
        holderPublicJwk?: JWK;
    },
    holderPrivateKey: CryptoKey
): Promise<string> {
    const sdHash = await sha256Base64url(opts.sdJwtWithDisclosures);

    const kbPayload: KeyBindingJWTPayload = {
        aud: opts.aud,
        nonce: opts.nonce,
        iat: Math.floor(Date.now() / 1000),
        sd_hash: sdHash,
    };

    return new SignJWT(kbPayload as unknown as Record<string, unknown>)
        .setProtectedHeader({
            alg: 'ES256',
            typ: 'kb+jwt',
            ...(opts.holderPublicJwk ? { jwk: opts.holderPublicJwk } : {}),
        })
        .sign(holderPrivateKey);
}

/**
 * A KB-JWT can carry the public key for an issuer-signed thumbprint binding.
 * The key is usable only when its RFC 7638 thumbprint matches the issuer claim.
 */
export async function resolveSdJwtHolderKey(cnf: CNFClaim | undefined, kbJwt: string): Promise<JWK | undefined> {
    if (!cnf?.jkt) return cnf?.jwk;
    try {
        const { jwk } = decodeProtectedHeader(kbJwt);
        if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' ||
            typeof jwk.x !== 'string' || typeof jwk.y !== 'string' || 'd' in jwk) {
            return undefined;
        }
        const key: JWK = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
        if (await calculateJwkThumbprint(key, 'sha256') !== cnf.jkt) return undefined;
        if (cnf.jwk && await calculateJwkThumbprint(cnf.jwk, 'sha256') !== cnf.jkt) return undefined;
        return key;
    } catch {
        return undefined;
    }
}

/**
 * Validate a Key Binding JWT from a presentation.
 * Verifier calls this to confirm the holder controls the cnf key.
 */
export async function validateKeyBindingJWT(
    kbJwt: string,
    holderPublicKey: CryptoKey | JWK,
    opts: {
        expectedAud: string;
        expectedNonce: string;
        sdJwtWithDisclosures: string;
        maxAgeSeconds?: number;
    }
): Promise<KeyBindingValidationResult> {
    const errors: string[] = [];

    let payload: KeyBindingJWTPayload;
    try {
        const key = holderPublicKey instanceof CryptoKey
            ? holderPublicKey
            : await importJWK(holderPublicKey as JWK, 'ES256');
        const result = await jwtVerify(kbJwt, key, {
            typ: 'kb+jwt',
            algorithms: ['ES256'],
        });
        payload = result.payload as unknown as KeyBindingJWTPayload;
    } catch (e: unknown) {
        return {
            ok: false,
            errors: [`KB-JWT verification failed: ${e instanceof Error ? e.message : String(e)}`],
        };
    }

    // aud binding
    if (payload.aud !== opts.expectedAud) {
        errors.push(`aud mismatch: expected ${opts.expectedAud}, got ${payload.aud}`);
    }

    // nonce binding
    if (payload.nonce !== opts.expectedNonce) {
        errors.push(`nonce mismatch: expected ${opts.expectedNonce}, got ${payload.nonce}`);
    }

    // iat freshness
    const now = Math.floor(Date.now() / 1000);
    const maxAge = opts.maxAgeSeconds ?? 300; // 5 min default
    if (payload.iat === undefined || now - payload.iat > maxAge) {
        errors.push(`kb+jwt too old or missing iat (max age: ${maxAge}s)`);
    }
    if (payload.iat !== undefined && payload.iat > now + 30) {
        errors.push('kb+jwt iat is in the future');
    }

    // sd_hash binding
    const expectedHash = await sha256Base64url(opts.sdJwtWithDisclosures);
    if (payload.sd_hash !== expectedHash) {
        errors.push('sd_hash does not match SD-JWT');
    }

    return {
        ok: errors.length === 0,
        payload: errors.length === 0 ? payload : undefined,
        errors,
    };
}

// ─── CNF Key Extraction ───────────────────────────────────────────────────────

/**
 * Extract the holder public key from a validated SD-JWT VC payload's cnf claim.
 * Returns null if no cnf claim is present.
 */
export async function extractCNFPublicKey(payload: SDJWTVCPayload): Promise<CryptoKey | null> {
    if (!payload.cnf?.jwk) return null;
    return importJWK(payload.cnf.jwk) as Promise<CryptoKey>;
}

/**
 * Build a cnf claim from a holder CryptoKey (for issuance).
 */
export async function buildCNFClaim(holderPublicKey: CryptoKey): Promise<CNFClaim> {
    const jwk = await exportJWK(holderPublicKey);
    return { jwk };
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function isURI(value: string): boolean {
    try {
        new URL(value);
        return true;
    } catch {
        // Also accept did: URIs (not standard URLs)
        return value.startsWith('did:') || value.startsWith('urn:');
    }
}

function validateIssuerClaims(payload: Partial<SDJWTVCPayload>): void {
    if (!payload.iss) throw new Error('SD-JWT VC: iss is required');
    if (!payload.vct) throw new Error('SD-JWT VC: vct is required');
    if (payload.iat === undefined) throw new Error('SD-JWT VC: iat is required');
    if (!isURI(payload.iss)) throw new Error(`SD-JWT VC: iss must be a URI, got ${payload.iss}`);
    if (!isURI(payload.vct)) throw new Error(`SD-JWT VC: vct must be a URI, got ${payload.vct}`);
}

// ─── SD-JWT Disclosure Generator ─────────────────────────────────────────────

function base64urlEncode(bytes: Uint8Array): string {
    let bin = '';
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Build SD-JWT selective-disclosure entries per IETF SD-JWT: for each claim a
 * salted `[salt, name, value]` disclosure and its base64url(sha256) digest.
 * The issuer puts `_sd` in the payload (claim omitted from the clear) and hands
 * the holder the `disclosures`.
 */
export async function createSDJWTDisclosures(
    claims: Record<string, unknown>
): Promise<{ _sd: string[]; disclosures: string[] }> {
    const _sd: string[] = [];
    const disclosures: string[] = [];
    for (const [name, value] of Object.entries(claims)) {
        const salt = base64urlEncode(crypto.getRandomValues(new Uint8Array(16)));
        const disclosure = base64urlEncode(new TextEncoder().encode(JSON.stringify([salt, name, value])));
        disclosures.push(disclosure);
        _sd.push(await sha256Base64url(disclosure));
    }
    return { _sd, disclosures };
}

/**
 * Verifier-side complement of `createSDJWTDisclosures`: decode presented
 * disclosure strings and return the claims they reveal, ONLY for disclosures
 * whose SHA-256 digest is present in the issuer-signed `_sd` array. Any
 * malformed, unmatched or duplicate disclosure rejects the whole set
 * (RFC 9901 §7.1), so a holder cannot inject or smuggle claims.
 *
 * Delimiters and the KB-JWT must already have been removed by the caller.
 * This deliberately supports only the flat three-element disclosure form.
 */
export async function extractDisclosedClaimsStrict(
    disclosures: string[],
    sdDigests: string[]
): Promise<Record<string, unknown>> {
    const allowed = new Set(sdDigests);
    const seenDigests = new Set<string>();
    const claims: Record<string, unknown> = Object.create(null);
    for (const disclosure of disclosures) {
        if (!/^[A-Za-z0-9_-]+$/.test(disclosure) || disclosure.length % 4 === 1) {
            throw new Error('Invalid SD-JWT disclosure');
        }
        const digest = await sha256Base64url(disclosure);
        if (!allowed.has(digest) || seenDigests.has(digest)) {
            throw new Error('Invalid SD-JWT disclosure');
        }
        seenDigests.add(digest);
        try {
            const bytes = Uint8Array.from(
                atob(disclosure.replace(/-/g, '+').replace(/_/g, '/')),
                (character) => character.charCodeAt(0)
            );
            if (base64urlEncode(bytes) !== disclosure) throw new Error('non-canonical');
            const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
            if (!Array.isArray(value) || value.length !== 3 ||
                typeof value[0] !== 'string' || typeof value[1] !== 'string' ||
                ['_sd', '...', '__proto__', 'constructor', 'prototype'].includes(value[1]) ||
                Object.prototype.hasOwnProperty.call(claims, value[1])) {
                throw new Error('invalid shape');
            }
            claims[value[1]] = value[2];
        } catch {
            throw new Error('Invalid SD-JWT disclosure');
        }
    }
    return claims;
}

// ─── SD-JWT VC Presentation (holder, no issuer key) ──────────────────────────

/**
 * Present a pre-issued SD-JWT VC by selecting only the requested disclosures
 * and appending a Key Binding JWT. The issuer JWT (and its signature) is left
 * completely untouched — no re-issuance occurs.
 *
 * @param sdJwtVc             Stored SD-JWT string: `issuerJwt~disc~...~[kbJwt]`
 * @param requestedClaimNames Claim names to disclose (others are dropped)
 * @param holderPrivateKey    Holder's private key for KB-JWT signing
 * @param opts                `aud` and `nonce` for the KB-JWT
 * @returns vpToken (SD-JWT presentation) and a map of the disclosed claim values
 */
export async function buildSdJwtPresentation(
    sdJwtVc: string,
    requestedClaimNames: string[],
    holderPrivateKey: CryptoKey,
    opts: { aud: string; nonce: string; holderPublicJwk?: JWK }
): Promise<{ vpToken: string; disclosedClaims: Record<string, unknown> }> {
    const segments = sdJwtVc.split('~');
    const issuerJwt = segments[0];
    // middle segments are disclosures; trailing '' (from the final '~') and any KB-JWT are ignored
    const allDisclosures = segments.slice(1).filter((s) => s.length > 0 && !s.includes('.'));
    const requested = new Set(requestedClaimNames);
    const selected: string[] = [];
    const disclosedClaims: Record<string, unknown> = {};
    for (const d of allDisclosures) {
        let decoded: [string, string, unknown];
        try {
            decoded = JSON.parse(
                new TextDecoder().decode(
                    Uint8Array.from(atob(d.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))
                )
            );
        } catch {
            continue;
        }
        const [, name, value] = decoded;
        if (requested.has(name)) {
            selected.push(d);
            disclosedClaims[name] = value;
        }
    }
    const presented = selected.length > 0 ? `${issuerJwt}~${selected.join('~')}~` : `${issuerJwt}~`;
    const kbJwt = await createKeyBindingJWT(
        { ...opts, sdJwtWithDisclosures: presented },
        holderPrivateKey
    );
    return { vpToken: `${presented}${kbJwt}`, disclosedClaims };
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

async function sha256Base64url(input: string): Promise<string> {
    const data = new TextEncoder().encode(input);
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    const hashArray = new Uint8Array(hashBuffer);
    // base64url encode
    const b64 = btoa(String.fromCharCode(...hashArray));
    return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}
