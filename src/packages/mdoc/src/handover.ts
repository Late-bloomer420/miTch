/**
 * @module @askmi/mdoc/handover
 *
 * SessionTranscript and Handover for mdoc presentations over OpenID4VP 1.0 (Final, 9 July 2025),
 * Appendix B.2.6. Library functions only: no wallet or verifier flow calls them yet. The proximity
 * path is a simulation and passes the constant transcript [null, null, null]. Per B.2.6.1/B.2.6.2 the ISO/IEC 18013-5 §9.1.5.1 SessionTranscript is used with
 * DeviceEngagementBytes = null, EReaderKeyBytes = null and Handover = the structure below.
 *
 *   OpenID4VPHandover      = ["OpenID4VPHandover", sha256(CBOR([clientId, nonce, jwkThumbprint, responseUri]))]
 *   OpenID4VPDCAPIHandover = ["OpenID4VPDCAPIHandover", sha256(CBOR([origin, nonce, jwkThumbprint]))]
 *
 * jwkThumbprint is the RFC 7638 SHA-256 thumbprint of the Verifier's response-encryption key when
 * the response is encrypted (direct_post.jwt / dc_api.jwt), otherwise null.
 */

import { encode } from './cbor.js';
import type { SessionTranscript } from './mdoc-types.js';

export interface OpenID4VPHandoverParams {
  /** client_id including any Client Identifier Prefix */
  clientId: string;
  /** nonce request parameter */
  nonce: string;
  /** redirect_uri or response_uri, depending on the Response Mode */
  responseUri: string;
  /** RFC 7638 SHA-256 JWK thumbprint of the Verifier's encryption key; null if unencrypted */
  jwkThumbprint?: Uint8Array | null;
}

export interface OpenID4VPDCAPIHandoverParams {
  /** Origin of the request, without the "origin:" prefix */
  origin: string;
  nonce: string;
  jwkThumbprint?: Uint8Array | null;
}

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  return new Uint8Array(await crypto.subtle.digest('SHA-256', copy.buffer));
}

function requireNonEmpty(name: string, value: string): void {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(`OpenID4VP handover: ${name} must be a non-empty string`);
  }
}

function checkThumbprint(jwkThumbprint: Uint8Array | null | undefined): Uint8Array | null {
  if (jwkThumbprint === undefined || jwkThumbprint === null) return null;
  if (!(jwkThumbprint instanceof Uint8Array) || jwkThumbprint.length !== 32) {
    throw new Error('OpenID4VP handover: jwkThumbprint must be a 32-byte SHA-256 thumbprint or null');
  }
  return jwkThumbprint;
}

/** OpenID4VP 1.0 §B.2.6.1 (redirect-based invocation). */
export async function buildOpenID4VPHandover(params: OpenID4VPHandoverParams): Promise<unknown[]> {
  requireNonEmpty('clientId', params.clientId);
  requireNonEmpty('nonce', params.nonce);
  requireNonEmpty('responseUri', params.responseUri);
  const info = [params.clientId, params.nonce, checkThumbprint(params.jwkThumbprint), params.responseUri];
  return ['OpenID4VPHandover', await sha256(encode(info))];
}

/** OpenID4VP 1.0 §B.2.6.2 (Digital Credentials API invocation). */
export async function buildOpenID4VPDCAPIHandover(
  params: OpenID4VPDCAPIHandoverParams,
): Promise<unknown[]> {
  requireNonEmpty('origin', params.origin);
  requireNonEmpty('nonce', params.nonce);
  if (params.origin.startsWith('origin:')) {
    throw new Error('OpenID4VP handover: origin must not carry the "origin:" prefix');
  }
  const info = [params.origin, params.nonce, checkThumbprint(params.jwkThumbprint)];
  return ['OpenID4VPDCAPIHandover', await sha256(encode(info))];
}

/** SessionTranscript for OpenID4VP: [null, null, Handover]. */
export function openID4VPSessionTranscript(handover: unknown[]): SessionTranscript {
  return [null, null, handover];
}
