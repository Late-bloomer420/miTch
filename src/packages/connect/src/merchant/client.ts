import type { AskMIConnectPolicyId } from '../core/types.js';

export interface MerchantClientOptions {
  /** Trusted HTTPS origin of the Connect Worker; never take this from a browser request. */
  baseUrl: string;
  /** Server-side only. Never render, log, or include in a Wallet handoff. */
  token: string;
  /** Pin a dedicated receipt signer out of band. */
  receiptKey: CryptoKey;
  receiptKeyId: string;
  fetchFn?: typeof fetch;
}

export interface MerchantHandoff {
  sessionId: string;
  expiresAt: string;
  walletUrl: string;
}

export interface VerifiedMerchantReceipt {
  verified: true;
  receipt_hash: string;
  receipt_jws: string;
}

export type MerchantReceiptResult =
  | { status: 'ready'; receipt: VerifiedMerchantReceipt }
  | { status: 'rate_limited'; retryAfterSeconds: number | null }
  | {
      status:
        | 'pending'
        | 'terminal'
        | 'expired'
        | 'not_found'
        | 'unauthorized'
        | 'unavailable'
        | 'invalid_receipt';
    };

const ID = /^askmi_sess_[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const HASH = /^[A-Za-z0-9_-]{43}$/;
const KEY_ID = /^[A-Za-z0-9._-]{1,64}$/;
const MERCHANT_TOKEN = /^[A-Za-z0-9_-]{1,48}\.[A-Za-z0-9_-]{43}$/;

function record(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function exactKeys(value: Record<string, unknown>, fields: string[]) {
  return (
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.prototype.hasOwnProperty.call(value, field))
  );
}

function httpsUrl(value: string) {
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password) throw new Error('HTTPS required');
  return url;
}

function bytes(value: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Invalid base64url');
  return Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
}

function part(value: string) {
  return record(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes(value))));
}

async function verifyReceipt(
  data: unknown,
  key: CryptoKey,
  kid: string
): Promise<VerifiedMerchantReceipt | null> {
  const row = record(data);
  if (
    !row ||
    !exactKeys(row, ['verified', 'receipt_hash', 'receipt_jws']) ||
    row.verified !== true ||
    typeof row.receipt_hash !== 'string' ||
    !HASH.test(row.receipt_hash) ||
    typeof row.receipt_jws !== 'string' ||
    row.receipt_jws.length > 1024
  )
    return null;

  try {
    const pieces = row.receipt_jws.split('.');
    if (pieces.length !== 3) return null;
    const [headerPart, bodyPart, signature] = pieces;
    const header = part(headerPart);
    const body = part(bodyPart);
    if (
      !header ||
      !exactKeys(header, ['alg', 'typ', 'kid']) ||
      header.alg !== 'ES256' ||
      header.typ !== 'askmi-decision-receipt+jwt' ||
      header.kid !== kid ||
      !body ||
      !exactKeys(body, ['verified', 'receipt_hash']) ||
      body.verified !== true ||
      body.receipt_hash !== row.receipt_hash
    )
      return null;
    const sig = bytes(signature);
    const valid =
      sig.byteLength === 64 &&
      (await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        key,
        sig,
        new TextEncoder().encode(headerPart + '.' + bodyPart)
      ));
    return valid
      ? { verified: true, receipt_hash: row.receipt_hash, receipt_jws: row.receipt_jws }
      : null;
  } catch {
    return null;
  }
}

/** Server-side adapter for the existing Connect create-session route and merchant receipt retrieval. */
export function createMerchantReceiptClient(options: MerchantClientOptions) {
  if (typeof window !== 'undefined') throw new Error('Merchant receipt client is server-only');
  const base = httpsUrl(options.baseUrl);
  const { token, receiptKey, receiptKeyId, fetchFn = fetch } = options;
  const algorithm = receiptKey.algorithm as EcKeyAlgorithm;
  if (
    base.pathname !== '/' ||
    base.search ||
    base.hash ||
    !MERCHANT_TOKEN.test(token) ||
    !KEY_ID.test(receiptKeyId) ||
    receiptKey.type !== 'public' ||
    !receiptKey.usages.includes('verify') ||
    algorithm.name !== 'ECDSA' ||
    algorithm.namedCurve !== 'P-256'
  ) {
    throw new Error('Invalid merchant receipt client configuration');
  }

  const request = (path: string, method: 'GET' | 'POST', payload?: string) =>
    fetchFn(new URL(path, base), {
      method,
      redirect: 'error',
      credentials: 'omit',
      cache: 'no-store',
      headers: {
        Accept: 'application/json',
        Authorization: 'Bearer ' + token,
        ...(payload === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      ...(payload === undefined ? {} : { body: payload }),
    });

  return {
    async createSession(
      policyId: AskMIConnectPolicyId = 'age-over-18-v1'
    ): Promise<MerchantHandoff> {
      try {
        const response = await request(
          '/askmi/connect/sessions',
          'POST',
          JSON.stringify({ policyId })
        );
        if (response.status !== 201) throw new Error();
        const body = record(await response.json());
        const handoff = record(body?.handoff);
        if (
          !body ||
          body.merchantReceipt !== true ||
          typeof body.sessionId !== 'string' ||
          !ID.test(body.sessionId) ||
          typeof body.expiresAt !== 'string' ||
          !Number.isFinite(Date.parse(body.expiresAt)) ||
          typeof handoff?.url !== 'string'
        )
          throw new Error();
        return {
          sessionId: body.sessionId,
          expiresAt: body.expiresAt,
          walletUrl: httpsUrl(handoff.url).href,
        };
      } catch {
        throw new Error('Merchant session could not be created');
      }
    },
    async getReceipt(sessionId: string): Promise<MerchantReceiptResult> {
      if (!ID.test(sessionId)) return { status: 'not_found' };
      let response: Response;
      try {
        response = await request('/askmi/connect/sessions/' + sessionId + '/receipt', 'GET');
      } catch {
        return { status: 'unavailable' };
      }
      switch (response.status) {
        case 200: {
          const receipt = await verifyReceipt(
            await response.json().catch(() => null),
            receiptKey,
            receiptKeyId
          );
          return receipt ? { status: 'ready', receipt } : { status: 'invalid_receipt' };
        }
        case 202:
          return { status: 'pending' };
        case 401:
          return { status: 'unauthorized' };
        case 404:
          return { status: 'not_found' };
        case 409:
          return { status: 'terminal' };
        case 410:
          return { status: 'expired' };
        case 429: {
          const value = response.headers.get('retry-after') ?? '';
          return {
            status: 'rate_limited',
            retryAfterSeconds: /^[0-9]{1,6}$/.test(value) ? Number(value) : null,
          };
        }
        default:
          return { status: 'unavailable' };
      }
    },
  };
}
