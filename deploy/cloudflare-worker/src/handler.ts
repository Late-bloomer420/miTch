import { authenticateSandboxMerchant } from './merchant-auth';
import {
  createAskMIConnect,
  type AskMIConnectErrorCode,
  type AskMIConnectSession,
} from '@askmi/connect';
import { verifySdJwtPresentationWebCrypto } from './webcrypto-sdjwt';
import { prepareDecisionReceipt } from './decision-receipt';
import {
  ACTIVE_ISSUER_KID,
  AGE_VCT,
  buildDidDocument,
  buildJwksResponse,
  buildStatusListCredential,
  checkStatusIndex,
  hasIssuerSecretConfigured,
  issueDemoSdJwtCredential,
  loadIssuerKeysFromSecret,
  type DemoCredentialProfile,
} from './issuer';
import {
  DurableObjectAskMIConnectSessionStore,
  hasSessionStoreBinding,
  type DurableObjectNamespaceLike,
  type StoredFailureRecord,
  type WorkerFailureClass,
  type WorkerOutcome,
} from './session-do';

export interface WorkerVersionMetadata {
  id?: string;
  tag?: string;
  timestamp?: string;
}

export interface RateLimiterBinding {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface WorkerEnv {
  SESSION_STORE?: DurableObjectNamespaceLike;
  ISSUER_PRIVATE_JWK?: string;
  DECISION_RECEIPTS?: string;
  SANDBOX_MERCHANT_SECRETS?: string;
  RECEIPT_PRIVATE_JWK?: string;
  RECEIPT_KEY_ID?: string;
  RATE_LIMITER?: RateLimiterBinding;
  PUBLIC_BASE_URL?: string;
  WALLET_BASE_URL?: string;
  CORS_ALLOWED_ORIGINS?: string;
  CF_VERSION_METADATA?: WorkerVersionMetadata;
}

const DEFAULT_PUBLIC_BASE_URL = 'https://askmi-live-api.askmi.workers.dev';
const DEFAULT_WALLET_BASE_URL = 'https://askmi-wallet.pages.dev/';
const LEGACY_WALLET_BASE_URL = 'https://late-bloomer420.github.io/miTch/wallet/';
const PUBLIC_DEMO_POLICY = 'age-over-18-v1';
const MAX_JSON_BODY_BYTES = 64 * 1024;

// Production default CORS allowlist: marketing site + Worker self-origin.
// The configured `WALLET_BASE_URL` origin is added automatically in `allowedOriginsSet`,
// so changing the hosted wallet domain stays a single-line config update.
// Localhost origins are excluded by default (finding S9); enable locally via CORS_ALLOWED_ORIGINS.
const DEFAULT_ALLOWED_ORIGINS = [
  'https://late-bloomer420.github.io',
  'https://askmi-live-api.askmi.workers.dev',
];

function trimTrailingSlashes(url: string): string {
  let end = url.length;
  while (end > 0 && url.charCodeAt(end - 1) === 47) end--;
  return url.slice(0, end);
}

function didWebFromBaseUrl(baseUrl: string): string {
  const parsed = new URL(baseUrl);
  const encodedHost = parsed.port ? `${parsed.hostname}%3A${parsed.port}` : parsed.hostname;
  return `did:web:${encodedHost}`;
}

function allowedOriginsSet(env: WorkerEnv): Set<string> {
  const set = new Set(DEFAULT_ALLOWED_ORIGINS);
  const walletUrl = env.WALLET_BASE_URL || DEFAULT_WALLET_BASE_URL;
  try {
    const parsedWallet = new URL(walletUrl);
    if (parsedWallet.protocol === 'https:') {
      set.add(parsedWallet.origin);
    }
  } catch {
    // Ignore malformed WALLET_BASE_URL; fail closed (origin not added).
  }
  if (env.CORS_ALLOWED_ORIGINS) {
    for (const entry of env.CORS_ALLOWED_ORIGINS.split(',')) {
      const trimmed = entry.trim();
      if (trimmed) set.add(trimmed);
    }
  }
  return set;
}

function corsHeadersFor(origin: string | null, allowed: Set<string>): Record<string, string> {
  const base: Record<string, string> = {
    Vary: 'Origin',
    'X-Content-Type-Options': 'nosniff',
  };
  if (origin && allowed.has(origin)) {
    base['Access-Control-Allow-Origin'] = origin;
    base['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS';
    base['Access-Control-Allow-Headers'] = 'Content-Type, X-Correlation-Id, X-AskMI-Session-Id';
    base['Access-Control-Max-Age'] = '600';
  }
  return base;
}

function jsonResponse(
  body: unknown,
  status: number,
  corsHeaders: Record<string, string>,
  extraHeaders: Record<string, string> = {}
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...corsHeaders,
      ...extraHeaders,
    },
  });
}

async function readBoundedJson(
  request: Request
): Promise<
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; status: number; code: string; message: string }
> {
  const contentLength = request.headers.get('content-length');
  if (contentLength && Number(contentLength) > MAX_JSON_BODY_BYTES) {
    return {
      ok: false,
      status: 413,
      code: 'PAYLOAD_TOO_LARGE',
      message: 'Request body exceeds 64 KB limit.',
    };
  }
  const reader = request.body?.getReader();
  if (!reader) return { ok: true, data: {} };

  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_JSON_BODY_BYTES) {
      await reader.cancel();
      return {
        ok: false,
        status: 413,
        code: 'PAYLOAD_TOO_LARGE',
        message: 'Request body exceeds 64 KB limit.',
      };
    }
    chunks.push(value);
  }
  if (total === 0) return { ok: true, data: {} };
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    const parsed = JSON.parse(new TextDecoder().decode(merged)) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return {
        ok: false,
        status: 400,
        code: 'INVALID_JSON',
        message: 'Request body must be a JSON object.',
      };
    }
    return { ok: true, data: parsed as Record<string, unknown> };
  } catch {
    return {
      ok: false,
      status: 400,
      code: 'INVALID_JSON',
      message: 'Malformed JSON body.',
    };
  }
}

function httpStatusFor(code: AskMIConnectErrorCode | 'USER_CANCELLED'): number {
  switch (code) {
    case 'UNKNOWN_POLICY':
    case 'MALFORMED_PRESENTATION':
    case 'SIMULATED_ROUTE_REJECTED':
      return 400;
    case 'WRONG_AUDIENCE':
    case 'WRONG_NONCE':
    case 'UNTRUSTED_ISSUER':
    case 'SIGNATURE_INVALID':
    case 'INSUFFICIENT_CLAIMS':
    case 'POLICY_DENIED':
    case 'USER_CANCELLED':
      return 403;
    case 'UNKNOWN_SESSION':
      return 404;
    case 'SESSION_TERMINAL':
    case 'REPLAY_DETECTED':
      return 409;
    case 'SESSION_EXPIRED':
      return 410;
    case 'ISSUER_RESOLUTION_FAILED':
      return 503;
    case 'INTERNAL_ERROR':
      return 500;
  }
}

function outcomeFor(
  session: AskMIConnectSession,
  failureClass?: WorkerFailureClass
): WorkerOutcome | undefined {
  if (session.status === 'verified') {
    return session.result?.eligible === true ? 'CONFIRMED' : 'UNVERIFIABLE';
  }
  if (session.status === 'expired') return 'UNVERIFIABLE';
  if (session.status === 'failed') {
    return failureClass ?? 'UNVERIFIABLE';
  }
  return undefined;
}

function sessionResponseBody(
  session: AskMIConnectSession,
  failure?: StoredFailureRecord
): Record<string, unknown> {
  const failureClass = failure?.failureClass;
  const base: Record<string, unknown> = {
    sessionId: session.sessionId,
    status: session.status,
    expiresAt: session.expiresAt,
    policy: { id: session.policyId, version: session.policyVersion },
  };
  const outcome = outcomeFor(session, failureClass);
  if (outcome !== undefined) base.outcome = outcome;
  if (session.status === 'verified') {
    base.result = session.result;
    base.verification = session.verification;
    base.provenance = session.provenance;
  } else if (session.status === 'failed') {
    const category = failureClass ?? 'UNVERIFIABLE';
    const code =
      failure?.errorCode ??
      (category === 'CANCELLED' ? 'USER_CANCELLED' : (session.errorCode ?? 'INTERNAL_ERROR'));
    base.failureClass = category;
    base.error = {
      code,
      category,
      ...(failure?.errorMessage ? { message: failure.errorMessage } : {}),
    };
  }
  return base;
}

export type WorkerRouteTemplate =
  | '/'
  | '/health'
  | '/.well-known/openid-credential-issuer'
  | '/.well-known/jwks.json'
  | '/.well-known/did.json'
  | '/status-list/1'
  | '/v1/eudi-lotl.json'
  | '/credential'
  | '/askmi/connect/sessions'
  | '/askmi/connect/sessions/:id'
  | '/askmi/connect/sessions/:id/request'
  | '/askmi/connect/sessions/:id/opened'
  | '/askmi/connect/sessions/:id/presentation'
  | '/askmi/connect/sessions/:id/cancel'
  | '/askmi/connect/sessions/:id/receipt'
  | '<unmatched>';

type AllowedLogMethod = 'GET' | 'POST' | 'OPTIONS' | 'OTHER';

export type UnhandledErrorClass =
  | 'SYNTAX_ERROR'
  | 'TYPE_ERROR'
  | 'RANGE_ERROR'
  | 'DOM_EXCEPTION'
  | 'INTERNAL_ERROR';

const STATIC_ROUTES: ReadonlySet<WorkerRouteTemplate> = new Set([
  '/',
  '/health',
  '/.well-known/openid-credential-issuer',
  '/.well-known/jwks.json',
  '/.well-known/did.json',
  '/status-list/1',
  '/v1/eudi-lotl.json',
  '/credential',
  '/askmi/connect/sessions',
]);

export function routeTemplateFor(pathname: string): WorkerRouteTemplate {
  if (STATIC_ROUTES.has(pathname as WorkerRouteTemplate)) {
    return pathname as WorkerRouteTemplate;
  }
  const sessionMatch =
    /^\/askmi\/connect\/sessions\/[^/]+(?:\/(request|opened|presentation|cancel|receipt))?$/.exec(pathname);
  if (sessionMatch) {
    const sub = sessionMatch[1];
    if (sub === 'request') return '/askmi/connect/sessions/:id/request';
    if (sub === 'opened') return '/askmi/connect/sessions/:id/opened';
    if (sub === 'presentation') return '/askmi/connect/sessions/:id/presentation';
    if (sub === 'receipt') return '/askmi/connect/sessions/:id/receipt';
    if (sub === 'cancel') return '/askmi/connect/sessions/:id/cancel';
    return '/askmi/connect/sessions/:id';
  }
  return '<unmatched>';
}

function logMethodFor(method: string): AllowedLogMethod {
  if (method === 'GET' || method === 'POST' || method === 'OPTIONS') return method;
  return 'OTHER';
}

export function safeRouteFromRequestUrl(requestUrl: string): WorkerRouteTemplate {
  try {
    return routeTemplateFor(new URL(requestUrl).pathname);
  } catch {
    return '<unmatched>';
  }
}

export function classifyUnhandledError(err: unknown): UnhandledErrorClass {
  if (err instanceof SyntaxError) return 'SYNTAX_ERROR';
  if (err instanceof TypeError) return 'TYPE_ERROR';
  if (err instanceof RangeError) return 'RANGE_ERROR';
  if (typeof DOMException !== 'undefined' && err instanceof DOMException) return 'DOM_EXCEPTION';
  return 'INTERNAL_ERROR';
}

const ALLOWED_CREDENTIAL_FIELDS: ReadonlySet<string> = new Set([
  'proof',
  'profile',
  'policyId',
  'credential_definition',
]);
const ALLOWED_PROFILES: ReadonlySet<DemoCredentialProfile> = new Set(['adult', 'minor', 'revoked']);
const CONNECT_NOT_ELIGIBLE_MESSAGE = 'Policy evaluated the presented claims as not eligible.';
const VALID_SESSION_ID_RE =
  /^askmi_sess_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function isValidSessionId(sessionId: string): boolean {
  return VALID_SESSION_ID_RE.test(sessionId);
}

function isValidCredentialDefinition(value: unknown): boolean {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record);
  if (keys.length !== 1 || keys[0] !== 'type') return false;
  if (!Array.isArray(record.type) || record.type.length !== 2) return false;
  return record.type[0] === 'VerifiableCredential' && record.type[1] === 'AgeCredential';
}

function logEvent(fields: {
  event: string;
  method: AllowedLogMethod;
  path: WorkerRouteTemplate;
  status: number;
  outcome?: string;
  errorCode?: string;
}): void {
  // Positive-list structured JSON logging — route templates & fixed codes only (never client IP/PII).
  console.log(JSON.stringify({ ts: new Date().toISOString(), ...fields }));
}

// On Cloudflare Workers edge requests, CF-Connecting-IP is always set by Cloudflare.
// If absent (e.g. local/test harnesses), requests share the single fallback counter
// 'missing-client-ip' rather than bypassing the limiter.
function clientIpKeyFor(request: Request): string {
  const cfIp = request.headers.get('cf-connecting-ip')?.trim();
  return cfIp && cfIp.length > 0 ? cfIp : 'missing-client-ip';
}

async function checkRateLimit(
  request: Request,
  env: WorkerEnv,
  route: '/credential' | '/askmi/connect/sessions' | '/askmi/connect/sessions/:id/receipt'
): Promise<
  | { ok: true }
  | { ok: false; status: 429; code: 'rate_limit_exceeded' }
  | { ok: false; status: 503; code: 'rate_limiter_unavailable' }
> {
  const method = route === '/askmi/connect/sessions/:id/receipt' ? 'GET' : 'POST';
  if (!env.RATE_LIMITER || typeof env.RATE_LIMITER.limit !== 'function') {
    logEvent({
      event: 'rate_limiter_unavailable',
      method,
      path: route,
      status: 503,
      errorCode: 'rate_limiter_unavailable',
    });
    return { ok: false, status: 503, code: 'rate_limiter_unavailable' };
  }
  try {
    const { success } = await env.RATE_LIMITER.limit({
      key: method === 'GET' ? 'merchant-receipt:' + clientIpKeyFor(request) : clientIpKeyFor(request),
    });
    if (!success) {
      logEvent({
        event: 'rate_limit_exceeded',
        method,
        path: route,
        status: 429,
        errorCode: 'rate_limit_exceeded',
      });
      return { ok: false, status: 429, code: 'rate_limit_exceeded' };
    }
    return { ok: true };
  } catch {
    logEvent({
      event: 'rate_limiter_unavailable',
      method,
      path: route,
      status: 503,
      errorCode: 'rate_limiter_unavailable',
    });
    return { ok: false, status: 503, code: 'rate_limiter_unavailable' };
  }
}

export async function handleWorkerRequest(
  request: Request,
  env: WorkerEnv,
  options?: { now?: () => number }
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const routeTemplate = routeTemplateFor(path);
  const origin = request.headers.get('Origin');
  const allowedOrigins = allowedOriginsSet(env);
  const corsHeaders = corsHeadersFor(origin, allowedOrigins);
  const noStore = { 'Cache-Control': 'no-store' };

  // Fail-closed CORS check for cross-origin browser requests
  if (origin && !allowedOrigins.has(origin)) {
    logEvent({
      event: 'cors_denied',
      method: logMethodFor(request.method),
      path: routeTemplate,
      status: 403,
    });
    return jsonResponse({ ok: false, error: 'CORS_ORIGIN_DENIED' }, 403, {
      Vary: 'Origin',
      'X-Content-Type-Options': 'nosniff',
    });
  }

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  const baseUrl = trimTrailingSlashes(env.PUBLIC_BASE_URL || DEFAULT_PUBLIC_BASE_URL);
  const walletBaseUrl = env.WALLET_BASE_URL || DEFAULT_WALLET_BASE_URL;
  const issuerDid = didWebFromBaseUrl(baseUrl);
  const verifierDid = `${issuerDid}:verifier`;

  // ── Public Metadata & Health Endpoints ──────────────────────────────────────
  if (request.method === 'GET' && (path === '/' || path === '/health')) {
    const body = {
      status: 'ok',
      service: 'askmi-live-api',
      runtime: 'cloudflare-workers',
      mode: 'live-crypto-mock-issuer',
      notice:
        'ECDSA P-256 SD-JWT + Key-Binding JWT verification on Cloudflare Edge using a demo mock issuer (not a national eID).',
      issuerDid,
      verifierDid,
      issuerKey: hasIssuerSecretConfigured(env.ISSUER_PRIVATE_JWK) ? 'configured' : 'missing',
      sessionStore: hasSessionStoreBinding(env.SESSION_STORE) ? 'configured' : 'missing',
      publicDemo: { policyId: PUBLIC_DEMO_POLICY, walletBaseUrl },
      deployment: {
        versionId: env.CF_VERSION_METADATA?.id ?? null,
        tag: env.CF_VERSION_METADATA?.tag || null,
        timestamp: env.CF_VERSION_METADATA?.timestamp ?? null,
      },
      endpoints: {
        jwks: `${baseUrl}/.well-known/jwks.json`,
        didDocument: `${baseUrl}/.well-known/did.json`,
        statusList: `${baseUrl}/status-list/1`,
        issueCredential: `${baseUrl}/credential`,
        connectSessions: `${baseUrl}/askmi/connect/sessions`,
      },
    };
    return jsonResponse(body, 200, corsHeaders, noStore);
  }

  if (request.method === 'GET' && path === '/.well-known/openid-credential-issuer') {
    return jsonResponse(
      {
        credential_issuer: baseUrl,
        credential_endpoint: `${baseUrl}/credential`,
        jwks_uri: `${baseUrl}/.well-known/jwks.json`,
        credentials_supported: [
          {
            id: 'AgeCredential',
            format: 'vc+sd-jwt',
            vct: AGE_VCT,
            cryptographic_binding_methods_supported: ['jwk'],
            credential_signing_alg_values_supported: ['ES256'],
          },
        ],
      },
      200,
      corsHeaders
    );
  }

  if (request.method === 'GET' && path === '/.well-known/jwks.json') {
    const jwks = await buildJwksResponse(env.ISSUER_PRIVATE_JWK);
    if (!jwks.ok) {
      logEvent({
        event: 'issuer_key_unavailable',
        method: 'GET',
        path: '/.well-known/jwks.json',
        status: 503,
        errorCode: jwks.code,
      });
      return jsonResponse(
        { error: jwks.code, message: 'Issuer key unavailable.' },
        503,
        corsHeaders,
        noStore
      );
    }
    return jsonResponse(jwks.body, 200, corsHeaders, { 'Cache-Control': 'public, max-age=300' });
  }

  if (request.method === 'GET' && path === '/.well-known/did.json') {
    const didDoc = await buildDidDocument(issuerDid, env.ISSUER_PRIVATE_JWK);
    if (!didDoc.ok) {
      logEvent({
        event: 'issuer_key_unavailable',
        method: 'GET',
        path: '/.well-known/did.json',
        status: 503,
        errorCode: didDoc.code,
      });
      return jsonResponse(
        { error: didDoc.code, message: 'Issuer key unavailable.' },
        503,
        corsHeaders,
        noStore
      );
    }
    return jsonResponse(didDoc.body, 200, corsHeaders, { 'Cache-Control': 'public, max-age=300' });
  }

  if (request.method === 'GET' && path === '/status-list/1') {
    return jsonResponse(buildStatusListCredential(baseUrl, issuerDid), 200, corsHeaders, {
      'Cache-Control': 'public, max-age=60',
    });
  }

  if (request.method === 'GET' && path === '/v1/eudi-lotl.json') {
    return jsonResponse(
      {
        version: '1.0',
        issuedAt: new Date().toISOString(),
        issuers: [
          {
            did: issuerDid,
            name: 'AskMI Live Cloudflare Edge Issuer (Self-Asserted / Demo-Signed)',
            status: 'ACTIVE',
            trustLevel: 'HIGH',
            jwksUri: `${baseUrl}/.well-known/jwks.json`,
            credentialTypes: ['AgeCredential', AGE_VCT],
          },
        ],
      },
      200,
      corsHeaders,
      { 'Cache-Control': 'public, max-age=300' }
    );
  }

  // ── ES256 SD-JWT VC Issuance (Holder-Bound) ─────────────────────────────────
  if (request.method === 'POST' && path === '/credential') {
    const rate = await checkRateLimit(request, env, '/credential');
    if (!rate.ok) {
      return jsonResponse(
        {
          error: rate.code,
          message:
            rate.status === 429 ? 'Rate limit exceeded. Retry later.' : 'Rate limiter unavailable.',
        },
        rate.status,
        corsHeaders,
        rate.status === 429 ? { ...noStore, 'Retry-After': '60' } : noStore
      );
    }

    const parsed = await readBoundedJson(request);
    if (!parsed.ok) {
      return jsonResponse(
        { error: parsed.code, message: parsed.message },
        parsed.status,
        corsHeaders,
        noStore
      );
    }

    const unknownField = Object.keys(parsed.data).find((k) => !ALLOWED_CREDENTIAL_FIELDS.has(k));
    if (unknownField !== undefined) {
      logEvent({
        event: 'issue_rejected',
        method: 'POST',
        path: '/credential',
        status: 400,
        errorCode: 'unknown_field',
      });
      return jsonResponse(
        { error: 'unknown_field', message: 'Request contains an unsupported field.' },
        400,
        corsHeaders,
        noStore
      );
    }

    if (
      parsed.data.credential_definition !== undefined &&
      !isValidCredentialDefinition(parsed.data.credential_definition)
    ) {
      logEvent({
        event: 'issue_rejected',
        method: 'POST',
        path: '/credential',
        status: 400,
        errorCode: 'invalid_credential_definition',
      });
      return jsonResponse(
        {
          error: 'invalid_credential_definition',
          message: 'Unsupported credential_definition.',
        },
        400,
        corsHeaders,
        noStore
      );
    }

    const rawProfile = parsed.data.profile;
    if (
      typeof rawProfile !== 'string' ||
      !ALLOWED_PROFILES.has(rawProfile as DemoCredentialProfile)
    ) {
      logEvent({
        event: 'issue_rejected',
        method: 'POST',
        path: '/credential',
        status: 400,
        errorCode: 'invalid_profile',
      });
      return jsonResponse(
        {
          error: 'invalid_profile',
          message: 'profile must be one of adult, minor, or revoked.',
        },
        400,
        corsHeaders,
        noStore
      );
    }
    const profile = rawProfile as DemoCredentialProfile;
    const issuancePolicy = parsed.data.policyId;
    if (issuancePolicy !== undefined && issuancePolicy !== PUBLIC_DEMO_POLICY) {
      return jsonResponse(
        { error: 'invalid_policy', message: 'Unsupported demo issuance policy.' },
        400,
        corsHeaders,
        noStore
      );
    }

    const proof = parsed.data.proof as Record<string, unknown> | undefined;
    if (
      !proof ||
      typeof proof !== 'object' ||
      Array.isArray(proof) ||
      Object.keys(proof).some((k) => k !== 'jwk')
    ) {
      logEvent({
        event: 'issue_rejected',
        method: 'POST',
        path: '/credential',
        status: 400,
        errorCode: 'holder_proof_required',
      });
      return jsonResponse(
        {
          error: 'holder_proof_required',
          message: 'A valid ECDSA P-256 public JWK in proof.jwk is required.',
        },
        400,
        corsHeaders,
        noStore
      );
    }
    const holderJwk = proof.jwk as JsonWebKey | undefined;
    if (
      !holderJwk ||
      holderJwk.kty !== 'EC' ||
      holderJwk.crv !== 'P-256' ||
      !holderJwk.x ||
      !holderJwk.y
    ) {
      logEvent({
        event: 'issue_rejected',
        method: 'POST',
        path: '/credential',
        status: 400,
        errorCode: 'holder_proof_required',
      });
      return jsonResponse(
        {
          error: 'holder_proof_required',
          message: 'A valid ECDSA P-256 public JWK in proof.jwk is required.',
        },
        400,
        corsHeaders,
        noStore
      );
    }

    const issued = await issueDemoSdJwtCredential({
      rawSecret: env.ISSUER_PRIVATE_JWK,
      baseUrl,
      issuerDid,
      holderJwk,
      profile,
      ageOver18Only: issuancePolicy === PUBLIC_DEMO_POLICY,
    });
    if (!issued.ok) {
      const status = issued.code === 'issuer_key_unavailable' ? 503 : 400;
      logEvent({
        event: issued.code === 'issuer_key_unavailable' ? 'issuer_key_unavailable' : 'issue_failed',
        method: 'POST',
        path: '/credential',
        status,
        errorCode: issued.code,
      });
      return jsonResponse(
        {
          error: issued.code,
          message:
            issued.code === 'issuer_key_unavailable'
              ? 'Issuer key unavailable.'
              : 'Could not bind credential to supplied holder JWK.',
        },
        status,
        corsHeaders,
        noStore
      );
    }
    logEvent({
      event: 'credential_issued',
      method: 'POST',
      path: '/credential',
      status: 200,
    });
    return jsonResponse(issued.body, 200, corsHeaders, noStore);
  }

  // ── @askmi/connect Verifier Routes ──────────────────────────────────────────
  if (path.startsWith('/askmi/connect/sessions')) {
    if (!hasSessionStoreBinding(env.SESSION_STORE)) {
      logEvent({
        event: 'session_store_unavailable',
        method: logMethodFor(request.method),
        path: routeTemplate,
        status: 503,
        errorCode: 'session_store_unavailable',
      });
      return jsonResponse(
        {
          error: {
            code: 'session_store_unavailable',
            message: 'Session store unavailable.',
          },
        },
        503,
        corsHeaders,
        noStore
      );
    }
    const store = new DurableObjectAskMIConnectSessionStore(env.SESSION_STORE, options?.now);
    let lastValidationFailureReason: 'invalid_status_reference' | 'revoked' | undefined;
    let verifiedPublicKeyForRequest: CryptoKey | null = null;
    const makeConnect = (handoffBaseUrl = walletBaseUrl) => createAskMIConnect({
      verifierDid,
      audienceBaseUrl: baseUrl,
      walletBaseUrl: handoffBaseUrl,
      store,
      ...(options?.now ? { now: options.now } : {}),
      issuerKeyResolver: async (iss: string, kid?: string) => {
        // Strict trust-gated lookup: only our active Cloudflare demo issuer DID + kid are trusted.
        if (iss !== issuerDid) return null;
        if (kid !== ACTIVE_ISSUER_KID) return null;
        return verifiedPublicKeyForRequest;
      },
      presentationValidator: async (opts) => {
        const reqObj = opts.authorizationRequest ?? opts.request;
        const res = await verifySdJwtPresentationWebCrypto({
          vpTokenString: opts.vpTokenString,
          issuerPublicKey: opts.issuerPublicKey,
          expectedAud: reqObj.client_id,
          expectedNonce: reqObj.nonce,
          expectedVct: AGE_VCT,
          expectedKid: ACTIVE_ISSUER_KID,
          expectedStatusListUri: `${baseUrl}/status-list/1`,
          checkStatusIndex,
        });
        lastValidationFailureReason = res.failureReason;
        return res;
      },
    });

    // POST /askmi/connect/sessions
    if (request.method === 'POST' && path === '/askmi/connect/sessions') {
      const rate = await checkRateLimit(request, env, '/askmi/connect/sessions');
      if (!rate.ok) {
        return jsonResponse(
          {
            error: {
              code: rate.code,
              message:
                rate.status === 429
                  ? 'Rate limit exceeded. Retry later.'
                  : 'Rate limiter unavailable.',
            },
          },
          rate.status,
          corsHeaders,
          rate.status === 429 ? { ...noStore, 'Retry-After': '60' } : noStore
        );
      }

      const parsed = await readBoundedJson(request);
      if (!parsed.ok) {
        return jsonResponse(
          { error: { code: parsed.code, message: parsed.message } },
          parsed.status,
          corsHeaders,
          noStore
        );
      }
      const authorization = request.headers.get('Authorization');
      if (authorization !== null) {
        if (request.headers.has('Origin')) {
          return jsonResponse({ error: { code: 'SERVER_ONLY' } }, 403, {}, noStore);
        }
        if (env.DECISION_RECEIPTS !== 'true' || !env.SANDBOX_MERCHANT_SECRETS) {
          return jsonResponse({ error: { code: 'RECEIPT_UNAVAILABLE' } }, 503, {}, noStore);
        }
        const owner = authenticateSandboxMerchant(authorization, env.SANDBOX_MERCHANT_SECRETS);
        if (!owner) {
          return jsonResponse({ error: { code: 'MERCHANT_UNAUTHORIZED' } }, 401, {}, noStore);
        }
        store.merchantOwner = owner;
      }
      const policyId = parsed.data.policyId;
      const returnUrl =
        typeof parsed.data.returnUrl === 'string' ? parsed.data.returnUrl : undefined;
      // During staged rollout keep the old site's numeric QR on the original
      // wallet. The Boolean profile is the only one routed to the new origin.
      const sessionConnect = makeConnect(
        policyId === PUBLIC_DEMO_POLICY ? walletBaseUrl : LEGACY_WALLET_BASE_URL
      );
      const result = await sessionConnect.createSession({
        policyId: policyId as never,
        ...(returnUrl !== undefined ? { returnUrl } : {}),
      });
      if (!result.ok) {
        logEvent({
          event: 'connect_create_rejected',
          method: 'POST',
          path: '/askmi/connect/sessions',
          status: 400,
          errorCode: 'UNKNOWN_POLICY',
        });
        return jsonResponse(
          { error: { code: 'UNKNOWN_POLICY', message: 'policyId is not registered.' } },
          400,
          corsHeaders,
          noStore
        );
      }
      logEvent({
        event: 'connect_session_created',
        method: 'POST',
        path: '/askmi/connect/sessions',
        status: 201,
      });
      return jsonResponse(
        {
          ...sessionResponseBody(result.session),
          handoff: result.handoff,
          ...(store.merchantOwner ? { merchantReceipt: true } : {}),
        },
        201,
        corsHeaders,
        noStore
      );
    }

    const connect = makeConnect();
    const sessionMatch =
      /^\/askmi\/connect\/sessions\/([^/]+)(?:\/(request|opened|presentation|cancel|receipt))?$/.exec(path);
    if (!sessionMatch) {
      return jsonResponse(
        { error: { code: 'NOT_FOUND', message: 'Route not found.' } },
        404,
        corsHeaders,
        noStore
      );
    }

    let sessionId: string;
    try {
      sessionId = decodeURIComponent(sessionMatch[1]);
    } catch {
      return jsonResponse(
        { status: 'failed', error: { code: 'UNKNOWN_SESSION', message: 'Session not found.' } },
        404,
        corsHeaders,
        noStore
      );
    }
    const subroute = sessionMatch[2];

    // Reject malformed session IDs before addressing any Durable Object instance
    // (prevents arbitrary path strings from instantiating DOs).
    if (!isValidSessionId(sessionId)) {
      if (request.method === 'GET' && subroute === 'request') {
        return jsonResponse({ error: { code: 'UNKNOWN_SESSION' } }, 404, corsHeaders, noStore);
      }
      return jsonResponse(
        { status: 'failed', error: { code: 'UNKNOWN_SESSION', message: 'Session not found.' } },
        404,
        corsHeaders,
        noStore
      );
    }

    if (request.method === 'GET' && subroute === 'receipt') {
      if (request.headers.has('Origin')) {
        return jsonResponse({ error: { code: 'SERVER_ONLY' } }, 403, {}, noStore);
      }
      if (env.DECISION_RECEIPTS !== 'true' || !env.SANDBOX_MERCHANT_SECRETS) {
        return jsonResponse({ error: { code: 'RECEIPT_NOT_FOUND' } }, 404, {}, noStore);
      }
      const rate = await checkRateLimit(request, env, '/askmi/connect/sessions/:id/receipt');
      if (!rate.ok) {
        return jsonResponse({ error: { code: rate.code } }, rate.status, {},
          rate.status === 429 ? { ...noStore, 'Retry-After': '60' } : noStore);
      }
      const owner = authenticateSandboxMerchant(
        request.headers.get('Authorization') ?? '',
        env.SANDBOX_MERCHANT_SECRETS
      );
      if (!owner) {
        return jsonResponse({ error: { code: 'MERCHANT_UNAUTHORIZED' } }, 401, {}, noStore);
      }
      const receipt = await store.retrieveMerchantReceipt(sessionId, owner);
      return jsonResponse(receipt.data, receipt.status, {}, noStore);
    }

    // GET /askmi/connect/sessions/:sessionId
    if (request.method === 'GET' && !subroute) {
      const result = await connect.getSession(sessionId);
      if (!result.ok) {
        return jsonResponse(
          {
            sessionId,
            status: 'failed',
            error: { code: 'UNKNOWN_SESSION', message: 'Session not found.' },
          },
          404,
          corsHeaders,
          noStore
        );
      }
      const failure =
        result.session.status === 'failed' ? await store.getFailure(sessionId) : undefined;
      return jsonResponse(sessionResponseBody(result.session, failure), 200, corsHeaders, noStore);
    }

    // GET /askmi/connect/sessions/:sessionId/request
    if (request.method === 'GET' && subroute === 'request') {
      const result = await connect.getSession(sessionId);
      if (!result.ok) {
        return jsonResponse({ error: { code: 'UNKNOWN_SESSION' } }, 404, corsHeaders, noStore);
      }
      const session = result.session;
      if (session.status === 'expired') {
        return jsonResponse({ error: { code: 'SESSION_EXPIRED' } }, 410, corsHeaders, noStore);
      }
      if (session.status !== 'pending' && session.status !== 'wallet_opened') {
        return jsonResponse({ error: { code: 'SESSION_TERMINAL' } }, 409, corsHeaders, noStore);
      }
      if (!session.authorizationRequest) {
        await connect.failSession(session.sessionId);
        return jsonResponse({ error: { code: 'SESSION_TERMINAL' } }, 409, corsHeaders, noStore);
      }
      return jsonResponse({ authRequest: session.authorizationRequest }, 200, corsHeaders, noStore);
    }

    // POST /askmi/connect/sessions/:sessionId/opened
    if (request.method === 'POST' && subroute === 'opened') {
      const result = await connect.markWalletOpened(sessionId);
      if (result.ok) {
        return new Response(null, { status: 204, headers: { ...corsHeaders, ...noStore } });
      }
      const status = httpStatusFor(result.code ?? 'INTERNAL_ERROR');
      return jsonResponse(
        {
          sessionId,
          status: 'failed',
          error: { code: result.code, message: 'Session cannot transition to wallet_opened.' },
        },
        status,
        corsHeaders,
        noStore
      );
    }

    // POST /askmi/connect/sessions/:sessionId/presentation
    if (request.method === 'POST' && subroute === 'presentation') {
      const loadedKeys = await loadIssuerKeysFromSecret(env.ISSUER_PRIVATE_JWK);
      if (!loadedKeys.ok) {
        logEvent({
          event: 'issuer_key_unavailable',
          method: 'POST',
          path: '/askmi/connect/sessions/:id/presentation',
          status: 503,
          outcome: 'UNVERIFIABLE',
          errorCode: loadedKeys.code,
        });
        return jsonResponse(
          {
            sessionId,
            status: 'failed',
            outcome: 'UNVERIFIABLE',
            failureClass: 'UNVERIFIABLE',
            error: {
              code: loadedKeys.code,
              category: 'UNVERIFIABLE',
              message: 'Issuer key unavailable.',
            },
          },
          503,
          corsHeaders,
          noStore
        );
      }
      verifiedPublicKeyForRequest = loadedKeys.keys.publicKey;

      const parsed = await readBoundedJson(request);
      if (!parsed.ok) {
        return jsonResponse(
          { error: { code: parsed.code, message: parsed.message } },
          parsed.status,
          corsHeaders,
          noStore
        );
      }
      // Prepare before the one-shot consume: signing/configuration failure must not
      // turn a valid presentation into a consumed session without a receipt.
      // A prepared candidate is released only after the actual verdict is confirmed.
      // Keep this check even during a config rollback: existing bound sessions
      // must not fall through to unsigned completion just because config changed.
      const merchantBound = await store.hasMerchant(sessionId);
      if (merchantBound === null) {
        return jsonResponse({ error: { code: 'RECEIPT_UNAVAILABLE' } }, 503, corsHeaders, noStore);
      }
      const legacyDirectReceipt = env.DECISION_RECEIPTS === 'true' && !env.SANDBOX_MERCHANT_SECRETS;
      let receipt;
      if (legacyDirectReceipt || merchantBound) {
        receipt = await prepareDecisionReceipt(
          env.RECEIPT_PRIVATE_JWK,
          env.RECEIPT_KEY_ID,
          loadedKeys.keys.publicJwk
        );
        if (!receipt || (merchantBound &&
          (env.DECISION_RECEIPTS !== 'true' || !env.SANDBOX_MERCHANT_SECRETS))) {
          logEvent({
            event: 'receipt_unavailable',
            method: 'POST',
            path: '/askmi/connect/sessions/:id/presentation',
            status: 503,
            outcome: 'UNVERIFIABLE',
            errorCode: 'RECEIPT_UNAVAILABLE',
          });
          return jsonResponse({ error: { code: 'RECEIPT_UNAVAILABLE' } }, 503, corsHeaders, noStore);
        }
      }

      if (merchantBound) store.merchantReceiptCandidate = receipt ?? undefined;
      const result = await connect.completeSession({
        sessionId,
        body: parsed.data,
      });
      if (result.ok) {
        const body = sessionResponseBody(result.session);
        // Keep the receipt on the positive application decision, not just cryptographic success.
        if (receipt && body.outcome !== 'CONFIRMED') {
          return jsonResponse(body, 403, corsHeaders, noStore);
        }
        logEvent({
          event: 'connect_verified',
          method: 'POST',
          path: '/askmi/connect/sessions/:id/presentation',
          status: 200,
          outcome: String(body.outcome ?? 'CONFIRMED'),
        });
        return jsonResponse(merchantBound ? body : receipt ?? body, 200, corsHeaders, noStore);
      }
      const status = httpStatusFor(result.code);
      const isInvalidStatusRef = lastValidationFailureReason === 'invalid_status_reference';
      const errorCode = isInvalidStatusRef ? 'invalid_status_reference' : result.code;
      const errorMessage = isInvalidStatusRef
        ? 'Status list reference is out of range or invalid.'
        : result.message;
      const failureClass: WorkerFailureClass =
        !isInvalidStatusRef &&
        result.code === 'POLICY_DENIED' &&
        result.message === CONNECT_NOT_ELIGIBLE_MESSAGE
          ? 'NOT_ELIGIBLE'
          : 'UNVERIFIABLE';
      if (
        result.code !== 'REPLAY_DETECTED' &&
        result.code !== 'SESSION_TERMINAL' &&
        result.code !== 'SESSION_EXPIRED'
      ) {
        await store.recordFailure(
          sessionId,
          failureClass,
          isInvalidStatusRef ? 'invalid_status_reference' : undefined,
          isInvalidStatusRef ? errorMessage : undefined
        );
      }
      logEvent({
        event: 'connect_failed',
        method: 'POST',
        path: '/askmi/connect/sessions/:id/presentation',
        status,
        outcome: failureClass,
        errorCode,
      });
      return jsonResponse(
        {
          sessionId,
          status: 'failed',
          outcome: failureClass,
          failureClass,
          error: { code: errorCode, category: failureClass, message: errorMessage },
        },
        status,
        corsHeaders,
        noStore
      );
    }

    // POST /askmi/connect/sessions/:sessionId/cancel
    if (request.method === 'POST' && subroute === 'cancel') {
      const parsed = await readBoundedJson(request);
      if (!parsed.ok) {
        return jsonResponse(
          { error: { code: parsed.code, message: parsed.message } },
          parsed.status,
          corsHeaders,
          noStore
        );
      }
      const body = parsed.data;
      if (body.state !== undefined && body.state !== sessionId) {
        return jsonResponse(
          {
            sessionId,
            status: 'failed',
            error: { code: 'WRONG_NONCE', message: 'Cancellation state does not match session.' },
          },
          403,
          corsHeaders,
          noStore
        );
      }
      const result = await store.cancelSession(sessionId, body.nonce);
      if (result.ok) {
        logEvent({
          event: 'connect_cancelled',
          method: 'POST',
          path: '/askmi/connect/sessions/:id/cancel',
          status: 200,
          outcome: 'CANCELLED',
        });
        return jsonResponse(
          sessionResponseBody(result.session, {
            failureClass: 'CANCELLED',
            errorCode: 'USER_CANCELLED',
          }),
          200,
          corsHeaders,
          noStore
        );
      }
      const status = httpStatusFor(result.code);
      return jsonResponse(
        {
          sessionId,
          status: 'failed',
          error: { code: result.code, message: result.message },
        },
        status,
        corsHeaders,
        noStore
      );
    }
  }

  return jsonResponse({ error: 'NOT_FOUND' }, 404, corsHeaders);
}
