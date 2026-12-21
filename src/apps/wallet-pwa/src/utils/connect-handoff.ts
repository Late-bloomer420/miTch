import type { AuthorizationRequest } from '@askmi/oid4vp';
import { ASKMI_DEMO } from '@askmi/shared-types';

/**
 * True when the URL addresses the wallet: a Connect handoff (`request_uri`) or a
 * verifier demo link (`scenario` + `endpoint` + `sessionId`). Such links must open
 * the wallet, not the landing page. Validation stays with the wallet's own intake.
 */
export function isWalletDeepLink(search: string): boolean {
  const params = new URLSearchParams(search);
  if (params.get('request_uri')) return true;
  return Boolean(params.get('scenario') && params.get('endpoint') && params.get('sessionId'));
}

export function parseConnectHandoff(search: string) {
  const params = new URLSearchParams(search);
  const requestUri = params.get('request_uri');
  if (!requestUri) return null;
  const sessionId = params.get('state');
  const expectedNonce = params.get('nonce');
  if (!sessionId || !expectedNonce) throw new Error('Incomplete Connect handoff');
  const uri = new URL(requestUri);
  if (
    !['http:', 'https:'].includes(uri.protocol) ||
    uri.username ||
    uri.password ||
    uri.search ||
    uri.hash ||
    uri.pathname !== `/askmi/connect/sessions/${encodeURIComponent(sessionId)}/request`
  ) {
    throw new Error('Invalid Connect request endpoint');
  }
  return {
    scenario: 'liquor-store',
    endpoint: uri.origin,
    verifier: ASKMI_DEMO.verifierDid,
    sessionId,
    requestUri,
    expectedNonce,
  };
}

export async function loadConnectRequest(
  input: { requestUri: string; expectedNonce: string; sessionId: string; endpoint: string },
  fetcher: typeof fetch = fetch
): Promise<AuthorizationRequest> {
  const response = await fetcher(input.requestUri, { redirect: 'error', cache: 'no-store' });
  if (!response.ok) throw new Error('Connect request is unavailable or terminal');
  const { authRequest: auth } = (await response.json()) as { authRequest: AuthorizationRequest };
  const expectedEndpoint = `${input.endpoint}/askmi/connect/sessions/${encodeURIComponent(input.sessionId)}/presentation`;
  if (
    !auth ||
    auth.state !== input.sessionId ||
    auth.nonce !== input.expectedNonce ||
    auth.redirect_uri !== expectedEndpoint ||
    typeof auth.client_id !== 'string' ||
    !auth.client_id ||
    auth.response_type !== 'vp_token' ||
    auth.response_mode !== 'direct_post'
  ) {
    throw new Error('Connect request does not match this handoff');
  }
  return auth;
}

export function presentationAccepted(
  responseOk: boolean,
  body: { ok?: boolean; status?: string; result?: { eligible?: boolean } }
): boolean {
  if (!responseOk) return false;
  if (body.status !== undefined)
    return body.status === 'verified' && body.result?.eligible === true;
  return body.ok === true;
}

export const PUBLIC_DEMO_ISSUER = 'https://askmi-live-api.askmi.workers.dev';
export const PUBLIC_DEMO_AGE_POLICY_ID = 'age-over-18-v1';
export const PUBLIC_DEMO_AGE_CLAIM = 'age_over_18';

/** Require the exact public demo request shape; never accept the legacy numeric profile. */
export function isPublicDemoAgeRequest(request: AuthorizationRequest): boolean {
  const definition = request.presentation_definition;
  const [descriptor] = definition?.input_descriptors ?? [];
  const [field] = descriptor?.constraints?.fields ?? [];
  return request.client_id === 'did:web:askmi-live-api.askmi.workers.dev:verifier' &&
    definition?.id === 'askmi-connect-age-over-18-v1' &&
    definition.input_descriptors.length === 1 &&
    descriptor?.id === 'age-credential' &&
    descriptor.constraints?.fields?.length === 1 &&
    field?.path?.length === 1 &&
    field.path[0] === '$.age_over_18';
}

/** Inspect the issuer response's shape before storing it. The verifier still checks authenticity. */
export function isPublicDemoAgeCredential(credential: string): boolean {
  const [issuerJwt, disclosure, end, ...rest] = credential.split('~');
  if (!issuerJwt || !disclosure || end !== '' || rest.length !== 0) return false;
  const [, payload] = issuerJwt.split('.');
  const decode = (segment: string) => {
    const n = segment.replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(atob(n.padEnd(Math.ceil(n.length / 4) * 4, '='))) as unknown;
  };
  try {
    const fields = decode(payload) as Record<string, unknown> | null;
    const claim = decode(disclosure);
    const metadata = new Set(['iss', 'vct', 'iat', 'exp', 'nbf', 'cnf', 'status', '_sd', '_sd_alg']);
    return fields !== null && Object.keys(fields).every((key) => metadata.has(key)) &&
      Array.isArray(claim) && claim.length === 3 && claim[1] === PUBLIC_DEMO_AGE_CLAIM &&
      typeof claim[2] === 'boolean';
  } catch {
    return false;
  }
}
