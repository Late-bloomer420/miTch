import { describe, expect, it, vi } from 'vitest';
import {
  isWalletDeepLink,
  parseConnectHandoff,
  loadConnectRequest,
  presentationAccepted,
  isPublicDemoAgeRequest,
  isPublicDemoAgeCredential,
} from '../utils/connect-handoff';

const requestUri = 'https://rp.example/askmi/connect/sessions/askmi_sess_test/request';
const query = `?state=askmi_sess_test&nonce=server-nonce&request_uri=${encodeURIComponent(requestUri)}`;
const auth = {
  state: 'askmi_sess_test',
  nonce: 'server-nonce',
  client_id: 'did:web:rp.example',
  redirect_uri: 'https://rp.example/askmi/connect/sessions/askmi_sess_test/presentation',
  response_type: 'vp_token',
  response_mode: 'direct_post',
};

describe('Connect wallet handoff', () => {
  it('loads the server request without minting a legacy authorization', async () => {
    const input = parseConnectHandoff(query)!;
    const fetcher = vi
      .fn()
      .mockResolvedValue({ ok: true, json: async () => ({ authRequest: auth }) });
    expect(await loadConnectRequest(input, fetcher)).toEqual(auth);
    expect(fetcher).toHaveBeenCalledExactlyOnceWith(requestUri, {
      redirect: 'error',
      cache: 'no-store',
    });
  });
  it.each([
    { state: 'other' },
    { nonce: 'other' },
    { redirect_uri: 'https://other.example/collect' },
  ])('rejects substituted bindings %j', async (change) => {
    const fetcher = vi
      .fn()
      .mockResolvedValue({ ok: true, json: async () => ({ authRequest: { ...auth, ...change } }) });
    await expect(loadConnectRequest(parseConnectHandoff(query)!, fetcher)).rejects.toThrow(
      'does not match'
    );
  });
  it('rejects missing state and mismatched request paths', () => {
    expect(() => parseConnectHandoff(`?request_uri=${encodeURIComponent(requestUri)}`)).toThrow();
    expect(() =>
      parseConnectHandoff(query.replace('state=askmi_sess_test', 'state=other'))
    ).toThrow();
  });
  it('never turns an HTTP failure or unverified result into wallet success', () => {
    expect(presentationAccepted(true, { ok: true, status: 'failed' })).toBe(false);
    expect(presentationAccepted(true, { status: 'verified', result: { eligible: true } })).toBe(
      true
    );
    expect(presentationAccepted(false, { status: 'verified', result: { eligible: true } })).toBe(
      false
    );
    expect(presentationAccepted(true, { status: 'pending', result: { eligible: true } })).toBe(
      false
    );
    expect(presentationAccepted(true, { status: 'verified', result: { eligible: false } })).toBe(
      false
    );
  });
});

describe('isWalletDeepLink', () => {
  it('recognises a Connect handoff and a verifier demo link', () => {
    expect(isWalletDeepLink(query)).toBe(true);
    expect(
      isWalletDeepLink('?scenario=liquor-store&endpoint=http%3A%2F%2Flocalhost%3A3004&sessionId=s1')
    ).toBe(true);
  });

  it('leaves plain and partial URLs on the landing page', () => {
    expect(isWalletDeepLink('')).toBe(false);
    expect(isWalletDeepLink('?utm_source=newsletter')).toBe(false);
    expect(isWalletDeepLink('?scenario=liquor-store&endpoint=http%3A%2F%2Flocalhost%3A3004')).toBe(
      false
    );
  });
});

describe('public Boolean-only Connect profile', () => {
  it('accepts only the dedicated request shape and issuer-facing demo verifier', () => {
    const req = {
      ...auth,
      client_id: 'did:web:askmi-live-api.askmi.workers.dev:verifier',
      presentation_definition: {
        id: 'askmi-connect-age-over-18-v1',
        input_descriptors: [
          { id: 'age-credential', constraints: { fields: [{ path: ['$.age_over_18'] }] } },
        ],
      },
    } as Parameters<typeof isPublicDemoAgeRequest>[0];
    expect(isPublicDemoAgeRequest(req)).toBe(true);
    expect(isPublicDemoAgeRequest({ ...req, client_id: 'did:web:rp.example' })).toBe(false);
    const legacy = structuredClone(req);
    legacy.presentation_definition.input_descriptors[0].constraints!.fields![0].path = ['$.age'];
    expect(isPublicDemoAgeRequest(legacy)).toBe(false);
  });

  it('does not store an old, ambiguous, or non-Boolean credential as a public age proof', () => {
    const encode = (value: unknown) => btoa(JSON.stringify(value)).replace(/=/g, '');
    const jwt = `header.${encode({ iss: 'demo', _sd: ['digest'] })}.signature`;
    const claim = encode(['salt', 'age_over_18', false]);
    expect(isPublicDemoAgeCredential(`${jwt}~${claim}~`)).toBe(true);
    expect(isPublicDemoAgeCredential(`${jwt}~${encode(['salt', 'age', 24])}~`)).toBe(false);
    expect(isPublicDemoAgeCredential(`${jwt}~${encode(['salt', 'age_over_18', 'false'])}~`)).toBe(false);
    expect(isPublicDemoAgeCredential(`${jwt}~${claim}~${claim}~`)).toBe(false);
  });
});
