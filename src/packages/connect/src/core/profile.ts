import type { AuthorizationRequest } from '@askmi/oid4vp';
import { ASKMI_SCENARIO_VCT } from '@askmi/shared-types';

import type { AskMIConnectPolicy } from './types.js';

const AGE_VCT = ASKMI_SCENARIO_VCT['liquor-store'];

export function ageRequest(bindings: {
  verifierDid: string;
  audience: string;
  nonce: string;
  sessionId: string;
}, policy: AskMIConnectPolicy): AuthorizationRequest {
  const booleanOnly = policy.id === 'age-over-18-v1';
  return {
    response_type: 'vp_token',
    client_id: bindings.verifierDid,
    redirect_uri: bindings.audience,
    nonce: bindings.nonce,
    state: bindings.sessionId,
    response_mode: 'direct_post',
    presentation_definition: {
      id: booleanOnly ? 'askmi-connect-age-over-18-v1' : 'askmi-connect',
      name: 'Age eligibility',
      input_descriptors: [
        {
          id: 'age-credential',
          constraints: {
            limit_disclosure: 'required',
            fields: booleanOnly
              ? [{ path: ['$.age_over_18'], filter: { type: 'boolean' } }]
              : [{ path: ['$.age'], filter: { type: 'number', minimum: 18 } }],
          },
        },
      ],
    },
  };
}

export function matchesSubmission(submission: unknown, request: AuthorizationRequest): boolean {
  if (!submission || typeof submission !== 'object') return false;
  const value = submission as Record<string, unknown>;
  if (
    value.definition_id !== request.presentation_definition.id ||
    !Array.isArray(value.descriptor_map) ||
    value.descriptor_map.length !== 1
  )
    return false;
  const descriptor = value.descriptor_map[0];
  return (
    descriptor?.id === 'age-credential' &&
    descriptor.format === 'sd-jwt' &&
    descriptor.path === '$' &&
    descriptor.path_nested === undefined
  );
}

/** Call after cryptographic validation; this checks the authenticated issuer payload. */
const BOOLEAN_ISSUER_PAYLOAD_FIELDS = new Set([
  'iss', 'vct', 'iat', 'exp', 'nbf', 'cnf', 'status', '_sd', '_sd_alg',
]);

export function matchesCredentialType(vpToken: string, policy: AskMIConnectPolicy): boolean {
  try {
    const segment = vpToken.split('~')[0].split('.')[1];
    const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
    const payload = JSON.parse(atob(normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=')));
    if (payload?.vct !== AGE_VCT) return false;
    // The Boolean profile does not accept application data in the issuer
    // JWT's clear payload, even when the selective disclosures are in scope.
    return policy.id !== 'age-over-18-v1' ||
      Object.keys(payload).every((key) => BOOLEAN_ISSUER_PAYLOAD_FIELDS.has(key));
  } catch {
    return false;
  }
}
