import { parseConnectHandoff } from './utils/connect-handoff';

// Build-time selection: query parameters cannot switch storage environments.
export const isDemoRuntime = import.meta.env?.MODE === 'demo';
export const isVeriCredPilotRuntime = Boolean(import.meta.env?.DEV &&
  import.meta.env?.VITE_VERICRED_PILOT_ISSUER_URL &&
  import.meta.env?.VITE_VERICRED_PILOT_ISSUER_DID &&
  import.meta.env?.VITE_VERICRED_PILOT_VERIFIER_URL);
export const demoWalletOrigin = 'http://localhost:5184';
export const walletDatabaseName = isVeriCredPilotRuntime
  ? 'askmi_vericred_pilot_wallet_v1' : isDemoRuntime ? 'askmi_demo_wallet_v1' : 'mitch_wallet_v1';
export const holderDatabaseName = isVeriCredPilotRuntime ? 'askmi_vericred_pilot_holder_keys_v1' : isDemoRuntime
  ? 'askmi_demo_holder_keys_v1'
  : 'mitch_holder_keys_v1';

// localhost:5184 and localhost:5174 share the WebAuthn RP ID "localhost". A separate
// user handle keeps demo enrollment from replacing the existing wallet's passkey.
export const identityUserHandle = isVeriCredPilotRuntime
  ? 'AskMI-VeriCred-pilot-identity-key-v1' : isDemoRuntime ? 'AskMI-demo-identity-key-v1' : undefined;

export function runtimeOriginAllowed(origin: string, demo = isDemoRuntime): boolean {
  return !demo || origin === demoWalletOrigin;
}

// UI hint only: the current window can report its mode, not whether another
// wallet is installed. No app probing, storage access, or network telemetry.
export function walletWindowMode(
  matchesStandalone: boolean,
  appleStandalone?: boolean
): 'standalone' | 'browser' {
  return matchesStandalone || appleStandalone === true ? 'standalone' : 'browser';
}

export function walletRoute(search: string): 'wallet' | 'landing' | 'invalid' {
  const params = new URLSearchParams(search);
  if (['state', 'nonce', 'request_uri'].some((key) => params.has(key))) {
    if (!params.get('state') || !params.get('nonce') || !params.get('request_uri'))
      return 'invalid';
    try {
      parseConnectHandoff(search);
    } catch {
      return 'invalid';
    }
    return 'wallet';
  }
  if (
    params.get('demo') === 'wallet' ||
    ['endpoint', 'scenario', 'sessionId'].every((key) => params.get(key))
  )
    return 'wallet';
  return 'landing';
}
