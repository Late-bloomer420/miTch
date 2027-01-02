/**
 * G-03 — Wallet PWA App Tests
 */
import { StrictMode } from 'react';
import { beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import type { PolicyEvaluationResult } from '@askmi/shared-types';

const walletServiceMockState = vi.hoisted(() => ({
  initialize: vi.fn().mockResolvedValue(undefined),
  getPolicy: vi
    .fn()
    .mockReturnValue({ version: 'test', rules: [], trustedIssuers: [], globalSettings: {} }),
  getCredentials: vi.fn().mockResolvedValue([
    {
      id: 'vc-age-789',
      issuer: 'did:example:gov-issuer',
      type: ['VerifiableCredential', 'AgeCredential'],
      issuedAt: new Date().toISOString(),
      claims: ['birthDate', 'age'],
    },
  ]),
  evaluateRequest: vi.fn(),
  generatePresentation: vi.fn(),
  logVpSent: vi.fn().mockResolvedValue(undefined),
  recordIdentityFirewallEvents: vi.fn().mockResolvedValue([]),
  exportAuditReport: vi.fn().mockResolvedValue({
    version: '1',
    exportedAt: '2026-05-21T10:00:00.000Z',
    owner: 'did:example:wallet-user',
    entries: [],
    chainIntegrity: { valid: true },
    reportHash: 'hash',
  }),
  syncAuditToL2: vi.fn().mockResolvedValue({}),
  verifyAuditChain: vi.fn().mockResolvedValue({ valid: true }),
  savePolicy: vi.fn().mockResolvedValue(undefined),
  getRecentAuditLogs: vi.fn().mockReturnValue([]),
  handleAction: vi.fn().mockResolvedValue({ success: true, message: 'ok' }),
  resetWallet: vi.fn().mockResolvedValue(undefined),
  deleteCredential: vi.fn().mockResolvedValue(true),
  passkeyNeedsReRegistration: vi.fn().mockResolvedValue(false),
  requestDataErasure: vi
    .fn()
    .mockResolvedValue({ success: true, message: 'Erasure request sent.' }),
  reportRelyingParty: vi.fn().mockResolvedValue({ success: true, message: 'Report submitted.' }),
  parseDeepLinkRequest: vi.fn(),
  seedMalicious: vi.fn().mockResolvedValue(undefined),
  corruptCredential: vi.fn().mockResolvedValue(undefined),
  evaluateAgainstExplosion: vi.fn(),
  getRawCredentialDocument: vi.fn().mockResolvedValue({ envelope: 'encrypted' }),
  addIssuedCredential: vi.fn().mockResolvedValue(undefined),
  fetchAndStoreSdJwtVc: vi.fn().mockResolvedValue('vc-sdjwt-mock-001'),
  // ADOPT-0b: real stored credential path
  getLatestSdJwtVcId: vi.fn().mockResolvedValue('vc-sdjwt-mock-001'),
  presentStoredSdJwtVc: vi.fn().mockResolvedValue({
    vpToken: 'real-vp-token',
    disclosedClaims: { age: 24 },
  }),
}));

// The real ProximityView starts a BLE/QR session against the wallet identity key;
// App tests only check that the Requests card opens it.
vi.mock('./components/ProximityView', () => ({
  ProximityView: ({ onCancel }: { onCancel: () => void }) => (
    <div role="dialog">
      <h2>Proximity Presentation</h2>
      <button type="button" onClick={onCancel}>
        Close
      </button>
    </div>
  ),
}));

vi.mock('./components/SecureZone', () => ({
  SecureZone: ({
    children,
    className,
    style,
  }: {
    children: React.ReactNode;
    className?: string;
    style?: React.CSSProperties;
  }) => (
    <div className={className} style={style}>
      {children}
    </div>
  ),
}));

vi.mock('@askmi/shared-crypto', async () => {
  const actual =
    await vi.importActual<typeof import('@askmi/shared-crypto')>('@askmi/shared-crypto');
  return {
    ...actual,
    WebAuthnService: {
      isAvailable: vi.fn().mockResolvedValue(false),
      isRegistered: vi.fn().mockResolvedValue(false),
      isIdentityRegistered: vi.fn().mockResolvedValue(false),
      registerPasskey: vi.fn().mockResolvedValue(undefined),
      registerIdentityKey: vi.fn().mockResolvedValue(undefined),
      clearRegistration: vi.fn().mockResolvedValue(undefined),
      provePresence: vi.fn().mockResolvedValue('proof'),
      provePresenceDetailed: vi.fn().mockResolvedValue({ signature: 'proof-signature' }),
    },
  };
});

vi.mock('./services/WalletService', () => {
  return {
    ResetBlockedError: class ResetBlockedError extends Error {},
    WalletService: class {
      constructor() {
        return walletServiceMockState as never;
      }
    },
  };
});

import App from './App';
import { ResetBlockedError } from './services/WalletService';
import { stubObjectUrl } from './__tests__/helpers/object-url';
import {
  appendConsentReceiptHistory,
  clearConsentReceiptHistory,
  loadConsentReceiptHistory,
} from './consent-manager/receipt-store';
import { WebAuthnService } from '@askmi/shared-crypto';

function makePromptResult(verdict: PolicyEvaluationResult['verdict']): PolicyEvaluationResult {
  return {
    verdict,
    reasonCodes: verdict === 'PROMPT' ? ['CONSENT_REQUIRED'] : [],
    decisionCapsule: {
      decision_id: 'decision-001',
      verdict,
      request_hash: 'req-hash',
      policy_hash: 'policy-hash',
      verifier_did: 'did:askmi:verifier-liquor-store',
      authorized_requirements: [
        {
          credential_type: 'AgeCredential',
          allowed_claims: ['age'],
          proven_claims: ['age >= 18'],
          selected_credential_id: 'vc-1',
          issuer_trust_refs: [],
          requested_claims: ['age'],
        },
      ],
      risk_level: 'LOW',
      requires_presence: false,
      expires_at: '2026-05-21T10:05:00.000Z',
      audience: 'wallet-pwa',
      issued_at: '2026-05-21T10:00:00.000Z',
    },
  };
}

async function bootstrapFetchMocks(verdict: PolicyEvaluationResult['verdict']) {
  walletServiceMockState.evaluateRequest.mockResolvedValue(makePromptResult(verdict));
  // ADOPT-0b: real credential path — wallet mock already provides getLatestSdJwtVcId + presentStoredSdJwtVc

  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/authorize')) {
        return new Response(
          JSON.stringify({
            authRequest: {
              response_type: 'vp_token',
              client_id: 'did:askmi:verifier-liquor-store',
              redirect_uri: 'https://verifier.test/direct_post',
              nonce: 'nonce-1',
              presentation_definition: {
                id: 'pd-1',
                purpose: 'Age verification',
                input_descriptors: [
                  { id: 'descriptor-1', constraints: { fields: [{ path: ['$.age'] }] } },
                ],
              },
              state: 'state-1',
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/direct_post')) {
        return new Response(JSON.stringify({ ok: true, disclosedClaims: { age: 24 } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } });
    }) as unknown as typeof fetch
  );
}

async function openWalletPage(
  name:
    | 'Credentials'
    | 'Requests'
    | 'Trace'
    | 'Sovereignty'
    | 'Audit'
    | 'Settings'
    | 'Tools'
) {
  await screen.findByText('Age Credential (GovID)');
  fireEvent.click(screen.getByRole('button', { name }));
}

beforeEach(() => {
  vi.restoreAllMocks();
  sessionStorage.clear();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  window.history.replaceState({}, '', '/');
  walletServiceMockState.getCredentials.mockResolvedValue([
    {
      id: 'vc-age-789',
      issuer: 'did:example:gov-issuer',
      type: ['VerifiableCredential', 'AgeCredential'],
      issuedAt: new Date().toISOString(),
      claims: ['birthDate', 'age'],
    },
  ]);
  walletServiceMockState.evaluateRequest.mockResolvedValue(makePromptResult('ALLOW'));
  walletServiceMockState.getRecentAuditLogs.mockReturnValue([]);
  walletServiceMockState.deleteCredential.mockResolvedValue(true);
  walletServiceMockState.passkeyNeedsReRegistration.mockResolvedValue(false);
  localStorage.clear();
  walletServiceMockState.getPolicy.mockReturnValue({
    version: 'test',
    rules: [],
    trustedIssuers: [],
    globalSettings: {},
  });
  walletServiceMockState.requestDataErasure.mockResolvedValue({
    success: true,
    message: 'Erasure request sent.',
  });
  walletServiceMockState.reportRelyingParty.mockResolvedValue({
    success: true,
    message: 'Report submitted.',
  });
  walletServiceMockState.parseDeepLinkRequest.mockResolvedValue({
    verifierId: 'did:askmi:verifier-liquor-store',
    nonce: 'dev-nonce-001',
    requirements: [
      {
        credentialType: 'VerifiableCredential',
        requestedClaims: ['age'],
        requestedProvenClaims: ['age >= 18'],
      },
    ],
  });
  walletServiceMockState.seedMalicious.mockResolvedValue(undefined);
  walletServiceMockState.corruptCredential.mockResolvedValue(undefined);
  walletServiceMockState.evaluateAgainstExplosion.mockResolvedValue(makePromptResult('ALLOW'));
  walletServiceMockState.getRawCredentialDocument.mockResolvedValue({ envelope: 'encrypted' });
});

describe('G-03 — Wallet App', () => {
  it('renders the wallet title', () => {
    render(<App />);
    expect(screen.getByText('AskMI')).toBeInTheDocument();
  });

  it('renders credential card with Age Credential', async () => {
    render(<App />);
    expect(await screen.findByText('Age Credential (GovID)')).toBeInTheDocument();
  });

  it('uses localized medical claim labels on visible credential cards', async () => {
    vi.spyOn(window.navigator, 'language', 'get').mockReturnValue('de-DE');
    walletServiceMockState.getCredentials.mockResolvedValue([
      {
        id: 'vc-patient-summary',
        issuer: 'did:example:ehds-issuer',
        type: ['VerifiableCredential', 'PatientSummary'],
        issuedAt: new Date().toISOString(),
        claims: ['bloodGroup', 'allergies', 'activeProblems', 'emergencyContacts'],
      },
    ]);

    render(<App />);

    expect(await screen.findByText('EHDS Patient Health Summary')).toBeInTheDocument();
    expect(screen.getByText(/Blutgruppe/)).toBeInTheDocument();
    expect(screen.getByText(/Allergien/)).toBeInTheDocument();
  });

  it('deletes a single credential from the visible wallet card', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    render(<App />);

    await screen.findByText('Age Credential (GovID)');
    fireEvent.click(screen.getByRole('button', { name: /Delete Age Credential/i }));

    await waitFor(() => {
      expect(walletServiceMockState.deleteCredential).toHaveBeenCalledWith('vc-age-789');
    });
    expect(walletServiceMockState.getCredentials).toHaveBeenCalledTimes(2);
  });

  it('marks a card as trusted only when its issuer and type are in the policy trust list', async () => {
    walletServiceMockState.getPolicy.mockReturnValue({
      version: 'test',
      rules: [],
      trustedIssuers: [
        { did: 'did:example:gov-issuer', name: 'Gov', credentialTypes: ['AgeCredential'] },
      ],
      globalSettings: {},
    });
    walletServiceMockState.getCredentials.mockResolvedValue([
      {
        id: 'vc-age-789',
        issuer: 'did:example:gov-issuer',
        type: ['VerifiableCredential', 'AgeCredential'],
        issuedAt: new Date().toISOString(),
        claims: ['age'],
      },
      {
        id: 'vc-self',
        issuer: 'did:askmi:self',
        type: ['VerifiableCredential'],
        issuedAt: new Date().toISOString(),
        claims: ['created'],
      },
    ]);

    render(<App />);

    const trustedCard = (await screen.findByText('Age Credential (GovID)')).closest(
      '.credential-card'
    ) as HTMLElement;
    const selfCard = screen
      .getByText('Verifiable Credential')
      .closest('.credential-card') as HTMLElement;

    expect(within(trustedCard).getByText(/Trusted issuer/i)).toBeInTheDocument();
    expect(within(selfCard).queryByText(/Trusted issuer/i)).not.toBeInTheDocument();
    expect(within(selfCard).getByText(/Not in trust list/i)).toBeInTheDocument();
  });

  it('does not mark a card as trusted when the issuer is listed for a different credential type', async () => {
    walletServiceMockState.getPolicy.mockReturnValue({
      version: 'test',
      rules: [],
      trustedIssuers: [
        { did: 'did:example:gov-issuer', name: 'Gov', credentialTypes: ['DoctorLicense'] },
      ],
      globalSettings: {},
    });

    render(<App />);

    const card = (await screen.findByText('Age Credential (GovID)')).closest(
      '.credential-card'
    ) as HTMLElement;
    expect(within(card).getByText(/Not in trust list/i)).toBeInTheDocument();
  });

  it('first run shows a framed welcome screen and does NOT auto-fire the passkey ceremony (G-130.1 Task 3)', async () => {
    // The passkey ceremony must be a deliberate, framed user gesture — never an unexplained
    // prompt that auto-fires on mount. An unframed surprise prompt felt "suss / scammy" on
    // real devices; the welcome screen explains the device-bound account BEFORE any biometric.
    const webAuthnServiceMock = vi.mocked(WebAuthnService);
    webAuthnServiceMock.isAvailable.mockResolvedValueOnce(true);
    webAuthnServiceMock.isIdentityRegistered.mockResolvedValueOnce(false);

    render(<App />);

    expect(
      await screen.findByRole('button', { name: /Create my AskMI account/i })
    ).toBeInTheDocument();
    expect(webAuthnServiceMock.registerIdentityKey).not.toHaveBeenCalled();
    expect(screen.queryByText('Age Credential (GovID)')).not.toBeInTheDocument();
  });

  it('first run enrolls only after the explicit Create-account gesture, then lands in the wallet — one ceremony', async () => {
    // The enrollment ceremony already verifies the user (userVerification:required), so the
    // explicit gesture IS the single biometric — no second unlock of the same passkey after it.
    const webAuthnServiceMock = vi.mocked(WebAuthnService);
    webAuthnServiceMock.isAvailable.mockResolvedValueOnce(true);
    webAuthnServiceMock.isIdentityRegistered.mockResolvedValueOnce(false);

    render(<App />);

    fireEvent.click(await screen.findByRole('button', { name: /Create my AskMI account/i }));

    expect(await screen.findByText('Age Credential (GovID)')).toBeInTheDocument();
    expect(webAuthnServiceMock.registerIdentityKey).toHaveBeenCalledOnce();
    expect(webAuthnServiceMock.provePresence).not.toHaveBeenCalled();
    expect(screen.queryByText('Wallet Locked')).not.toBeInTheDocument();
  });

  it('returning device with an existing identity is locked until a single unlock', async () => {
    // Model A guarantee: returning device reuses its identity (no re-enroll) and is gated
    // behind exactly one unlock ceremony before any credential is shown.
    const webAuthnServiceMock = vi.mocked(WebAuthnService);
    webAuthnServiceMock.isAvailable.mockResolvedValueOnce(true);
    webAuthnServiceMock.isIdentityRegistered.mockResolvedValueOnce(true).mockResolvedValueOnce(true);

    render(<App />);

    expect(await screen.findByText('Wallet Locked')).toBeInTheDocument();
    expect(webAuthnServiceMock.registerIdentityKey).not.toHaveBeenCalled();
    expect(webAuthnServiceMock.registerPasskey).not.toHaveBeenCalled();
    expect(screen.queryByText('Age Credential (GovID)')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Unlock with Biometrics/i }));

    expect(await screen.findByText('Age Credential (GovID)')).toBeInTheDocument();
    expect(webAuthnServiceMock.provePresence).toHaveBeenCalledWith('AskMI-wallet-unlock');
  });

  it('stays locked when a passkey is registered but the platform authenticator is unavailable', async () => {
    vi.mocked(WebAuthnService).isAvailable.mockResolvedValueOnce(false);
    vi.mocked(WebAuthnService).isIdentityRegistered.mockResolvedValueOnce(true);
    render(<App />);
    expect(await screen.findByText('Wallet Locked')).toBeInTheDocument();
    expect(screen.queryByText('Age Credential (GovID)')).not.toBeInTheDocument();
  });

  it('boots the wallet once under StrictMode (main.tsx renders App in StrictMode)', async () => {
    render(
      <StrictMode>
        <App />
      </StrictMode>
    );
    await openWalletPage('Audit');

    expect(screen.getAllByText(/Initializing Wallet Service/)).toHaveLength(1);
    expect(screen.getAllByText(/Wallet Decrypted & Ready/)).toHaveLength(1);
    expect(walletServiceMockState.initialize).toHaveBeenCalledTimes(1);
  });

  it('offers the visibility panel on the first-run welcome screen (#220)', async () => {
    vi.mocked(WebAuthnService).isAvailable.mockResolvedValueOnce(true);
    vi.mocked(WebAuthnService).isIdentityRegistered.mockResolvedValueOnce(false);
    render(<App />);
    await screen.findByRole('button', { name: /Create my AskMI account/i });
    expect(
      screen.getByRole('button', { name: /what websites can already see/i })
    ).toHaveAttribute('aria-expanded', 'false');
  });

  it('two tabs on the welcome screen create only one identity', async () => {
    const webAuthn = vi.mocked(WebAuthnService);
    let registered = false;
    let answerPrompt = () => {};
    webAuthn.isAvailable.mockResolvedValueOnce(true).mockResolvedValueOnce(true);
    webAuthn.isIdentityRegistered.mockImplementation(async () => registered);
    webAuthn.registerIdentityKey.mockImplementation(async () => {
      await new Promise<void>((resolve) => (answerPrompt = resolve));
      registered = true;
      return undefined as never;
    });
    try {
      const tabs = [render(<App />), render(<App />)].map(({ container }) => within(container));
      for (const tab of tabs) await tab.findByText('Welcome to AskMI');
      const create = (tab: (typeof tabs)[number]) =>
        fireEvent.click(tab.getByRole('button', { name: /Create my AskMI account/i }));
      create(tabs[0]);
      await waitFor(() => expect(webAuthn.registerIdentityKey).toHaveBeenCalled());

      // The prompt of the first tab is unanswered: the second one can still be used.
      create(tabs[1]);
      expect(await tabs[1].findByRole('alert')).toHaveTextContent(/Another tab/);

      answerPrompt();
      expect(await tabs[0].findByRole('button', { name: 'Settings' })).toBeInTheDocument();
      create(tabs[1]);
      await tabs[1].findByText('Wallet Locked');
      expect(webAuthn.registerIdentityKey).toHaveBeenCalledTimes(1);
    } finally {
      webAuthn.isIdentityRegistered.mockReset().mockResolvedValue(false);
      webAuthn.registerIdentityKey.mockReset().mockResolvedValue(undefined as never);
    }
  });

  it('Reset Wallet still re-runs the bootstrap after the once-only guard', async () => {
    const webAuthnServiceMock = vi.mocked(WebAuthnService);
    webAuthnServiceMock.isAvailable.mockResolvedValueOnce(true);
    webAuthnServiceMock.isIdentityRegistered.mockResolvedValueOnce(true);

    render(<App />);

    await screen.findByText('Wallet Locked');
    expect(walletServiceMockState.initialize).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole('button', { name: /Reset Wallet \(start over/i }));
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Reset wallet' }));

    await waitFor(() => {
      expect(walletServiceMockState.initialize).toHaveBeenCalledTimes(2);
    });
  });

  it('asks once to re-register a passkey whose signatures cannot be verified (#218)', async () => {
    walletServiceMockState.passkeyNeedsReRegistration.mockResolvedValue(true);
    render(<App />);

    const prompt = await screen.findByRole('region', { name: /passkey/i });
    expect(within(prompt).getByText(/can.t be verified/i)).toBeInTheDocument();
    fireEvent.click(within(prompt).getByRole('button', { name: /Re-register passkey/i }));

    await waitFor(() => {
      expect(vi.mocked(WebAuthnService).registerIdentityKey).toHaveBeenCalledOnce();
    });
    await waitFor(() => {
      expect(screen.queryByRole('region', { name: /passkey/i })).not.toBeInTheDocument();
    });
  });

  it('remembers "Not now" for the passkey re-register prompt', async () => {
    walletServiceMockState.passkeyNeedsReRegistration.mockResolvedValue(true);
    const { unmount } = render(<App />);

    const prompt = await screen.findByRole('region', { name: /passkey/i });
    fireEvent.click(within(prompt).getByRole('button', { name: /Not now/i }));
    expect(screen.queryByRole('region', { name: /passkey/i })).not.toBeInTheDocument();
    unmount();

    render(<App />);
    await screen.findByText('Age Credential (GovID)');
    expect(screen.queryByRole('region', { name: /passkey/i })).not.toBeInTheDocument();
    expect(vi.mocked(WebAuthnService).registerIdentityKey).not.toHaveBeenCalled();
  });

  it('shows no re-register prompt when the passkey is verifiable', async () => {
    render(<App />);
    await screen.findByText('Age Credential (GovID)');
    expect(screen.queryByRole('region', { name: /passkey/i })).not.toBeInTheDocument();
  });

  it('Reset Wallet wipes the vault and unlinks the device passkey (explicit escape hatch)', async () => {
    const webAuthnServiceMock = vi.mocked(WebAuthnService);
    webAuthnServiceMock.isAvailable.mockResolvedValueOnce(true);
    webAuthnServiceMock.isIdentityRegistered.mockResolvedValueOnce(true); // returning → locked screen

    render(<App />);

    await screen.findByText('Wallet Locked');
    fireEvent.click(screen.getByRole('button', { name: /Reset Wallet \(start over/i }));
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Reset wallet' }));

    await waitFor(() => {
      expect(walletServiceMockState.resetWallet).toHaveBeenCalledOnce();
      expect(webAuthnServiceMock.clearRegistration).toHaveBeenCalledOnce();
    });
  });

  it('Reset Wallet does nothing if the user cancels the confirmation', async () => {
    const webAuthnServiceMock = vi.mocked(WebAuthnService);
    webAuthnServiceMock.isAvailable.mockResolvedValueOnce(true);
    webAuthnServiceMock.isIdentityRegistered.mockResolvedValueOnce(true);

    render(<App />);

    await screen.findByText('Wallet Locked');
    fireEvent.click(screen.getByRole('button', { name: /Reset Wallet \(start over/i }));
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

    expect(walletServiceMockState.resetWallet).not.toHaveBeenCalled();
    expect(webAuthnServiceMock.clearRegistration).not.toHaveBeenCalled();
  });

  it('exporting the audit report before reset never starts the reset', async () => {
    const webAuthnServiceMock = vi.mocked(WebAuthnService);
    walletServiceMockState.getRecentAuditLogs.mockReturnValue([
      { id: 'e1', timestamp: '2026-12-10T10:00:00Z', action: 'POLICY_EVALUATED', previousHash: '0', currentHash: '1' },
    ]);
    stubObjectUrl();
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    render(<App />);

    await openWalletPage('Settings');
    fireEvent.click(screen.getByRole('button', { name: 'Reset device wallet' }));
    const dialog = screen.getByRole('dialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Export signed audit report' }));

    expect(await within(dialog).findByRole('status')).toHaveTextContent('Download started');
    expect(walletServiceMockState.exportAuditReport).toHaveBeenCalled();
    expect(click).toHaveBeenCalledTimes(1);
    expect(walletServiceMockState.resetWallet).not.toHaveBeenCalled();
    expect(webAuthnServiceMock.clearRegistration).not.toHaveBeenCalled();

    fireEvent.click(within(dialog).getByRole('button', { name: 'File checked – reset now' }));
    await waitFor(() => expect(walletServiceMockState.resetWallet).toHaveBeenCalledOnce());
  });

  describe('work and data of the old identity after a reset', () => {
    async function confirmResetFromSettings() {
      fireEvent.click(await screen.findByRole('button', { name: 'Settings' }));
      fireEvent.click(screen.getByRole('button', { name: 'Reset device wallet' }));
      fireEvent.click(
        within(screen.getByRole('dialog')).getByRole('button', { name: 'Reset wallet' })
      );
    }
    async function resetFromSettings() {
      vi.mocked(WebAuthnService).isAvailable.mockResolvedValueOnce(true); // enrollment screen
      await confirmResetFromSettings();
      await screen.findByText('Welcome to AskMI');
    }

    it('removes the cached biometric proof and the request in the URL', async () => {
      render(<App />);
      await screen.findByText('Age Credential (GovID)');
      sessionStorage.setItem('askmi_webauthn_session', JSON.stringify({ timestamp: Date.now() }));
      window.history.replaceState({}, '', '/?demo=wallet&endpoint=https://v.test&sessionId=old');
      await resetFromSettings();
      expect(sessionStorage.getItem('askmi_webauthn_session')).toBeNull();
      expect(window.location.search).toBe('?demo=wallet');
    });

    it('a presentation that ends after the reset stores no receipt and opens no wallet', async () => {
      await bootstrapFetchMocks('ALLOW');
      const answer = vi.mocked(fetch).getMockImplementation()!;
      let release = () => {};
      const held = new Promise<void>((resolve) => (release = resolve));
      vi.mocked(fetch).mockImplementation(async (input, init) => {
        if (String(input).includes('/direct_post')) await held;
        return answer(input, init);
      });
      window.history.replaceState(
        {},
        '',
        '/?endpoint=https://verifier.test&scenario=liquor-store&verifier=did:askmi:verifier-liquor-store&sessionId=flow-session-123'
      );
      render(<App />);
      const accept = await screen.findByRole('button', { name: /Accept & Prove/i });
      await waitFor(() => expect(accept).not.toBeDisabled());
      fireEvent.click(accept);
      await waitFor(() =>
        expect(vi.mocked(fetch).mock.calls.some(([url]) => /direct_post/.test(String(url)))).toBe(true)
      );

      await resetFromSettings();
      release();
      await waitFor(() => expect(walletServiceMockState.logVpSent).toHaveBeenCalled());
      await new Promise((resolve) => setTimeout(resolve, 50));

      expect(loadConsentReceiptHistory()).toEqual([]);
      expect(screen.getByText('Welcome to AskMI')).toBeInTheDocument();
      expect(screen.queryByRole('button', { name: /Accept & Prove/i })).not.toBeInTheDocument();
    });

    it('a presentation that ends after a blocked reset does not open the locked wallet', async () => {
      vi.stubGlobal('alert', vi.fn());
      let finish = () => {};
      walletServiceMockState.generatePresentation.mockReturnValueOnce(
        new Promise((_, reject) => (finish = () => reject(new Error('late'))))
      );
      walletServiceMockState.resetWallet.mockRejectedValueOnce(new ResetBlockedError('blocked'));
      render(<App />);
      await openWalletPage('Requests');
      fireEvent.click(document.getElementById('btn-liquor-store')!);
      await waitFor(() => expect(walletServiceMockState.generatePresentation).toHaveBeenCalled());
      fireEvent.click(screen.getByRole('button', { name: 'Settings' }));
      fireEvent.click(screen.getByRole('button', { name: 'Reset device wallet' }));
      fireEvent.click(
        within(screen.getByRole('dialog')).getByRole('button', { name: 'Reset wallet' })
      );
      await screen.findByText('Wallet Locked');
      // The biometric prompt is open and stays unanswered.
      vi.mocked(WebAuthnService).isIdentityRegistered.mockResolvedValueOnce(true);
      vi.mocked(WebAuthnService).provePresence.mockReturnValueOnce(new Promise(() => {}));
      fireEvent.click(screen.getByRole('button', { name: /Unlock/i }));
      finish();
      await new Promise((resolve) => setTimeout(resolve, 50));
      expect(screen.queryByRole('button', { name: 'Requests' })).not.toBeInTheDocument();
    });

    it('clears this tab and tells the others when only the passkey link could not be removed', async () => {
      vi.stubGlobal('alert', vi.fn());
      const postMessage = vi.fn();
      vi.stubGlobal(
        'BroadcastChannel',
        class {
          postMessage = postMessage;
          close = () => {};
        }
      );
      vi.mocked(WebAuthnService).clearRegistration.mockRejectedValueOnce(new Error('passkey store'));
      render(<App />);
      await screen.findByText('Age Credential (GovID)');
      walletServiceMockState.getCredentials.mockResolvedValue([]);
      fireEvent.click(screen.getByRole('button', { name: 'Settings' }));
      fireEvent.click(screen.getByRole('button', { name: 'Reset device wallet' }));
      fireEvent.click(
        within(screen.getByRole('dialog')).getByRole('button', { name: 'Reset wallet' })
      );
      await screen.findByText('Wallet Locked');
      expect(postMessage).toHaveBeenCalledTimes(1);
      walletServiceMockState.getCredentials.mockRejectedValue(new Error('unreadable'));
      fireEvent.click(screen.getByRole('button', { name: /Unlock/i }));
      fireEvent.click(await screen.findByRole('button', { name: 'Credentials' }));
      expect(screen.queryByText('Age Credential (GovID)')).not.toBeInTheDocument();
    });

    it('uses a new verifier session id', async () => {
      await bootstrapFetchMocks('ALLOW');
      walletServiceMockState.generatePresentation.mockResolvedValue({
        encryptedVp: 'vp',
        auditLog: [],
      });
      const sessionIds = () =>
        vi
          .mocked(fetch)
          .mock.calls.map(([, init]) => new Headers(init?.headers).get('X-AskMI-Session-Id'))
          .filter(Boolean);
      const prove = async (count: number) => {
        fireEvent.click(await screen.findByRole('button', { name: 'Requests' }));
        fireEvent.click(document.getElementById('btn-liquor-store')!);
        await waitFor(() => expect(sessionIds()).toHaveLength(count));
      };
      render(<App />);
      await prove(1);
      await waitFor(() => expect(walletServiceMockState.logVpSent).toHaveBeenCalled());
      await resetFromSettings();
      fireEvent.click(screen.getByRole('button', { name: /Create my AskMI account/i }));
      await prove(2);
      expect(new Set(sessionIds()).size).toBe(2);
    });

    const EPOCH = 'mitch_wallet_v1:identity-epoch';
    const oldReceipt = JSON.stringify([
      {
        receipt: {
          id: 'old-receipt',
          verifier: 'v',
          purpose: 'p',
          claimsShared: [],
          timestamp: '2026-12-31T00:00:00.000Z',
        },
        outcome: 'SUCCESS',
        decisionId: null,
      },
    ]);
    const loadedBy = (type: string) =>
      vi.spyOn(performance, 'getEntriesByType').mockReturnValue([{ type } as never]);

    it('a tab that missed the reset drops its old session data when it starts', async () => {
      loadedBy('back_forward');
      localStorage.setItem(EPOCH, 'new');
      sessionStorage.setItem(EPOCH, 'old');
      sessionStorage.setItem('mitch_consent_receipt_history', oldReceipt);
      sessionStorage.setItem('askmi_webauthn_session', '{}');
      window.history.replaceState({}, '', '/?endpoint=https://v.test&scenario=x&sessionId=old');
      render(<App />);
      await screen.findByText('Age Credential (GovID)');
      expect(loadConsentReceiptHistory()).toEqual([]);
      expect(sessionStorage.getItem('askmi_webauthn_session')).toBeNull();
      expect(window.location.search).toBe('?demo=wallet');
    });

    it('a reload without a reset keeps the receipts', async () => {
      sessionStorage.setItem('mitch_consent_receipt_history', oldReceipt);
      const { unmount } = render(<App />); // first start of this version: no epoch yet
      await screen.findByText('Age Credential (GovID)');
      unmount();
      render(<App />);
      await screen.findByText('Age Credential (GovID)');
      expect(loadConsentReceiptHistory()).toHaveLength(1);
    });

    it.each([
      ['becomes visible again', () => document.dispatchEvent(new Event('visibilitychange'))],
      ['is restored from the page cache', () => window.dispatchEvent(new Event('pageshow'))],
      ['stays visible in a second window', () => window.dispatchEvent(new Event('storage'))],
    ])('a tab that missed the message notices the reset when it %s', async (_, happens) => {
      vi.spyOn(console, 'error').mockImplementation(() => {}); // jsdom cannot reload
      render(<App />);
      await screen.findByText('Age Credential (GovID)');
      sessionStorage.setItem('mitch_consent_receipt_history', oldReceipt);
      localStorage.setItem(EPOCH, 'new');
      happens();
      expect(loadConsentReceiptHistory()).toEqual([]);
    });

    it('going back after the reset does not bring back an older request', async () => {
      const first = render(<App />);
      await screen.findByText('Age Credential (GovID)');
      await resetFromSettings();
      first.unmount();
      loadedBy('back_forward');
      window.history.replaceState({}, '', '/?endpoint=https://v.test&scenario=x&sessionId=old');
      render(<App />);
      await screen.findByText('Age Credential (GovID)');
      expect(window.location.search).toBe('?demo=wallet');
    });

    it('a reload after the reset does not ask the opener for its request again', async () => {
      vi.stubEnv('VITE_WALLET_OPENER_ORIGINS', 'https://verifier.test');
      const opener = { postMessage: vi.fn() };
      vi.stubGlobal('opener', opener);
      const first = render(<App />);
      await screen.findByText('Age Credential (GovID)');
      const asked = opener.postMessage.mock.calls.length;
      expect(asked).toBeGreaterThan(0);
      await resetFromSettings();
      first.unmount();
      loadedBy('reload');
      render(<App />);
      await screen.findByText('Age Credential (GovID)');
      expect(opener.postMessage).toHaveBeenCalledTimes(asked);
    });

    it('a reload of a tab without a reset still announces itself to the opener', async () => {
      vi.stubEnv('VITE_WALLET_OPENER_ORIGINS', 'https://verifier.test');
      const opener = { postMessage: vi.fn() };
      vi.stubGlobal('opener', opener);
      localStorage.setItem(EPOCH, 'current'); // a reset happened before this tab was opened
      const first = render(<App />);
      await screen.findByText('Age Credential (GovID)');
      const asked = opener.postMessage.mock.calls.length;
      first.unmount();
      loadedBy('reload');
      render(<App />);
      await screen.findByText('Age Credential (GovID)');
      expect(opener.postMessage).toHaveBeenCalledTimes(2 * asked);
    });

    it('a tab of an older version that missed the reset does not ask the opener again', async () => {
      vi.stubEnv('VITE_WALLET_OPENER_ORIGINS', 'https://verifier.test');
      const opener = { postMessage: vi.fn() };
      vi.stubGlobal('opener', opener);
      loadedBy('reload');
      localStorage.setItem(EPOCH, 'new'); // this tab has no marker: that version did not set one
      sessionStorage.setItem('mitch_consent_receipt_history', oldReceipt);
      render(<App />);
      await screen.findByText('Age Credential (GovID)');
      expect(loadConsentReceiptHistory()).toEqual([]);
      expect(opener.postMessage).not.toHaveBeenCalled();
    });

    it('a new link in a tab that was reset announces itself again, also after a reload', async () => {
      vi.stubEnv('VITE_WALLET_OPENER_ORIGINS', 'https://verifier.test');
      const opener = { postMessage: vi.fn() };
      vi.stubGlobal('opener', opener);
      const first = render(<App />);
      await screen.findByText('Age Credential (GovID)');
      const asked = opener.postMessage.mock.calls.length;
      await resetFromSettings();
      first.unmount();
      for (const type of ['navigate', 'reload']) {
        loadedBy(type);
        const { unmount } = render(<App />);
        await screen.findByText('Age Credential (GovID)');
        unmount();
      }
      expect(opener.postMessage).toHaveBeenCalledTimes(3 * asked);
    });

    it('offers unlock and reset when the wallet cannot be initialized', async () => {
      vi.spyOn(console, 'error').mockImplementation(() => {});
      walletServiceMockState.initialize.mockRejectedValueOnce(new Error('unreadable'));
      render(<App />);
      await screen.findByText('Wallet Locked');
      expect(screen.getByRole('button', { name: /Reset Wallet \(start over/i })).toBeInTheDocument();
      // No passkey is registered, so unlocking starts again and must not accept just any passkey.
      vi.mocked(WebAuthnService).isAvailable.mockResolvedValueOnce(true);
      vi.mocked(WebAuthnService).isIdentityRegistered.mockResolvedValue(false);
      fireEvent.click(screen.getByRole('button', { name: 'Unlock with Biometrics' }));
      await screen.findByRole('button', { name: 'Create my AskMI account' });
      expect(WebAuthnService.provePresence).not.toHaveBeenCalled();
    });

    it('shows the passkey notice again to the next identity', async () => {
      localStorage.setItem('askmi.passkeyReRegisterPromptDismissed', '1');
      render(<App />);
      await screen.findByText('Age Credential (GovID)');
      await resetFromSettings();
      expect(localStorage.getItem('askmi.passkeyReRegisterPromptDismissed')).toBeNull();
    });

    it('stays locked when it cannot read whether a passkey is registered', async () => {
      vi.mocked(WebAuthnService).isAvailable.mockResolvedValueOnce(true);
      vi.mocked(WebAuthnService).isIdentityRegistered.mockRejectedValueOnce(new Error('unreadable'));
      render(<App />);
      await screen.findByText('Wallet Locked');
    });

    const stubResetChannel = () => {
      const channels: Array<{ onmessage?: () => void; postMessage: ReturnType<typeof vi.fn> }> = [];
      vi.stubGlobal(
        'BroadcastChannel',
        class {
          onmessage?: () => void;
          postMessage = vi.fn();
          close = () => {};
          constructor() {
            channels.push(this);
          }
        }
      );
      return channels;
    };

    it.each([
      ['the shared marker', () => localStorage.setItem(EPOCH, 'new')],
      ['the message', (channel: { onmessage?: () => void }) => channel.onmessage!()],
    ])('a reset in another tab waits for the reset of this tab, told by %s', async (_, tell) => {
      const channels = stubResetChannel();
      const alert = vi.fn();
      vi.stubGlobal('alert', alert);
      vi.spyOn(console, 'error').mockImplementation(() => {}); // jsdom cannot reload
      let block!: () => void;
      walletServiceMockState.resetWallet.mockReturnValueOnce(
        new Promise((_, reject) => (block = () => reject(new ResetBlockedError('blocked'))))
      );
      render(<App />);
      await screen.findByText('Age Credential (GovID)');
      sessionStorage.setItem('mitch_consent_receipt_history', oldReceipt);
      await confirmResetFromSettings();
      tell(channels[0]);
      expect(loadConsentReceiptHistory()).toHaveLength(1);
      // This reset deleted nothing, but the other one did.
      block();
      await waitFor(() => expect(loadConsentReceiptHistory()).toEqual([]));
      expect(alert).toHaveBeenCalledExactlyOnceWith(
        expect.stringContaining('Another wallet tab started a reset')
      );
    });

    describe('a wallet opened while another tab is wiping it', () => {
      const openDuringWipe = async (endWipe: () => void) => {
        const alert = vi.fn();
        vi.stubGlobal('alert', alert);
        vi.spyOn(console, 'error').mockImplementation(() => {}); // jsdom cannot reload
        localStorage.setItem(EPOCH, 'wiping:1');
        let releaseLock!: () => void;
        const wipe = navigator.locks.request(
          'mitch_wallet_v1:credential-key-pair',
          () => new Promise<void>((resolve) => (releaseLock = resolve))
        );
        render(<App />);
        await screen.findByText('Age Credential (GovID)');
        sessionStorage.setItem('mitch_consent_receipt_history', oldReceipt);
        expect(alert).not.toHaveBeenCalled();
        endWipe();
        releaseLock();
        await wipe;
        return alert;
      };

      it('reports it and drops its session data when the wipe was interrupted', async () => {
        const alert = await openDuringWipe(() => {});
        await waitFor(() => expect(loadConsentReceiptHistory()).toEqual([]));
        expect(alert).toHaveBeenCalledExactlyOnceWith(expect.stringContaining('interrupted'));
        expect(localStorage.getItem(EPOCH)).not.toContain('wiping');
      });

      it('reports nothing when the wipe ended', async () => {
        const alert = await openDuringWipe(() => localStorage.setItem(EPOCH, 'ended'));
        await navigator.locks.request('mitch_wallet_v1:credential-key-pair', () => {});
        expect(alert).not.toHaveBeenCalled();
        expect(localStorage.getItem(EPOCH)).toBe('ended');
      });
    });

    it('a tab that missed a reset does not ask for the passkey', async () => {
      vi.spyOn(console, 'error').mockImplementation(() => {}); // jsdom cannot reload
      vi.mocked(WebAuthnService).isAvailable.mockResolvedValueOnce(true);
      vi.mocked(WebAuthnService).isIdentityRegistered.mockResolvedValueOnce(true);
      render(<App />);
      await screen.findByText('Wallet Locked');
      sessionStorage.setItem('mitch_consent_receipt_history', oldReceipt);
      localStorage.setItem(EPOCH, 'new');
      fireEvent.click(screen.getByRole('button', { name: 'Unlock with Biometrics' }));
      await waitFor(() => expect(loadConsentReceiptHistory()).toEqual([]));
      expect(WebAuthnService.provePresence).not.toHaveBeenCalled();
    });

    it('a reset in another tab clears the session data of this tab', async () => {
      const channels = stubResetChannel();
      vi.spyOn(console, 'error').mockImplementation(() => {}); // jsdom cannot reload
      render(<App />);
      await screen.findByText('Age Credential (GovID)');
      sessionStorage.setItem('askmi_webauthn_session', '{}');
      window.history.replaceState({}, '', '/?demo=wallet&endpoint=https://v.test&sessionId=old');
      channels[0].onmessage!();
      expect(window.location.search).toBe('?demo=wallet');
      expect(sessionStorage.getItem('askmi_webauthn_session')).toBeNull();

      await resetFromSettings();
      expect(channels[0].postMessage).toHaveBeenCalledTimes(1);
    });
  });

  describe('failed reset', () => {
    const alert = vi.fn();

    async function resetFromLockScreen(failure: Error) {
      sessionStorage.clear();
      appendConsentReceiptHistory({
        receipt: {
          id: 'r-old',
          verifier: 'verifier-old',
          purpose: 'test',
          claimsShared: [],
          timestamp: '2026-12-10T10:00:00Z',
        },
        outcome: 'SUCCESS',
        decisionId: null,
      });
      onTestFinished(() => {
        clearConsentReceiptHistory();
        vi.unstubAllGlobals();
      });
      alert.mockClear();
      vi.stubGlobal('alert', alert);
      vi.mocked(WebAuthnService).isAvailable.mockResolvedValueOnce(true);
      vi.mocked(WebAuthnService).isIdentityRegistered.mockResolvedValueOnce(true);
      walletServiceMockState.resetWallet.mockRejectedValueOnce(failure);

      render(<App />);
      await screen.findByText('Wallet Locked');
      fireEvent.click(screen.getByRole('button', { name: /Reset Wallet \(start over/i }));
      fireEvent.click(
        within(screen.getByRole('dialog')).getByRole('button', { name: 'Reset wallet' })
      );
      await waitFor(() => expect(alert).toHaveBeenCalledTimes(1));
      expect(await screen.findByText('Wallet Locked')).toBeInTheDocument();
      // Without the registration the next start would open what is left after a new enrollment.
      expect(vi.mocked(WebAuthnService).clearRegistration).not.toHaveBeenCalled();
    }

    it('incomplete: clears the session data and says that the passkey stays linked', async () => {
      await resetFromLockScreen(new Error('Some wallet data may still be stored.'));
      expect(loadConsentReceiptHistory()).toEqual([]);
      expect(alert.mock.calls[0][0]).toMatch(/may still be stored.*passkey stays linked/);
    });

    it('blocked: nothing was deleted, so the consent receipts stay', async () => {
      await resetFromLockScreen(new ResetBlockedError('nothing was deleted'));
      expect(loadConsentReceiptHistory()).toHaveLength(1);
      expect(alert.mock.calls[0][0]).toBe('Reset failed: nothing was deleted');
    });
  });

  it('renders the primary action button on the Requests page', async () => {
    render(<App />);
    await openWalletPage('Requests');
    expect(document.getElementById('btn-liquor-store')).not.toBeNull();
  });

  it('renders request section as its own wallet page', async () => {
    render(<App />);
    await openWalletPage('Requests');
    const demoSection =
      screen.queryByText('🚀 Advanced Feature Demos') || screen.queryByText('Verifier Requests');
    expect(demoSection).not.toBeNull();
  });

  it('renders Doctor Login, EHDS, Pharmacy and Age Check request button IDs', async () => {
    render(<App />);
    await openWalletPage('Requests');
    expect(document.getElementById('btn-doctor-login')).not.toBeNull();
    expect(document.getElementById('btn-pharmacy')).not.toBeNull();
    expect(document.getElementById('btn-ehds-er')).not.toBeNull();
    expect(document.getElementById('btn-liquor-store')).not.toBeNull();
  });

  it('always shows the data-flow section, with no show/hide toggle (G-140 Gap D)', async () => {
    render(<App />);
    await openWalletPage('Trace');

    // Panel is permanent on the Trace page, but no longer expands by default into a
    // full extra dashboard below the credential view.
    expect(screen.getByText('Noch keine Transaktionen')).toBeInTheDocument();
    // The old toggle is gone:
    expect(screen.queryByText('Datenflüsse anzeigen')).not.toBeInTheDocument();
    expect(screen.queryByText('Datenflüsse ausblenden')).not.toBeInTheDocument();
  });

  // G-130.1 Task 2 — Get / Refresh Credential UI ------------------------------

  it('shows an empty-state "Get my credential" CTA when the wallet has no credentials', async () => {
    // After passkey onboarding a fresh wallet is empty; the user needs a clear way to
    // acquire their first credential instead of staring at a blank card area.
    walletServiceMockState.getCredentials.mockResolvedValueOnce([]);

    render(<App />);

    expect(
      await screen.findByRole('button', { name: /Get my credential/i })
    ).toBeInTheDocument();
  });

  it('hides the empty-state and shows a Refresh control once credentials exist, and Refresh re-syncs from the vault', async () => {
    // Default mock returns one Age Credential → wallet is non-empty.
    render(<App />);

    expect(await screen.findByText('Age Credential (GovID)')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Get my credential/i })).not.toBeInTheDocument();

    const refreshBtn = screen.getByRole('button', { name: /Refresh/i });
    const before = walletServiceMockState.getCredentials.mock.calls.length;
    fireEvent.click(refreshBtn);

    await waitFor(() => {
      expect(walletServiceMockState.getCredentials.mock.calls.length).toBeGreaterThan(before);
    });
  });

  it('empty-state "Get my credential" fetches a credential from the issuer (OID4VCI) and stores it', async () => {
    // Only the initial load needs to be empty (so the CTA renders); the post-fetch reload
    // can fall back to the default mock. Using ...Once avoids leaking an override into later tests.
    walletServiceMockState.getCredentials.mockResolvedValueOnce([]);

    render(<App />);

    fireEvent.click(await screen.findByRole('button', { name: /Get my credential/i }));

    await waitFor(() => {
      // ADOPT-0a: handler now delegates to fetchAndStoreSdJwtVc (holder PoP + raw SD-JWT VC storage)
      expect(walletServiceMockState.fetchAndStoreSdJwtVc).toHaveBeenCalled();
    });
  });

  // ── Wallet Shell UX polish: scenario launcher + framed trace (presentation only) ──

  it('groups all four scenarios in a single scenario-launcher region', async () => {
    // The four verifier request examples belong on one dedicated page, not mixed through
    // the wallet, trace, audit, or settings pages.
    render(<App />);
    await openWalletPage('Requests');

    const launcher = screen.getByTestId('scenario-launcher');
    expect(launcher).toContainElement(document.getElementById('btn-liquor-store'));
    expect(launcher).toContainElement(document.getElementById('btn-doctor-login'));
    expect(launcher).toContainElement(document.getElementById('btn-ehds-er'));
    expect(launcher).toContainElement(document.getElementById('btn-pharmacy'));
  });

  it('renders direct wallet page navigation', async () => {
    render(<App />);
    await screen.findByText('Age Credential (GovID)');

    const nav = screen.getByRole('navigation', { name: /wallet sections/i });
    expect(within(nav).getByRole('button', { name: 'Credentials' })).toHaveAttribute(
      'aria-current',
      'page'
    );

    fireEvent.click(within(nav).getByRole('button', { name: 'Requests' }));
    expect(within(nav).getByRole('button', { name: 'Requests' })).toHaveAttribute(
      'aria-current',
      'page'
    );
    expect(screen.getByTestId('scenario-launcher')).toBeInTheDocument();

    fireEvent.click(within(nav).getByRole('button', { name: 'Trace' }));
    expect(within(nav).getByRole('button', { name: 'Trace' })).toHaveAttribute(
      'aria-current',
      'page'
    );
    expect(screen.getByTestId('trace-summary')).toBeInTheDocument();

    fireEvent.click(within(nav).getByRole('button', { name: 'Sovereignty' }));
    expect(within(nav).getByRole('button', { name: 'Sovereignty' })).toHaveAttribute(
      'aria-current',
      'page'
    );
    expect(screen.getAllByRole('heading', { name: 'Sovereignty Center' }).length).toBeGreaterThan(
      0
    );

    fireEvent.click(within(nav).getByRole('button', { name: 'Audit' }));
    expect(within(nav).getByRole('button', { name: 'Audit' })).toHaveAttribute(
      'aria-current',
      'page'
    );

    fireEvent.click(within(nav).getByRole('button', { name: 'Tools' }));
    expect(within(nav).getByRole('button', { name: 'Tools' })).toHaveAttribute(
      'aria-current',
      'page'
    );
    expect(screen.getByRole('heading', { name: 'Tools' })).toBeInTheDocument();
    expect(within(nav).queryByRole('button', { name: 'Dev' })).not.toBeInTheDocument();
  });

  it('shows seven sections in the wallet navigation', async () => {
    render(<App />);
    await screen.findByText('Age Credential (GovID)');

    const nav = screen.getByRole('navigation', { name: /wallet sections/i });
    expect(within(nav).getAllByRole('button').map((b) => b.textContent)).toEqual([
      'Credentials',
      'Requests',
      'Trace',
      'Sovereignty',
      'Audit',
      'Settings',
      'Tools',
    ]);
  });

  it('starts the in-person (ISO 18013-5) flow from a card on the Requests page', async () => {
    render(<App />);
    await openWalletPage('Requests');

    const launcher = screen.getByTestId('scenario-launcher');
    fireEvent.click(within(launcher).getByRole('button', { name: /In person/i }));

    expect(
      await screen.findByRole('heading', { name: 'Proximity Presentation' })
    ).toBeInTheDocument();
  });

  it('keeps document signing and the credential renderer as sections on the Tools page', async () => {
    render(<App />);
    await openWalletPage('Tools');

    expect(screen.getByRole('heading', { name: 'Documents' })).toBeInTheDocument();
    expect(screen.getByText(/Document Signing/)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Credential Renderer' })).toBeInTheDocument();
    expect(document.getElementById('tools-documents')).toBeInTheDocument();
    expect(document.getElementById('tools-renderer')).toBeInTheDocument();
  });

  it('combines advanced tools and dev workbench on the Tools page', async () => {
    render(<App />);
    await openWalletPage('Tools');

    expect(screen.getByRole('heading', { name: 'Tools' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Start guided flow' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'DEV Workbench' })).toBeInTheDocument();
  });

  it('offers the guided demo from the Requests page, not only from Tools', async () => {
    render(<App />);
    await openWalletPage('Requests');

    fireEvent.click(screen.getByRole('button', { name: /Guided demo/i }));

    expect(await screen.findByRole('button', { name: /Run Scenario/i })).toBeInTheDocument();
  });

  it('wires the dev deep-link parser from the Tools page', async () => {
    render(<App />);
    await openWalletPage('Tools');

    fireEvent.click(screen.getByRole('button', { name: /Parse \+ evaluate/i }));

    await waitFor(() => {
      expect(walletServiceMockState.parseDeepLinkRequest).toHaveBeenCalledWith(
        expect.stringContaining('mitch://present')
      );
      expect(walletServiceMockState.evaluateRequest).toHaveBeenCalled();
    });
    expect(await screen.findByText(/Parsed did:askmi:verifier-liquor-store/)).toBeInTheDocument();
  });

  it('marks a scenario as active (aria-current) once it is selected', async () => {
    // Bootstrap the mocks so clicking the scenario runs cleanly (no unhandled verdict throw);
    // the assertion is purely about the synchronous active-selection marking.
    await bootstrapFetchMocks('PROMPT');
    render(<App />);
    await openWalletPage('Requests');

    const doctor = document.getElementById('btn-doctor-login')!;
    expect(doctor).not.toHaveAttribute('aria-current');

    fireEvent.click(doctor);

    expect(document.getElementById('btn-doctor-login')).toHaveAttribute('aria-current', 'true');
  });

  it.each([
    [
      'btn-liquor-store',
      expect.objectContaining({
        verifierId: expect.stringContaining('verifier-liquor-store'),
        requestedClaims: [],
        requestedProvenClaims: ['age >= 18'],
      }),
    ],
    [
      'btn-doctor-login',
      expect.objectContaining({
        verifierId: 'med-portal-login',
        origin: 'https://portal.st-mary.med',
        requirements: expect.arrayContaining([
          expect.objectContaining({
            credentialType: 'AgeCredential',
            requestedClaims: [],
            requestedProvenClaims: ['age >= 18'],
          }),
          expect.objectContaining({
            credentialType: 'EmploymentCredential',
            requestedClaims: ['role', 'licenseId'],
            requestedProvenClaims: [],
          }),
        ]),
      }),
    ],
    [
      'btn-ehds-er',
      expect.objectContaining({
        verifierId: 'hospital-madrid-er-1',
        origin: 'https://er.madrid.health',
        requirements: [
          expect.objectContaining({
            credentialType: 'PatientSummary',
            requestedClaims: ['bloodGroup', 'allergies'],
            requestedProvenClaims: [],
          }),
        ],
      }),
    ],
    [
      'btn-pharmacy',
      expect.objectContaining({
        verifierId: 'pharmacy-berlin-center',
        origin: 'https://pharmacy.berlin.health',
        requirements: [
          expect.objectContaining({
            credentialType: 'Prescription',
            requestedClaims: ['medication', 'dosageInstruction'],
            requestedProvenClaims: [],
          }),
        ],
      }),
    ],
  ])('keeps %s wired to the same wallet evaluation request', async (buttonId, expectedRequest) => {
    await bootstrapFetchMocks('PROMPT');
    render(<App />);
    await openWalletPage('Requests');

    fireEvent.click(document.getElementById(buttonId)!);

    await waitFor(() => expect(walletServiceMockState.evaluateRequest).toHaveBeenCalledOnce());
    expect(walletServiceMockState.evaluateRequest).toHaveBeenCalledWith(
      expectedRequest,
      expect.objectContaining({ userDID: 'did:example:wallet-user' })
    );
    expect(document.getElementById(buttonId)).toHaveAttribute('aria-current', 'true');
  });

  it('frames requested, allowed and sent evidence as one disclosure trace section', async () => {
    render(<App />);
    await openWalletPage('Trace');

    const trace = screen.getByTestId('trace-summary');
    expect(within(trace).getByText(/disclosure trace/i)).toBeInTheDocument();
    expect(within(trace).getAllByTestId('trace-step')).toHaveLength(3);
    expect(within(trace).queryByText('Consent Manager')).not.toBeInTheDocument();

    fireEvent.click(within(trace).getByRole('button', { name: /1 Requested/i }));

    expect(within(trace).getByRole('button', { name: /1 Requested/i })).toHaveAttribute(
      'aria-pressed',
      'true'
    );
    expect(within(trace).getByText('Consent Manager')).toBeInTheDocument();

    fireEvent.click(within(trace).getByRole('button', { name: /3 Sent/i }));

    expect(trace).toContainElement(document.getElementById('dataflow-section'));
  });

  it('fills the trace steps from the latest data-flow transaction', async () => {
    walletServiceMockState.getRecentAuditLogs.mockReturnValue([
      {
        id: 'audit-trace-steps',
        timestamp: '2026-03-15T10:00:00Z',
        action: 'VP_SENT',
        previousHash: '0'.repeat(64),
        currentHash: 'a'.repeat(64),
        metadata: {
          decision_id: 'decision-trace-steps',
          context: 'PROXIMITY_PRESENTATION',
          verifier_did: 'did:askmi:verifier-liquor-store',
          claims_requested: ['age', 'birthDate'],
          claims_shared: ['age'],
        },
      },
    ]);

    render(<App />);
    await openWalletPage('Trace');

    const trace = screen.getByTestId('trace-summary');
    expect(within(trace).getByRole('button', { name: /1 Requested\s*2 items/i })).toBeInTheDocument();
    expect(within(trace).getByRole('button', { name: /3 Sent\s*0 proofs · 1 raw · 1 withheld/i })).toBeInTheDocument();
    expect(within(trace).queryByText('Request loaded')).not.toBeInTheDocument();
  });

  it('wires data-flow erasure action to the wallet service', async () => {
    walletServiceMockState.getRecentAuditLogs.mockReturnValue([
      {
        id: 'audit-erasure',
        timestamp: '2026-03-15T10:00:00Z',
        action: 'VP_SENT',
        previousHash: '0'.repeat(64),
        currentHash: 'a'.repeat(64),
        metadata: {
          decision_id: 'decision-erasure',
          context: 'PROXIMITY_PRESENTATION',
          verifier_did: 'did:askmi:verifier-liquor-store',
          claims_requested: ['age'],
          claims_shared: ['age'],
          erasure_endpoint: 'https://verifier.test/erase',
        },
      },
    ]);

    render(<App />);
    await openWalletPage('Trace');
    fireEvent.click(screen.getByText('Liquor Store'));
    fireEvent.click(screen.getByRole('button', { name: /Löschung anfordern/i }));

    await waitFor(() => {
      expect(walletServiceMockState.requestDataErasure).toHaveBeenCalledWith('decision-erasure');
    });
  });

  it('wires data-flow reporting action to the wallet service', async () => {
    vi.spyOn(window, 'prompt').mockReturnValue('Over-requesting observed');
    walletServiceMockState.getRecentAuditLogs.mockReturnValue([
      {
        id: 'audit-report',
        timestamp: '2026-03-15T10:00:00Z',
        action: 'VP_SENT',
        previousHash: '0'.repeat(64),
        currentHash: 'a'.repeat(64),
        metadata: {
          decision_id: 'decision-report',
          context: 'PROXIMITY_PRESENTATION',
          verifier_did: 'did:askmi:verifier-liquor-store',
          claims_requested: ['age', 'healthRecord'],
          claims_shared: ['age'],
        },
      },
    ]);

    render(<App />);
    await openWalletPage('Trace');
    fireEvent.click(screen.getByText('Liquor Store'));
    fireEvent.click(screen.getByRole('button', { name: /Melden/i }));

    await waitFor(() => {
      expect(walletServiceMockState.reportRelyingParty).toHaveBeenCalledWith(
        'decision-report',
        'Over-requesting observed'
      );
    });
  });

  it('adds one app-scoped session ID to the standalone verifier presentation', async () => {
    await bootstrapFetchMocks('ALLOW');
    walletServiceMockState.generatePresentation.mockResolvedValue({
      encryptedVp: 'encrypted-presentation',
      auditLog: [],
    });
    render(<App />);
    await screen.findByText('Age Credential (GovID)');
    await openWalletPage('Requests');

    fireEvent.click(document.getElementById('btn-liquor-store')!);

    await waitFor(() => {
      const presentationCall = vi
        .mocked(fetch)
        .mock.calls.find(([input]) => String(input).endsWith('/present'));
      expect(presentationCall).toBeDefined();
      expect(new Headers(presentationCall?.[1]?.headers).get('X-AskMI-Session-Id')).toMatch(
        /^[0-9a-f-]{36}$/
      );
    });
  });

  it('records the delivery once the verifier answers the presentation', async () => {
    await bootstrapFetchMocks('ALLOW');
    walletServiceMockState.generatePresentation.mockResolvedValue({
      encryptedVp: 'encrypted-presentation',
      auditLog: [],
    });
    render(<App />);
    await screen.findByText('Age Credential (GovID)');
    await openWalletPage('Requests');

    fireEvent.click(document.getElementById('btn-liquor-store')!);

    await waitFor(() => {
      expect(walletServiceMockState.logVpSent).toHaveBeenCalledWith(
        expect.any(String),
        expect.objectContaining({ context: 'ONLINE_PRESENTATION', acknowledged: true })
      );
    });
  });

  it('does not report a presentation as sent when the verifier is unreachable', async () => {
    await bootstrapFetchMocks('ALLOW');
    walletServiceMockState.generatePresentation.mockResolvedValue({
      encryptedVp: 'encrypted-presentation',
      auditLog: [],
    });
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        if (String(input).endsWith('/present')) throw new TypeError('Failed to fetch');
        return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } });
      }) as unknown as typeof fetch
    );
    render(<App />);
    await screen.findByText('Age Credential (GovID)');
    await openWalletPage('Requests');

    fireEvent.click(document.getElementById('btn-liquor-store')!);
    fireEvent.click(screen.getByRole('button', { name: 'Audit' }));

    await screen.findByText(/Presentation not delivered/);
    expect(screen.queryByText(/PROOF COMPLETE/)).toBeNull();
    expect(screen.queryByText(/📦 Sent/)).toBeNull();
    expect(walletServiceMockState.logVpSent).not.toHaveBeenCalled();
  });

  it('persists a SUCCESS consent receipt after OID4VP approve', async () => {
    await bootstrapFetchMocks('ALLOW');
    window.history.replaceState(
      {},
      '',
      '/?endpoint=https://verifier.test&scenario=liquor-store&verifier=did:askmi:verifier-liquor-store&sessionId=flow-session-123'
    );

    render(<App />);

    const acceptButton = await screen.findByRole('button', { name: /Accept & Prove/i });
    await waitFor(() => expect(acceptButton).not.toBeDisabled());
    fireEvent.click(acceptButton);
    fireEvent.click(screen.getByRole('button', { name: 'Trace' }));
    fireEvent.click(screen.getByRole('button', { name: /1 Requested/i }));

    await screen.findByText('SUCCESS', { selector: '.consent-manager-panel__history-pill' });
    expect(screen.getAllByText(/consent-/).length).toBeGreaterThan(0);
    expect(walletServiceMockState.logVpSent).toHaveBeenCalledWith(
      expect.any(String),
      expect.objectContaining({ context: 'OID4VP_PRESENTATION', acknowledged: true })
    );

    const flowCalls = vi.mocked(fetch).mock.calls.filter(([input]) =>
      /notify-scan|authorize|direct_post/.test(String(input))
    );
    expect(flowCalls).toHaveLength(3);
    for (const [, init] of flowCalls) {
      expect(new Headers(init?.headers).get('X-AskMI-Session-Id')).toBe('flow-session-123');
    }
  });

  it('persists a DENIED receipt when the verifier rejects the presentation', async () => {
    await bootstrapFetchMocks('ALLOW');
    window.history.replaceState(
      {},
      '',
      '/?endpoint=https://verifier.test&scenario=liquor-store&verifier=did:askmi:verifier-liquor-store&sessionId=flow-session-123'
    );
    // ADOPT-0b: real credential path — wallet mock provides presentStoredSdJwtVc
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/authorize')) {
          return new Response(
            JSON.stringify({
              authRequest: {
                response_type: 'vp_token',
                client_id: 'did:askmi:verifier-liquor-store',
                redirect_uri: 'https://verifier.test/direct_post',
                nonce: 'nonce-1',
                presentation_definition: {
                  id: 'pd-1',
                  purpose: 'Age verification',
                  input_descriptors: [
                    { id: 'descriptor-1', constraints: { fields: [{ path: ['$.age'] }] } },
                  ],
                },
                state: 'state-1',
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        if (url.includes('/direct_post')) {
          return new Response(JSON.stringify({ ok: false, error: 'rejected' }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } });
      }) as unknown as typeof fetch
    );

    render(<App />);

    const acceptButton = await screen.findByRole('button', { name: /Accept & Prove/i });
    await waitFor(() => expect(acceptButton).not.toBeDisabled());
    fireEvent.click(acceptButton);
    fireEvent.click(screen.getByRole('button', { name: 'Trace' }));
    fireEvent.click(screen.getByRole('button', { name: /1 Requested/i }));

    await screen.findByText('DENIED', { selector: '.consent-manager-panel__history-pill' });
    expect(screen.getAllByText(/consent-/).length).toBeGreaterThan(0);
  });

  it('records a rejected delivery when the verifier answers without a JSON body', async () => {
    await bootstrapFetchMocks('ALLOW');
    window.history.replaceState(
      {},
      '',
      '/?endpoint=https://verifier.test&scenario=liquor-store&verifier=did:askmi:verifier-liquor-store&sessionId=flow-session-123'
    );
    const jsonFetch = vi.mocked(fetch);
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        // e.g. express-rate-limit's default plain-text 429
        if (String(input).includes('/direct_post')) {
          return new Response('Too many requests, please try again later.', { status: 429 });
        }
        return jsonFetch(input, init);
      }) as unknown as typeof fetch
    );

    render(<App />);

    const acceptButton = await screen.findByRole('button', { name: /Accept & Prove/i });
    await waitFor(() => expect(acceptButton).not.toBeDisabled());
    fireEvent.click(acceptButton);

    await waitFor(() => {
      expect(walletServiceMockState.logVpSent).toHaveBeenCalledWith(
        expect.any(String),
        expect.objectContaining({ context: 'OID4VP_PRESENTATION', acknowledged: false })
      );
    });
    fireEvent.click(screen.getByRole('button', { name: 'Audit' }));
    await screen.findByText(/Verifier rejected: HTTP 429/);
  });
});
