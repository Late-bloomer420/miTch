import { useState, useEffect, useRef, useCallback, useMemo } from 'react';
import './App.css';
import './wallet.css';
import { VisibilityPanel } from './components/VisibilityPanel';
import {
  identityUserHandle,
  isDemoRuntime,
  runtimeOriginAllowed,
  walletDatabaseName,
  walletRoute,
  walletWindowMode,
} from './runtime';
import {
  isPublicDemoAgeRequest,
  PUBLIC_DEMO_ISSUER,
  PUBLIC_DEMO_AGE_POLICY_ID,
  isWalletDeepLink,
  parseConnectHandoff,
  loadConnectRequest,
  presentationAccepted,
} from './utils/connect-handoff';
import { parseOpenerOrigins, readOpenerRequest } from './utils/opener-bridge';

import { type EvaluationContext } from '@askmi/policy-engine';
import type {
  DecisionCapsule,
  VerifierRequest,
  PolicyEvaluationResult,
  PolicyManifest,
  StoredCredentialMetadata,
  VerifierReportCard,
} from '@askmi/shared-types';
import { ASKMI_DEMO, resolveCorrelationId } from '@askmi/shared-types';
import { ReputationSensor } from '@askmi/wallet-core';
import { ResetBlockedError, WalletService } from './services/WalletService';
import { ComplianceDashboard } from './components/AuditReportPanel';
import { PolicyEditor } from './components/PolicyEditor';
import { WebAuthnService } from '@askmi/shared-crypto';
import { PrivacyAuditModal } from './components/PrivacyAuditModal';
import { PrivacyContext, PrivacyConsent } from './services/PrivacyAuditService';
import { ConsentModal } from './components/ConsentModal';
import { ConsentManagerPanel } from './components/ConsentManagerPanel';
import { CredentialCard } from './components/CredentialCard';
import { CONFIG } from './config';
import { downloadJson } from './utils/download-json';
import { removeRequestFromUrl } from './utils/request-url';
import {
  allowOpenerAfterReset,
  clearStoredSessionData,
  discardSessionOfOldIdentity,
  isRevisitAfterReset,
} from './utils/stored-session';
import { endInterruptedWipe, isSessionOfOldIdentity } from './utils/identity-epoch';
import { openResetChannel, type ResetChannel } from './utils/reset-channel';
import { ResetWalletDialog } from './components/ResetWalletDialog';
import {
  appendConsentReceiptHistory,
  loadConsentReceiptHistory,
} from './consent-manager/receipt-store';
import { GuidedDemoMode, type DemoStep } from './components/GuidedDemoMode';
import { buildSessionCleanup, type AuthorizationRequest } from '@askmi/oid4vp';
import type { ConsentReceipt } from '@askmi/oid4vp';
import { DataFlowPanel } from './components/DataFlowPanel';
import { SovereigntyCenter } from './components/SovereigntyCenter';
import { DocumentsTab } from './components/DocumentsTab';
import { ProximityView } from './components/ProximityView';
import { LandingPage } from './LandingPage';
import { translateClaim } from './utils/i18n';
import { isIssuerTrustedFor } from './utils/issuer-trust';
import { describeTraceSteps } from './utils/trace-steps';
import { DataFlowService, type DataFlowTransaction } from '@askmi/data-flow';
import { padPayload, UNIFORM_HEADERS, applyJitter } from './utils/anti-fingerprinting';
import { isSingleUsePresentation } from './utils/single-use';

const traceFlowService = new DataFlowService();
const isPublicDemoIssuer = CONFIG.ISSUER_ENDPOINT === PUBLIC_DEMO_ISSUER;

function publicWalletWindowLabel(): string {
  const mode = walletWindowMode(
    window.matchMedia?.('(display-mode: standalone)').matches === true,
    (navigator as Navigator & { standalone?: boolean }).standalone
  );
  return mode === 'standalone' ? 'Wallet im App-Fenster' : 'Wallet im Browser';
}

const PASSKEY_PROMPT_DISMISSED_KEY = 'askmi.passkeyReRegisterPromptDismissed';

// Per-viewer convenience flag; storage can be blocked (private mode), so never throw.
function readLocalFlag(key: string): boolean {
  try {
    return localStorage.getItem(key) === '1';
  } catch {
    return false;
  }
}

function writeLocalFlag(key: string): void {
  try {
    localStorage.setItem(key, '1');
  } catch {
    // ignore: the prompt simply shows again next time
  }
}

function clearLocalFlag(key: string): void {
  try {
    localStorage.removeItem(key);
  } catch {
    // ignore: storage blocked, so the flag was never written
  }
}

type WalletStatus =
  | 'LOCKED'
  | 'WELCOME'
  | 'LOCKED_PASSKEY'
  | 'UNLOCKING'
  | 'IDLE'
  | 'EVALUATING'
  | 'PROVING'
  | 'SHREDDED'
  | 'DENIED';

type DemoScenarioId = 'liquor-store' | 'doctor-login' | 'ehds-er' | 'pharmacy';
type TraceDetailPanel = 'consent' | 'compliance' | 'data-flow';
type WalletPage =
  | 'credentials'
  | 'requests'
  | 'trace'
  | 'sovereignty'
  | 'audit'
  | 'settings'
  | 'tools';

const DEMO_STEPS_CONFIG: Omit<DemoStep, 'onExecute'>[] = [
  {
    id: 1,
    scenario: '🍺 Age Check',
    title: 'Age Verification — Zero Knowledge',
    description:
      'A liquor store scans your wallet QR. AskMI evaluates the request against ' +
      'your policy. The store is trusted and only asks for proof of age ≥ 18. ' +
      'No consent dialog needed — AskMI auto-approves because the rule already covers this.',
    whatVerifierSees: '✅ age ≥ 18: true (proof only)',
    whatIsBlocked: '❌ birthDate  ❌ name  ❌ address',
    buttonId: 'btn-liquor-store',
    expectedVerdict: 'ALLOW',
  },
  {
    id: 2,
    scenario: '🏥 Doctor Login',
    title: 'Multi-Credential — Consent Required',
    description:
      'A hospital portal requests your ID (age ≥ 18) and medical license. ' +
      'AskMI finds a matching rule but flags it for explicit consent — ' +
      'two credential types, professional data. You must approve.',
    whatVerifierSees: '✅ age ≥ 18  ✅ role: Physician  ✅ licenseId',
    whatIsBlocked: '❌ birthDate  ❌ salary  ❌ home address',
    buttonId: 'btn-doctor-login',
    expectedVerdict: 'PROMPT',
  },
  {
    id: 3,
    scenario: '🚑 EHDS Emergency',
    title: 'Health Data — Biometric Binding Required',
    description:
      'A Spanish ER requests your patient summary (blood group, allergies). ' +
      'This is Layer 2 data — the highest protection tier. AskMI requires ' +
      'explicit consent AND biometric presence (WebAuthn). ' +
      'The Approve button stays locked until your fingerprint/PIN confirms presence.',
    whatVerifierSees: '✅ bloodGroup  ✅ allergies  ✅ emergencyContacts',
    whatIsBlocked: '❌ diagnosis history  ❌ genetic data  ❌ insuranceId',
    buttonId: 'btn-ehds-er',
    expectedVerdict: 'PROMPT+BIOMETRIC',
  },
  {
    id: 4,
    scenario: '💊 Pharmacy',
    title: 'ePrescription — Time-Limited Disclosure',
    description:
      'A pharmacy requests your prescription details. The credential is only ' +
      'valid for 30 days (freshness policy). After approval, the session key is ' +
      'destroyed immediately — Crypto-Shredding in action.',
    whatVerifierSees: '✅ medication  ✅ dosageInstruction  ✅ refillsRemaining',
    whatIsBlocked: '❌ diagnosis  ❌ genetic data  ❌ insuranceId',
    buttonId: 'btn-pharmacy',
    expectedVerdict: 'PROMPT',
  },
];

const LOCK_STATUSES: WalletStatus[] = ['LOCKED', 'WELCOME', 'LOCKED_PASSKEY', 'UNLOCKING'];

interface WalletAppProps {
  /** False after a reset: requests addressed to the previous identity are not picked up again. */
  isFirstIdentity: boolean;
  /** Replaces this instance with a new one, after the reset deleted everything. */
  onIdentityReset: () => void;
}

function WalletApp({ isFirstIdentity, onIdentityReset }: WalletAppProps) {
  useEffect(() => {
    document.title = 'AskMI Wallet';
  }, []);

  // `setLockStatus` is only for startup, unlock, enrollment and reset.
  const [status, setLockStatus] = useState<WalletStatus>('LOCKED');
  // Everything else reports its progress here. It cannot open a locked wallet, not even while
  // the biometric prompt is showing: a presentation may still be running from before the lock.
  const setStatus = (next: WalletStatus) =>
    setLockStatus((current) => (LOCK_STATUSES.includes(current) ? current : next));
  const [logs, setLogs] = useState<string[]>([]);
  const [evaluationResult, setEvaluationResult] = useState<PolicyEvaluationResult | null>(null);
  const [showConsent, setShowConsent] = useState(false);
  const [currentPolicy, setCurrentPolicy] = useState<PolicyManifest | null>(null);
  const [currentRequest, setCurrentRequest] = useState<VerifierRequest | null>(null);
  const [showPrivacyAudit, setShowPrivacyAudit] = useState(false);
  const [_privacyConsent, setPrivacyConsent] = useState<PrivacyConsent | null>(null);
  const [, setReputationReports] = useState<VerifierReportCard[]>([]);
  const [lastConsentReceipt, setLastConsentReceipt] = useState<ConsentReceipt | null>(null);
  const [consentReceiptHistory, setConsentReceiptHistory] = useState(() =>
    loadConsentReceiptHistory()
  );
  const [guidedDemoActive, setGuidedDemoActive] = useState(false);
  const [showSecondary, setShowSecondary] = useState(false);
  const [activeScenario, setActiveScenario] = useState<DemoScenarioId>('liquor-store');
  const [activeWalletPage, setActiveWalletPage] = useState<WalletPage>('credentials');
  const [showPasskeyPrompt, setShowPasskeyPrompt] = useState(false);

  // On narrow screens the section rail scrolls sideways; keep the chosen tab visible,
  // also after a resize or rotation.
  useEffect(() => {
    const revealActiveTab = () =>
      document
        .querySelector('.wallet-nav button[aria-current="page"]')
        ?.scrollIntoView?.({ block: 'nearest', inline: 'nearest' });
    revealActiveTab();
    window.addEventListener('resize', revealActiveTab);
    return () => window.removeEventListener('resize', revealActiveTab);
  }, [activeWalletPage]);
  const [showProximityPreview, setShowProximityPreview] = useState(false);
  const [traceDetailPanel, setTraceDetailPanel] = useState<TraceDetailPanel | null>('data-flow');
  const [flashAllow, setFlashAllow] = useState(false);
  const [copyLabel, setCopyLabel] = useState('Copy Log');
  const [credentialStatus, setCredentialStatus] = useState<'idle' | 'fetching' | 'done' | 'error'>(
    'idle'
  );
  const [issueBirthDate, setIssueBirthDate] = useState('1998-06-15');
  const [demoAgeProfile, setDemoAgeProfile] = useState<'adult' | 'minor' | 'revoked'>('adult');
  const [publicDemoCredentialId, setPublicDemoCredentialId] = useState<string>();
  const [credentials, setCredentials] = useState<StoredCredentialMetadata[]>([]);
  // G-130.1 Task 2 — dedicated status for the user-facing Refresh control, kept separate
  // from `credentialStatus` so refreshing never disturbs the demo issuance button's label.
  const [refreshStatus, setRefreshStatus] = useState<'idle' | 'refreshing' | 'done'>('idle');

  const loadWalletCredentials = async () => {
    try {
      const creds = await walletRef.current.getCredentials();
      setCredentials(creds);
    } catch (e) {
      console.warn('Failed loading credentials', e);
    }
  };

  // G-130.1 Task 2 — REFRESH: re-sync the visible credential list from the encrypted
  // vault. Reflects current truth (a single-use credential spent in a presentation, or a
  // credential issued in another tab) without re-hitting the issuer.
  const handleRefreshCredentials = async () => {
    setRefreshStatus('refreshing');
    addLog('🔄 Refreshing credentials from your device vault…', 'info');
    await loadWalletCredentials();
    setRefreshStatus('done');
    addLog('✅ Credentials up to date.', 'success');
    setTimeout(() => setRefreshStatus('idle'), 2000);
  };

  // Dev affordance (Proof-Randomization U-12): mint the next issued credential
  // as single-use. The constraint is fixed at issuance, never mutated in-wallet.
  // Dev-only (see import.meta.env.DEV); tree-shaken from production builds.
  const [mintSingleUse, setMintSingleUse] = useState(false);
  const [devDeepLinkInput, setDevDeepLinkInput] = useState(
    'mitch://present?verifier=did:askmi:verifier-liquor-store&nonce=dev-nonce-001'
  );
  const [devRawCredentialId, setDevRawCredentialId] = useState('');
  const [devToolStatus, setDevToolStatus] = useState(
    'DEV tools are local-only and do not send data.'
  );

  // G-120: popup bridge. Off unless opener origins are configured (#239).
  useEffect(() => {
    const allowedOrigins = parseOpenerOrigins(import.meta.env.VITE_WALLET_OPENER_ORIGINS);
    if (allowedOrigins.length === 0 || !window.opener) return;

    const handleOpenerMessage = (event: MessageEvent) => {
      const request = readOpenerRequest(event, window.opener, allowedOrigins);
      if (!request) return;
      allowOpenerAfterReset();
      addLog(`📨 Received OID4VP request from opener ${event.origin}`, 'info');
      handleIncomingOID4VPFromOpener(
        request.scenario,
        request.endpoint,
        request.verifier,
        request.sessionId
      );
    };

    window.addEventListener('message', handleOpenerMessage);

    // The browser delivers each message only if the opener is at that origin.
    for (const origin of isFirstIdentity && !isRevisitAfterReset() ? allowedOrigins : []) {
      window.opener.postMessage({ type: 'ASKMI_WALLET_READY' }, origin);
      window.opener.postMessage({ type: 'MITCH_WALLET_READY' }, origin);
    }

    return () => window.removeEventListener('message', handleOpenerMessage);
  }, []);

  const handleIncomingOID4VPFromOpener = async (
    scenario: string,
    endpoint: string,
    verifier: string,
    sessionId: string
  ) => {
    await handleIncomingOID4VP({ scenario, endpoint, verifier, sessionId });
  };
  const [incomingOID4VP, setIncomingOID4VP] = useState<{
    scenario: string;
    endpoint: string;
    verifier: string;
    sessionId: string;
    requestUri?: string;
    expectedNonce?: string;
  } | null>(() => {
    if (!isFirstIdentity) return null;
    try {
      const connectHandoff = parseConnectHandoff(window.location.search);
      if (connectHandoff) return connectHandoff;
      const p = new URLSearchParams(window.location.search);
      const endpoint = p.get('endpoint');
      const scenario = p.get('scenario');
      const sessionId = p.get('sessionId');
      if (!endpoint || !scenario || !sessionId) return null;
      return {
        scenario,
        endpoint,
        verifier: p.get('verifier') ?? ASKMI_DEMO.verifierDid,
        sessionId,
      };
    } catch {
      return null;
    }
  });

  const logContainerRef = useRef<HTMLDivElement>(null);
  const walletRef = useRef<WalletService>(new WalletService());
  const pendingOid4vp = useRef<{
    request: AuthorizationRequest;
    sessionId: string;
    decisionId: string;
  } | null>(null);
  const verifierSessionIdRef = useRef(crypto.randomUUID());
  const recentAuditEntries = useMemo(() => walletRef.current.getRecentAuditLogs(200), [logs]);
  const traceSteps = useMemo(() => {
    const latest = traceFlowService
      .buildTransactions(recentAuditEntries)
      .reduce<
        DataFlowTransaction | undefined
      >((newest, txn) => (!newest || txn.startedAt > newest.startedAt ? txn : newest), undefined);
    return describeTraceSteps(latest);
  }, [recentAuditEntries]);

  const addLog = (msg: string, type: 'info' | 'success' | 'warning' | 'error' = 'info') => {
    const time = new Date().toLocaleTimeString();
    setLogs((prev) => [...prev, `${type.toUpperCase()}|${time} | ${msg}`]);
  };

  /**
   * Record that a presentation reached the verifier (it answered the request).
   * VP_GENERATED only says a presentation was prepared; the Disclosure Trace
   * reports "sent" from this event. A failed audit write is surfaced but does
   * not change the outcome of a presentation that was already delivered.
   */
  const recordDelivery = async (
    decisionId: string,
    context: 'ONLINE_PRESENTATION' | 'OID4VP_PRESENTATION',
    acknowledged: boolean
  ) => {
    try {
      await walletRef.current.logVpSent(decisionId, {
        decision_id: decisionId,
        context,
        acknowledged,
      });
    } catch (e) {
      console.error('Delivery audit failed:', e);
      addLog('⚠️ Delivery could not be written to the audit log', 'warning');
    }
  };

  const handleReportReputation = useCallback(() => {
    if (!currentRequest) {
      addLog('⚠️ Reputation report skipped: original verifier request unavailable', 'warning');
      return;
    }

    const trackerCount = _privacyConsent?.acceptedTrackers.length ?? 0;
    const report = ReputationSensor.generateReport(
      currentRequest,
      evaluationResult?.decisionCapsule,
      trackerCount
    );
    setReputationReports((prev) => [...prev, report]);
    addLog(
      `🧭 VRN report stored locally for ${String(report.verifierId)} (score ${report.localPrivacyScore.toFixed(2)}, over-requesting: ${report.metrics.overRequestingDetected ? 'yes' : 'no'})`,
      report.metrics.overRequestingDetected ? 'warning' : 'info'
    );
  }, [currentRequest, evaluationResult?.decisionCapsule, _privacyConsent]);

  // Wire the DataFlow panel's per-transaction GDPR controls to the wallet.
  // Fail-closed surfacing: the wallet only reports success after the endpoint
  // confirms delivery, and any failure (or unexpected throw) is shown to the
  // user rather than swallowed.
  const handleDataFlowAction = useCallback(
    async (type: 'erasure' | 'report', decisionId: string) => {
      try {
        if (type === 'erasure') {
          addLog(`🗑️ Datenlöschung (DSGVO Art. 17) für Transaktion angefordert…`, 'info');
          const res = await walletRef.current.requestDataErasure(decisionId);
          addLog(res.message, res.success ? 'success' : 'error');
        } else {
          const reason = window.prompt(
            'Grund der Meldung an die Aufsichtsbehörde:',
            'Über-Anfrage / Verdacht auf Missbrauch'
          );
          if (reason === null) {
            addLog('🚩 Meldung abgebrochen.', 'info');
            return;
          }
          addLog('🚩 Verifier wird der Aufsichtsbehörde gemeldet…', 'info');
          const res = await walletRef.current.reportRelyingParty(decisionId, reason);
          addLog(res.message, res.success ? 'success' : 'error');
        }
      } catch (e) {
        addLog(`❌ Aktion fehlgeschlagen: ${e instanceof Error ? e.message : String(e)}`, 'error');
      }
    },
    []
  );

  const handleExportAuditReport = useCallback(() => walletRef.current.exportAuditReport(), []);
  const handleSyncAuditToL2 = useCallback(() => walletRef.current.syncAuditToL2(), []);
  const getRecentComplianceLogs = useCallback(() => recentAuditEntries, [recentAuditEntries]);
  const getAuditChainStatus = useCallback(() => walletRef.current.verifyAuditChain(), []);

  const handleDeleteCredential = useCallback(async (credential: StoredCredentialMetadata) => {
    const label = credential.type?.find((type) => type !== 'VerifiableCredential') ?? credential.id;
    const confirmed =
      typeof window !== 'undefined' && typeof window.confirm === 'function'
        ? window.confirm(
            `Delete ${label}?\n\nThis removes only this credential from the local wallet. This cannot be undone.`
          )
        : true;
    if (!confirmed) return;

    try {
      const removed = await walletRef.current.deleteCredential(credential.id);
      if (removed) {
        await loadWalletCredentials();
        addLog(`🗑️ Deleted credential ${label}.`, 'warning');
      } else {
        addLog(`⚠️ Credential ${label} was not found in the wallet.`, 'warning');
      }
    } catch (e) {
      const message = `Credential delete failed: ${e instanceof Error ? e.message : String(e)}`;
      addLog(`❌ ${message}`, 'error');
      window.alert?.(message);
    }
  }, []);

  // Auto-scroll Audit Log (UX-05)
  useEffect(() => {
    if (logContainerRef.current) {
      logContainerRef.current.scrollTop = logContainerRef.current.scrollHeight;
    }
  }, [logs]);

  // Auto-init for Demo
  // StrictMode (main.tsx) runs mount effects twice in development. Boot only once per
  // mount; an explicit reset boots again by replacing the mounted instance.
  const hasBootstrappedRef = useRef(false);

  const startWallet = async () => {
    addLog('🔐 Initializing Wallet Service...', 'info');
    try {
      await walletRef.current.initialize('123456');
      addLog('🔓 Wallet Decrypted & Ready', 'success');
      setCurrentPolicy(walletRef.current.getPolicy());

      let nextStatus: WalletStatus = 'IDLE';
      try {
        // Model A — the passkey IS the account. A single device-bound platform
        // identity key is registered once on first run; it persists across reloads
        // (passkeyDb), so the wallet never treats a returning device as a new user.
        const isAvailable = await WebAuthnService.isAvailable();
        const hasIdentity = await WebAuthnService.isIdentityRegistered();
        if (hasIdentity) {
          // RETURNING device: reuse the existing identity (no re-enroll), gated behind
          // exactly one unlock ceremony before any credential is shown. This also holds while
          // the authenticator is unavailable, for example on a laptop with a closed lid.
          addLog('🔒 Passkey unlock required before presentation flow.', 'info');
          nextStatus = 'LOCKED_PASSKEY';
        } else if (isAvailable) {
          // First run (G-130.1 Task 3): do NOT auto-fire the registration ceremony.
          // A surprise biometric prompt with no framing reads as a scam. Show a welcome
          // screen first; enrollment runs only on the explicit "Create account" gesture.
          addLog('👋 First run on this device — welcome.', 'info');
          nextStatus = 'WELCOME';
        } else {
          addLog('⚠️ Platform Passkey unavailable; demo fallback unlocked locally.', 'warning');
          nextStatus = 'IDLE';
        }
      } catch (authError) {
        // Unknown is not "no passkey": credentials may be stored, so stay locked.
        nextStatus = 'LOCKED_PASSKEY';
        addLog(
          `⚠️ Passkey check failed, wallet stays locked: ${authError instanceof Error ? authError.message : String(authError)}`,
          'warning'
        );
      }

      await loadWalletCredentials();
      if (
        !readLocalFlag(PASSKEY_PROMPT_DISMISSED_KEY) &&
        (await walletRef.current.passkeyNeedsReRegistration().catch(() => false))
      ) {
        setShowPasskeyPrompt(true);
      }
      setLockStatus(nextStatus);
    } catch (e) {
      console.error(e);
      const message = e instanceof Error ? e.message : String(e);
      addLog(`❌ Init Failed: ${message || 'Unknown error'}`, 'error');
      // Unlocking initializes again, and this screen also offers the reset.
      setLockStatus('LOCKED_PASSKEY');
    }
  };

  useEffect(() => {
    if (hasBootstrappedRef.current) return;
    hasBootstrappedRef.current = true;
    void startWallet();
  }, []);

  // Explicit, user-initiated reset — the only sanctioned way to wipe the wallet.
  // Clears the encrypted vault AND the device passkey/identity meta, then replaces this
  // component instance, so the device starts fresh (first-run enrollment) and work that is
  // still running can only reach the old instance. ResetWalletDialog decides
  // when: exporting the audit report never starts the reset, because a browser cannot
  // confirm that the file was saved.
  const [showResetDialog, setShowResetDialog] = useState(false);
  const getLatestAuditEntryId = () => walletRef.current.getRecentAuditLogs(1)[0]?.id ?? null;
  const handleExportBeforeReset = async () => {
    const report = await walletRef.current.exportAuditReport();
    const ts = new Date().toISOString().replace(/[:.]/g, '-');
    downloadJson(report, `mitch-audit-report-before-reset-${ts}.json`);
    addLog('📄 Audit report download started. Reset waits for your confirmation.', 'info');
  };
  /** Counts started wipes. A presentation begun before one must not store its receipt. */
  const wipeCountRef = useRef(0);
  const resetChannelRef = useRef<ResetChannel | null>(null);
  const resettingRef = useRef(false);
  /** Another tab reported its reset during the reset of this tab. */
  const otherTabResetRef = useRef(false);
  /** Session data that outlives this component instance. */
  const clearStoredSession = () => {
    otherTabResetRef.current = false;
    wipeCountRef.current++;
    clearStoredSessionData();
    // A request in the URL was addressed to the old identity. A later reload must not pick it up.
    removeRequestFromUrl();
  };
  const leaveOldIdentity = () => {
    clearStoredSession();
    window.location.reload();
  };
  useEffect(() => {
    const channel = openResetChannel(() => {
      if (resettingRef.current) otherTabResetRef.current = true;
      else leaveOldIdentity();
    });
    resetChannelRef.current = channel;
    void endInterruptedWipe().then((interrupted) => {
      if (!interrupted || resettingRef.current) return;
      window.alert?.(
        'A wallet reset was interrupted. Some wallet data may still be stored. Reset the wallet ' +
          'again to finish. If you came from a verifier, open its link again afterwards.'
      );
      leaveOldIdentity();
    });
    // A tab misses the message if it was frozen, if the browser has no BroadcastChannel, or if
    // the resetting tab was closed too early.
    const checkForMissedReset = () => {
      if (!document.hidden && !resettingRef.current && isSessionOfOldIdentity()) leaveOldIdentity();
    };
    document.addEventListener('visibilitychange', checkForMissedReset);
    window.addEventListener('pageshow', checkForMissedReset);
    window.addEventListener('storage', checkForMissedReset);
    return () => {
      channel.close();
      document.removeEventListener('visibilitychange', checkForMissedReset);
      window.removeEventListener('pageshow', checkForMissedReset);
      window.removeEventListener('storage', checkForMissedReset);
    };
  }, []);
  /** Needed whenever this instance stays mounted: the wipe or a step after it failed. */
  const clearIdentitySessionState = () => {
    clearStoredSession();
    setConsentReceiptHistory([]);
    setLastConsentReceipt(null);
    setCurrentRequest(null);
    setIncomingOID4VP(null);
    setPrivacyConsent(null);
    setReputationReports([]);
    setCredentials([]);
    setEvaluationResult(null);
    setFlashAllow(false);
    setLogs([]);
  };
  const wasResetElsewhere = () => otherTabResetRef.current || isSessionOfOldIdentity();
  const performResetWallet = async () => {
    setShowResetDialog(false);
    resettingRef.current = true;
    try {
      setLockStatus('UNLOCKING');
      addLog('♻️ Resetting wallet (explicit user action)…', 'warning');
      try {
        await walletRef.current.resetWallet();
      } catch (e) {
        // Blocked means this tab deleted nothing, so the session state stays as well.
        if (e instanceof ResetBlockedError) {
          if (!wasResetElsewhere()) throw e;
          throw new Error(
            'Another wallet tab started a reset at the same time. Check there whether it finished. ' +
              'This tab reloads now.'
          );
        }
        clearIdentitySessionState();
        resetChannelRef.current?.announce();
        // The passkey registration stays: without it the next start would offer enrollment
        // and open the credentials that are still stored to whoever enrolls.
        throw new Error(
          `${e instanceof Error ? e.message : String(e)} ` +
            'Consent receipts and the activity log are cleared. A linked passkey stays linked, ' +
            'so that remaining data stays behind the lock screen.'
        );
      }
      clearIdentitySessionState();
      clearLocalFlag(PASSKEY_PROMPT_DISMISSED_KEY);
      try {
        await WebAuthnService.clearRegistration();
      } finally {
        resetChannelRef.current?.announce();
      }
      onIdentityReset();
    } catch (e) {
      const message = `Reset failed: ${e instanceof Error ? e.message : String(e)}`;
      addLog(`❌ ${message}`, 'error');
      setLockStatus('LOCKED_PASSKEY');
      // The lock screen hides the log and would otherwise look like a finished reset.
      window.alert?.(message);
    } finally {
      resettingRef.current = false;
      // Another tab may have finished a reset while this one was waiting and then gave up.
      if (wasResetElsewhere()) leaveOldIdentity();
    }
  };

  // First-run account creation (G-130.1 Task 3) — the deliberate, framed gesture that
  // replaces the old auto-firing mount-time prompt. The enrollment ceremony itself verifies
  // the user (userVerification: required), so this single biometric lands straight in the
  // wallet with no redundant second unlock.
  // #218: a passkey registered before its public key was stored can't be verified.
  // Ask once; re-registering stores the key (framed first, no surprise prompt).
  const handleReRegisterPasskey = async () => {
    try {
      await WebAuthnService.registerIdentityKey(undefined, identityUserHandle);
      setShowPasskeyPrompt(false);
      addLog('🔑 Passkey re-registered: its signatures are now verifiable.', 'success');
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      addLog(`⚠️ Passkey re-registration did not complete: ${message}`, 'warning');
    }
  };

  const handleDismissPasskeyPrompt = () => {
    writeLocalFlag(PASSKEY_PROMPT_DISMISSED_KEY);
    setShowPasskeyPrompt(false);
  };

  const [enrollmentBusy, setEnrollmentBusy] = useState(false);
  const handleCreateAccount = async () => {
    try {
      setEnrollmentBusy(false);
      setLockStatus('UNLOCKING');
      addLog('📱 Creating your AskMI account on this device…', 'info');
      // Another tab may have enrolled while this welcome screen was open. Registering again
      // would replace that identity's passkey, so only one tab at a time may check and register.
      const enroll = async () => {
        if (await WebAuthnService.isIdentityRegistered()) return 'exists';
        await WebAuthnService.registerIdentityKey(undefined, identityUserHandle);
        return 'created';
      };
      // Does not wait for the other tab: its biometric prompt may stay unanswered.
      const outcome = navigator.locks
        ? await navigator.locks.request(
            `${walletDatabaseName}:enrollment`,
            { ifAvailable: true },
            (lock) => (lock ? enroll() : 'busy')
          )
        : await enroll();
      if (outcome === 'busy') {
        setEnrollmentBusy(true);
        setLockStatus('WELCOME');
        return;
      }
      if (outcome === 'exists') {
        addLog('🔒 This wallet already has an account, created in another tab.', 'info');
        setLockStatus('LOCKED_PASSKEY');
        return;
      }
      addLog('✅ Account created. Device-bound identity passkey registered.', 'success');
      await loadWalletCredentials();
      addLog('🔓 Welcome! Your wallet is ready on this device.', 'success');
      setLockStatus('IDLE');
    } catch (e) {
      addLog(`❌ Account creation failed: ${e instanceof Error ? e.message : String(e)}`, 'error');
      setLockStatus('WELCOME');
    }
  };

  const handlePasskeyUnlock = async () => {
    if (isSessionOfOldIdentity()) return leaveOldIdentity();
    try {
      setLockStatus('UNLOCKING');
      // Locked because the start failed, not because of a passkey: there is none to ask for.
      if (!(await WebAuthnService.isIdentityRegistered())) return await startWallet();
      addLog('👤 Requesting Biometric Verification...', 'info');
      await WebAuthnService.provePresence('AskMI-wallet-unlock');
      await walletRef.current.initialize('123456');
      addLog('🔓 Passkey Verified. Wallet Ready.', 'success');
      setCurrentPolicy(walletRef.current.getPolicy());
      await loadWalletCredentials();
      setLockStatus('IDLE');
    } catch (e) {
      addLog(`❌ Unlock Failed: ${e instanceof Error ? e.message : String(e)}`, 'error');
      setLockStatus('LOCKED_PASSKEY');
    }
  };

  const handleProveAge = async () => {
    setStatus('EVALUATING');
    setLogs([]);
    setEvaluationResult(null);
    setFlashAllow(false);

    addLog(`📥 Received request from: ${ASKMI_DEMO.verifierDid}`, 'info');
    const request: VerifierRequest = {
      verifierId: ASKMI_DEMO.verifierDid,
      requestedClaims: [],
      requestedProvenClaims: ['age >= 18'],
      origin: CONFIG.VERIFIER_ENDPOINT.replace(/\/present$/, ''),
      serviceEndpoint: CONFIG.VERIFIER_ENDPOINT,
    };
    setCurrentRequest(request);

    const context: EvaluationContext = {
      timestamp: Date.now(),
      userDID: 'did:example:wallet-user',
    };

    addLog('⚖️ Evaluating Policy...', 'info');
    try {
      const result = await walletRef.current.evaluateRequest(request, context);
      setEvaluationResult(result);

      if (result.verdict === 'DENY') {
        setStatus('DENIED');
        addLog(`🚫 Policy BLOCKED: ${result.reasonCodes.join(', ')}`, 'error');
        return;
      }

      if (result.verdict === 'PROMPT') {
        addLog(`🔔 Consent Required: ${result.reasonCodes.join(', ')}`, 'info');
        setShowConsent(true);
        return;
      }

      // ALLOW
      addLog(`✅ Policy ALLOWED. Auto-issuing...`, 'success');
      setFlashAllow(true);
      setTimeout(() => setFlashAllow(false), 900);
      await proceedWithProof(result, undefined, request.serviceEndpoint);
    } catch (e) {
      console.error(e);
      addLog(`❌ Evaluation Error: ${(e as Error).message}`, 'error');
      setStatus('IDLE');
    }
  };

  const proceedWithProof = async (
    policyResult?: PolicyEvaluationResult,
    targetKey?: CryptoKey,
    endpoint?: string
  ) => {
    const result = policyResult || evaluationResult;

    if (!result || !result.decisionCapsule) {
      addLog('❌ No Decision Capsule found!', 'error');
      return;
    }

    const targetEndpoint =
      endpoint ||
      ((result.decisionCapsule as unknown as Record<string, unknown>).service_endpoint as
        | string
        | undefined) ||
      CONFIG.VERIFIER_ENDPOINT;

    setShowConsent(false);
    setStatus('PROVING');

    try {
      addLog('🔐 Generating Secure Presentation...', 'info');

      const { encryptedVp, auditLog } = await walletRef.current.generatePresentation(
        result.decisionCapsule,
        targetKey
      );

      auditLog.forEach((l: string) =>
        addLog(l, l.includes('ALERT') ? 'error' : l.startsWith('⚠️') ? 'warning' : 'info')
      );

      // Refresh so a consumed single-use credential reflects its spent state (U-12).
      await loadWalletCredentials();

      addLog(`🚀 Sending Encrypted VP to ${targetEndpoint}...`, 'info');

      // U-22/U-23: Apply Anti-Fingerprinting (Padding + Jitter + Uniform Headers)
      const paddedPayload = padPayload(encryptedVp);
      addLog(`🛡️ Payload padded to ${paddedPayload.length} bytes (Uniformity)`, 'info');

      await applyJitter(20, 100);
      addLog('🛡️ Applied timing jitter (Side-channel protection)', 'info');

      let response: Response;
      try {
        response = await fetch(targetEndpoint, {
          method: 'POST',
          headers: {
            ...UNIFORM_HEADERS,
            'X-AskMI-Session-Id': verifierSessionIdRef.current,
          },
          body: paddedPayload,
        });
      } catch (e) {
        // No response: the presentation was prepared but nothing shows it reached
        // the verifier. Do not record or report it as sent.
        console.error('Transmission Error:', e);
        addLog(
          `📡 Network Error: ${(e as Error).message}. Is backend running on ${targetEndpoint}?`,
          'error'
        );
        addLog('❌ Presentation not delivered', 'error');
        setStatus('IDLE');
        return;
      }

      // The verifier answered, so the encrypted presentation left this device.
      await recordDelivery(result.decisionCapsule.decision_id, 'ONLINE_PRESENTATION', response.ok);

      if (response.ok) {
        addLog('✅ Verifier acknowledged receipt', 'success');
      } else {
        const error = await response.json().catch(() => ({}) as Record<string, string>);
        addLog(
          `⚠️ Verifier rejected: ${error.details || error.error || `HTTP ${response.status}`}`,
          'warning'
        );
      }

      const snippet = encryptedVp.length > 50 ? encryptedVp.substring(0, 50) + '...' : encryptedVp;
      addLog(`📦 Sent: ${snippet}`, 'success');

      setLogs((prev) => [...prev, 'DONE|--- PROOF COMPLETE ---']);
      setStatus('SHREDDED');
    } catch (error) {
      console.error(error);
      addLog(`❌ Proof Gen Failed: ${error instanceof Error ? error.message : 'Unknown'}`, 'error');
      setStatus('IDLE');
    }
  };

  const handlePrivacyAuditAccept = async (context: PrivacyContext) => {
    const consent: PrivacyConsent = {
      status: 'ACCEPT',
      acceptedTrackers: context.detectedTrackers.map((t) => t.actor),
      timestamp: new Date().toISOString(),
      auditHash: context.auditProof?.hash || 'unknown',
    };
    setPrivacyConsent(consent);
    setShowPrivacyAudit(false);
    addLog(`🛡️ Acknowledged tracking by: ${consent.acceptedTrackers.join(', ')}`, 'success');

    try {
      const capsule = evaluationResult?.decisionCapsule;
      const entries = await walletRef.current.recordIdentityFirewallEvents(
        capsule?.decision_id,
        capsule?.verifier_did,
        context.detectedTrackers
      );
      if (entries.length > 0) {
        addLog(`🛡️ Identity Firewall logged ${entries.length} transparency events`, 'info');
      }
    } catch (error) {
      console.warn('[IdentityFirewall] Failed to record transparency events:', error);
      addLog('⚠️ Identity Firewall logging unavailable; continuing proof flow', 'warning');
    }

    await proceedWithProof(evaluationResult || undefined);
  };

  const handleMultiProofDemo = async () => {
    addLog('🏥 DEMO: Doctor Login (Multi-VC Bundle)...', 'warning');
    addLog('📥 Request: "Provide ID (Age>=18) AND Medical License"', 'info');

    const request: VerifierRequest = {
      verifierId: 'med-portal-login',
      origin: 'https://portal.st-mary.med',
      requirements: [
        {
          credentialType: 'AgeCredential',
          requestedClaims: [],
          requestedProvenClaims: ['age >= 18'],
        },
        {
          credentialType: 'EmploymentCredential',
          requestedClaims: ['role', 'licenseId'],
          requestedProvenClaims: [],
        },
      ],
    };
    setCurrentRequest(request);

    const context: EvaluationContext = {
      timestamp: Date.now(),
      userDID: 'did:example:wallet-user',
    };

    const result = await walletRef.current.evaluateRequest(request, context);
    setEvaluationResult(result);

    if (result.verdict === 'ALLOW' || result.verdict === 'PROMPT') {
      addLog(`✅ Policy ALLOWED Multi-VC Bundle.`, 'success');
      if (result.verdict === 'PROMPT') setShowConsent(true);
      else proceedWithProof(result);
    } else {
      addLog(`🚫 Policy BLOCKED Multi-VC Request: ${result.reasonCodes.join(', ')}`, 'error');
    }
  };

  const handleWebAuthnDemo = async () => {
    addLog('🔐 DEMO: Simulating High-Risk Request (Requires Presence)...', 'warning');
    addLog('👤 Triggering Biometric Challenge (WebAuthn)...', 'info');

    const start = Date.now();
    let demoPresenceProof: string;
    try {
      demoPresenceProof = await WebAuthnService.provePresence('demo-decision-456');
    } catch (e) {
      addLog(`❌ DEMO: No presence proof: ${e instanceof Error ? e.message : String(e)}`, 'error');
      return;
    }
    const duration = Date.now() - start;

    addLog(`✅ DEMO SUCCESS: Presence Proof Generated in ${duration}ms`, 'success');
    addLog(`🛡️ Signature: ${demoPresenceProof.substring(0, 16)}...`, 'info');
    addLog(
      '🔗 Binding: Signature is cryptographically tied to Decision ID demo-decision-456',
      'info'
    );
  };

  const handleRecoveryTest = async () => {
    addLog('🛡️ DEMO: Starting Social Recovery Setup...', 'warning');
    const fragments = await walletRef.current.splitMasterKey();
    addLog(`✅ DEMO: Master Key split into 3 fragments (Circle of Trust)`, 'success');
    fragments.forEach((f, i) =>
      addLog(`👤 Friend ${i + 1} received: ${f.substring(0, 8)}...`, 'info')
    );

    addLog('🧪 DEMO: Simulating device loss... attempting recovery.', 'warning');
    await walletRef.current.recoverFromFragments(fragments);
    addLog('🏁 DEMO COMPLETE: Wallet access restored via Social Recovery.', 'success');
  };

  const handleHealthAccessDemo = async () => {
    addLog('🚑 EHDS: Simulating Hospital Emergency Access...', 'warning');
    addLog('📥 Request: "Provide Blood Type & Allergies"', 'info');

    const request: VerifierRequest = {
      verifierId: 'hospital-madrid-er-1',
      origin: 'https://er.madrid.health',
      requirements: [
        {
          credentialType: 'PatientSummary',
          requestedClaims: ['bloodGroup', 'allergies'],
          requestedProvenClaims: [],
        },
      ],
    };
    setCurrentRequest(request);

    const context: EvaluationContext = {
      timestamp: Date.now(),
      userDID: 'did:example:wallet-user',
    };

    const result = await walletRef.current.evaluateRequest(request, context);
    setEvaluationResult(result);

    if (result.verdict === 'ALLOW' || result.verdict === 'PROMPT') {
      addLog(`✅ Policy ALLOWED Health Data Access.`, 'success');
      if (result.verdict === 'PROMPT') setShowConsent(true);
      else proceedWithProof(result);
    } else {
      addLog(`🚫 Policy BLOCKED Health Request: ${result.reasonCodes.join(', ')}`, 'error');
    }
  };

  const handlePharmacyDemo = async () => {
    addLog('💊 PHARMACY: Simulating Prescription Dispense...', 'warning');
    addLog('📥 Request: "Provide Medication & Dosage"', 'info');

    const request: VerifierRequest = {
      verifierId: 'pharmacy-berlin-center',
      origin: 'https://pharmacy.berlin.health',
      requirements: [
        {
          credentialType: 'Prescription',
          requestedClaims: ['medication', 'dosageInstruction'],
          requestedProvenClaims: [],
        },
      ],
    };
    setCurrentRequest(request);

    const context: EvaluationContext = {
      timestamp: Date.now(),
      userDID: 'did:example:wallet-user',
    };

    const result = await walletRef.current.evaluateRequest(request, context);
    setEvaluationResult(result);

    if (result.verdict === 'ALLOW' || result.verdict === 'PROMPT') {
      addLog(`✅ Policy ALLOWED Pharmacy Access.`, 'success');
      if (result.verdict === 'PROMPT') setShowConsent(true);
      else proceedWithProof(result);
    } else {
      addLog(`🚫 Policy BLOCKED Pharmacy Request: ${result.reasonCodes.join(', ')}`, 'error');
    }
  };

  const handleResearchDemo = async () => {
    addLog('🔬 RESEARCH: Simulating Secondary-Use Data Request...', 'warning');
    addLog('📥 Request: "Provide Blood Group & Allergies for research"', 'info');

    const request: VerifierRequest = {
      verifierId: 'did:eu:research-institute-fhi',
      origin: 'https://research.fhi.eu',
      usagePurpose: 'researchSecondary',
      requirements: [
        {
          credentialType: 'PatientSummary',
          requestedClaims: ['bloodGroup', 'allergies'],
          requestedProvenClaims: [],
        },
      ],
    };
    setCurrentRequest(request);

    const context: EvaluationContext = {
      timestamp: Date.now(),
      userDID: 'did:example:wallet-user',
    };

    const result = await walletRef.current.evaluateRequest(request, context);
    setEvaluationResult(result);

    if (result.verdict === 'DENY') {
      setStatus('DENIED');
      addLog(`🚫 Secondary Use BLOCKED: ${result.reasonCodes.join(', ')}`, 'error');
      return;
    }
    if (result.verdict === 'PROMPT') {
      addLog(`🔔 Research Consent Required: ${result.reasonCodes.join(', ')}`, 'info');
      setShowConsent(true);
      return;
    }
    addLog(`✅ Research Access ALLOWED`, 'success');
    await proceedWithProof(result);
  };

  const handleCrossBorderDemo = async () => {
    addLog('🇪🇸 CROSS-BORDER: Spanish Hospital Emergency...', 'warning');
    addLog('📥 Request: "Provide Blood Type & Allergies (Cross-Border EU)"', 'info');

    const request: VerifierRequest = {
      verifierId: 'did:es:hospital-barcelona-er-1',
      origin: 'https://er.barcelona.health',
      requirements: [
        {
          credentialType: 'PatientSummary',
          requestedClaims: ['bloodGroup', 'allergies'],
          requestedProvenClaims: [],
        },
      ],
    };
    setCurrentRequest(request);

    const context: EvaluationContext = {
      timestamp: Date.now(),
      userDID: 'did:example:wallet-user',
    };

    const result = await walletRef.current.evaluateRequest(request, context);
    setEvaluationResult(result);

    if (result.verdict === 'ALLOW' || result.verdict === 'PROMPT') {
      addLog(`✅ Cross-Border Access via GDPR Art. 1`, 'success');
      if (result.verdict === 'PROMPT') setShowConsent(true);
      else await proceedWithProof(result);
    } else {
      addLog(`🚫 Cross-Border BLOCKED: ${result.reasonCodes.join(', ')}`, 'error');
    }
  };

  // UX-05: Render log with slide-in animation (key includes index for animation re-trigger)
  const renderLogLine = (l: string, i: number) => {
    if (l.startsWith('DONE'))
      return (
        <div key={i} className="audit-log-done">
          {l.split('|')[1]}
        </div>
      );
    const parts = l.split('|');
    if (parts.length < 3) return <div key={i}>{l}</div>;

    const type = parts[0];
    const time = parts[1];
    const msg = parts.slice(2).join('|');
    const className = `audit-${type.toLowerCase()} audit-log-entry`;

    return (
      <div key={i} className={className}>
        <span className="audit-log-time">{time}</span>
        <span className="audit-log-msg">{msg}</span>
      </div>
    );
  };

  // UX-05: Copy log to clipboard
  const handleCopyLog = () => {
    const text = logs
      .map((l) => {
        const parts = l.split('|');
        return parts.length >= 3 ? `[${parts[1]}] ${parts.slice(2).join('|')}` : l;
      })
      .join('\n');
    navigator.clipboard.writeText(text).then(() => {
      setCopyLabel('Copied!');
      setTimeout(() => setCopyLabel('Copy Log'), 2000);
    });
  };

  // OID4VP: present SD-JWT VP to verifier via direct_post
  const presentOID4VP = async (
    authRequest: AuthorizationRequest,
    sessionId: string,
    capsule: DecisionCapsule | null | undefined,
    consent?: { approvedDecisionId: string; presenceProof?: string }
  ) => {
    const decisionId = capsule?.decision_id ?? null;
    const wipesBefore = wipeCountRef.current;
    try {
      setStatus('PROVING');
      addLog('🔐 Generating SD-JWT Verifiable Presentation...', 'info');

      const requestedClaims = authRequest.presentation_definition.input_descriptors.flatMap(
        (d) => d.constraints?.fields?.flatMap((f) => f.path.map((p) => p.replace('$.', ''))) ?? []
      );
      const credentialId = capsule?.authorized_requirements?.[0]?.selected_credential_id;
      const presented = credentialId
        ? await walletRef.current!.presentStoredSdJwtVc(
            credentialId,
            requestedClaims,
            { aud: authRequest.client_id, nonce: authRequest.nonce, ...consent },
            capsule
          )
        : null;
      if (!presented) {
        addLog('❌ No matching credential for this request.', 'error');
        setStatus('IDLE');
        return;
      }

      const { vpToken: vpTokenString, disclosedClaims } = presented;

      addLog(`📋 Disclosed: ${Object.keys(disclosedClaims).join(', ')}`, 'info');
      addLog(`🔑 Key Binding JWT attached (nonce + aud bound)`, 'info');

      // POST direct_post to verifier redirect_uri
      const redirectUri = authRequest.redirect_uri;
      addLog(`🚀 POSTing VP to ${redirectUri}...`, 'info');

      // U-22/U-23: Apply Anti-Fingerprinting (Padding + Uniform Headers + Jitter)
      const payload = {
        vp_token: vpTokenString,
        presentation_submission: {
          id: `ps-${crypto.randomUUID()}`,
          definition_id: authRequest.presentation_definition.id,
          descriptor_map: authRequest.presentation_definition.input_descriptors.map(
            (descriptor) => ({
              id: descriptor.id,
              format: 'sd-jwt',
              path: '$',
            })
          ),
        },
        state: authRequest.state,
      };
      const paddedPayload = padPayload(payload);
      addLog(`🛡️ OID4VP Payload padded to ${paddedPayload.length} bytes`, 'info');

      await applyJitter(20, 100);
      addLog('🛡️ Applied timing jitter', 'info');

      const response = await fetch(redirectUri, {
        method: 'POST',
        headers: {
          ...UNIFORM_HEADERS,
          'X-AskMI-Session-Id': sessionId,
        },
        body: paddedPayload,
      });

      // A verifier can answer without a JSON body (e.g. a rate limiter's plain-text 429).
      // That is still a delivered, rejected presentation, not a failed transmission.
      const result = (await response
        .json()
        .catch(() => ({ ok: false, error: `HTTP ${response.status}` }))) as {
        ok: boolean;
        status?: string;
        result?: { eligible?: boolean };
        disclosedClaims?: Record<string, unknown>;
        errors?: string[];
        error?: string | { code?: string; message?: string };
      };

      const accepted = presentationAccepted(response.ok, result);

      // The verifier answered, so the presentation left this device: record the delivery.
      if (decisionId) await recordDelivery(decisionId, 'OID4VP_PRESENTATION', accepted);

      if (accepted) {
        addLog('✅ Verifier confirmed: Presentation VALID', 'success');
        if (result.disclosedClaims) {
          addLog(`👁️ Verifier sees: ${JSON.stringify(result.disclosedClaims)}`, 'info');
        }
        setFlashAllow(true);
        setTimeout(() => setFlashAllow(false), 900);
      } else {
        addLog(
          `⚠️ Verifier rejected: ${result.errors?.join(', ') ?? (typeof result.error === 'string' ? result.error : result.error?.message) ?? 'unknown'}`,
          'warning'
        );
      }

      // W-05: Session cleanup — audit entry
      if (wipeCountRef.current !== wipesBefore) return;
      const { consentReceipt, auditEntry } = buildSessionCleanup({
        request: authRequest,
        disclosedClaims,
        outcome: accepted ? 'SUCCESS' : 'DENIED',
        decisionId,
      });
      setLastConsentReceipt(consentReceipt);
      setConsentReceiptHistory(
        appendConsentReceiptHistory({
          receipt: consentReceipt,
          outcome: accepted ? 'SUCCESS' : 'DENIED',
          decisionId,
        })
      );
      addLog(`📝 Audit: ${auditEntry.outcome} — receipt ${consentReceipt.id}`, 'info');

      setLogs((prev) => [...prev, 'DONE|--- OID4VP PROOF COMPLETE ---']);
      setStatus('SHREDDED');
    } catch (error) {
      addLog(
        `❌ OID4VP Proof Failed: ${error instanceof Error ? error.message : 'Unknown'}`,
        'error'
      );
      setStatus('IDLE');
    } finally {
      // B-03: No ephemeral issuer/holder keys to shred — real credential uses stored holder key.
      addLog('🗑️ Presentation complete (no ephemeral keys to shred)', 'info');
    }
  };

  // OID4VP: handle incoming request from verifier-demo deep link
  const handleIncomingOID4VP = async (params?: {
    scenario: string;
    endpoint: string;
    verifier: string;
    sessionId: string;
    requestUri?: string;
    expectedNonce?: string;
  }) => {
    const data = params || incomingOID4VP;
    if (!data) return;
    pendingOid4vp.current = null;
    const { scenario, endpoint, verifier, sessionId } = data;
    if (isPublicDemoIssuer && data.requestUri && endpoint !== CONFIG.ISSUER_ENDPOINT) {
      addLog('❌ Unknown public demo verifier origin. No presentation sent.', 'error');
      return;
    }
    const publicHandoff = isPublicDemoIssuer && Boolean(data.requestUri);
    if (publicHandoff && !publicDemoCredentialId) return;
    const sessionHeaders = { 'X-AskMI-Session-Id': sessionId };

    // G-110: Notify verifier that we scanned the QR (robust handoff feedback)
    const openedEndpoint = data.requestUri
      ? `${endpoint}/askmi/connect/sessions/${encodeURIComponent(sessionId)}/opened`
      : `${endpoint}/notify-scan`;
    fetch(openedEndpoint, { method: 'POST', headers: sessionHeaders }).catch(() => {});

    setStatus('EVALUATING');
    setLogs([]);
    setEvaluationResult(null);
    setFlashAllow(false);

    addLog(`📲 Incoming OID4VP request from ${verifier}`, 'info');

    try {
      // Step 1: Fetch OID4VP Authorization Request from verifier
      addLog(`🔄 Fetching auth request from ${endpoint}/authorize...`, 'info');
      let authRequest: AuthorizationRequest;
      if (data.requestUri && data.expectedNonce) {
        authRequest = await loadConnectRequest({
          ...data,
          requestUri: data.requestUri,
          expectedNonce: data.expectedNonce,
        });
      } else {
        const authRes = await fetch(
          `${endpoint}/authorize?scenario=${encodeURIComponent(scenario)}`,
          {
            headers: sessionHeaders,
          }
        );
        if (!authRes.ok) throw new Error(`Verifier /authorize returned ${authRes.status}`);
        ({ authRequest } = (await authRes.json()) as { authRequest: AuthorizationRequest });
      }

      addLog(
        `📄 Received PD: ${authRequest.presentation_definition.name ?? authRequest.presentation_definition.id}`,
        'info'
      );

      const requestedClaims = authRequest.presentation_definition.input_descriptors.flatMap(
        (d) => d.constraints?.fields?.flatMap((f) => f.path.map((p) => p.replace('$.', ''))) ?? []
      );
      // Do not fall back to numeric age on an old Worker or with a saved policy.
      if (
        isPublicDemoIssuer && data.requestUri &&
        !isPublicDemoAgeRequest(authRequest)
      ) {
        setStatus('DENIED');
        addLog('❌ This public demo requires the age_over_18-only profile. No presentation sent.', 'error');
        return;
      }

      // Step 2: Policy evaluation (convert OID4VP request to VerifierRequest for policy engine)
      const policyRequest: VerifierRequest = {
        verifierId: authRequest.client_id,
        requestedClaims,
        requestedProvenClaims: [],
        origin: endpoint,
        nonce: authRequest.nonce,
        correlation_id: resolveCorrelationId({
          correlationId: authRequest.correlation_id,
          nonce: authRequest.nonce,
        }),
      };
      setCurrentRequest(policyRequest);

      const context: EvaluationContext = {
        timestamp: Date.now(),
        userDID: 'did:example:wallet-user',
      };
      const result = await walletRef.current.evaluateRequest(
        policyRequest, context, 'sd-jwt-vc', publicHandoff ? publicDemoCredentialId : undefined
      );
      // The next demo handoff must explicitly select and issue its own fixture.
      if (publicHandoff) {
        setPublicDemoCredentialId(undefined);
        setCredentialStatus('idle');
      }
      setEvaluationResult(result);

      if (result.verdict === 'DENY') {
        setStatus('DENIED');
        addLog(`🚫 Policy BLOCKED: ${result.reasonCodes.join(', ')}`, 'error');
      } else if (result.verdict === 'PROMPT') {
        addLog(`🔔 Consent Required`, 'info');
        if (!result.decisionCapsule) {
          setStatus('DENIED');
          return;
        }
        pendingOid4vp.current = {
          request: authRequest,
          sessionId,
          decisionId: result.decisionCapsule.decision_id,
        };
        setShowConsent(true);
      } else {
        addLog(`✅ Policy ALLOWED. Building SD-JWT VP...`, 'success');
        setFlashAllow(true);
        setTimeout(() => setFlashAllow(false), 900);
        await presentOID4VP(authRequest, sessionId, result.decisionCapsule);
      }
    } catch (e) {
      addLog(`❌ OID4VP Error: ${(e as Error).message}`, 'error');
      setStatus('IDLE');
    }

    // Clear URL params so page refresh doesn't re-trigger
    removeRequestFromUrl();
  };

  // OID4VCI: fetch a test credential from issuer-mock (ADOPT-0a: real holder PoP + raw SD-JWT VC storage)
  const handleFetchCredential = async () => {
    setCredentialStatus('fetching');
    if (isPublicDemoIssuer) setPublicDemoCredentialId(undefined);
    addLog(`🎫 Issuing holder-bound SD-JWT VC from ${CONFIG.ISSUER_ENDPOINT}...`, 'info');
    try {
      const credId = await walletRef.current.fetchAndStoreSdJwtVc(undefined, {
        singleUse: mintSingleUse || undefined,
        ...(isPublicDemoIssuer
          ? { profile: demoAgeProfile, policyId: PUBLIC_DEMO_AGE_POLICY_ID }
          : { dateOfBirth: issueBirthDate || undefined }),
      });
      await loadWalletCredentials();

      setCredentialStatus('done');
      if (isPublicDemoIssuer) setPublicDemoCredentialId(credId);
      addLog(
        `✅ SD-JWT VC received and stored with holder binding (${credId})`,
        'success'
      );
    } catch (e) {
      setCredentialStatus('error');
      addLog(`❌ Credential fetch failed: ${(e as Error).message}`, 'error');
    }
  };

  // Dev affordance (Proof-Randomization Increment 2 / C2): mint a batch of
  // single-use credentials, each bound to its own wallet-generated holder key.
  // Dev-only; tree-shaken from production builds.
  const BATCH_SIZE = 5;
  const handleFetchBatch = async () => {
    setCredentialStatus('fetching');
    addLog(`🎫 Requesting batch of ${BATCH_SIZE} holder-bound credentials (OID4VCI §7)…`, 'info');
    try {
      const { poolId, credentialIds } = await walletRef.current.fetchCredentialBatch(BATCH_SIZE);
      await loadWalletCredentials();
      setCredentialStatus('done');
      addLog(
        `✅ Batch issued: ${credentialIds.length} single-use members in pool ${poolId} (distinct holder bindings)`,
        'success'
      );
    } catch (e) {
      setCredentialStatus('error');
      addLog(`❌ Batch issuance failed: ${(e as Error).message}`, 'error');
    }
  };

  const handleDevParseDeepLink = async () => {
    try {
      const request = await walletRef.current.parseDeepLinkRequest(devDeepLinkInput);
      if (!request) {
        const message = 'Deep link ignored: unsupported scheme or invalid URL.';
        setDevToolStatus(message);
        addLog(`⚠️ DEV: ${message}`, 'warning');
        return;
      }

      setCurrentRequest(request);
      const result = await walletRef.current.evaluateRequest(request, {
        timestamp: Date.now(),
        userDID: 'did:example:wallet-user',
      });
      setEvaluationResult(result);
      setTraceDetailPanel('consent');
      const message = `Parsed ${request.verifierId} → ${result.verdict}`;
      setDevToolStatus(message);
      addLog(`🧪 DEV: ${message}`, result.verdict === 'DENY' ? 'warning' : 'success');
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      setDevToolStatus(`Deep link parse failed: ${message}`);
      addLog(`❌ DEV deep link parse failed: ${message}`, 'error');
    }
  };

  const handleDevSeedMalicious = async () => {
    try {
      await walletRef.current.seedMalicious();
      await loadWalletCredentials();
      setActiveWalletPage('credentials');
      setDevToolStatus('Malicious test credential seeded into the local wallet.');
      addLog('🧪 DEV: Malicious test credential seeded.', 'warning');
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      setDevToolStatus(`Malicious seed failed: ${message}`);
      addLog(`❌ DEV malicious seed failed: ${message}`, 'error');
    }
  };

  const handleDevCorruptCredential = async () => {
    const confirmed =
      typeof window !== 'undefined' && typeof window.confirm === 'function'
        ? window.confirm(
            'Run the credential corruption probe?\n\nThis is dev-only and may intentionally break a local test credential.'
          )
        : true;
    if (!confirmed) return;

    try {
      await walletRef.current.corruptCredential();
      await loadWalletCredentials();
      setDevToolStatus('Credential corruption probe executed.');
      addLog('🧪 DEV: Credential corruption probe executed.', 'warning');
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      setDevToolStatus(`Corruption probe failed safely: ${message}`);
      addLog(`⚠️ DEV corruption probe failed safely: ${message}`, 'warning');
    }
  };

  const handleDevExplosion = async () => {
    const request: VerifierRequest = currentRequest ?? {
      verifierId: 'did:askmi:verifier-dev-explosion',
      origin: 'https://dev.askmi.local',
      requirements: [
        {
          credentialType: 'AgeCredential',
          requestedClaims: ['age'],
          requestedProvenClaims: [],
        },
      ],
    };

    try {
      const start = performance.now();
      const result = await walletRef.current.evaluateAgainstExplosion(request, {
        timestamp: Date.now(),
        userDID: 'did:example:wallet-user',
      });
      const duration = Math.round(performance.now() - start);
      setEvaluationResult(result);
      const message = `Policy explosion benchmark: ${result.verdict} in ${duration}ms`;
      setDevToolStatus(message);
      addLog(`🧪 DEV: ${message}`, 'info');
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      setDevToolStatus(`Policy explosion failed: ${message}`);
      addLog(`❌ DEV policy explosion failed: ${message}`, 'error');
    }
  };

  const handleDevInspectRawCredential = async () => {
    const id = devRawCredentialId.trim() || credentials[0]?.id;
    if (!id) {
      const message = 'No credential id available for raw inspection.';
      setDevToolStatus(message);
      addLog(`⚠️ DEV: ${message}`, 'warning');
      return;
    }

    try {
      const raw = await walletRef.current.getRawCredentialDocument(id);
      const json = JSON.stringify(raw ?? null);
      const keys =
        raw && typeof raw === 'object'
          ? Object.keys(raw as unknown as Record<string, unknown>)
          : [];
      const message = `Raw document ${id}: ${json.length} bytes, keys: ${keys.join(', ') || 'none'}`;
      setDevToolStatus(message);
      addLog(`🧪 DEV: ${message}`, 'info');
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      setDevToolStatus(`Raw document inspect failed: ${message}`);
      addLog(`❌ DEV raw document inspect failed: ${message}`, 'error');
    }
  };

  // UX-02: primary button classes
  const getPrimaryBtnClass = () => {
    const base = 'btn-primary';
    const stateClass =
      {
        IDLE: 'btn-primary--idle',
        LOCKED: 'btn-primary--idle',
        WELCOME: 'btn-primary--idle',
        LOCKED_PASSKEY: 'btn-primary--idle',
        UNLOCKING: 'btn-primary--evaluating',
        EVALUATING: 'btn-primary--evaluating',
        PROVING: 'btn-primary--proving',
        SHREDDED: 'btn-primary--shredded',
        DENIED: 'btn-primary--denied',
      }[status] ?? 'btn-primary--idle';
    const flash = flashAllow ? ' btn-primary--flash-allow' : '';
    return `${base} ${stateClass}${flash}`;
  };

  const getPrimaryBtnLabel = () => {
    switch (status) {
      case 'LOCKED':
        return '🔒 Unlocking...';
      case 'EVALUATING':
        return (
          <>
            <span className="evaluating-spinner" />
            Judging...
          </>
        );
      case 'PROVING':
        return '🔐 Generating Proof...';
      case 'SHREDDED':
        return '✓ Done — Data Forgotten';
      case 'DENIED':
        return '🚫 Access Denied';
      default:
        return '🔞 Prove Age & Forget';
    }
  };

  const isWalletReady = !['LOCKED', 'WELCOME', 'LOCKED_PASSKEY', 'UNLOCKING'].includes(status);

  return (
    <div className="wallet-app">
      <h1 className="wallet-title">
        AskMI <span className="wallet-title-accent">Wallet</span>
      </h1>
      {isWalletReady && (
        <p className="wallet-subtitle">
          Credentials, verifier requests and data flows stay local and visible.
        </p>
      )}

      {isWalletReady && (
        <nav className="wallet-nav wallet-section-rail" aria-label="Wallet sections">
          {[
            ['credentials', 'Credentials'],
            ['requests', 'Requests'],
            ['trace', 'Trace'],
            ['sovereignty', 'Sovereignty'],
            ['audit', 'Audit'],
            ['settings', 'Settings'],
            ['tools', 'Tools'],
          ].map(([page, label]) => (
            <button
              key={page}
              type="button"
              className={activeWalletPage === page ? 'wallet-nav__item--active' : undefined}
              aria-current={activeWalletPage === page ? 'page' : undefined}
              onClick={() => setActiveWalletPage(page as WalletPage)}
            >
              {label}
            </button>
          ))}
        </nav>
      )}

      {isWalletReady && (
        <section className="wallet-overview" aria-label="Wallet overview">
          <div className="wallet-overview__item">
            <span>Wallet</span>
            <strong>{credentials.length} credentials</strong>
          </div>
          <div className="wallet-overview__item">
            <span>Request</span>
            <strong>{activeScenario.replace(/-/g, ' ')}</strong>
          </div>
          <div className="wallet-overview__item">
            <span>Flow</span>
            <strong>{evaluationResult?.verdict ?? 'Idle'}</strong>
          </div>
        </section>
      )}

      {/* OID4VP: incoming request banner */}
      {incomingOID4VP && (
        <div
          style={{
            background: 'linear-gradient(135deg, #0a1628, #0d2040)',
            border: '1px solid #0891b2',
            borderRadius: 10,
            padding: '16px 20px',
            marginBottom: 16,
          }}
        >
          <div style={{ fontSize: 13, fontWeight: 700, color: '#38bdf8', marginBottom: 6 }}>
            📲 Incoming Verification Request
          </div>
          {isPublicDemoIssuer && incomingOID4VP.requestUri && (
            <p style={{ fontSize: 12, margin: '0 0 8px', color: '#cbd5e1' }}>
              {publicWalletWindowLabel()}
              {' · Synthetischer QR-Test'}
            </p>
          )}
          <div style={{ fontSize: 11, color: '#94a3b8', marginBottom: 4 }}>
            Verifier: <code style={{ color: '#7dd3fc' }}>{incomingOID4VP.verifier}</code>
          </div>
          <div style={{ fontSize: 11, color: '#94a3b8', marginBottom: 12 }}>
            Scenario: <code style={{ color: '#7dd3fc' }}>{incomingOID4VP.scenario}</code>
            {' · '}Requesting: <code style={{ color: '#7dd3fc' }}>{isPublicDemoIssuer && incomingOID4VP.requestUri ? 'age_over_18 (true or false)' : isDemoRuntime && incomingOID4VP.requestUri ? 'numeric age (verifier checks ≥18)' : 'age ≥ 18'}</code>
          </div>
          {(isDemoRuntime || incomingOID4VP.requestUri) && (
            <div style={{ marginBottom: 10, color: '#e2e8f0' }}>
              <p style={{ margin: '0 0 8px', fontSize: 12, lineHeight: 1.45, color: '#cbd5e1' }}>
                {isPublicDemoIssuer ? (
                  <>A fictional scenario produces an issuer-signed age_over_18 result, without sending age or date of birth. This is not a national eID or an official age check.</>
                ) : (
                  <>
                    First visit? Issue a signed ES256 credential from{' '}
                    <code style={{ color: '#7dd3fc' }}>{CONFIG.ISSUER_ENDPOINT}</code> (self-asserted birth date, not a national eID) before accepting.
                  </>
                )}
              </p>
              <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8 }}>
                {isPublicDemoIssuer ? (
                  <>
                    <label
                      htmlFor="demo-age-profile"
                      style={{ fontSize: 12, fontWeight: 600, color: '#e2e8f0' }}
                    >
                      Fictional age scenario:
                    </label>
                    <select
                      id="demo-age-profile"
                      value={demoAgeProfile}
                      disabled={credentialStatus === 'fetching' || status === 'EVALUATING' || status === 'PROVING'}
                      onChange={(e) => {
                        const value = e.target.value;
                        setDemoAgeProfile(value === 'minor' || value === 'revoked' ? value : 'adult');
                        setPublicDemoCredentialId(undefined);
                        setCredentialStatus('idle');
                      }}
                      style={{
                        padding: '4px 8px',
                        borderRadius: 6,
                        border: '1px solid #334155',
                        background: '#0f172a',
                        color: '#f8fafc',
                        fontSize: 12,
                      }}
                    >
                      <option value="adult">Fictional adult (18+)</option>
                      <option value="minor">Fictional minor (under 18)</option>
                      <option value="revoked">Fictional revoked credential</option>
                    </select>
                  </>
                ) : (
                  <>
                    <label
                      htmlFor="issue-birth-date"
                      style={{ fontSize: 12, fontWeight: 600, color: '#e2e8f0' }}
                    >
                      Birth date:
                    </label>
                    <input
                      id="issue-birth-date"
                      type="date"
                      value={issueBirthDate}
                      onChange={(e) => setIssueBirthDate(e.target.value)}
                      style={{
                        padding: '4px 8px',
                        borderRadius: 6,
                        border: '1px solid #334155',
                        background: '#0f172a',
                        color: '#f8fafc',
                        fontSize: 12,
                      }}
                    />
                  </>
                )}
                <button
                  onClick={handleFetchCredential}
                  disabled={!isWalletReady || credentialStatus === 'fetching' || status === 'EVALUATING' || status === 'PROVING'}
                  style={{
                    padding: '5px 10px',
                    borderRadius: 6,
                    border: '1px solid #38bdf8',
                    background: '#1e293b',
                    color: '#f8fafc',
                    fontSize: 12,
                    fontWeight: 600,
                    cursor: 'pointer',
                  }}
                >
                  {credentialStatus === 'done'
                    ? 'Credential ready'
                    : credentialStatus === 'fetching'
                      ? 'Issuing credential…'
                      : isPublicDemoIssuer
                        ? 'Get fictional test credential'
                        : 'Get age credential'}
                </button>
              </div>
              {credentialStatus === 'error' && (
                <span
                  role="alert"
                  style={{ display: 'inline-block', marginTop: 6, color: '#fca5a5', fontSize: 12 }}
                >
                  Issuer unavailable. Retry before accepting.
                </span>
              )}
            </div>
          )}
          <button
            onClick={() => handleIncomingOID4VP()}
            disabled={status === 'EVALUATING' || status === 'PROVING' || !isWalletReady ||
              (isPublicDemoIssuer && Boolean(incomingOID4VP.requestUri) && !publicDemoCredentialId)}
            style={{
              background: '#0891b2',
              color: '#fff',
              border: 'none',
              borderRadius: 6,
              padding: '8px 20px',
              cursor: 'pointer',
              fontWeight: 600,
              fontSize: 13,
              marginRight: 8,
            }}
          >
            ✅ Accept &amp; Prove
          </button>
          <button onClick={() => {
            const req = incomingOID4VP;
            setIncomingOID4VP(null);
            if (isPublicDemoIssuer) {
              setPublicDemoCredentialId(undefined);
              setCredentialStatus('idle');
            }
            removeRequestFromUrl();
            addLog('Request declined. No presentation sent.', 'info');
            if (req?.requestUri && req.expectedNonce) {
              fetch(`${req.endpoint}/askmi/connect/sessions/${encodeURIComponent(req.sessionId)}/cancel`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ state: req.sessionId, nonce: req.expectedNonce, error: 'access_denied' }),
              }).catch(() => {});
            }
          }} disabled={status === 'EVALUATING' || status === 'PROVING'}>Decline request</button>
        </div>
      )}

      {/* First-run Welcome / Account Creation (G-130.1 Task 3) */}
      {status === 'WELCOME' && (
        <div className="secure-backdrop secure-backdrop--scroll" style={{ display: 'flex' }}>
          <div
            className="secure-prompt"
            style={{ textAlign: 'center', padding: 40, maxWidth: 420 }}
          >
            <div style={{ fontSize: 64, marginBottom: 16 }}>👋</div>
            <h2 style={{ fontSize: 24, marginBottom: 12 }}>Welcome to AskMI</h2>
            <p style={{ color: '#94a3b8', marginBottom: 16, lineHeight: 1.5 }}>
              This device becomes your AskMI account. We create one passkey (Fingerprint, Face ID or
              Windows Hello) and it stays on this device.
            </p>
            <ul
              style={{
                textAlign: 'left',
                color: '#cbd5e1',
                fontSize: 14,
                lineHeight: 1.7,
                margin: '0 auto 28px',
                maxWidth: 320,
                listStyle: 'none',
                padding: 0,
              }}
            >
              <li>🔒 No email, no password, no server account</li>
              <li>📵 Your key never leaves this device</li>
              <li>🗑️ You can reset and start over any time</li>
            </ul>
            <button
              onClick={handleCreateAccount}
              style={{
                width: '100%',
                padding: '16px',
                background: '#0891b2',
                color: '#fff',
                border: 'none',
                borderRadius: 12,
                fontWeight: 700,
                fontSize: 16,
                cursor: 'pointer',
                boxShadow: '0 4px 14px 0 rgba(8, 145, 178, 0.39)',
              }}
            >
              Create my AskMI account
            </button>
            {enrollmentBusy && (
              <p role="alert" style={{ color: '#fbbf24', fontSize: 14, marginTop: 12 }}>
                Another tab is already creating the account. Finish or cancel there, then try again.
              </p>
            )}
            <p style={{ color: '#64748b', fontSize: 12, marginTop: 16 }}>
              You&apos;ll be asked for your fingerprint or face once to finish.
            </p>
            <VisibilityPanel />
          </div>
        </div>
      )}

      {/* Passkey Unlock State */}
      {status === 'LOCKED_PASSKEY' && (
        <div className="secure-backdrop secure-backdrop--scroll" style={{ display: 'flex' }}>
          <div className="secure-prompt" style={{ textAlign: 'center', padding: 40 }}>
            <div style={{ fontSize: 64, marginBottom: 20 }}>🔐</div>
            <h2 style={{ fontSize: 24, marginBottom: 12 }}>Wallet Locked</h2>
            <p style={{ color: '#94a3b8', marginBottom: 32 }}>
              Use your Passkey (Fingerprint, Face ID or Windows Hello) to unlock your AskMI Wallet
              before any credential is shown or presented.
            </p>
            <button
              onClick={handlePasskeyUnlock}
              style={{
                width: '100%',
                padding: '16px',
                background: '#0891b2',
                color: '#fff',
                border: 'none',
                borderRadius: 12,
                fontWeight: 700,
                fontSize: 16,
                cursor: 'pointer',
                boxShadow: '0 4px 14px 0 rgba(8, 145, 178, 0.39)',
              }}
            >
              Unlock with Biometrics
            </button>
            <button
              onClick={() => setShowResetDialog(true)}
              style={{
                marginTop: 18,
                background: 'none',
                border: 'none',
                color: '#64748b',
                fontSize: 13,
                textDecoration: 'underline',
                cursor: 'pointer',
              }}
            >
              Reset Wallet (start over as new device)
            </button>
            <VisibilityPanel />
          </div>
        </div>
      )}

      {isWalletReady && activeWalletPage === 'credentials' && showPasskeyPrompt && (
        <section className="wallet-panel passkey-prompt" aria-label="Passkey re-registration">
          <p className="passkey-prompt__title">Your passkey's signatures can't be verified</p>
          <p className="passkey-prompt__text">
            Your passkey was set up before the wallet started storing its public key, so decisions
            it signs are marked "unverified". Re-register it once to fix this. You'll confirm with
            Face ID, fingerprint or Windows Hello.
          </p>
          <div className="passkey-prompt__actions">
            <button
              type="button"
              className="passkey-prompt__primary"
              onClick={handleReRegisterPasskey}
            >
              Re-register passkey
            </button>
            <button
              type="button"
              className="passkey-prompt__secondary"
              onClick={handleDismissPasskeyPrompt}
            >
              Not now
            </button>
          </div>
        </section>
      )}

      {/* UX-03: Dynamic Premium Credential Cards */}
      {isWalletReady && activeWalletPage === 'credentials' ? (
        <section
          className="wallet-panel wallet-panel--credentials"
          aria-labelledby="credentials-heading"
        >
          <div className="wallet-section-heading">
            <div>
              <p>Identity Wallet</p>
              <h2 id="credentials-heading">Private Cards</h2>
            </div>
            <span>{credentials.length} stored</span>
          </div>

          <div id="credentials-section" className="credential-card-list">
            {credentials.map((cred) => {
              let cardClass = 'credential-card--generic';
              let displayName = 'Verifiable Credential';
              let icon = '✨';
              let subText = 'Imported Credential';

              const types = cred.type || [];

              if (types.includes('AgeCredential')) {
                cardClass = 'credential-card--govid';
                displayName = 'Age Credential (GovID)';
                icon = '🪪';
                subText = 'Government Issued ID';
              } else if (types.includes('EmploymentCredential')) {
                cardClass = 'credential-card--employment';
                displayName = 'Hospital Practitioner ID';
                icon = '🏥';
                subText = 'St. Mary Hospital Professional';
              } else if (types.includes('PatientSummary')) {
                cardClass = 'credential-card--summary';
                displayName = 'EHDS Patient Health Summary';
                icon = '📋';
                subText = 'Clinical Diagnostic Record';
              } else if (types.includes('Prescription')) {
                cardClass = 'credential-card--prescription';
                displayName = 'ePrescription Record';
                icon = '💊';
                subText = 'Authorized Medical Rx';
              } else if (types.includes('org.iso.18013.5.1.mDL') || cred.format === 'mso_mdoc') {
                cardClass = 'credential-card--mdl';
                displayName = 'Mobile Driver License (mDL)';
                icon = '🚗';
                subText = 'ISO 18013-5 Compliant';
              }

              return (
                <div key={cred.id} className={`credential-card ${cardClass}`}>
                  <div className="credential-card-header">
                    <span className="credential-card-label">{subText}</span>
                    <div className="credential-card-actions">
                      {isIssuerTrustedFor(currentPolicy?.trustedIssuers, cred.issuer, types) ? (
                        <span className="credential-trust-badge">✓ Trusted issuer</span>
                      ) : (
                        <span className="credential-trust-badge credential-trust-badge--unlisted">
                          Not in trust list
                        </span>
                      )}
                      <button
                        type="button"
                        className="credential-delete-btn"
                        onClick={() => handleDeleteCredential(cred)}
                        aria-label={`Delete ${displayName}`}
                        title="Delete this credential"
                      >
                        Delete
                      </button>
                    </div>
                  </div>

                  {cred.singleUse && (
                    <div
                      className={`credential-single-use ${cred.consumedAt ? 'credential-single-use--consumed' : ''}`}
                    >
                      {cred.consumedAt
                        ? '🔥 Einmal-Credential — verbraucht (nicht wiederverwendbar)'
                        : '🔁 Einmal-Credential — wird nach Vorlage verbraucht'}
                    </div>
                  )}

                  <div className="credential-item credential-card-main">
                    <span className="credential-icon credential-card-main__icon">{icon}</span>
                    <div>
                      <div className="credential-name credential-card-main__name">
                        {displayName}
                      </div>
                      <div className="credential-issuer credential-card-main__issuer">
                        {cred.issuer}
                      </div>
                    </div>
                  </div>

                  <div className="credential-card-chip" />

                  <div className="credential-card-claims">
                    {(cred.claims || []).map((claim) => (
                      <span key={claim} className="credential-card-claim-badge" title={claim}>
                        • {translateClaim(claim)}
                      </span>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>

          {/* G-130.1 Task 2 — Get (empty-state) / Refresh user-facing affordances */}
          {credentials.length === 0 ? (
            <div
              className="wallet-empty-state"
              style={{
                textAlign: 'center',
                maxWidth: 400,
                margin: '8px auto 24px',
                padding: '28px 24px',
                background: '#0f172a',
                border: '1px dashed #1e3a5f',
                borderRadius: 12,
              }}
            >
              <div style={{ fontSize: 44, marginBottom: 8 }}>🪪</div>
              <h3 style={{ margin: '0 0 8px', fontSize: 18, color: '#e2e8f0' }}>
                No credentials yet
              </h3>
              <p style={{ color: '#94a3b8', fontSize: 14, lineHeight: 1.5, margin: '0 0 20px' }}>
                {isPublicDemoIssuer
                  ? 'Get a fictional test credential from the demo issuer. No personal birth date is needed.'
                  : 'Get your first verifiable credential, then prove things to verifiers without handing over your personal data.'}
              </p>
              <button
                onClick={handleFetchCredential}
                disabled={credentialStatus === 'fetching'}
                style={{
                  width: '100%',
                  padding: '14px',
                  background: '#0891b2',
                  color: '#fff',
                  border: 'none',
                  borderRadius: 10,
                  fontWeight: 700,
                  fontSize: 15,
                  cursor: credentialStatus === 'fetching' ? 'not-allowed' : 'pointer',
                  boxShadow: '0 4px 14px 0 rgba(8, 145, 178, 0.39)',
                }}
              >
                {credentialStatus === 'fetching'
                  ? '⏳ Getting your credential…'
                  : credentialStatus === 'error'
                    ? '↻ Retry — Get my credential'
                    : 'Get my credential'}
              </button>
            </div>
          ) : (
            <div className="wallet-credentials-toolbar">
              <button
                type="button"
                onClick={handleRefreshCredentials}
                disabled={refreshStatus === 'refreshing'}
                aria-label="Refresh credentials"
                className={`wallet-refresh-btn${refreshStatus === 'done' ? ' wallet-refresh-btn--done' : ''}`}
              >
                {refreshStatus === 'refreshing'
                  ? '🔄 Refreshing…'
                  : refreshStatus === 'done'
                    ? '✅ Up to date'
                    : '🔄 Refresh'}
              </button>
            </div>
          )}
        </section>
      ) : null}

      {/* ConsentModal */}
      {showConsent && evaluationResult?.decisionCapsule && (
        <ConsentModal
          capsule={evaluationResult.decisionCapsule}
          reasonCodes={evaluationResult.reasonCodes}
          timeoutMinutes={currentPolicy?.globalSettings?.requireConsentTimeoutMinutes}
          isSingleUse={(() => {
            // Inc 3 — DataFlow Transparency: resolve the selected credential(s)
            // for this presentation and report honest reuse status. Unknown
            // selection ⇒ undefined ⇒ the modal makes no linkability claim.
            const metas = (evaluationResult.decisionCapsule.authorized_requirements ?? [])
              .map((req) => credentials.find((c) => c.id === req.selected_credential_id))
              .filter((m): m is StoredCredentialMetadata => !!m);
            return metas.length > 0 ? isSingleUsePresentation(metas) : undefined;
          })()}
          key={evaluationResult.decisionCapsule.decision_id}
          onApprove={(presenceProof) => {
            setShowConsent(false);
            const pending = pendingOid4vp.current;
            pendingOid4vp.current = null;
            if (pending) {
              if (pending.decisionId !== evaluationResult.decisionCapsule?.decision_id) {
                setStatus('DENIED');
                return;
              }
              presentOID4VP(pending.request, pending.sessionId, evaluationResult.decisionCapsule, {
                approvedDecisionId: pending.decisionId,
                presenceProof,
              });
            } else {
              proceedWithProof(evaluationResult, undefined, currentRequest?.serviceEndpoint);
            }
          }}
          onReject={() => {
            setStatus('DENIED');
            addLog('🚫 User rejected via Secure UI', 'error');
            const pending = pendingOid4vp.current;
            pendingOid4vp.current = null;
            if (pending) {
              const { consentReceipt } = buildSessionCleanup({
                request: pending.request,
                disclosedClaims: {},
                outcome: 'DENIED',
                decisionId: evaluationResult?.decisionCapsule?.decision_id ?? null,
              });
              setLastConsentReceipt(consentReceipt);
              setConsentReceiptHistory(
                appendConsentReceiptHistory({
                  receipt: consentReceipt,
                  outcome: 'DENIED',
                  decisionId: evaluationResult?.decisionCapsule?.decision_id ?? null,
                })
              );
            }
            setShowConsent(false);
          }}
          onReportReputation={handleReportReputation}
          onLog={addLog}
        />
      )}

      {/* Smart Denial Modal */}
      {status === 'DENIED' && evaluationResult?.denialResolution && (
        <div className="secure-backdrop">
          <div
            className="secure-prompt"
            style={{
              borderTop: `4px solid ${evaluationResult.denialResolution.severity === 'CRITICAL' ? '#E53935' : '#F57C00'}`,
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 15 }}>
              <div style={{ fontSize: 24 }}>
                {evaluationResult.denialResolution.severity === 'CRITICAL' ? '⛔' : '⚠️'}
              </div>
              <h2 style={{ fontSize: 20, margin: 0 }}>{evaluationResult.denialResolution.title}</h2>
            </div>

            <p style={{ color: '#ccc', fontSize: 16, lineHeight: 1.5, marginBottom: 20 }}>
              {evaluationResult.denialResolution.message}
            </p>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {evaluationResult.denialResolution.actions.map((action) => (
                <button
                  key={action.id}
                  onClick={async () => {
                    addLog(`👉 User triggered: ${action.label}`, 'info');
                    const actionResult = await walletRef.current.handleAction(action);
                    if (actionResult.success) {
                      addLog(`✅ Action Completed: ${actionResult.message}`, 'success');

                      if (action.type === 'OVERRIDE_WITH_CONSENT') {
                        addLog('🔄 Re-evaluating with override permission...', 'info');

                        if (!currentRequest) {
                          addLog('❌ Error: Original request lost from context.', 'error');
                          setStatus('DENIED');
                          return;
                        }

                        const overrideResult = await walletRef.current.evaluateRequest(
                          currentRequest,
                          {
                            timestamp: Date.now(),
                            userDID: 'did:example:wallet-user',
                            overrideGranted: true,
                          }
                        );
                        if (overrideResult.verdict === 'PROMPT') {
                          setEvaluationResult(overrideResult);
                          setShowConsent(true);
                        } else {
                          addLog(
                            '❌ Override failed: Could not generate proof authorization',
                            'error'
                          );
                          setStatus('DENIED');
                        }
                      } else {
                        setTimeout(() => {
                          setStatus('IDLE');
                          addLog('🔄 Wallet ready for new transaction', 'info');
                        }, 1500);
                      }
                    }
                  }}
                  className={`denial-action-btn${action.type === 'OVERRIDE_WITH_CONSENT' ? ' denial-action-btn--override' : ''}`}
                >
                  <span>{action.label}</span>
                  {action.type === 'LEARN_MORE' && <span>↗</span>}
                </button>
              ))}
              <button onClick={() => setStatus('IDLE')} className="denial-close-btn">
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Privacy Audit */}
      {showPrivacyAudit && evaluationResult && (
        <PrivacyAuditModal
          verifierName={evaluationResult.decisionCapsule?.verifier_did || 'Unknown Verifier'}
          onAccept={(context) => handlePrivacyAuditAccept(context)}
          onCancel={() => {
            setShowPrivacyAudit(false);
            setShowConsent(true);
            addLog('🔙 Privacy Audit cancelled, returning to Consent', 'warning');
          }}
        />
      )}

      {isWalletReady && ['requests', 'trace', 'audit'].includes(activeWalletPage) && (
        <section className="wallet-flow-stack" aria-label="Wallet page">
          {activeWalletPage === 'requests' && (
            <div
              id="requests-section"
              className="demo-section scenario-launcher"
              data-testid="scenario-launcher"
            >
              <div className="scenario-launcher__header">
                <h3 className="demo-section-title">Verifier Requests</h3>
                {status === 'IDLE' && !guidedDemoActive ? (
                  <button
                    type="button"
                    className="scenario-launcher__guide"
                    onClick={() => {
                      sessionStorage.removeItem('guidedDemoCompleted');
                      setGuidedDemoActive(true);
                    }}
                  >
                    ▶ Guided demo
                  </button>
                ) : (
                  <span className="scenario-launcher__hint">Choose request</span>
                )}
              </div>

              <div className="demo-primary-grid scenario-launcher__grid">
                <button
                  id="btn-liquor-store"
                  onClick={() => {
                    setActiveScenario('liquor-store');
                    if (status === 'SHREDDED') {
                      setStatus('IDLE');
                      setEvaluationResult(null);
                      setLogs([]);
                      addLog('♻️ Wallet Memory Shredded. Ready.', 'info');
                    } else {
                      handleProveAge();
                    }
                  }}
                  disabled={status === 'EVALUATING' || status === 'PROVING' || !isWalletReady}
                  className={`${getPrimaryBtnClass()} btn-scenario-card btn-scenario-card--age${activeScenario === 'liquor-store' ? ' btn-scenario-card--active' : ''}`}
                  aria-current={activeScenario === 'liquor-store' ? 'true' : undefined}
                >
                  {getPrimaryBtnLabel()}
                  <span>Proof only, no raw PII</span>
                </button>

                <button
                  id="btn-doctor-login"
                  onClick={() => {
                    setActiveScenario('doctor-login');
                    handleMultiProofDemo();
                  }}
                  className={`btn-demo-primary btn-demo-primary--full btn-scenario-card${activeScenario === 'doctor-login' ? ' btn-scenario-card--active' : ''}`}
                  aria-current={activeScenario === 'doctor-login' ? 'true' : undefined}
                >
                  🏥 Doctor Login
                  <br />
                  <span className="btn-scenario-card__subtitle">High Assurance Multi-VC</span>
                </button>

                <button
                  id="btn-ehds-er"
                  onClick={() => {
                    setActiveScenario('ehds-er');
                    handleHealthAccessDemo();
                  }}
                  className={`btn-demo-primary btn-scenario-card${activeScenario === 'ehds-er' ? ' btn-scenario-card--active' : ''}`}
                  aria-current={activeScenario === 'ehds-er' ? 'true' : undefined}
                >
                  🚑 ER Access
                  <br />
                  <span className="btn-scenario-card__subtitle">EHDS Emergency</span>
                </button>

                <button
                  id="btn-pharmacy"
                  onClick={() => {
                    setActiveScenario('pharmacy');
                    handlePharmacyDemo();
                  }}
                  className={`btn-demo-primary btn-scenario-card${activeScenario === 'pharmacy' ? ' btn-scenario-card--active' : ''}`}
                  aria-current={activeScenario === 'pharmacy' ? 'true' : undefined}
                >
                  💊 Pharmacy
                  <br />
                  <span className="btn-scenario-card__subtitle">ePrescription</span>
                </button>

                <button
                  id="btn-in-person"
                  type="button"
                  onClick={() => setShowProximityPreview(true)}
                  className="btn-demo-primary btn-demo-primary--full btn-scenario-card"
                >
                  📶 In person
                  <br />
                  <span className="btn-scenario-card__subtitle">ISO 18013-5 offline mDL check</span>
                </button>
              </div>
            </div>
          )}

          {/* UX-02: Progress bar during PROVING */}
          {activeWalletPage === 'requests' && status === 'PROVING' && (
            <div className="proving-progress wallet-section">
              <div className="proving-progress-bar" />
            </div>
          )}

          {activeWalletPage === 'trace' && (
            <div id="trace-section" className="trace-summary" data-testid="trace-summary">
              <div className="trace-summary__header">
                <div>
                  <h3>Disclosure Trace</h3>
                  <p>What was requested, allowed, withheld and sent.</p>
                </div>
                <span className="trace-summary__status">{evaluationResult?.verdict ?? 'Idle'}</span>
              </div>

              <div className="trace-summary__steps" aria-label="Trace sequence">
                <button
                  type="button"
                  className={`trace-summary__step${traceDetailPanel === 'consent' ? ' trace-summary__step--active' : ''}`}
                  data-testid="trace-step"
                  aria-pressed={traceDetailPanel === 'consent'}
                  onClick={() => setTraceDetailPanel('consent')}
                >
                  <span>1 Requested</span>
                  <strong>{traceSteps.requested}</strong>
                </button>
                <button
                  type="button"
                  className={`trace-summary__step${traceDetailPanel === 'compliance' ? ' trace-summary__step--active' : ''}`}
                  data-testid="trace-step"
                  aria-pressed={traceDetailPanel === 'compliance'}
                  onClick={() => setTraceDetailPanel('compliance')}
                >
                  <span>2 Allowed</span>
                  <strong>{traceSteps.allowed}</strong>
                </button>
                <button
                  type="button"
                  className={`trace-summary__step${traceDetailPanel === 'data-flow' ? ' trace-summary__step--active' : ''}`}
                  data-testid="trace-step"
                  aria-pressed={traceDetailPanel === 'data-flow'}
                  onClick={() => setTraceDetailPanel('data-flow')}
                >
                  <span>3 Sent</span>
                  <strong>{traceSteps.sent}</strong>
                </button>
              </div>

              {traceDetailPanel && (
                <div className="trace-summary__panel">
                  {traceDetailPanel === 'consent' && (
                    <ConsentManagerPanel
                      request={currentRequest}
                      result={evaluationResult}
                      auditEntries={recentAuditEntries}
                      privacyConsent={_privacyConsent}
                      consentReceipt={lastConsentReceipt}
                      receiptHistory={consentReceiptHistory}
                      onOpenDataFlow={() => setTraceDetailPanel('data-flow')}
                    />
                  )}
                  {traceDetailPanel === 'compliance' && (
                    <ComplianceDashboard
                      onExport={handleExportAuditReport}
                      onSyncL2={handleSyncAuditToL2}
                      getRecentLogs={getRecentComplianceLogs}
                      getChainStatus={getAuditChainStatus}
                    />
                  )}
                  {traceDetailPanel === 'data-flow' && (
                    <div id="dataflow-section">
                      <DataFlowPanel entries={recentAuditEntries} onAction={handleDataFlowAction} />
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {/* UX-05: Audit Log */}
          {activeWalletPage === 'audit' && (
            <div id="audit-section" className="audit-section">
              <div className="audit-header">
                <h3 className="audit-title">Local Audit</h3>
                <button className="audit-copy-btn" onClick={handleCopyLog}>
                  {copyLabel}
                </button>
              </div>
              <div className="audit-log-container" ref={logContainerRef}>
                {logs.map(renderLogLine)}
              </div>
            </div>
          )}
        </section>
      )}

      {isWalletReady && activeWalletPage === 'sovereignty' && (
        <section className="wallet-panel" aria-labelledby="sovereignty-heading">
          <div className="wallet-section-heading">
            <div>
              <p>Local Insight</p>
              <h2 id="sovereignty-heading">Sovereignty Center</h2>
            </div>
            <span>{recentAuditEntries.length} events</span>
          </div>
          <div style={{ display: 'flex', justifyContent: 'center' }}>
            <SovereigntyCenter
              auditEntries={recentAuditEntries}
              onClose={() => setActiveWalletPage('trace')}
            />
          </div>
        </section>
      )}

      {showProximityPreview && (
        <ProximityView
          wallet={walletRef.current}
          onComplete={() => setShowProximityPreview(false)}
          onCancel={() => setShowProximityPreview(false)}
        />
      )}

      {showResetDialog && (
        <ResetWalletDialog
          getLatestAuditEntryId={getLatestAuditEntryId}
          exportLocked={status === 'LOCKED_PASSKEY'}
          onExport={handleExportBeforeReset}
          onReset={performResetWallet}
          onCancel={() => setShowResetDialog(false)}
        />
      )}

      {isWalletReady && activeWalletPage === 'settings' && (
        <div className="wallet-section" style={{ marginTop: 10, textAlign: 'center' }}>
          <button
            onClick={() => setShowResetDialog(true)}
            style={{
              background: 'none',
              border: '1px solid rgba(220, 38, 38, 0.4)',
              color: '#ef4444',
              fontSize: 13,
              borderRadius: 10,
              padding: '8px 14px',
              cursor: 'pointer',
            }}
          >
            Reset device wallet
          </button>
        </div>
      )}

      {isWalletReady && activeWalletPage === 'settings' && (
        <div id="settings-section" className="wallet-section wallet-settings-section">
          <VisibilityPanel permanent />
          {currentPolicy && (
            <PolicyEditor
              policy={currentPolicy}
              onSave={(p) => {
                walletRef.current
                  .savePolicy(p)
                  .then(() => {
                    setCurrentPolicy(p);
                    addLog('⚖️ User Policy updated and persisted', 'success');
                  })
                  .catch((e: unknown) => {
                    addLog(
                      `❌ Policy save failed: ${e instanceof Error ? e.message : String(e)}`,
                      'error'
                    );
                  });
              }}
            />
          )}
        </div>
      )}

      {isWalletReady && activeWalletPage === 'tools' && (
        <section className="wallet-tools-page" aria-labelledby="tools-heading">
          <div className="wallet-panel wallet-tools-panel">
            <div className="wallet-section-heading">
              <div>
                <p>Advanced Wallet Tools</p>
                <h2 id="tools-heading">Tools</h2>
              </div>
              <span>advanced</span>
            </div>

            <div id="advanced-section" className="demo-section advanced-section">
              {status === 'IDLE' && !guidedDemoActive && (
                <button
                  className="btn-start-demo"
                  onClick={() => {
                    sessionStorage.removeItem('guidedDemoCompleted');
                    setGuidedDemoActive(true);
                  }}
                >
                  Start guided flow
                </button>
              )}
              {/* Secondary — collapsible */}
              <button
                className="demo-secondary-toggle"
                onClick={() => setShowSecondary((s) => !s)}
                aria-expanded={showSecondary}
              >
                {showSecondary ? 'Hide advanced tools' : 'Show advanced tools'}
              </button>

              <div
                className={`demo-secondary-grid${showSecondary ? ' demo-secondary-grid--open' : ''}`}
              >
                <button
                  onClick={handleWebAuthnDemo}
                  className="btn-demo-secondary btn-demo-secondary--biometric"
                >
                  🔐 Biometric (WebAuthn)
                </button>
                <button
                  onClick={handleRecoveryTest}
                  className="btn-demo-secondary btn-demo-secondary--recovery"
                >
                  🛡️ Social Recovery
                </button>
                <button
                  onClick={handleResearchDemo}
                  disabled={status !== 'IDLE'}
                  className="btn-demo-secondary"
                >
                  🔬 Research Data
                </button>
                <button
                  onClick={handleCrossBorderDemo}
                  disabled={status !== 'IDLE'}
                  className="btn-demo-secondary"
                >
                  🇪🇸 Cross-Border
                </button>
                <button
                  onClick={handleFetchCredential}
                  disabled={credentialStatus === 'fetching'}
                  className={`btn-demo-secondary developer-tool-button${credentialStatus === 'done' ? ' developer-tool-button--done' : ''}`}
                >
                  {credentialStatus === 'fetching'
                    ? '⏳ Issuer request running'
                    : credentialStatus === 'done'
                      ? '✅ Test credential issued'
                      : credentialStatus === 'error'
                        ? '↻ Retry test credential'
                        : '🎫 Test credential'}
                </button>
                {import.meta.env.DEV && (
                  <label
                    className="developer-tool-toggle"
                    title="Dev only: mint the next issued credential as single-use (constraint fixed at issuance)"
                  >
                    <input
                      type="checkbox"
                      checked={mintSingleUse}
                      onChange={(e) => setMintSingleUse(e.target.checked)}
                    />
                    <span>Single-use credential</span>
                  </label>
                )}
                {import.meta.env.DEV && (
                  <button
                    onClick={handleFetchBatch}
                    disabled={credentialStatus === 'fetching'}
                    className="btn-demo-secondary developer-tool-button"
                    title="Dev only: batch-issue 5 single-use credentials, each with its own wallet-generated holder key"
                  >
                    Batch issue {BATCH_SIZE}
                  </button>
                )}
              </div>
            </div>
          </div>

          {import.meta.env.DEV && (
            <section className="wallet-panel wallet-dev-panel" aria-labelledby="dev-heading">
              <div className="wallet-section-heading">
                <div>
                  <p>Local Developer Tools</p>
                  <h2 id="dev-heading">DEV Workbench</h2>
                </div>
                <span>dev-only</span>
              </div>

              <div className="dev-tool-status" role="status">
                {devToolStatus}
              </div>

              <div className="dev-tool-grid">
                <section className="dev-tool-card" aria-labelledby="dev-deeplink-heading">
                  <h3 id="dev-deeplink-heading">Deep Link Parser</h3>
                  <textarea
                    value={devDeepLinkInput}
                    onChange={(e) => setDevDeepLinkInput(e.target.value)}
                    rows={3}
                    aria-label="DEV deep link input"
                  />
                  <button
                    type="button"
                    className="btn-demo-secondary"
                    onClick={handleDevParseDeepLink}
                  >
                    Parse + evaluate
                  </button>
                </section>

                <section className="dev-tool-card" aria-labelledby="dev-credential-heading">
                  <h3 id="dev-credential-heading">Credential Probes</h3>
                  <button
                    type="button"
                    className="btn-demo-secondary"
                    onClick={handleDevSeedMalicious}
                  >
                    Seed malicious credential
                  </button>
                  <button
                    type="button"
                    className="btn-demo-secondary"
                    onClick={handleDevCorruptCredential}
                  >
                    Corrupt credential probe
                  </button>
                </section>

                <section className="dev-tool-card" aria-labelledby="dev-policy-heading">
                  <h3 id="dev-policy-heading">Policy Stress</h3>
                  <button type="button" className="btn-demo-secondary" onClick={handleDevExplosion}>
                    Run policy explosion
                  </button>
                </section>

                <section className="dev-tool-card" aria-labelledby="dev-raw-heading">
                  <h3 id="dev-raw-heading">Raw Document Inspector</h3>
                  <input
                    value={devRawCredentialId}
                    onChange={(e) => setDevRawCredentialId(e.target.value)}
                    placeholder={credentials[0]?.id ?? 'credential id'}
                    aria-label="Credential id for raw document inspection"
                  />
                  <button
                    type="button"
                    className="btn-demo-secondary"
                    onClick={handleDevInspectRawCredential}
                  >
                    Inspect summary
                  </button>
                </section>
              </div>
            </section>
          )}
        </section>
      )}

      {isWalletReady && activeWalletPage === 'tools' && (
        <section id="tools-documents" className="wallet-panel" aria-labelledby="documents-heading">
          <div className="wallet-section-heading">
            <div>
              <p>Local Signing</p>
              <h2 id="documents-heading">Documents</h2>
            </div>
            <span>Device-only</span>
          </div>
          <DocumentsTab
            onSign={async (payload) => {
              const result = await walletRef.current.signData(payload);
              addLog(`📄 Document proof signed: ${payload.description}`, 'success');
              return result;
            }}
          />
        </section>
      )}

      {isWalletReady && activeWalletPage === 'tools' && (
        <section id="tools-renderer" className="wallet-panel" aria-labelledby="renderer-heading">
          <div className="wallet-section-heading">
            <div>
              <p>Legacy Visual Renderer</p>
              <h2 id="renderer-heading">Credential Renderer</h2>
            </div>
            <span>{credentials.length} previews</span>
          </div>
          <div className="credential-card-list">
            {credentials.map((cred) => (
              <CredentialCard
                key={cred.id}
                id={cred.id}
                name={cred.type?.find((type) => type !== 'VerifiableCredential') ?? 'Credential'}
                issuer={cred.issuer}
                claims={Object.fromEntries((cred.claims ?? []).map((claim) => [claim, 'sample']))}
              />
            ))}
          </div>
        </section>
      )}

      <GuidedDemoMode
        isActive={guidedDemoActive && status === 'IDLE'}
        onExit={() => setGuidedDemoActive(false)}
        onStepExecute={(_stepId) => {}}
        steps={DEMO_STEPS_CONFIG.map((s) => ({
          ...s,
          onExecute:
            s.id === 1
              ? handleProveAge
              : s.id === 2
                ? handleMultiProofDemo
                : s.id === 3
                  ? handleHealthAccessDemo
                  : handlePharmacyDemo,
        }))}
      />
    </div>
  );
}

/** One `WalletApp` instance per identity. Its state, refs and services end with the identity. */
function WalletSessions() {
  const [resets, setResets] = useState(() => {
    discardSessionOfOldIdentity();
    return 0;
  });
  return (
    <WalletApp
      key={resets}
      isFirstIdentity={resets === 0}
      onIdentityReset={() => setResets((count) => count + 1)}
    />
  );
}

export default function App() {
  if (!runtimeOriginAllowed(window.location.origin)) {
    return <main><h1>Demo wallet origin mismatch</h1><p>Open the demo wallet at http://localhost:5184. No wallet was opened.</p></main>;
  }
  const route = walletRoute(window.location.search);
  if (route === 'invalid') {
    return <main><h1>Invalid wallet request</h1><p>Return to the store and start a new age check.</p></main>;
  }
  const showWalletDemo =
    import.meta.env.MODE === 'test' ||
    isDemoRuntime ||
    route === 'wallet' ||
    // Verifier and Connect links address the wallet directly.
    isWalletDeepLink(window.location.search);

  if (showWalletDemo) {
    return <>{isDemoRuntime && <aside role="note">Demo wallet — test credentials only. Separate from your existing wallet.</aside>}<WalletSessions /></>;
  }

  return (
    <LandingPage
      walletWindowLabel={isPublicDemoIssuer ? publicWalletWindowLabel() : undefined}
      onLaunchDemo={() => {
        const url = new URL(window.location.href);
        url.searchParams.set('demo', 'wallet');
        window.location.href = url.toString();
      }}
    />
  );
}