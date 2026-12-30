import React, { useState } from 'react';

/**
 * Wallet reset confirmation (#357, owner review on #359).
 *
 * The signed audit export is an optional copy of the activity history, not a backup.
 * A browser cannot confirm that a download was actually saved, so exporting never
 * starts the reset: after the export the dialog only reports "download started" and
 * waits. Local data is deleted only by "File checked – reset now" or by the explicit
 * "Reset without export". Cancel leaves the wallet unchanged.
 */
export interface ResetWalletDialogProps {
  /** True when the in-memory audit log has entries worth offering as a copy. */
  hasAuditHistory: boolean;
  /** Build the signed report and start the browser download. Throws on failure. */
  onExport: () => Promise<void>;
  /** Delete the local data of the current identity. */
  onReset: () => Promise<void>;
  onCancel: () => void;
}

type Step = 'confirm' | 'exported';

const dangerButton: React.CSSProperties = {
  background: '#dc2626',
  color: '#fff',
  border: 'none',
  borderRadius: 10,
  padding: '10px 14px',
  fontWeight: 600,
  cursor: 'pointer',
};
const primaryButton: React.CSSProperties = { ...dangerButton, background: '#0891b2' };
const secondaryButton: React.CSSProperties = {
  background: 'none',
  color: '#334155',
  border: '1px solid #cbd5e1',
  borderRadius: 10,
  padding: '10px 14px',
  cursor: 'pointer',
};

export const ResetWalletDialog: React.FC<ResetWalletDialogProps> = ({
  hasAuditHistory,
  onExport,
  onReset,
  onCancel,
}) => {
  const [step, setStep] = useState<Step>('confirm');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const runExport = async () => {
    setBusy(true);
    setError(null);
    try {
      await onExport();
      setStep('exported');
    } catch (e) {
      setError(`Export failed: ${e instanceof Error ? e.message : String(e)}. Nothing was deleted.`);
    } finally {
      setBusy(false);
    }
  };

  const runReset = async () => {
    setBusy(true);
    try {
      await onReset();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="reset-wallet-title"
      style={{
        position: 'fixed',
        inset: 0,
        background: 'rgba(15, 23, 42, 0.6)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        // Above `.secure-backdrop` (z-index 10000): the dialog also opens from the locked screen.
        zIndex: 10001,
        padding: 16,
      }}
    >
      <div
        style={{
          background: '#fff',
          color: '#0f172a',
          borderRadius: 16,
          padding: 20,
          maxWidth: 440,
          width: '100%',
          textAlign: 'left',
        }}
      >
        <h2 id="reset-wallet-title" style={{ marginTop: 0, fontSize: 18 }}>
          Reset this wallet?
        </h2>
        <p style={{ fontSize: 14 }}>
          This permanently clears all stored credentials, holder keys, consent receipts and this
          session&apos;s activity log, and unlinks the device passkey from AskMI. The passkey itself
          stays in your device&apos;s password manager until you remove it there. You will start
          over as a new device. This cannot be undone.
        </p>
        {hasAuditHistory && (
          <p style={{ fontSize: 13, color: '#475569' }}>
            You can first save the signed audit report as a file. It is an optional copy of your
            activity history, not a backup: it cannot restore the wallet.
          </p>
        )}

        {step === 'exported' && (
          <p role="status" style={{ fontSize: 13, background: '#ecfeff', padding: 10, borderRadius: 8 }}>
            Download started. The wallet cannot confirm that the file was saved. Open it and check
            it before you reset. If the download was blocked or cancelled, export again.
          </p>
        )}
        {error && (
          <p role="alert" style={{ fontSize: 13, color: '#b91c1c' }}>
            {error}
          </p>
        )}

        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 12 }}>
          {step === 'confirm' && hasAuditHistory && (
            <button type="button" style={primaryButton} disabled={busy} onClick={runExport}>
              Export signed audit report
            </button>
          )}
          {step === 'exported' && (
            <>
              <button type="button" style={dangerButton} disabled={busy} onClick={runReset}>
                File checked – reset now
              </button>
              <button type="button" style={secondaryButton} disabled={busy} onClick={runExport}>
                Export again
              </button>
            </>
          )}
          <button
            type="button"
            style={hasAuditHistory ? secondaryButton : dangerButton}
            disabled={busy}
            onClick={runReset}
          >
            {hasAuditHistory ? 'Reset without export' : 'Reset wallet'}
          </button>
          <button type="button" style={secondaryButton} disabled={busy} onClick={onCancel}>
            Cancel
          </button>
        </div>
      </div>
    </div>
  );
};
