import React, { useEffect, useRef, useState } from 'react';

/**
 * Wallet reset confirmation.
 *
 * The signed audit export is an optional copy of the activity history, not a backup.
 * A browser cannot confirm that a download was actually saved, so exporting never
 * starts the reset: after the export the dialog only reports "download started" and
 * waits. Local data is deleted only by "File checked – reset now" or by the explicit
 * "Reset without export". Cancel leaves the wallet unchanged.
 *
 * Operations that were already running can add audit entries while the dialog is open. If the
 * history grew beyond what the user was offered or has exported, the dialog asks again.
 *
 * A native modal dialog, because the browser then keeps the page behind it inert and shows it
 * above every other layer, including the lock screen.
 */
export interface ResetWalletDialogProps {
  /** Id of the newest entry in the in-memory audit log, or null if the log is empty. */
  getLatestAuditEntryId: () => string | null;
  /** On the lock screen: whoever holds the device could otherwise save the history unverified. */
  exportLocked?: boolean;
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
  getLatestAuditEntryId,
  exportLocked = false,
  onExport,
  onReset,
  onCancel,
}) => {
  const [step, setStep] = useState<Step>('confirm');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [historyGrew, setHistoryGrew] = useState(false);
  /** Newest audit entry covered by what the user was offered or has exported. */
  const [coveredEntryId, setCoveredEntryId] = useState(getLatestAuditEntryId);
  const hasAuditHistory = coveredEntryId !== null;

  const dialogRef = useRef<HTMLDialogElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);
  const openerRef = useRef<Element | null>(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (dialog && !dialog.open) {
      openerRef.current = document.activeElement;
      dialog.showModal();
      // Not the first button: that one can be the deletion.
      cancelRef.current?.focus({ preventScroll: true });
    }
    return () => {
      if (openerRef.current instanceof HTMLElement) openerRef.current.focus();
    };
  }, []);

  const runExport = async () => {
    setBusy(true);
    setError(null);
    // Before the export: an entry added while it runs may be missing in the file.
    const exportedEntryId = getLatestAuditEntryId();
    try {
      await onExport();
      setCoveredEntryId(exportedEntryId);
      setHistoryGrew(false);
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

  /** Deletes only if the history is still the one the user was offered or has exported. */
  const runResetIfCovered = async () => {
    const latest = getLatestAuditEntryId();
    if (latest === coveredEntryId) return runReset();
    setCoveredEntryId(latest);
    setHistoryGrew(true);
    setStep('confirm');
    cancelRef.current?.focus({ preventScroll: true });
  };

  return (
    <dialog
      ref={dialogRef}
      className="reset-wallet-dialog"
      aria-labelledby="reset-wallet-title"
      onCancel={(event) => {
        event.preventDefault();
        if (!busy) onCancel();
      }}
      // Browsers may close a dialog on a repeated Escape without a cancelable event.
      onClose={() => (busy ? dialogRef.current?.showModal() : onCancel())}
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
          {exportLocked
            ? 'This wallet has an activity history. To save a signed copy first, cancel and unlock the wallet.'
            : 'You can first save the signed audit report as a file. It is an optional copy of your activity history, not a backup: it cannot restore the wallet.'}
        </p>
      )}

      {historyGrew && (
        <p role="alert" style={{ fontSize: 13, color: '#b91c1c' }}>
          New activity was recorded while this dialog was open. Nothing was deleted. Decide
          again whether you want to export it first.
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
        {step === 'confirm' && hasAuditHistory && !exportLocked && (
          <button type="button" style={primaryButton} disabled={busy} onClick={runExport}>
            Export signed audit report
          </button>
        )}
        {step === 'exported' && (
          <>
            <button type="button" style={dangerButton} disabled={busy} onClick={runResetIfCovered}>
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
          onClick={hasAuditHistory ? runReset : runResetIfCovered}
        >
          {hasAuditHistory ? 'Reset without export' : 'Reset wallet'}
        </button>
        <button
          ref={cancelRef}
          type="button"
          style={secondaryButton}
          disabled={busy}
          onClick={onCancel}
        >
          Cancel
        </button>
      </div>
    </dialog>
  );
};
