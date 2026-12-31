/**
 * Exporting the signed audit report must never start the reset.
 * Deletion only via "File checked – reset now" or the explicit "Reset without export".
 */
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { afterEach, describe, it, expect, onTestFinished, vi } from 'vitest';
import { ResetWalletDialog } from '../components/ResetWalletDialog';

afterEach(() => vi.restoreAllMocks());

function setup(hasAuditHistory = true, onExport = vi.fn().mockResolvedValue(undefined)) {
  const onReset = vi.fn().mockResolvedValue(undefined);
  const onCancel = vi.fn();
  const history = { latest: hasAuditHistory ? 'entry-1' : null };
  const { unmount } = render(
    <ResetWalletDialog
      getLatestAuditEntryId={() => history.latest}
      onExport={onExport}
      onReset={onReset}
      onCancel={onCancel}
    />
  );
  return { onExport, onReset, onCancel, history, unmount };
}

describe('ResetWalletDialog', () => {
  it('export only reports "download started" and does not reset', async () => {
    const { onExport, onReset } = setup();
    fireEvent.click(screen.getByRole('button', { name: 'Export signed audit report' }));
    await screen.findByRole('status');
    expect(screen.getByRole('status')).toHaveTextContent('Download started');
    expect(onExport).toHaveBeenCalledTimes(1);
    expect(onReset).not.toHaveBeenCalled();
  });

  it('resets only after "File checked – reset now"', async () => {
    const { onReset } = setup();
    fireEvent.click(screen.getByRole('button', { name: 'Export signed audit report' }));
    fireEvent.click(await screen.findByRole('button', { name: 'File checked – reset now' }));
    await waitFor(() => expect(onReset).toHaveBeenCalledTimes(1));
  });

  it('offers "Export again" after an export, without resetting', async () => {
    const { onExport, onReset } = setup();
    fireEvent.click(screen.getByRole('button', { name: 'Export signed audit report' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Export again' }));
    await waitFor(() => expect(onExport).toHaveBeenCalledTimes(2));
    expect(onReset).not.toHaveBeenCalled();
  });

  it('a failed export deletes nothing and keeps export available', async () => {
    const onExport = vi.fn().mockRejectedValueOnce(new Error('blocked')).mockResolvedValue(undefined);
    const { onReset } = setup(true, onExport);
    fireEvent.click(screen.getByRole('button', { name: 'Export signed audit report' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Export failed: blocked. Nothing was deleted.');
    expect(onReset).not.toHaveBeenCalled();
    expect(screen.queryByRole('button', { name: 'File checked – reset now' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Export signed audit report' }));
    await screen.findByRole('status');
  });

  it('cancel leaves the wallet unchanged', () => {
    const { onCancel, onReset, onExport } = setup();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onCancel).toHaveBeenCalledTimes(1);
    expect(onReset).not.toHaveBeenCalled();
    expect(onExport).not.toHaveBeenCalled();
  });

  it('"Reset without export" is the only way to delete without a copy', async () => {
    const { onReset, onExport } = setup();
    fireEvent.click(screen.getByRole('button', { name: 'Reset without export' }));
    await waitFor(() => expect(onReset).toHaveBeenCalledTimes(1));
    expect(onExport).not.toHaveBeenCalled();
  });

  it('without audit history there is no export step', () => {
    setup(false);
    expect(screen.queryByRole('button', { name: 'Export signed audit report' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Reset wallet' })).toBeInTheDocument();
  });

  it('asks again when the first activity is recorded while the dialog is open', async () => {
    const { onReset, history } = setup(false);
    history.latest = 'entry-late';
    fireEvent.click(screen.getByRole('button', { name: 'Reset wallet' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Nothing was deleted');
    expect(onReset).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: 'Export signed audit report' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Reset without export' }));
    await waitFor(() => expect(onReset).toHaveBeenCalledTimes(1));
  });

  it('asks again when the exported file misses activity recorded during or after the export', async () => {
    const { onReset, onExport, history } = setup();
    onExport.mockImplementationOnce(async () => {
      history.latest = 'entry-2';
    });
    fireEvent.click(screen.getByRole('button', { name: 'Export signed audit report' }));
    fireEvent.click(await screen.findByRole('button', { name: 'File checked – reset now' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('New activity was recorded');
    expect(onReset).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: 'Export signed audit report' }));
    fireEvent.click(await screen.findByRole('button', { name: 'File checked – reset now' }));
    await waitFor(() => expect(onReset).toHaveBeenCalledTimes(1));
  });

  it('opens as a modal dialog with the focus on Cancel and returns the focus when it closes', () => {
    const showModal = vi.spyOn(HTMLDialogElement.prototype, 'showModal');
    const opener = document.body.appendChild(document.createElement('button'));
    onTestFinished(() => opener.remove());
    opener.focus();
    const { unmount } = setup();
    expect(showModal).toHaveBeenCalledTimes(1);
    expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();
    unmount();
    expect(opener).toHaveFocus();
  });

  it('offers no export on the lock screen, but says how to get one', () => {
    render(
      <ResetWalletDialog
        getLatestAuditEntryId={() => 'entry-1'}
        exportLocked
        onExport={vi.fn()}
        onReset={vi.fn()}
        onCancel={vi.fn()}
      />
    );
    expect(screen.queryByRole('button', { name: /Export/ })).not.toBeInTheDocument();
    expect(screen.getByText(/cancel and unlock the wallet/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Reset without export' })).toBeInTheDocument();
  });

  it('Escape cancels, but not while the reset runs', async () => {
    const { onCancel, onReset } = setup();
    const escape = () =>
      fireEvent(screen.getByRole('dialog'), new Event('cancel', { cancelable: true }));
    escape();
    expect(onCancel).toHaveBeenCalledTimes(1);

    onReset.mockReturnValueOnce(new Promise(() => {}));
    fireEvent.click(screen.getByRole('button', { name: 'Reset without export' }));
    escape();
    expect(onCancel).toHaveBeenCalledTimes(1);
  });
});
