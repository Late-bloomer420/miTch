/**
 * #357 / owner review on #359: exporting the signed audit report must never start the reset.
 * Deletion only via "File checked – reset now" or the explicit "Reset without export".
 */
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, it, expect, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ResetWalletDialog } from '../components/ResetWalletDialog';

function setup(hasAuditHistory = true, onExport = vi.fn().mockResolvedValue(undefined)) {
  const onReset = vi.fn().mockResolvedValue(undefined);
  const onCancel = vi.fn();
  render(
    <ResetWalletDialog
      hasAuditHistory={hasAuditHistory}
      onExport={onExport}
      onReset={onReset}
      onCancel={onCancel}
    />
  );
  return { onExport, onReset, onCancel };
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

  it('stacks above the locked-screen backdrop it can be opened from', () => {
    // #359 review: on the locked screen `.secure-backdrop` stays mounted; a lower dialog is unclickable.
    // Vitest runs from the wallet-pwa package root.
    const appCss = readFileSync(join(process.cwd(), 'src/App.css'), 'utf8');
    const block = appCss.match(/\.secure-backdrop\s*\{[^}]*\}/)?.[0] ?? '';
    const backdropZ = Number(block.match(/z-index:\s*(\d+)/)?.[1]);
    expect(backdropZ).toBeGreaterThan(0);
    setup();
    expect(Number(screen.getByRole('dialog').style.zIndex)).toBeGreaterThan(backdropZ);
  });
});
