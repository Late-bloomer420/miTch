import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SecureStorage } from '@askmi/secure-storage';
import App from '../App';

// A failed deletion must be visible: the log is hidden on most pages and on the lock screen.
describe('failed deletion and reset are shown to the user', () => {
  let alert: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    window.history.replaceState({}, '', '/?demo=wallet');
    alert = vi.fn();
    vi.stubGlobal('alert', alert);
    vi.stubGlobal('confirm', () => true);
    window.alert = alert as unknown as typeof window.alert;
    window.confirm = () => true;
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  async function openApp(): Promise<void> {
    await act(async () => {
      render(<App />);
    });
    await screen.findByRole('button', { name: 'Settings' }, { timeout: 15000 });
  }

  it('alerts that a deletion is incomplete and keeps the credential listed', async () => {
    await openApp();
    const buttons = await screen.findAllByRole('button', { name: /delete/i });
    vi.spyOn(SecureStorage.prototype, 'delete').mockRejectedValueOnce(new Error('store down'));
    fireEvent.click(buttons[0]);
    await waitFor(() => expect(alert).toHaveBeenCalledTimes(1));
    expect(alert.mock.calls[0][0]).toMatch(/^Credential delete failed: .*still stored/);
    expect(screen.getAllByRole('button', { name: /delete/i })).toHaveLength(buttons.length);
  });

  it('alerts that a reset is not finished and shows the locked wallet', async () => {
    await openApp();
    fireEvent.click(screen.getByRole('button', { name: 'Settings' }));
    vi.spyOn(SecureStorage, 'reset').mockRejectedValueOnce(new Error('blocked'));
    fireEvent.click(await screen.findByRole('button', { name: 'Reset device wallet' }));
    // #359: the reset is confirmed in the wallet's own dialog, not with window.confirm.
    fireEvent.click(
      within(await screen.findByRole('dialog')).getByRole('button', {
        name: /^Reset (wallet|without export)$/,
      })
    );
    await waitFor(() => expect(alert).toHaveBeenCalledTimes(1));
    expect(alert.mock.calls[0][0]).toMatch(/^Reset failed: .*Reset the wallet again to finish/);
    expect(await screen.findByText('Wallet Locked')).toBeInTheDocument();
  });

  it('shows no alert when a deletion succeeds', async () => {
    await openApp();
    const before = (await screen.findAllByRole('button', { name: /delete/i })).length;
    fireEvent.click(screen.getAllByRole('button', { name: /delete/i })[0]);
    await waitFor(() =>
      expect(screen.getAllByRole('button', { name: /delete/i })).toHaveLength(before - 1)
    );
    expect(alert).not.toHaveBeenCalled();
  });
}, 30000);
