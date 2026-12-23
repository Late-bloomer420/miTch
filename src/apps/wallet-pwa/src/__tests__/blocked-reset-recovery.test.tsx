import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { WebAuthnService } from '@askmi/shared-crypto';
import App from '../App';
import { ResetBlockedError, WalletService } from '../services/WalletService';

// A failed reset locks the wallet. Without a registered passkey the unlock button cannot work, so
// the lock screen offers the normal start instead. With one, only the passkey opens the wallet.
describe('way back after a blocked reset', () => {
  const OPEN = { name: 'Open wallet without resetting' };
  const UNLOCK = { name: 'Unlock with Biometrics' };
  let registered: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    window.history.replaceState({}, '', '/?demo=wallet');
    window.alert = vi.fn();
    window.confirm = () => true;
    vi.spyOn(WebAuthnService, 'isAvailable').mockResolvedValue(false);
    registered = vi.spyOn(WebAuthnService, 'isIdentityRegistered').mockResolvedValue(false);
  });
  afterEach(() => vi.restoreAllMocks());

  /** Opens the wallet, then resets it while another tab blocks the reset. Returns the listed count. */
  async function blockedReset(): Promise<number> {
    await act(async () => {
      render(<App />);
    });
    await screen.findByRole('button', { name: 'Settings' }, { timeout: 15000 });
    const listed = (await screen.findAllByRole('button', { name: /delete/i })).length;
    fireEvent.click(screen.getByRole('button', { name: 'Settings' }));
    const reset = WalletService.prototype.resetWallet;
    vi.spyOn(WalletService.prototype, 'resetWallet').mockImplementationOnce(async function (
      this: WalletService
    ) {
      // Lock in-memory state like a real blocked reset, without deleting anything.
      const wipe = vi
        .spyOn(this as unknown as { wipeStores(): Promise<void> }, 'wipeStores')
        .mockResolvedValueOnce();
      await reset.call(this);
      wipe.mockRestore();
      throw new ResetBlockedError(new Error('held'));
    });
    fireEvent.click(await screen.findByRole('button', { name: 'Reset device wallet' }));
    await screen.findByText('Wallet Locked');
    return listed;
  }

  it('without a passkey, opens again without reloading and keeps the credentials', async () => {
    const listed = await blockedReset();
    expect(screen.queryByRole('button', UNLOCK)).toBeNull();
    fireEvent.click(await screen.findByRole('button', OPEN));
    await screen.findByRole('button', { name: 'Settings' }, { timeout: 15000 });
    fireEvent.click(screen.getByRole('button', { name: 'Credentials' }));
    expect(await screen.findAllByRole('button', { name: /delete/i })).toHaveLength(listed);
  });

  it('with a registered passkey, offers only the passkey', async () => {
    registered.mockResolvedValue(true);
    await blockedReset();
    expect(screen.getByRole('button', UNLOCK)).toBeInTheDocument();
    expect(screen.queryByRole('button', OPEN)).toBeNull();
  });

  it('offers only the passkey if the registration cannot be read', async () => {
    registered.mockResolvedValueOnce(false).mockRejectedValue(new Error('db'));
    await blockedReset();
    expect(screen.getByRole('button', UNLOCK)).toBeInTheDocument();
    expect(screen.queryByRole('button', OPEN)).toBeNull();
  });

  it('a passkey registered meanwhile (other tab) stops the opening', async () => {
    await blockedReset();
    registered.mockResolvedValue(true);
    fireEvent.click(await screen.findByRole('button', OPEN));
    await waitFor(() => expect(screen.getByRole('button', UNLOCK)).toBeInTheDocument());
    expect(screen.queryByRole('button', { name: 'Settings' })).toBeNull();
  });

  it('a failed opening is shown and returns to the lock screen', async () => {
    await blockedReset();
    vi.mocked(window.alert).mockClear();
    vi.spyOn(WalletService.prototype, 'initialize').mockRejectedValueOnce(new Error('store down'));
    fireEvent.click(await screen.findByRole('button', OPEN));
    await waitFor(() => expect(window.alert).toHaveBeenCalledTimes(1));
    expect(await screen.findByRole('button', OPEN)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^Reset Wallet/ })).toBeInTheDocument();
  });
}, 40000);
