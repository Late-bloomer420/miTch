import { walletDatabaseName, walletLockName } from '../runtime';

/**
 * A random marker shared by all tabs (localStorage) that changes with every wipe. Each tab keeps
 * the value it last saw in its own sessionStorage. When the two differ, the session data of that
 * tab may belong to an identity that was reset elsewhere, even if the tab missed the message.
 * The marker is never sent anywhere.
 */
const EPOCH_KEY = `${walletDatabaseName}:identity-epoch`;
/** Kept by tabs opened before the first reset, when there is no shared marker yet. */
const BEFORE_FIRST_RESET = 'initial';
/** Prefix of the marker while a wipe runs. It stays if the wiping tab is closed halfway. */
const WIPING = 'wiping:';

function rotateIdentityEpoch(prefix = ''): void {
  try {
    localStorage.setItem(EPOCH_KEY, prefix + crypto.randomUUID());
  } catch {
    // Storage blocked: only the message between open tabs is left.
  }
}

/** Call while holding the wallet lock, before anything is deleted. */
export const markWipeStarted = () => rotateIdentityEpoch(WIPING);

/** Call when the wipe succeeded or failed. A tab that started during it has an old marker then. */
export const markWipeEnded = () => rotateIdentityEpoch();

/**
 * Waits for a running wipe and returns true if it was interrupted, so that data may remain. Only
 * one tab gets true. Without Web Locks a running wipe looks the same as an interrupted one, so
 * the answer is false.
 */
export async function endInterruptedWipe(): Promise<boolean> {
  const isWiping = () => localStorage.getItem(EPOCH_KEY)?.startsWith(WIPING) ?? false;
  try {
    if (!isWiping() || !navigator.locks) return false;
    // The browser releases the lock when the wiping tab is gone.
    return await navigator.locks.request(walletLockName, () => {
      if (!isWiping()) return false;
      markWipeEnded();
      return true;
    });
  } catch {
    return false;
  }
}

/**
 * Also true for a tab without a marker. It is either new and has no session data, or a wallet
 * version without markers opened it. The two cannot be told apart here.
 */
export function isSessionOfOldIdentity(): boolean {
  try {
    const shared = localStorage.getItem(EPOCH_KEY);
    return shared !== null && sessionStorage.getItem(EPOCH_KEY) !== shared;
  } catch {
    return false;
  }
}

/** Marks the session data of this tab as belonging to the current identity. */
export function adoptIdentityEpoch(): void {
  try {
    sessionStorage.setItem(EPOCH_KEY, localStorage.getItem(EPOCH_KEY) ?? BEFORE_FIRST_RESET);
  } catch {
    // Storage blocked: see rotateIdentityEpoch().
  }
}
