import { walletDatabaseName } from '../runtime';

/**
 * A random marker shared by all tabs (localStorage) that changes with every wipe. Each tab keeps
 * the value it last saw in its own sessionStorage. When the two differ, the session data of that
 * tab belongs to an identity that was reset elsewhere, even if the tab missed the message about it.
 * The marker is never sent anywhere.
 */
const EPOCH_KEY = `${walletDatabaseName}:identity-epoch`;

/** Call when a wipe starts, so that a tab closed halfway is recognized as well. */
export function rotateIdentityEpoch(): void {
  try {
    localStorage.setItem(EPOCH_KEY, crypto.randomUUID());
  } catch {
    // Storage blocked: only the message between open tabs is left.
  }
}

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
    const shared = localStorage.getItem(EPOCH_KEY) ?? crypto.randomUUID();
    localStorage.setItem(EPOCH_KEY, shared);
    sessionStorage.setItem(EPOCH_KEY, shared);
  } catch {
    // Storage blocked: see rotateIdentityEpoch().
  }
}
