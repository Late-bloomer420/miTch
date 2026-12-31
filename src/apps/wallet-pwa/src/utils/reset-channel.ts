import { walletDatabaseName } from '../runtime';

export interface ResetChannel {
  /** Tells the other tabs of this wallet that the stored identity is gone. */
  announce: () => void;
  close: () => void;
}

/**
 * Links the open tabs of one wallet. A reset deletes the shared databases, but each other tab
 * still has its own memory and sessionStorage of the old identity. `onReset` runs only for
 * resets in other tabs. Without BroadcastChannel the other tabs are not told.
 */
export function openResetChannel(onReset: () => void): ResetChannel {
  if (typeof BroadcastChannel === 'undefined') return { announce: () => {}, close: () => {} };
  // One object for both directions: a channel does not receive its own messages.
  const channel = new BroadcastChannel(`${walletDatabaseName}:reset`);
  channel.onmessage = () => onReset();
  return { announce: () => channel.postMessage('reset'), close: () => channel.close() };
}
