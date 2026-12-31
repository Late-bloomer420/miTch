/**
 * Takes a verifier request out of the address bar, so that a reload does not pick it up again.
 * `demo=wallet` keeps the reload in the wallet: without it only the request selected this route.
 */
export function removeRequestFromUrl(): void {
  // The full URL, because a path that starts with `//` alone would be read as another host.
  const url = new URL(window.location.href);
  url.search = '?demo=wallet';
  url.hash = '';
  window.history.replaceState({}, '', url.href);
}
