/**
 * Save a JSON value as a file in the user's browser (user-owned export; nothing is sent anywhere).
 * Shared by the audit panel and the pre-reset export (#357) so both write the same format.
 */
export function downloadJson(value: unknown, filename: string): void {
  const blob = new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
