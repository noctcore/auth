/**
 * The token in a URL fragment (`#abc`), or null when there is none or it does
 * not decode (`#%zz` from a link cut short or mangled by a mail client).
 */
export function tokenFromFragment(hash: string): string | null {
  const raw = hash.startsWith('#') ? hash.slice(1) : hash;

  if (raw === '') return null;

  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}
