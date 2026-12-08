// Mailed links carry their token in the URL fragment (after the #), which the
// browser never sends to a server, a proxy, a log or a Referer. The page
// reads it once, keeps it in memory, and takes it out of the address bar and
// the history entry, so it is not left in a screenshot or a shared URL.

export function takeFragmentToken(): string | null {
  const raw = location.hash.slice(1);

  if (location.hash !== '') history.replaceState(history.state, '', location.pathname);

  // A link cut short in a mail client can end in half an escape (`%E2%8`):
  // decodeURIComponent throws on it, and the page shows "incomplete link".
  let token: string;

  try {
    token = decodeURIComponent(raw);
  } catch {
    return null;
  }

  return token === '' ? null : token;
}
