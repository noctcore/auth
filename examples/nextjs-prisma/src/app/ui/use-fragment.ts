'use client';

import { useEffect, useState } from 'react';

/**
 * The token a mailed link or a redirect carried in the URL fragment, read
 * once in the browser (a server never sees a fragment), then taken out of
 * the address bar so it does not stay in the history. Null until read, ''
 * when there was none.
 */
export function useFragment(): string | null {
  const [token, setToken] = useState<string | null>(null);

  useEffect(() => {
    const raw = window.location.hash.slice(1);

    if (raw !== '') history.replaceState(null, '', window.location.pathname);

    let decoded = '';

    try {
      decoded = decodeURIComponent(raw);
    } catch {
      // A malformed fragment is no token.
    }

    setToken(decoded);
  }, []);

  return token;
}
