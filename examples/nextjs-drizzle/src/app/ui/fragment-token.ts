'use client';

import { useEffect, useState } from 'react';

/**
 * The token a mailed link carries after the `#`, read once the page is in the
 * browser (a server never sees the fragment), then taken out of the address
 * bar so it does not linger in the history or a screenshot. `undefined`
 * until read, `null` when the link had none.
 */
export function useFragmentToken(): string | null | undefined {
  const [token, setToken] = useState<string | null | undefined>(undefined);

  useEffect(() => {
    const raw = window.location.hash.slice(1);

    if (raw !== '') window.history.replaceState(null, '', window.location.pathname);

    setToken(raw === '' ? null : decodeURIComponent(raw));
  }, []);

  return token;
}
