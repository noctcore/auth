'use client';

import { useEffect, useRef, useState } from 'react';
import { tokenFromFragment } from './fragment';

/**
 * The token a mailed link carries after the `#`, read once the page is in the
 * browser (a server never sees the fragment), then taken out of the address
 * bar so it does not linger in the history or a screenshot. `undefined`
 * until read, `null` when the link had none or a broken one. The token is
 * kept in a ref: React runs this effect twice in development (Strict Mode),
 * and the second run would find the address bar already cleared.
 */
export function useFragmentToken(): string | null | undefined {
  const [token, setToken] = useState<string | null | undefined>(undefined);
  const read = useRef<string | null | undefined>(undefined);

  useEffect(() => {
    if (read.current === undefined) {
      const { hash, pathname } = window.location;

      read.current = tokenFromFragment(hash);

      if (hash !== '') window.history.replaceState(null, '', pathname);
    }

    setToken(read.current);
  }, []);

  return token;
}
