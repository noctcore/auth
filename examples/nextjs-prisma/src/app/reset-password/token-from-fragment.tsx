'use client';

import { useEffect, useState } from 'react';

/** A hidden `token` field filled from the URL fragment once the page is in the browser. */
export function TokenFromFragment() {
  const [token, setToken] = useState('');

  useEffect(() => {
    setToken(decodeURIComponent(window.location.hash.slice(1)));
  }, []);

  return <input type="hidden" name="token" value={token} />;
}
