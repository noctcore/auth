// The Content-Security-Policy every page is served with: scripts only from
// this origin or with this response's nonce (Next.js puts the nonce on its
// own scripts when the request carries the policy), no inline script or
// style in production, no framing, and forms that post only here (and to
// GitHub, where linking an account goes).

/** A fresh nonce per response: 16 random bytes, base64. */
export function newNonce(): string {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))));
}

export function contentSecurityPolicy(nonce: string, development: boolean): string {
  return [
    `default-src 'self'`,
    // `next dev` evaluates code and injects styles for fast refresh; a production build does neither.
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${development ? ` 'unsafe-eval'` : ''}`,
    `style-src 'self'${development ? ` 'unsafe-inline'` : ` 'nonce-${nonce}'`}`,
    `img-src 'self' data:`,
    `font-src 'self'`,
    `connect-src 'self'`,
    `object-src 'none'`,
    `base-uri 'none'`,
    `frame-ancestors 'none'`,
    `form-action 'self' https://github.com`,
  ].join('; ');
}

/** The name and value of each cookie in a list of Set-Cookie headers. */
export function setCookiePairs(setCookies: readonly string[]): Map<string, string> {
  const pairs = new Map<string, string>();

  for (const header of setCookies) {
    const pair = header.split(';', 1)[0] ?? '';
    const at = pair.indexOf('=');

    if (at > 0) pairs.set(pair.slice(0, at).trim(), pair.slice(at + 1).trim());
  }

  return pairs;
}

/** A Cookie header with `set` in place of the cookies of the same names. */
export function withCookies(header: string | null, set: ReadonlyMap<string, string>): string {
  const kept = (header ?? '')
    .split(';')
    .map((pair) => pair.trim())
    .filter((pair) => pair !== '' && !set.has(pair.slice(0, pair.indexOf('=')).trim()));

  return [...kept, ...[...set].map(([name, value]) => `${name}=${value}`)].join('; ');
}
