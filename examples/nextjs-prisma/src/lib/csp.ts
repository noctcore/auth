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
