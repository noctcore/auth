// The Content-Security-Policy and the other headers every page gets. The
// proxy (src/proxy.ts) sets them with a fresh nonce per request: Next.js reads
// the nonce from the request's policy and puts it on the scripts it inlines,
// so the production policy needs neither 'unsafe-inline' nor 'unsafe-eval'.

/** A nonce for one response: 16 random bytes, base64. */
export function newNonce(): string {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))));
}

/**
 * The policy. Everything the page loads comes from its own origin (the fonts
 * are bundled). `next dev` evaluates code for its refresh runtime and its
 * error overlay, so development alone adds 'unsafe-eval'.
 */
export function contentSecurityPolicy(nonce: string, dev: boolean): string {
  return [
    "default-src 'none'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ''}`,
    `style-src 'self' 'nonce-${nonce}'`,
    "img-src 'self'",
    "font-src 'self'",
    // The dev server's hot reload talks over a WebSocket on the same host.
    dev ? "connect-src 'self' ws:" : "connect-src 'self'",
    "manifest-src 'self'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "object-src 'none'",
  ].join('; ');
}

/** The headers that do not change per request. */
export const STATIC_HEADERS: Readonly<Record<string, string>> = {
  // The reset and verification pages hold a token in their fragment. A
  // browser never puts the fragment in a Referer, and same-origin sends no
  // Referer at all to another origin. Not no-referrer: under it a browser
  // posts a form with `Origin: null`, and Next.js refuses a Server Action
  // whose origin does not match, so every form without JavaScript would fail.
  'referrer-policy': 'same-origin',
  'x-content-type-options': 'nosniff',
  'cross-origin-opener-policy': 'same-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=()',
};
