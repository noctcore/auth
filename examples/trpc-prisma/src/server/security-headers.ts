// The headers every response gets, the page, its assets and the API alike.
// Behind a CDN or reverse proxy in production, set the same ones there or
// let these pass through unchanged.

export interface SecurityHeaderOptions {
  /** The dev server: Vite injects styles inline and talks to the page over a WebSocket. */
  readonly dev: boolean;
  /** The app's origin; the dev CSP allows its WebSocket for hot reload. */
  readonly origin: string;
  /** HTTPS only: sends Strict-Transport-Security. */
  readonly https: boolean;
}

/**
 * The Content-Security-Policy. No inline script anywhere, in development
 * too: a token that reaches the page cannot be read by markup injected into
 * it. Everything the page loads comes from its own origin.
 */
export function contentSecurityPolicy({ dev, origin }: SecurityHeaderOptions): string {
  const socket = origin.replace(/^http/u, 'ws');

  return [
    "default-src 'none'",
    "script-src 'self'",
    // Vite's dev client injects each stylesheet as a <style> element; the
    // production build links files.
    dev ? "style-src 'self' 'unsafe-inline'" : "style-src 'self'",
    "img-src 'self'",
    "font-src 'self'",
    dev ? `connect-src 'self' ${socket}` : "connect-src 'self'",
    "manifest-src 'self'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "object-src 'none'",
  ].join('; ');
}

export function securityHeaders(options: SecurityHeaderOptions): Record<string, string> {
  return {
    'content-security-policy': contentSecurityPolicy(options),
    // The reset and verification pages hold a token in their fragment. A
    // browser never puts the fragment in a Referer, and no-referrer keeps the
    // path out too, for every link and every request the page makes.
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
    'cross-origin-opener-policy': 'same-origin',
    'cross-origin-resource-policy': 'same-origin',
    'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=()',
    ...(options.https ? { 'strict-transport-security': 'max-age=31536000' } : {}),
  };
}
