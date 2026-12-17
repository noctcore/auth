/** A stand-in origin for resolving a path; it is never sent anywhere. */
const SITE = 'http://site.invalid';

/**
 * Lets a redirect through only if it is a path on this site, or an absolute
 * http(s) URL whose origin is one of `allowedOrigins` (the provider's
 * authorize origins the caller names) and that has no credentials in it. A
 * path is judged the way a browser reads it, so `//evil.com` and `/\evil.com`
 * (and the same with a tab or newline inside) are refused, not taken for
 * paths. Throws otherwise.
 */
export function checkedLocation(location: string, allowedOrigins: readonly string[] = []): string {
  if (/^https?:\/\//iu.test(location)) {
    const { origin, username, password } = new URL(location);

    if (allowedOrigins.includes(origin) && username === '' && password === '') return location;
  } else if (location.startsWith('/') && new URL(location, SITE).origin === SITE) {
    return location;
  }

  throw new Error('Refusing a redirect that is neither a path on this site nor an allowed URL');
}

/**
 * A 302 that sets cookies, for the GitHub Route Handlers. Every location
 * handed in is fixed: GitHub's authorization URL the plugin built, a return
 * path the plugin checked against its allowlist when the flow started, or a
 * route constant. No Referer leaves with it, so a fragment or a code in the
 * URL goes nowhere else.
 */
export function redirectWith(
  location: string,
  cookies: readonly string[] = [],
  allowedOrigins: readonly string[] = [],
): Response {
  const headers = new Headers({
    location: checkedLocation(location, allowedOrigins),
    'referrer-policy': 'no-referrer',
  });

  for (const cookie of cookies) headers.append('set-cookie', cookie);

  return new Response(null, { status: 302, headers });
}
