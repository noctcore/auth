import { serializeCookie, type CookieSpec } from '@noctcore/auth';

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
 * A 302 for the OAuth Route Handlers, with the cookies it sets. Every
 * location handed in is fixed: the provider's authorization URL the plugin
 * built, a return path the plugin checked against its allowlist when the
 * flow started (never a value read from the callback), or a literal path.
 * The wrapping `nextAuth.route` marks it `Cache-Control: private, no-store`.
 */
export function redirectWith(
  location: string,
  cookies: readonly CookieSpec[] = [],
  allowedOrigins: readonly string[] = [],
): Response {
  const headers = new Headers({ location: checkedLocation(location, allowedOrigins) });

  for (const cookie of cookies) headers.append('set-cookie', serializeCookie(cookie));

  return new Response(null, { status: 302, headers });
}

/** Where GitHub asks the user to approve the app. */
const GITHUB_AUTHORIZE = 'https://github.com/login/oauth/authorize';

/** The origins an authorization URL may send the browser to: GitHub's, and the stand-in's when it is on. */
export function githubOrigins(standIn: string | null = null): readonly string[] {
  return [new URL(GITHUB_AUTHORIZE).origin, ...(standIn === null ? [] : [new URL(standIn).origin])];
}

/**
 * Where to send the browser for the authorization URL the plugin built:
 * GitHub's authorize page, or the end-to-end stand-in's when `E2E_GITHUB_ORIGIN`
 * is set (src/lib/config.ts refuses that unless APP_ENV=test). The URL is
 * checked to be exactly that page, and its query is put after a base this file
 * names, so a redirect never goes to a host or a page the kit did not name,
 * whatever a future plugin version returns. Throws otherwise.
 */
export function githubAuthorizeUrl(url: string, standIn: string | null = null): string {
  const base = standIn === null ? GITHUB_AUTHORIZE : `${standIn}/login/oauth/authorize`;
  const parsed = new URL(url);

  if (`${parsed.origin}${parsed.pathname}` !== base)
    throw new Error('The OAuth plugin returned an authorization URL that is not GitHub');

  return `${base}${parsed.search}`;
}

/** 404, for the OAuth routes while GitHub sign-in is off. */
export const notFound = (): Response => new Response('Not Found', { status: 404 });
