import { serializeCookie, type CookieSpec } from '@noctcore/auth';

/**
 * A 302 for the OAuth Route Handlers, with the cookies it sets. Every
 * location handed in is fixed: the provider's authorization URL the plugin
 * built, a return path the plugin checked against its allowlist when the
 * flow started (never a value read from the callback), or a literal path.
 * The wrapping `nextAuth.route` marks it `Cache-Control: private, no-store`.
 */
export function redirectWith(location: string, cookies: readonly CookieSpec[] = []): Response {
  const headers = new Headers({ location });

  for (const cookie of cookies) headers.append('set-cookie', serializeCookie(cookie));

  return new Response(null, { status: 302, headers });
}

/** Where GitHub asks the user to approve the app. */
const GITHUB_AUTHORIZE = 'https://github.com/login/oauth/authorize';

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
