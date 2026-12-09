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
 * The query of the authorization URL the plugin built, checked to belong to
 * GitHub's authorize page. The caller puts it after that page's literal URL,
 * so a redirect never goes to a host the kit did not name, whatever a future
 * plugin version returns.
 */
export function githubAuthorizeQuery(url: string): string {
  const parsed = new URL(url);

  if (`${parsed.origin}${parsed.pathname}` !== GITHUB_AUTHORIZE)
    throw new Error('The OAuth plugin returned an authorization URL that is not GitHub');

  return parsed.search;
}

/** 404, for the OAuth routes while GitHub sign-in is off. */
export const notFound = (): Response => new Response('Not Found', { status: 404 });
