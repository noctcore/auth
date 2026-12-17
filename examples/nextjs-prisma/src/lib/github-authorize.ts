/** GitHub's page where the user approves the app. */
export const GITHUB_AUTHORIZE = 'https://github.com/login/oauth/authorize';

/** The origins an authorization URL may send the browser to: GitHub's, and the stand-in's when it is on. */
export function githubOrigins(standIn: string | null = null): readonly string[] {
  return [new URL(GITHUB_AUTHORIZE).origin, ...(standIn === null ? [] : [new URL(standIn).origin])];
}

/**
 * Where to send the browser for the authorization URL the oauth plugin built:
 * GitHub's authorize page, or the end-to-end stand-in's when `E2E_GITHUB_ORIGIN`
 * is set (src/lib/config.ts refuses that in production). The URL is checked to
 * be exactly that page, and its query is put after a base this file names, so
 * the browser is never sent to a host or a page the kit did not name, whatever
 * a later plugin version returns. Throws otherwise.
 */
export function githubAuthorizeUrl(url: string, standIn: string | null = null): string {
  const base = standIn === null ? GITHUB_AUTHORIZE : `${standIn}/login/oauth/authorize`;
  const parsed = new URL(url);

  if (`${parsed.origin}${parsed.pathname}` !== base)
    throw new Error('The oauth plugin returned an authorization URL that is not GitHub');

  return `${base}${parsed.search}`;
}
