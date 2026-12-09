/** GitHub's page where the user approves the app. */
export const GITHUB_AUTHORIZE = 'https://github.com/login/oauth/authorize';

/**
 * The query of the authorization URL the oauth plugin built, once it is
 * checked to be GitHub's authorize page. The caller puts it after the literal
 * GITHUB_AUTHORIZE, so the browser is never sent to a host or a page the kit
 * did not name, whatever a later plugin version returns. Throws otherwise.
 */
export function githubAuthorizeQuery(url: string): string {
  const parsed = new URL(url);

  if (`${parsed.origin}${parsed.pathname}` !== GITHUB_AUTHORIZE)
    throw new Error('The oauth plugin returned an authorization URL that is not GitHub');

  return parsed.search;
}
