// The fetch the OAuth plugin calls GitHub through. In the app it is the
// global fetch. The end-to-end suite runs the production build against a
// stand-in for GitHub on localhost (E2E_GITHUB_ORIGIN, refused unless
// APP_ENV=test by src/lib/config.ts), and this sends the token exchange and the
// user API calls there instead: https://github.com/<path> becomes
// <stand-in>/github.com/<path>, https://api.github.com/<path> becomes
// <stand-in>/api.github.com/<path>. Nothing else is rewritten.

const GITHUB_HOSTS = new Set(['github.com', 'api.github.com']);

/** The URL a request goes to: a GitHub URL moved onto the stand-in, any other as it is. */
export function standInUrl(url: string, standIn: string): string {
  const parsed = new URL(url);

  if (parsed.protocol !== 'https:' || !GITHUB_HOSTS.has(parsed.hostname)) return url;

  return `${standIn}/${parsed.hostname}${parsed.pathname}${parsed.search}`;
}

export function githubFetch(standIn: string | null): typeof fetch {
  if (standIn === null) return globalThis.fetch;

  return (input, init) => {
    const request = new Request(input, init);

    return globalThis.fetch(new Request(standInUrl(request.url, standIn), request));
  };
}
