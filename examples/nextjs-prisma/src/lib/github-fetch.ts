// The fetch the OAuth plugin uses for GitHub's token endpoint and user APIs.
// In the app it is the global fetch. The end-to-end suite runs a stand-in
// for GitHub on localhost (e2e/fake-github.ts) and sets E2E_GITHUB_ORIGIN, so
// these requests go there instead of github.com; src/lib/config.ts refuses
// that setting in production.
const GITHUB_HOSTS = new Set(['github.com', 'api.github.com']);

export function githubFetch(standIn: string | null): typeof fetch {
  if (standIn === null) return globalThis.fetch;

  return async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);

    if (!GITHUB_HOSTS.has(url.hostname)) return globalThis.fetch(request);

    // api.github.com/user becomes <stand-in>/api/user; github.com/login/... stays a path.
    const path = url.hostname === 'api.github.com' ? `/api${url.pathname}` : url.pathname;
    const body = request.method === 'GET' ? undefined : await request.text();

    return globalThis.fetch(new URL(`${path}${url.search}`, standIn), {
      method: request.method,
      headers: request.headers,
      ...(body === undefined ? {} : { body }),
      signal: request.signal,
    });
  };
}
