// The adapter hands the page its CSRF token as a cookie the page can read:
// `__Host-csrf` over HTTPS, `csrf` on plain-HTTP localhost. It is written on
// the first query (bound to the pre-session) and again by every procedure
// that signs in, signs out or rotates the session, so it is read fresh for
// each request: a rotation in another tab is picked up too. Never stored
// anywhere else.

const NAMES = ['__Host-csrf', 'csrf'];

export const CSRF_HEADER = 'x-csrf-token';

export function readCsrfToken(cookies: string = document.cookie): string {
  const jar = new Map(
    cookies
      .split(';')
      .map((pair) => pair.trim())
      .filter((pair) => pair.includes('='))
      .map((pair) => {
        const at = pair.indexOf('=');

        return [pair.slice(0, at), pair.slice(at + 1)] as const;
      }),
  );

  for (const name of NAMES) {
    const value = jar.get(name);

    if (value) return decodeURIComponent(value);
  }

  return '';
}
