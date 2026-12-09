/**
 * A 302 that sets cookies, for the GitHub Route Handlers. Every location
 * handed in is fixed: GitHub's authorization URL the plugin built, a return
 * path the plugin checked against its allowlist when the flow started, or a
 * route constant. No Referer leaves with it, so a fragment or a code in the
 * URL goes nowhere else.
 */
export function redirectWith(location: string, cookies: readonly string[] = []): Response {
  const headers = new Headers({ location, 'referrer-policy': 'no-referrer' });

  for (const cookie of cookies) headers.append('set-cookie', cookie);

  return new Response(null, { status: 302, headers });
}
