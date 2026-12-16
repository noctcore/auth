// A209: an open redirect through a return location (`returnTo`, `next`).
//
// After sign-in, sign-out, verification or a provider callback an app sends
// the browser back to where it was, from a parameter the request carried. If
// that value is passed on, a link on the app's own domain signs the victim in
// (or just bounces them) and then lands them on a look-alike site that asks
// for the password or a second factor again, with the app's domain vouching
// for the link. The known spellings that slip past a pattern check are many:
// another host, protocol-relative `//`, backslashes browsers read as `/`, a
// tab the URL parser drops, dot segments that resolve to `//`, encoded and
// double encoded slashes, a lone `%` or an overlong UTF-8 slash a server
// decodes to `/`, unicode dots in a host, user info that moves the host (also
// after three or four slashes, which the parser skips), and `javascript:` or
// `data:` URLs that run script on the app.
//
// Stopped by: http/return-to.ts (`safeReturnTo` and `returnToCheck`: the
//   value is parsed with the URL parser against the origin from the options,
//   never a request header; only a single-`/` path on that origin, or an
//   absolute `http` or `https` URL on it or on an `allow` origin, passes;
//   backslashes, control characters, surrounding space, user info (raw and
//   parsed), more than two slashes after the scheme, values over the length
//   limit, a resolved path with a leading `//`, encoded slashes,
//   backslashes, percent signs or control characters in the path, and a path
//   that does not decode as UTF-8 are refused; a refusal gives the required
//   fallback, never an error),
//   plugins/oauth/return-to.ts (the OAuth plugin runs the same check, paths
//   only, before its allowlist).
// Learn: Open redirects (/auth/learn/open-redirects/)
import { describe, expect, it } from 'vitest';

import { returnToCheck, safeReturnTo } from '../../src';
import { oauthApp } from '../oauth/setup';

const ORIGIN = 'https://app.example';
const FALLBACK = '/home';
const options = { origin: ORIGIN, allow: ['https://docs.example'], fallback: FALLBACK };

/** Known open-redirect payloads; every one must end on the fallback. */
const PAYLOADS: readonly (readonly [kind: string, payload: string])[] = [
  ['another host', 'https://evil.example'],
  ['another host over http', 'http://evil.example/'],
  ['a downgrade of the app itself', 'http://app.example/settings'],
  ['another port of the app', 'https://app.example:8443/'],
  ['the app as a subdomain', 'https://app.example.evil.example/'],
  ['an allowed origin as a subdomain', 'https://docs.example.evil.example/'],
  ['protocol-relative', '//evil.example'],
  ['protocol-relative, three slashes', '///evil.example'],
  ['protocol-relative, four slashes', '////evil.example/x'],
  ['mixed slashes', '/\\evil.example'],
  ['mixed slashes, reversed', '\\/evil.example'],
  ['backslashes only', '\\\\evil.example'],
  ['mixed slashes after the first', '/\\/evil.example'],
  ['a tab the parser drops', '/\t/evil.example'],
  ['a newline the parser drops', '/\n/evil.example'],
  ['a carriage return and newline', '/\r\n/evil.example'],
  ['a NUL byte', '/\u0000/evil.example'],
  ['a C1 control', '/\u0085/evil.example'],
  ['a leading space the parser strips', ' //evil.example'],
  ['a trailing tab the parser strips', 'https://evil.example\t'],
  ['encoded slashes', '/%2f%2fevil.example'],
  ['encoded slashes, upper case', '/%2F%2Fevil.example'],
  ['an encoded backslash', '/%5cevil.example'],
  ['encoded slashes with no leading slash', '%2f%2fevil.example'],
  ['double encoded slashes', '/%252f%252fevil.example'],
  ['double encoded slashes with no leading slash', '%252F%252Fevil.example'],
  ['an encoded tab', '/%09/evil.example'],
  ['a percent sign hiding an encoded slash', '/%%32%66evil.example'],
  ['a percent sign hiding encoded slashes', '/%%32%66%%32%66evil.example'],
  ['a lone percent sign', '/%evil.example'],
  ['an overlong UTF-8 slash', '/%c0%afevil.example'],
  ['overlong UTF-8 slashes, upper case', '/%C0%AF%C0%AFevil.example'],
  ['a three byte overlong UTF-8 slash', '/%e0%80%afevil.example'],
  ['encoded dot segments', '/%2e%2e//evil.example'],
  ['dot segments', '/..//evil.example'],
  ['dot segments under a path', '/app/../..//evil.example'],
  ['a dot segment', '/.//evil.example'],
  ['dot segments on the app origin', 'https://app.example/a/..//evil.example'],
  ['a doubled slash on the app origin', 'https://app.example//evil.example'],
  ['a scheme without slashes', 'https:evil.example'],
  ['a scheme with one slash', 'https:/evil.example'],
  ['a scheme with backslashes', 'https:\\\\evil.example'],
  ['an ideographic full stop in the host', 'https://evil。example'],
  ['a fullwidth full stop in the host', 'https://evil．example/'],
  ['a unicode dot after //', '//evil。example'],
  ['fullwidth solidi', '／／evil.example'],
  ['user info naming the app', 'https://app.example@evil.example/'],
  ['user info with a password', 'https://user:pass@app.example/'],
  ['empty user info', 'https://@app.example/'],
  ['an encoded slash in user info', 'https://evil.example%2f@app.example/'],
  ['user info after three slashes, on an allowed origin', 'https:///user:pass@docs.example/x'],
  ['user info after four slashes, on an allowed origin', 'https:////u:p@docs.example/'],
  ['empty user info after three slashes, upper case', 'HTTPS:///@docs.example/'],
  ['user info after three slashes, on the app', 'https:///evil@app.example/x'],
  ['user info after three slashes, mixed case', 'hTtPs:///user@docs.example/'],
  ['user info after four slashes, upper case', 'HTTPS:////user:pass@docs.example/'],
  ['a password only, after three slashes', 'https:///:pass@docs.example/'],
  ['three slashes before an allowed origin', 'https:///docs.example/x'],
  ['four slashes before the app', 'https:////app.example/settings'],
  ['three slashes before the app, upper case', 'HTTPS:///app.example/'],
  ['the app after a fragment', 'https://evil.example#@app.example'],
  ['the app after a query', 'https://evil.example?@app.example'],
  ['the app after a backslash', 'https://evil.example\\@app.example'],
  ['javascript:', 'javascript:alert(document.cookie)'],
  ['javascript: in mixed case', 'JaVaScRiPt:alert(1)'],
  ['javascript: with an authority', 'javascript://app.example/%0aalert(1)'],
  ['javascript: after a control character', '\u0001javascript:alert(1)'],
  ['a data URL', 'data:text/html,<script>alert(1)</script>'],
  ['a base64 data URL', 'data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=='],
  ['vbscript:', 'vbscript:msgbox(1)'],
  ['a file URL', 'file:///etc/passwd'],
  ['an ftp URL on the app host', 'ftp://app.example/'],
  ['a bare host', 'evil.example'],
  ['a relative path without a slash', 'settings'],
  ['an over-long path', `/${'a'.repeat(1024)}`],
];

/** Legitimate return locations and what they become. */
const KEPT: readonly (readonly [payload: string, target: string])[] = [
  ['/settings', '/settings'],
  ['/account/keys?tab=2#new', '/account/keys?tab=2#new'],
  ['/teams/42/members/../settings?x=1', '/teams/42/settings?x=1'],
  [
    '/search?q=caf%C3%A9&next=%2F%2Fevil.example#results',
    '/search?q=caf%C3%A9&next=%2F%2Fevil.example#results',
  ],
  ['https://app.example/billing?plan=pro#top', '/billing?plan=pro#top'],
  [
    'https://docs.example/guide/start?ref=app#intro',
    'https://docs.example/guide/start?ref=app#intro',
  ],
];

describe('A209: an open redirect through a return location', () => {
  it('has a payload table of at least thirty known spellings', () => {
    expect(PAYLOADS.length).toBeGreaterThanOrEqual(30);
  });

  it.each(PAYLOADS)('gives the fallback for %s', (_kind, payload) => {
    expect(safeReturnTo(payload, options)).toBe(FALLBACK);
  });

  it('keeps legitimate nested paths with their query and fragment', () => {
    const check = returnToCheck(options);

    for (const [payload, target] of KEPT) expect(check(payload), payload).toBe(target);
  });

  it('never resolves a kept target off the configured origins, wherever the browser is', () => {
    const check = returnToCheck(options);
    const pages = [`${ORIGIN}/`, `${ORIGIN}/deep/page/here?x=1`];

    for (const [payload] of [...PAYLOADS, ...KEPT])
      for (const page of pages)
        expect(['https://app.example', 'https://docs.example'], payload).toContain(
          new URL(check(payload), page).origin,
        );
  });

  it('takes the origin from the options only, never a forged Host', () => {
    // A request's Host or X-Forwarded-Host is attacker text; the helper has
    // no request to read one from, so a forged host is just another host.
    expect(safeReturnTo('https://evil.example/', { origin: ORIGIN, fallback: FALLBACK })).toBe(
      FALLBACK,
    );
  });

  it('refuses the same payloads in the OAuth plugin, even with every path allowed', async () => {
    const app = await oauthApp({ plugin: { returnTo: { allowed: ['/'], fallback: FALLBACK } } });

    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    for (const [kind, returnTo] of PAYLOADS) {
      const request = await app.start({ returnTo });
      const params = app.idp.approve(request.url, 's');

      expect(await app.finish(params, app.cookieHeader(request)), kind).toMatchObject({
        ok: true,
        value: { returnTo: FALLBACK },
      });
    }

    // A legitimate path still goes through, its fragment dropped by the plugin.
    const request = await app.start({ returnTo: '/account/keys?tab=2#new' });
    const params = app.idp.approve(request.url, 's');

    expect(await app.finish(params, app.cookieHeader(request))).toMatchObject({
      value: { returnTo: '/account/keys?tab=2' },
    });
  });
});
