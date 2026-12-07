// A132: an open redirect through the post-login return path.
//
// A sign-in link carries where to go afterwards. If the plugin passed it on,
// a link on the app's own domain would sign the victim in and then send them
// to a look-alike site (to phish the password or a second factor), and the
// app's domain would vouch for it.
//
// Stopped by: plugins/oauth/return-to.ts (`safeReturnPath`: one leading `/`,
//   no backslash or control character, the path normalised and checked for a
//   leading `//` again, then an allowlist of exact paths and `/` prefixes; the
//   fallback is never a prefix), plugins/oauth/authorize.ts (the checked path
//   is stored with the flow, so the callback never reads a return path from
//   the request).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import { oauthApp } from '../oauth/setup';

describe('A132: an open redirect through the return path', () => {
  it('sends the browser to the fallback for every path that could leave the origin', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    for (const returnTo of [
      'https://evil.example/',
      '//evil.example',
      '/\\evil.example',
      '/\t/evil.example',
      '/..//evil.example',
      '/app/..//evil.example',
      'javascript:alert(1)',
      '/somewhere-not-listed',
    ]) {
      const result = await app.signIn('s', { returnTo });

      expect(result, returnTo).toMatchObject({ ok: true, value: { returnTo: '/' } });
    }
  });

  it('refuses a path that dot segments turn into another host, even when every path is allowed', async () => {
    const app = await oauthApp({ plugin: { returnTo: { allowed: ['/'], fallback: '/home' } } });

    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    for (const returnTo of ['/..//evil.example', '/a/../..//evil.example/x'])
      expect(await app.signIn('s', { returnTo }), returnTo).toMatchObject({
        ok: true,
        value: { returnTo: '/home' },
      });

    expect(await app.signIn('s', { returnTo: '/anything?x=1' })).toMatchObject({
      value: { returnTo: '/anything?x=1' },
    });
  });

  it('ignores a return path added to the callback', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    const request = await app.start({ returnTo: '/settings' });
    const params = app.idp.approve(request.url, 's');

    params.set('returnTo', 'https://evil.example');

    expect(await app.finish(params, app.cookieHeader(request))).toMatchObject({
      ok: true,
      value: { returnTo: '/settings' },
    });
  });
});
