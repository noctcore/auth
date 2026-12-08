// Password reset end to end: the mailed link carries its token in the fragment,
// the page it opens spends nothing, and applying the reset signs every session out.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  Client,
  fragmentOf,
  mailTo,
  ORIGIN,
  PASSWORD,
  servicesUp,
  startApp,
  waitForMail,
  type TestApp,
} from './support';

describe.skipIf(!servicesUp)('password reset', () => {
  let app: TestApp;

  beforeAll(async () => {
    app = await startApp('reset');
  });

  afterAll(async () => {
    await app.stop();
  });

  it('mails a fragment link, serves a page that spends nothing, then applies the reset once', async () => {
    const ada = await app.signUp('ada');
    const stranger = await new Client(app.base).start();

    // Asking is answered the same for an address with no account, and mails nothing.
    const unknown = app.newEmail('nobody');

    expect(
      await stranger.request('POST', '/api/password/forgot', { email: unknown }),
    ).toMatchObject({
      status: 202,
      json: { status: 'check-your-email' },
    });

    expect(
      await stranger.request('POST', '/api/password/forgot', { email: ada.email }),
    ).toMatchObject({ status: 202, json: { status: 'check-your-email' } });

    const mail = await waitForMail(app.mailer, 'password-reset', ada.email);

    expect(mailTo(app.mailer, 'password-reset', unknown)).toBeUndefined();

    // The token is in the fragment, never in the path or the query.
    const link = new URL(mail.url);

    expect(link.origin + link.pathname).toBe(`${ORIGIN}/reset-password`);
    expect(link.search).toBe('');

    const token = fragmentOf(mail.url);

    // Opening the page (a GET, which never carries the fragment) spends nothing and
    // keeps the address out of any Referer.
    const page = await stranger.request('GET', '/reset-password');

    expect(page.status).toBe(200);
    expect(page.headers.get('referrer-policy')).toBe('no-referrer');
    expect(page.headers.get('content-security-policy')).toContain("default-src 'none'");
    expect(page.headers.get('cache-control')).toContain('no-store');
    expect(page.text).toContain('Choose a new password');

    // A token in the query string is not read.
    const viaQuery = await stranger.request('GET', `/reset-password?token=${token}`);

    expect(viaQuery.text).not.toContain(token);

    const wrong = await stranger.request('POST', '/api/password/reset', {
      token: 'not-a-token',
      password: 'a brand new password 123',
    });

    expect(wrong).toMatchObject({ status: 400, json: { error: { code: 'invalid_token' } } });

    // Without the CSRF token the page's POST is refused.
    expect(
      (
        await stranger.request(
          'POST',
          '/api/password/reset',
          { token, password: 'a brand new password 123' },
          { csrf: false },
        )
      ).status,
    ).toBe(403);

    const reset = await stranger.request('POST', '/api/password/reset', {
      token,
      password: 'a brand new password 123',
    });

    expect(reset).toMatchObject({ status: 200, json: { reset: true } });

    // The link is spent, and the old session of the account is gone.
    expect(
      await stranger.request('POST', '/api/password/reset', {
        token,
        password: 'another password 456 abc',
      }),
    ).toMatchObject({ status: 400, json: { error: { code: 'invalid_token' } } });

    expect((await ada.client.request('GET', '/api/me')).status).toBe(401);

    const oldPassword = await new Client(app.base).start();

    expect(
      (await oldPassword.request('POST', '/api/login', { email: ada.email, password: PASSWORD }))
        .status,
    ).toBe(401);

    const fresh = await new Client(app.base).start();

    expect(
      (
        await fresh.request('POST', '/api/login', {
          email: ada.email,
          password: 'a brand new password 123',
        })
      ).status,
    ).toBe(200);
  });
});
