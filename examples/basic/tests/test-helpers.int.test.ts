// The app's own end-to-end suite signs in with the helpers of
// `@noctcore/auth/testing`, against the real stores: `testUser` makes the
// account through the real sign-up (and verification, and two-factor
// enrolment), `testSession` signs it in through the core's issue path, and the
// answers are what a browser would hold. Nothing here is a route of the app.
import { chromium, type Browser } from '@playwright/test';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { authenticatorCode, testSession, testUser } from '@noctcore/auth/testing';
import { Client, servicesUp, startApp, type TestApp } from './support';

const CSRF_SECRET = 'flows-csrf-secret-at-least-32-bytes-long';

describe.skipIf(!servicesUp)('the test helpers against the app', () => {
  let app: TestApp;
  let browserApp: TestApp;
  let browser: Browser;

  beforeAll(async () => {
    app = await startApp('helpers');
    browserApp = await startApp('helpersbrowser', {}, { browser: true });
    browser = await chromium.launch();
  });

  afterAll(async () => {
    await browser.close();
    await app.stop();
    await browserApp.stop();
  });

  // #region send
  /**
   * A request the way supertest or `fetch` in an app's suite sends one with
   * what `testSession` answered: its `Cookie` header and, on an unsafe
   * request, its CSRF token in the header.
   */
  function send(
    target: TestApp,
    method: string,
    path: string,
    signed: Awaited<ReturnType<typeof testSession>>,
    csrfToken: string | null = signed.csrfToken,
  ): Promise<Response> {
    return fetch(`${target.base}${path}`, {
      method,
      headers: {
        origin: target.origin,
        'sec-fetch-site': 'same-origin',
        'x-forwarded-for': '198.51.100.77',
        cookie: signed.cookieHeader,
        ...(csrfToken === null ? {} : { 'x-csrf-token': csrfToken }),
      },
      signal: AbortSignal.timeout(10_000),
    });
  }
  // #endregion send

  it('makes a verified account that signs in with its password at the app', async () => {
    const user = await testUser({
      auth: app.auth,
      email: app.newEmail('verified'),
      verified: true,
    });

    expect(user.user.emailVerified).toBe(true);
    expect(user.totpSecret).toBeNull();

    const client = await new Client(app.base).start();

    const login = await client.request('POST', '/api/login', {
      email: user.email,
      password: user.password,
    });

    expect(login.status).toBe(200);
    expect(client.cookies.has('session')).toBe(true);

    const me = await client.request('GET', '/api/me');

    expect(me.json['user']).toMatchObject({ id: user.id, email: user.email, emailVerified: true });
  });

  // #region signed-session
  it('signs a session in that the app takes, with a CSRF token its unsafe routes take', async () => {
    const user = await testUser({ auth: app.auth, email: app.newEmail('session') });

    const signed = await testSession({
      auth: app.auth,
      userId: user.id,
      csrf: { secrets: [CSRF_SECRET], allowedOrigins: [app.origin] },
    });

    expect(signed.csrfToken).toEqual(expect.any(String));

    const me = await send(app, 'GET', '/api/me', signed);

    expect(me.status).toBe(200);
    expect(await me.json()).toMatchObject({ user: { id: user.id } });

    // An unsafe route without the token is refused; with it, it runs.
    expect((await send(app, 'POST', '/api/logout', signed, null)).status).toBe(403);
    expect((await send(app, 'POST', '/api/logout', signed)).status).toBe(200);
    expect((await send(app, 'GET', '/api/me', signed)).status).toBe(401);
  });
  // #endregion signed-session

  it('enrols a second factor whose codes the app takes at the login challenge', async () => {
    const user = await testUser({ auth: app.auth, email: app.newEmail('totp'), twoFactor: true });
    const secret = user.totpSecret ?? '';

    expect(secret).not.toBe('');
    expect(user.recoveryCodes?.length).toBeGreaterThan(0);

    const client = await new Client(app.base).start();

    const login = await client.request('POST', '/api/login', {
      email: user.email,
      password: user.password,
    });

    expect(login.json).toMatchObject({ challenge: expect.any(String) as string });

    const passed = await client.request('POST', '/api/login/second-factor', {
      challenge: String(login.json['challenge']),
      code: authenticatorCode(secret, app.clock.now()),
    });

    expect(passed.status).toBe(200);

    const status = await client.request('GET', '/api/2fa/status');

    expect(status.json['status']).toMatchObject({ enabled: true });
  });

  it('opens the app signed in in a browser from the storage state', async () => {
    const user = await testUser({ auth: browserApp.auth, email: browserApp.newEmail('browser') });

    const signed = await testSession({
      auth: browserApp.auth,
      userId: user.id,
      csrf: { secrets: [CSRF_SECRET], allowedOrigins: [browserApp.origin] },
    });

    const context = await browser.newContext({
      storageState: signed.storageState(browserApp.base),
    });

    try {
      const page = await context.newPage();

      await page.goto(`${browserApp.base}/api/csrf`);

      // The page's own fetch carries the session cookie from the storage state.
      const me = await page.evaluate(async () => {
        const response = await fetch('/api/me', { signal: AbortSignal.timeout(10_000) });

        return { status: response.status, body: (await response.json()) as unknown };
      });

      expect(me.status).toBe(200);
      expect(me.body).toMatchObject({ user: { id: user.id } });
    } finally {
      await context.close();
    }
  });
});
