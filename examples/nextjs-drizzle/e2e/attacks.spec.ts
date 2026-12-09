// The adapter's attack tests (A123 to A126 in packages/auth/tests/attacks)
// replayed against the production build in a real browser.
import { expect, newBrowser, test } from './fixtures';
import { APP_ORIGIN, FOREIGN_ORIGIN } from './settings';
import {
  actionId,
  cookie,
  newAccount,
  PASSWORD,
  sessionId,
  signedInAs,
  uniqueEmail,
} from './support';

const SECRETS = [
  'e2e-auth-secret-that-is-at-least-32-bytes-long',
  'e2e-csrf-secret-that-is-at-least-32-bytes-long',
];

test.describe('A123: skipping the proxy', () => {
  test('a forged session cookie gets past the proxy and is refused by the page and the route', async ({
    context,
    page,
  }) => {
    // The proxy checks only that a cookie is there.
    await context.addCookies([{ name: 'session', value: 'forged-token-value', url: APP_ORIGIN }]);

    // The page refuses it and sends the browser to sign in.
    await page.goto('/account');
    await expect(page).toHaveURL('/login?notice=session-ended');
    expect(await signedInAs(page)).toBeNull();
  });

  test('the middleware subrequest header skips nothing that matters', async ({ request }) => {
    const headers = {
      'x-middleware-subrequest': 'src/proxy:src/proxy:src/proxy:src/proxy:src/proxy',
    };

    expect((await request.get('/api/me', { headers })).status()).toBe(401);

    const page = await request.get('/account', { headers, maxRedirects: 0 });

    expect(page.status()).not.toBe(200);
  });
});

test.describe('A124: a cross-origin Server Action', () => {
  test('a form on another origin cannot sign the user out, even with the CSRF token', async ({
    context,
    page,
  }) => {
    const email = await newAccount(page, 'csrf');
    const token = (await cookie(context, 'csrf')) ?? '';
    const action = actionId('src/app/account/actions.ts', 'signOut');
    const forged = new URL(FOREIGN_ORIGIN);

    forged.searchParams.set('action', action);
    forged.searchParams.set('path', '/account');
    // The victim's own token, as if it had leaked: the Origin check alone must refuse.
    forged.searchParams.set('token', token);

    await page.goto(forged.href);
    await page.getByRole('button', { name: 'Win a prize' }).click();
    await page.waitForLoadState('networkidle');

    expect(await signedInAs(page)).toBe(email);
  });

  test('the same form posted from the app origin does sign out (the forgery reaches the action)', async ({
    context,
    page,
  }) => {
    await newAccount(page, 'csrf-control');

    const token = (await cookie(context, 'csrf')) ?? '';
    const action = actionId('src/app/account/actions.ts', 'signOut');

    await page.goto('/');

    await page.evaluate(
      ({ action: id, token: value }) => {
        const form = document.createElement('form');

        form.method = 'post';
        form.enctype = 'multipart/form-data';
        form.action = '/account';

        for (const [name, field] of [
          [`$ACTION_ID_${id}`, ''],
          ['csrf_token', value],
        ] as const) {
          const input = document.createElement('input');

          input.type = 'hidden';
          input.name = name;
          input.value = field;
          form.append(input);
        }

        document.body.append(form);
        form.submit();
      },
      { action, token },
    );

    await page.waitForURL('/login?notice=signed-out');

    expect(await signedInAs(page)).toBeNull();
  });
});

test.describe('A125: secrets in the RSC payload', () => {
  test('neither the HTML nor the RSC payload carries the session token, its id, the device token, the hash or a secret', async ({
    context,
    page,
  }) => {
    const email = await newAccount(page, 'rsc');

    const token = await cookie(context, 'session');
    const device = await cookie(context, 'device');

    expect(token).not.toBeNull();
    // The trusted-device credential the sign-in set, HttpOnly like the session.
    expect(device).not.toBeNull();

    const forbidden = [
      token as string,
      sessionId(token as string),
      device as string,
      '$argon2',
      ...SECRETS,
    ];

    for (const path of ['/account']) {
      const html = await (await page.request.get(path)).text();
      const rsc = await (await page.request.get(path, { headers: { RSC: '1' } })).text();

      expect(html).toContain(email);
      expect(rsc).toContain(email);

      for (const value of forbidden) {
        expect(html).not.toContain(value);
        expect(rsc).not.toContain(value);
      }
    }
  });
});

test.describe('A126: cache poisoning across users', () => {
  test('two users never see each other, and nothing personal is cacheable', async ({ browser }) => {
    const alice = await newBrowser(browser);
    const bob = await newBrowser(browser);
    const alicePage = await alice.newPage();
    const bobPage = await bob.newPage();
    const aliceEmail = await newAccount(alicePage, 'alice');
    const bobEmail = await newAccount(bobPage, 'bob');

    for (let round = 0; round < 3; round += 1) {
      await alicePage.goto('/account');
      await bobPage.goto('/account');
      await expect(alicePage.getByTestId('email')).toHaveText(aliceEmail);
      await expect(bobPage.getByTestId('email')).toHaveText(bobEmail);
      expect(await signedInAs(alicePage)).toBe(aliceEmail);
      expect(await signedInAs(bobPage)).toBe(bobEmail);
    }

    const me = await alicePage.request.get('/api/me');

    expect(me.headers()['cache-control']).toBe('private, no-store');

    const account = await alicePage.request.get('/account');

    expect(account.headers()['cache-control']).toMatch(/no-store/u);

    await alice.close();
    await bob.close();
  });
});

test.describe('Headers on every page', () => {
  test('a nonce CSP without unsafe-inline or unsafe-eval, and no Referer to another origin', async ({
    page,
  }) => {
    const first = await page.request.get('/login');
    const second = await page.request.get('/login');
    const policy = first.headers()['content-security-policy'] ?? '';

    expect(policy).toMatch(/script-src 'self' 'nonce-[A-Za-z0-9+/=]+'/u);
    expect(policy).not.toContain('unsafe-inline');
    expect(policy).not.toContain('unsafe-eval');
    expect(policy).toContain("frame-ancestors 'none'");
    // GitHub is on in the suite: a form without JavaScript may be sent on to it.
    expect(policy).toContain("form-action 'self' https://github.com;");
    // A fresh nonce per response.
    expect(second.headers()['content-security-policy']).not.toBe(policy);
    expect(first.headers()['referrer-policy']).toBe('same-origin');

    // The page still runs under it: the form posts through React, with no CSP error.
    const blocked: string[] = [];

    page.on('console', (message) => {
      if (message.type() === 'error' && message.text().includes('Content Security Policy'))
        blocked.push(message.text());
    });

    await page.goto('/register');

    const form = page.getByRole('form', { name: 'Create an account' });

    await form.getByRole('button', { name: 'Create account' }).click();
    await expect(form.getByLabel('Email', { exact: true })).toHaveAttribute('aria-invalid', 'true');
    expect(blocked).toEqual([]);
  });

  test('redirects keep the nonce CSP and no-store, and plain no-JS Server Action POSTs work', async ({
    browser,
  }) => {
    const noJs = await newBrowser(browser, { javaScriptEnabled: false });

    try {
      const page = await noJs.newPage();

      // A signed-out GET to /account redirects through presence.forward with no-store and the CSP.
      const redirected = await page.request.get('/account', { maxRedirects: 0 });

      expect(redirected.status()).toBe(307);
      expect(redirected.headers()['location']).toBe('/login');
      expect(redirected.headers()['cache-control']).toBe('private, no-store');

      expect(redirected.headers()['content-security-policy']).toMatch(
        /script-src 'self' 'nonce-[A-Za-z0-9+/=]+'/u,
      );

      expect(redirected.headers()['referrer-policy']).toBe('same-origin');

      // First visit to /register: presence.forward hands out the CSRF cookie and forwards it to SSR.
      const email = uniqueEmail('nojs');

      await page.goto('/register');

      const registerForm = page.getByRole('form', { name: 'Create an account' });

      await registerForm.getByLabel('Email', { exact: true }).fill(email);
      await registerForm.getByLabel('Password', { exact: true }).fill(PASSWORD);
      await registerForm.getByRole('button', { name: 'Create account' }).click();
      await expect(page.getByRole('status').filter({ hasText: 'Check your inbox' })).toBeVisible();

      // Plain HTML form POST to sign in without JS: the proxy leaves the body unread.
      await page.goto('/login');

      const signInForm = page.getByRole('form', { name: 'Sign in' });

      await signInForm.getByLabel('Email', { exact: true }).fill(email);
      await signInForm.getByLabel('Password', { exact: true }).fill(PASSWORD);
      await signInForm.getByRole('button', { name: 'Sign in' }).click();
      await page.waitForURL('/account');
      await expect(page.getByTestId('email')).toHaveText(email);
      expect(await signedInAs(page)).toBe(email);

      // Plain HTML form POST to sign out without JS.
      await page.getByRole('form', { name: 'Sign out', exact: true }).getByRole('button').click();
      await page.waitForURL('/login?notice=signed-out');
      expect(await signedInAs(page)).toBeNull();
    } finally {
      await noJs.close();
    }
  });
});
