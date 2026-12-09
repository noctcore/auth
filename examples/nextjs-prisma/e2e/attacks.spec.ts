// The adapter's attack tests (A123 to A126 in packages/auth/tests/attacks)
// replayed against the production build in a real browser.
import { expect, newBrowser, test } from './fixtures';
import { APP_ORIGIN, FOREIGN_ORIGIN } from './settings';
import { actionId, cookie, newAccount, sessionId, signedInAs, webStorage } from './support';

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

    await page.goto('/account');
    await expect(page).toHaveURL('/login');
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

    await page.waitForURL('/login');

    expect(await signedInAs(page)).toBeNull();
  });
});

test.describe('A125: secrets in the RSC payload', () => {
  test('neither the HTML nor the RSC payload carries the session token, its id, the device token, the hash or a secret', async ({
    context,
    page,
  }) => {
    await newAccount(page, 'rsc');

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

    for (const path of ['/', '/account']) {
      const html = await (await page.request.get(path)).text();
      const rsc = await (await page.request.get(path, { headers: { RSC: '1' } })).text();

      expect(html).toContain('Signed in as');
      expect(rsc).toContain('Signed in as');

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
      await expect(alicePage.getByTestId('email')).toHaveText(`Signed in as ${aliceEmail}`);
      await expect(bobPage.getByTestId('email')).toHaveText(`Signed in as ${bobEmail}`);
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

test.describe('headers and storage', () => {
  test('every page carries the nonce CSP and a referrer policy, runs no inline script, and stores no token', async ({
    page,
  }) => {
    const violations: string[] = [];

    page.on('console', (message) => {
      if (message.text().includes('Content Security Policy')) violations.push(message.text());
    });

    // The pages a token lands on send no Referer at all; the rest send one only to this origin.
    const pages = {
      '/': 'same-origin',
      '/login': 'same-origin',
      '/register': 'same-origin',
      '/reset': 'same-origin',
      '/verify-email': 'no-referrer',
      '/reset-password': 'no-referrer',
      '/login/second-factor': 'no-referrer',
    };

    for (const [path, referrerPolicy] of Object.entries(pages)) {
      const response = await page.goto(path);
      const headers = response?.headers() ?? {};
      const policy = headers['content-security-policy'] ?? '';

      expect(headers['referrer-policy']).toBe(referrerPolicy);
      expect(headers['x-content-type-options']).toBe('nosniff');
      expect(policy).toMatch(/script-src 'self' 'nonce-[A-Za-z0-9+/=]+' 'strict-dynamic'/u);
      expect(policy).not.toContain('unsafe-inline');
      expect(policy).not.toContain('unsafe-eval');
      expect(policy).toContain("frame-ancestors 'none'");
    }

    await newAccount(page, 'storage');

    expect(await webStorage(page)).toBe('{}{}');
    // The session cookie is HttpOnly: the page's script cannot read it.
    expect(await page.evaluate(() => document.cookie)).not.toMatch(/(?:^|; )session=/u);
    expect(violations).toEqual([]);
  });
});
