// The five HTML pages the mailed links open (reset, verify, invitation, second
// factor, revert), in a real headless Chromium against the app and the real
// stores: each is opened with its token in the URL fragment, the button is
// clicked, and the API call must succeed under the page's own content security
// policy (a violation is a console error, and fails the test). Screenshots go
// to test-results/pages/ in this kit (the browser writes them; nothing
// captures the desktop).
import { mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { chromium, type Browser, type BrowserContext, type Page } from '@playwright/test';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  Client,
  fragmentOf,
  PASSWORD,
  servicesUp,
  startApp,
  totp,
  waitForMail,
  type TestApp,
  type TestUser,
} from './support';

const SHOTS = fileURLToPath(new URL('../test-results/pages/', import.meta.url));

describe.skipIf(!servicesUp)('the link pages in a browser', () => {
  let app: TestApp;
  let linkApp: TestApp;
  let browser: Browser;
  const contexts: BrowserContext[] = [];

  beforeAll(async () => {
    mkdirSync(SHOTS, { recursive: true });
    app = await startApp('pages', {}, { browser: true });
    linkApp = await startApp('pageslink', { emailVerification: 'link' }, { browser: true });
    browser = await chromium.launch();
  });

  afterAll(async () => {
    for (const context of contexts) await context.close();

    await browser.close();
    await app.stop();
    await linkApp.stop();
  });

  /** Opens a URL in a fresh browser context (with the given cookies) and collects what the console says. */
  async function open(
    url: string,
    target: TestApp,
    cookies: Client | null = null,
    existing: BrowserContext | null = null,
  ) {
    const context = existing ?? (await browser.newContext());

    if (!existing) contexts.push(context);

    if (cookies)
      await context.addCookies(
        [...cookies.cookies].map(([name, value]) => ({ name, value, url: target.base })),
      );

    const page = await context.newPage();
    const problems: string[] = [];

    page.on('console', (message) => {
      if (message.type() === 'error') problems.push(message.text());
    });

    page.on('pageerror', (error) => problems.push(error.message));

    await page.goto(url);
    await page.waitForFunction(() => document.querySelector('button[data-action]') !== null);

    return { context, page, problems };
  }

  async function shot(page: Page, name: string) {
    await page.screenshot({ path: `${SHOTS}${name}.png` });
  }

  /** Waits for the page's status line to say `text`. */
  async function status(page: Page, text: string) {
    try {
      await page.waitForFunction(
        (wanted) => document.getElementById('status')?.textContent?.includes(wanted) === true,
        text,
        { timeout: 10_000 },
      );
    } catch {
      const shown = await page.locator('#status').textContent();

      throw new Error(`The page said "${shown ?? ''}", not "${text}"`);
    }
  }

  const noPolicyViolation = (problems: string[]) =>
    expect(problems.filter((line) => /content security policy|refused to/iu.test(line))).toEqual(
      [],
    );

  /** A code the app has not accepted yet: the next step of the moved clock. */
  function nextCode(secret: string): string {
    app.clock.advance(30_000);

    return totp(secret, app.clock.now());
  }

  /**
   * Signs in with a password in the browser itself and returns its context and
   * the challenge: a challenge is bound to the client that started it (address
   * and user agent), so the page that finishes it must be that browser.
   */
  async function challengeInBrowser(email: string) {
    const context = await browser.newContext();

    contexts.push(context);

    const page = await context.newPage();

    await page.goto(`${app.base}/api/csrf`);

    const challenge = await page.evaluate(
      async ({ address, password }) => {
        const csrf = (await (
          await fetch('/api/csrf', { signal: AbortSignal.timeout(10_000) })
        ).json()) as { csrfToken: string };

        const login = await fetch('/api/login', {
          method: 'POST',
          signal: AbortSignal.timeout(10_000),
          headers: { 'content-type': 'application/json', 'x-csrf-token': csrf.csrfToken },
          body: JSON.stringify({ email: address, password }),
        });

        return ((await login.json()) as { challenge: string }).challenge;
      },
      { address: email, password: PASSWORD },
    );

    await page.close();

    return { context, challenge };
  }

  async function withTwoFactor(label: string) {
    const user: TestUser = await app.signUp(label);
    const enrolled = await user.client.request('POST', '/api/2fa/enroll');
    const secret = String(enrolled.json['secret']);

    expect(
      (await user.client.request('POST', '/api/2fa/confirm', { code: nextCode(secret) })).status,
    ).toBe(200);

    return { user, secret };
  }

  it('resets the password from the fragment link', async () => {
    const ada = await app.signUp('reset');
    const stranger = await new Client(app.base, app.origin).start();

    await stranger.request('POST', '/api/password/forgot', { email: ada.email });

    const mail = await waitForMail(app.mailer, 'password-reset', ada.email);
    const { page, problems } = await open(mail.url, app);

    await shot(page, 'reset-before');

    // The token left the address bar as soon as the page read it.
    expect(new URL(page.url()).hash).toBe('');

    await page.fill('#f-password', 'a brand new password 123');
    await page.click('button[data-action="0"]');
    await status(page, 'Your password is changed');
    await shot(page, 'reset-after');

    expect(problems).toEqual([]);

    const login = await new Client(app.base, app.origin).start();

    expect(
      (
        await login.request('POST', '/api/login', {
          email: ada.email,
          password: 'a brand new password 123',
        })
      ).status,
    ).toBe(200);
  });

  it('verifies the address only when the button is clicked', async () => {
    const email = linkApp.newEmail('verify');
    const client = await new Client(linkApp.base, linkApp.origin).start();

    await client.request('POST', '/api/register', { email, password: PASSWORD });
    await client.request('POST', '/api/login', { email, password: PASSWORD });

    const mail = await waitForMail(linkApp.mailer, 'verify-email', email);
    const { page, problems } = await open(mail.url ?? '', linkApp, client);

    await shot(page, 'verify-before');

    // Opened, not spent.
    expect((await linkApp.prisma.user.findUnique({ where: { email } }))?.emailVerified).toBe(false);

    await page.click('button[data-action="0"]');
    await status(page, 'Your address is verified');
    await shot(page, 'verify-after');

    expect(problems).toEqual([]);
    expect((await linkApp.prisma.user.findUnique({ where: { email } }))?.emailVerified).toBe(true);
  });

  it('joins an organisation from the invitation link by creating an account', async () => {
    const owner = await app.signUp('inviter');
    const org = (await owner.client.request('POST', '/api/orgs')).json['orgId'] as string;
    const invited = app.newEmail('invited');

    await owner.client.request('POST', `/api/orgs/${org}/invitations`, {
      email: invited,
      role: 'admin',
    });

    const mail = await waitForMail(app.mailer, 'invitation', invited);
    const { page, problems } = await open(mail.url, app);

    await shot(page, 'invite-before');
    await page.fill('#f-password', PASSWORD);
    await page.click('button[data-action="1"]');
    await status(page, 'You joined the organisation');
    await shot(page, 'invite-after');

    expect(problems).toEqual([]);

    const user = await app.prisma.user.findUnique({ where: { email: invited } });

    expect(
      (
        await app.prisma.authMember.findUnique({
          where: { scope_userId: { scope: org, userId: user?.id ?? '' } },
        })
      )?.role,
    ).toBe('admin');

    expect(fragmentOf(mail.url).length).toBeGreaterThan(20);
  });

  it('finishes a second-factor challenge, remembers the device, and goes to a checked return path', async () => {
    const { user, secret } = await withTwoFactor('second');
    const started = await challengeInBrowser(user.email);

    const { context, page, problems } = await open(
      `${app.base}/sign-in/second-factor?returnTo=%2Fsettings#${started.challenge}`,
      app,
      null,
      started.context,
    );

    await shot(page, 'second-factor-before');
    await page.fill('#f-code', nextCode(secret));
    await page.check('#f-remember_device');
    await page.click('button[data-action="0"]');
    await page.waitForURL(`${app.base}/settings`);
    await shot(page, 'second-factor-after');

    noPolicyViolation(problems);

    const names = (await context.cookies()).map((cookie) => cookie.name);

    expect(names).toContain('session');
    expect(names.some((name) => name.includes('two-factor'))).toBe(true);
  });

  it('does not follow a return path that leaves the origin', async () => {
    const { user, secret } = await withTwoFactor('hostile');

    const hostile = [
      '/\t/evil.com',
      '//evil.com',
      '/\\evil.com',
      '/..//evil.com',
      '/.//evil.com',
      '/a/..//evil.com',
      '/%2e%2e//evil.com',
      '/%2E%2E/%2Fevil.com',
    ];

    for (const [index, returnTo] of hostile.entries()) {
      const started = await challengeInBrowser(user.email);

      const { page, problems } = await open(
        `${app.base}/sign-in/second-factor?returnTo=${encodeURIComponent(returnTo)}#${started.challenge}`,
        app,
        null,
        started.context,
      );

      await page.fill('#f-code', nextCode(secret));
      await page.click('button[data-action="0"]');
      await status(page, 'You are signed in');
      await page.waitForTimeout(500);
      await shot(page, `second-factor-hostile-${index}`);

      expect(page.url().startsWith(app.base)).toBe(true);
      expect(new URL(page.url()).pathname).toBe('/sign-in/second-factor');
      expect(problems).toEqual([]);
    }
  });

  it('undoes an email change from the revert link', async () => {
    const ada = await app.signUp('revert');
    const next = app.newEmail('revert-new');

    await ada.client.request('POST', '/api/email/change', { new_email: next });

    const confirm = await waitForMail(app.mailer, 'email-change-confirm', next);

    await ada.client.request('POST', '/api/email/change/confirm', { code: confirm.code });

    const changed = await waitForMail(app.mailer, 'email-changed', ada.email);
    const { page, problems } = await open(changed.revertUrl, app);

    await shot(page, 'revert-before');
    await page.click('button[data-action="0"]');
    await status(page, 'The change is undone');
    await shot(page, 'revert-after');

    expect(problems).toEqual([]);
    expect((await app.prisma.user.findUnique({ where: { id: ada.id } }))?.email).toBe(ada.email);
  });
});
