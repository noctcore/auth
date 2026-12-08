// The attacks a browser client invites, tried for real: a form on another
// origin, a mail scanner that opens the verification link before the user
// does, and markup or a Referer that could carry a token away.
import { expect, test } from './fixtures';
import { APP_ORIGIN, FOREIGN_ORIGIN } from './settings';
import { mailTo, newAccount, signedIn, webStorage } from './support';

test.describe('attacks', () => {
  for (const enctype of ['text/plain', 'application/x-www-form-urlencoded']) {
    test(`a ${enctype} form on another origin cannot sign the user out`, async ({ page }) => {
      await newAccount(page, 'csrf');

      for (const procedure of ['logout', 'revokeOtherSessions']) {
        await page.goto(
          `${FOREIGN_ORIGIN}/?procedure=${procedure}&enctype=${encodeURIComponent(enctype)}`,
        );

        const answer = page.waitForResponse((response) =>
          response.url().startsWith(`${APP_ORIGIN}/trpc/${procedure}`),
        );

        await page.getByRole('button', { name: 'Win a prize' }).click();

        // Refused: tRPC takes JSON only (415), and the CSRF check needs the header (403).
        expect([403, 415]).toContain((await answer).status());
      }

      expect(await signedIn(page)).toBe(true);
    });
  }

  test('the same request from the app page, with the CSRF header, does go through', async ({
    page,
  }) => {
    await newAccount(page, 'csrf-control');

    // The control: what the forged form lacked is exactly the header the page sends.
    const status = await page.evaluate(async () => {
      const csrf = document.cookie.match(/(?:^|; )csrf=([^;]+)/u)?.[1] ?? '';

      const response = await fetch('/trpc/logout', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-csrf-token': csrf },
        signal: AbortSignal.timeout(10_000),
      });

      return response.status;
    });

    expect(status).toBe(200);
    expect(await signedIn(page)).toBe(false);
  });

  test('a scanner that fetches the verification link verifies nothing', async ({ page }) => {
    const email = await newAccount(page, 'prefetch');
    const emailBlock = page.getByRole('region', { name: 'Email address' });

    // The one registering sent, then the one this click sends, which replaces it.
    await mailTo(email, 'verify-email');
    await emailBlock.getByRole('button', { name: 'Send a confirmation link' }).click();

    const { url } = await mailTo(email, 'verify-email', 1);
    const link = new URL(url ?? '');
    const token = link.hash.slice(1);

    // A scanner's GET of the link: the server never sees the fragment, so
    // it gets the static page and nothing else.
    expect((await page.request.get(link.href)).status()).toBe(200);

    // A prefetch straight at the procedure: a mutation sent as a GET is refused.
    const prefetch = await page.request.get(
      `/trpc/verifyEmailLink?input=${encodeURIComponent(JSON.stringify({ token }))}`,
    );

    expect(prefetch.status()).toBe(405);

    // A browser that loads the page and runs its script, without a click.
    const scanner = await page.context().newPage();

    await scanner.goto(link.href);
    await expect(scanner.getByRole('button', { name: 'Confirm my address' })).toBeVisible();
    await scanner.close();

    await page.reload();
    await expect(emailBlock.getByText('Not confirmed')).toBeVisible();

    // The person's click still works: the link was never spent.
    await page.goto(link.href);
    await page.getByRole('button', { name: 'Confirm my address' }).click();
    await expect(page.getByRole('status').filter({ hasText: 'confirmed' })).toBeVisible();
  });

  test('every page carries the CSP and no-referrer, runs no inline script, and stores no token', async ({
    page,
  }) => {
    const violations: string[] = [];

    page.on('console', (message) => {
      if (message.text().includes('Content Security Policy')) violations.push(message.text());
    });

    for (const path of ['/sign-in', '/register', '/verify-email', '/reset-password']) {
      const response = await page.goto(path);
      const headers = response?.headers() ?? {};

      expect(headers['referrer-policy']).toBe('no-referrer');
      expect(headers['content-security-policy']).toContain("script-src 'self'");
      expect(headers['content-security-policy']).not.toContain('unsafe-inline');
      expect(headers['x-content-type-options']).toBe('nosniff');
    }

    await newAccount(page, 'storage');

    expect(await webStorage(page)).toBe('{}{}');

    // The session cookie is HttpOnly: the page's script cannot read it.
    expect(await page.evaluate(() => document.cookie)).not.toMatch(/(?:^|; )session=/u);
    expect(violations).toEqual([]);
  });
});
