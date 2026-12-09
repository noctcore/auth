// Sign-in with GitHub against the stand-in (e2e/fake-github.ts): the browser
// is sent from GitHub's authorize URL to the stand-in's, which plays the
// person consenting and sends it back to the callback Route Handler.
import { randomInt } from 'node:crypto';
import type { BrowserContext, Page } from '@playwright/test';
import { expect, test } from './fixtures';
import { APP_ORIGIN, GITHUB_ORIGIN, LINK_ORIGIN } from './settings';
import {
  at,
  confirmEmail,
  enrollTotp,
  newAccount,
  signOut,
  signedInAs,
  uniqueEmail,
} from './support';
import { totp } from './totp';

/** GitHub's authorize URL as the stand-in's; any other URL as it is. */
function toStandIn(location: string): string {
  const url = new URL(location, 'http://localhost');

  return url.origin === 'https://github.com'
    ? `${GITHUB_ORIGIN}${url.pathname}${url.search}`
    : location;
}

/**
 * Sends the browser to the stand-in wherever the app sends it to GitHub. A
 * navigation to GitHub (the link action's redirect) is answered with a
 * redirect to the stand-in. A redirect the browser follows never reaches the
 * route handlers, so the 302 of /auth/github is fetched and its Location
 * rewritten instead.
 */
async function rerouteGitHub(context: BrowserContext): Promise<void> {
  await context.route(/^https:\/\/github\.com\//u, (route) =>
    route.fulfill({ status: 302, headers: { location: toStandIn(route.request().url()) } }),
  );

  await context.route(`${APP_ORIGIN}/auth/github`, async (route) => {
    const response = await route.fetch({ maxRedirects: 0 });
    const headers = response.headers();

    await route.fulfill({
      response,
      headers: { ...headers, location: toStandIn(headers['location'] ?? '') },
    });
  });
}

/** Who signs in at GitHub next: a numeric GitHub user id and its verified address. */
async function asPerson(page: Page, email: string): Promise<string> {
  const subject = String(randomInt(1, 2 ** 31));

  const response = await page.request.post(
    `${GITHUB_ORIGIN}/next?subject=${subject}&email=${encodeURIComponent(email)}`,
  );

  expect(response.status()).toBe(204);

  return subject;
}

test('signs in a new person with GitHub', async ({ context, page }) => {
  await rerouteGitHub(context);

  const email = uniqueEmail('github');

  await asPerson(page, email);
  await page.goto('/login');
  await page.getByRole('link', { name: 'Sign in with GitHub' }).click();
  await page.waitForURL('/account');

  expect(await signedInAs(page)).toBe(email);
  await expect(page.getByRole('region', { name: 'GitHub' }).getByText(/^Linked/u)).toBeVisible();
  // The state cookie is spent and cleared at the callback.
  expect((await context.cookies()).map((each) => each.name)).not.toContain('oauth_state');
});

test('links GitHub from the account page, then unlinks it', async ({ context, page }) => {
  await rerouteGitHub(context);

  const email = await newAccount(page, 'link-github');
  const block = page.getByRole('region', { name: 'GitHub' });

  // Only a confirmed account can link.
  await expect(block.getByRole('button', { name: 'Link GitHub' })).toHaveCount(0);
  await confirmEmail(page, email);

  await asPerson(page, uniqueEmail('elsewhere'));
  await expect(block.getByText('Not linked')).toBeVisible();
  await block.getByRole('button', { name: 'Link GitHub' }).click();
  await page.waitForURL('/account?linked=github');
  await expect(page.getByText('GitHub is linked to this account.')).toBeVisible();
  await expect(block.getByText(/^Linked/u)).toBeVisible();
  expect(await signedInAs(page)).toBe(email);

  await block.getByRole('button', { name: 'Unlink GitHub' }).click();
  await expect(block.getByText('Not linked')).toBeVisible();
});

test('GitHub does not stand in for the second factor', async ({ context, page }) => {
  await rerouteGitHub(context);

  const email = await newAccount(page, 'github-2fa');

  await confirmEmail(page, email);

  const { secret } = await enrollTotp(page);

  await asPerson(page, uniqueEmail('github-2fa-person'));

  await page
    .getByRole('region', { name: 'GitHub' })
    .getByRole('button', { name: 'Link GitHub' })
    .click();

  await page.waitForURL('/account?linked=github');
  await signOut(page);

  await page.getByRole('link', { name: 'Sign in with GitHub' }).click();
  await page.waitForURL('/login/second-factor');

  const form = page.getByRole('form', { name: 'Enter your code' });

  // The challenge came in the fragment, and the page took it out of the address bar.
  await expect(form).toBeVisible();
  expect(new URL(page.url()).hash).toBe('');

  await form.getByLabel(/authenticator app/u).fill(totp(secret, Date.now(), 1));
  await form.getByRole('button', { name: 'Continue' }).click();
  await page.waitForURL('/account');
  expect(await signedInAs(page)).toBe(email);
});

test('without GitHub credentials the routes answer 404 and no button shows', async ({ page }) => {
  expect(
    (await page.request.get(at(LINK_ORIGIN, '/auth/github'), { maxRedirects: 0 })).status(),
  ).toBe(404);

  expect(
    (
      await page.request.get(at(LINK_ORIGIN, '/auth/github/callback'), { maxRedirects: 0 })
    ).status(),
  ).toBe(404);

  await page.goto(at(LINK_ORIGIN, '/login'));
  await expect(page.getByRole('heading', { level: 1, name: 'Sign in' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Sign in with GitHub' })).toHaveCount(0);
});
