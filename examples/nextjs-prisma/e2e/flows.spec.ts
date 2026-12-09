// The example's flows in a real browser against the production build:
// register, sign in, the session list, revoking another device, sign-out
// and a password reset through the mailed link.
import { expect, newBrowser, test } from './fixtures';
import {
  PASSWORD,
  newAccount,
  register,
  resetLink,
  signIn,
  signOut,
  signedInAs,
  uniqueEmail,
} from './support';

/** One sentence for a wrong password and an unknown address alike. */
const WRONG = 'That email and password do not match an account.';

test('registers, signs in and sees the account page', async ({ page }) => {
  const email = await newAccount(page, 'flow');

  await expect(page.getByTestId('email')).toHaveText(`Signed in as ${email}`);
  expect(await signedInAs(page)).toBe(email);
});

test('refuses a wrong password with the sentence an unknown address gets', async ({ page }) => {
  const email = uniqueEmail('wrong');

  await register(page, email);
  await page.goto('/login');

  const form = page.getByRole('form', { name: 'Sign in' });

  await form.getByLabel('Email').fill(email);
  await form.getByLabel('Password').fill('not the password at all');
  await form.getByRole('button', { name: 'Sign in' }).click();
  await expect(form.getByRole('alert')).toHaveText(WRONG);

  await form.getByLabel('Email').fill(uniqueEmail('nobody'));
  await form.getByLabel('Password').fill(PASSWORD);
  await form.getByRole('button', { name: 'Sign in' }).click();
  await expect(form.getByRole('alert')).toHaveText(WRONG);
});

test('sends a signed-out browser from /account to /login', async ({ page }) => {
  await page.goto('/account');
  await expect(page).toHaveURL('/login');
});

test('lists the sessions and signs another device out', async ({ browser, page }) => {
  const email = await newAccount(page, 'devices');
  const other = await newBrowser(browser);
  const otherPage = await other.newPage();

  await signIn(otherPage, email);
  await page.goto('/account');

  const sessions = page.getByRole('list', { name: 'Sessions' }).getByRole('listitem');

  await expect(sessions).toHaveCount(2);
  await expect(sessions.filter({ hasText: '(this browser)' })).toHaveCount(1);

  await page.getByRole('form', { name: 'Sign out that device' }).getByRole('button').click();
  // The action revalidates the page: the other device leaves the list.
  await expect(sessions).toHaveCount(1);
  await page.reload();
  await expect(sessions).toHaveCount(1);

  // The other browser still holds its cookie, and every check refuses it.
  expect(await signedInAs(otherPage)).toBeNull();
  await otherPage.goto('/account');
  await expect(otherPage).toHaveURL('/login');
  await other.close();
});

test('signs out', async ({ page }) => {
  await newAccount(page, 'signout');
  await signOut(page);
  await expect(page).toHaveURL('/login');
  expect(await signedInAs(page)).toBeNull();
});

test('resets the password through the mailed link', async ({ browser, page }) => {
  const email = await newAccount(page, 'reset');
  const fresh = await newBrowser(browser);
  const resetPage = await fresh.newPage();

  await resetPage.goto('/reset');

  const request = resetPage.getByRole('form', { name: 'Send a reset link' });

  await request.getByLabel('Email').fill(email);
  await request.getByRole('button').click();
  await expect(request.getByRole('status')).toContainText('reset link');

  const link = await resetLink(email);

  // The token rides in the fragment, never in the path or the query.
  expect(new URL(link).pathname).toBe('/reset-password');
  expect(new URL(link).search).toBe('');

  await resetPage.goto(link);

  const reset = resetPage.getByRole('form', { name: 'Set the new password' });
  const newPassword = 'a brand new passphrase for this account';

  await reset.getByLabel('New password').fill(newPassword);
  await reset.getByRole('button', { name: 'Set the new password' }).click();
  await resetPage.waitForURL('/login');

  // The reset ended every session of the account, this other browser's too.
  expect(await signedInAs(page)).toBeNull();

  await signIn(resetPage, email, newPassword);
  expect(await signedInAs(resetPage)).toBe(email);
  await fresh.close();
});
