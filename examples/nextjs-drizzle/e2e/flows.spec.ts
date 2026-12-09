// The kit's flows in a real browser against the production build: register,
// sign in, the session list, revoking another device, sign-out, email
// verification and a password reset through the mailed links.
import { expect, newBrowser, test } from './fixtures';
import {
  PASSWORD,
  mailCount,
  mailedLink,
  newAccount,
  register,
  signIn,
  signedInAs,
  uniqueEmail,
} from './support';

test('registers, signs in and sees the account page', async ({ page }) => {
  const email = await newAccount(page, 'flow');

  await expect(page.getByTestId('email')).toHaveText(email);
  await expect(page.getByTestId('email-status')).toHaveText('Not confirmed');
  expect(await signedInAs(page)).toBe(email);
});

test('refuses a wrong password with the sentence an unknown address gets', async ({ page }) => {
  const email = uniqueEmail('wrong');

  await register(page, email);
  await page.goto('/login');

  const form = page.getByRole('form', { name: 'Sign in' });
  const refusal = 'That email and password do not match an account.';

  await form.getByLabel('Email', { exact: true }).fill(email);
  await form.getByLabel('Password', { exact: true }).fill('not the password at all');
  await form.getByRole('button', { name: 'Sign in' }).click();
  await expect(form.getByRole('alert')).toHaveText(refusal);

  await form.getByLabel('Email', { exact: true }).fill(uniqueEmail('nobody'));
  await form.getByLabel('Password', { exact: true }).fill(PASSWORD);
  await form.getByRole('button', { name: 'Sign in' }).click();
  await expect(form.getByRole('alert')).toHaveText(refusal);
});

test('shows a weak password on its field', async ({ page }) => {
  await page.goto('/register');

  const form = page.getByRole('form', { name: 'Create an account' });

  await form.getByLabel('Email', { exact: true }).fill(uniqueEmail('weak'));
  await form.getByLabel('Password', { exact: true }).fill('short');
  await form.getByRole('button', { name: 'Create account' }).click();

  const password = form.getByLabel('Password', { exact: true });

  await expect(password).toHaveAttribute('aria-invalid', 'true');
  await expect(password).toHaveAccessibleDescription(/Choose a longer password/u);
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
  await expect(sessions.filter({ hasText: 'This browser' })).toHaveCount(1);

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
  const email = await newAccount(page, 'signout');

  expect(await signedInAs(page)).toBe(email);
  await page.getByRole('form', { name: 'Sign out', exact: true }).getByRole('button').click();
  await page.waitForURL('/login?notice=signed-out');
  await expect(page.getByRole('status').filter({ hasText: 'You are signed out.' })).toBeVisible();
  expect(await signedInAs(page)).toBeNull();
});

test('verifies the address through the mailed link, only on the button', async ({ page }) => {
  const email = await newAccount(page, 'verify');
  const link = await mailedLink('verify-email', email);

  // The token rides in the fragment, never in the path or the query.
  expect(new URL(link).pathname).toBe('/verify-email');
  expect(new URL(link).search).toBe('');

  await page.goto(link);
  // Loading the page verified nothing, and the token left the address bar.
  await expect(page.getByRole('button', { name: 'Confirm my address' })).toBeVisible();
  expect(new URL(page.url()).hash).toBe('');
  await page.goto('/account');
  await expect(page.getByTestId('email-status')).toHaveText('Not confirmed');

  await page.goto(link);
  await page.getByRole('button', { name: 'Confirm my address' }).click();
  await expect(page.getByRole('status').filter({ hasText: 'session was renewed' })).toBeVisible();

  // The session was re-issued with the confirmed address: still signed in.
  expect(await signedInAs(page)).toBe(email);
  await page.goto('/account');
  await expect(page.getByTestId('email-status')).toHaveText('Confirmed');
});

test('a verification link opened on another device confirms and signs everyone out', async ({
  browser,
  page,
}) => {
  const email = await newAccount(page, 'verify-elsewhere');

  // A new link from the account page replaces the one sent at sign-up.
  const sent = await mailCount('verify-email', email);

  await page.getByRole('form', { name: 'Send a new link' }).getByRole('button').click();

  await expect(
    page.getByRole('status').filter({ hasText: 'A new link is on its way.' }),
  ).toBeVisible();

  const link = await mailedLink('verify-email', email, sent);
  const elsewhere = await newBrowser(browser);
  const phone = await elsewhere.newPage();

  await phone.goto(link);
  await phone.getByRole('button', { name: 'Confirm my address' }).click();
  await expect(phone.getByRole('status').filter({ hasText: 'sign in again' })).toBeVisible();

  expect(await signedInAs(phone)).toBeNull();
  expect(await signedInAs(page)).toBeNull();
  await elsewhere.close();
});

test('resets the password through the mailed link', async ({ browser, page }) => {
  const email = await newAccount(page, 'reset');
  const fresh = await newBrowser(browser);
  const resetPage = await fresh.newPage();

  await resetPage.goto('/forgot-password');

  const request = resetPage.getByRole('form', { name: 'Send a reset link' });

  await request.getByLabel('Email', { exact: true }).fill(email);
  await request.getByRole('button').click();
  await expect(request.getByRole('status')).toContainText('reset link');

  const link = await mailedLink('password-reset', email);

  // The token rides in the fragment, never in the path or the query.
  expect(new URL(link).pathname).toBe('/reset-password');
  expect(new URL(link).search).toBe('');

  await resetPage.goto(link);

  const reset = resetPage.getByRole('form', { name: 'Set the new password' });
  const newPassword = 'a brand new passphrase for this account';

  await reset.getByLabel('New password', { exact: true }).fill(newPassword);
  await reset.getByRole('button', { name: 'Set the new password' }).click();
  await resetPage.waitForURL('/login?notice=password-reset');

  // The reset ended every session of the account, this other browser's too.
  expect(await signedInAs(page)).toBeNull();

  await signIn(resetPage, email, newPassword);
  expect(await signedInAs(resetPage)).toBe(email);
  await fresh.close();
});

test('a broken link fragment says the link is incomplete', async ({ page }) => {
  // `%zz` does not decode: a link cut short or mangled by a mail client.
  await page.goto('/verify-email#%zz');
  await expect(page.getByText('This link is incomplete.', { exact: false })).toBeVisible();
  await page.goto('/reset-password#%zz');
  await expect(page.getByText('This link is incomplete.', { exact: false })).toBeVisible();
});
