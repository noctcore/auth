// Confirming the address: by a code typed on the account page (the default
// app), and by a mailed link that confirms only on a button press (the
// link-mode app on LINK_ORIGIN).
import { expect, newBrowser, test } from './fixtures';
import { LINK_ORIGIN } from './settings';
import { PASSWORD, mailTo, newAccount, signIn, signedInAs, webStorage } from './support';

test('confirms the address with the mailed code', async ({ page }) => {
  const email = await newAccount(page, 'code');
  const block = page.getByRole('region', { name: 'Email address' });

  await expect(block.getByText('Not confirmed')).toBeVisible();
  // The one registering sent, then the one this click sends, which replaces it.
  await mailTo(email, 'verify-email');
  await block.getByRole('button', { name: 'Send a code' }).click();
  await expect(block.getByRole('status').first()).toContainText('A code is on its way');

  const { code } = await mailTo(email, 'verify-email', 1);
  const form = block.getByRole('form', { name: 'Confirm with the code' });

  await form.getByLabel('Code from the mail').fill('00000000');
  await form.getByRole('button', { name: 'Confirm address' }).click();
  await expect(form.getByRole('alert')).not.toBeEmpty();

  await form.getByLabel('Code from the mail').fill(code ?? '');
  await form.getByRole('button', { name: 'Confirm address' }).click();
  await expect(block.getByText('Confirmed', { exact: true })).toBeVisible();
  await expect(block.getByRole('button', { name: 'Send a code' })).toHaveCount(0);
});

test('confirms the address from the mailed link, on a button press only', async ({
  browser,
  page,
}) => {
  const email = await newAccount(page, 'link', LINK_ORIGIN);
  const block = page.getByRole('region', { name: 'Email address' });

  await mailTo(email, 'verify-email');
  await block.getByRole('button', { name: 'Send a confirmation link' }).click();

  const { url } = await mailTo(email, 'verify-email', 1);
  const link = new URL(url ?? '');

  // The token rides in the fragment, never in the path or the query.
  expect(link.pathname).toBe('/verify-email');
  expect(link.search).toBe('');
  expect(link.hash.length).toBeGreaterThan(20);

  // A mail scanner fetches the link: the server never sees the fragment, so nothing is confirmed.
  const scanner = await newBrowser(browser);

  await (await scanner.newPage()).goto(link.href);
  await scanner.close();
  await page.reload();
  await expect(block.getByText('Not confirmed')).toBeVisible();

  // Opened on another device, signed out: the page takes the token out of the address bar.
  const other = await newBrowser(browser);
  const otherPage = await other.newPage();

  await otherPage.goto(link.href);
  await expect(otherPage.getByRole('button', { name: 'Confirm address' })).toBeVisible();
  await expect.poll(() => new URL(otherPage.url()).hash).toBe('');
  expect(await webStorage(otherPage)).toBe('{}{}');

  await otherPage.getByRole('button', { name: 'Confirm address' }).click();
  await expect(otherPage.getByRole('status').filter({ hasText: 'confirmed' })).toBeVisible();
  await other.close();

  // Confirming ends every session of the account, so a squatter who
  // registered the address first loses it: this browser signs in again.
  expect(await signedInAs(page, LINK_ORIGIN)).toBeNull();
  await signIn(page, email, PASSWORD, LINK_ORIGIN);
  await expect(block.getByText('Confirmed', { exact: true })).toBeVisible();
});
