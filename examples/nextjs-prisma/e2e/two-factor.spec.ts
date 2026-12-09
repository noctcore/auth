// Two-step sign-in: turning it on, the challenge at sign-in, a remembered
// device, recovery codes, and the step-up the changes that weaken an account
// ask for. A user with it on is put through the password change and the
// reset too. LINK_ORIGIN asks for a password again after a few seconds.
import type { Page } from '@playwright/test';
import { expect, test } from './fixtures';
import { LINK_ORIGIN, SHORT_FRESH_AUTH_SECONDS } from './settings';
import {
  PASSWORD,
  enrollTotp,
  fillSignIn,
  newAccount,
  resetLink,
  signIn,
  signOut,
  signedInAs,
} from './support';
import { totp } from './totp';

const outwaitFreshAuth = (page: Page) => page.waitForTimeout((SHORT_FRESH_AUTH_SECONDS + 1) * 1000);

test('turns on two-step sign-in, answers the challenge, and remembers the device', async ({
  context,
  page,
}) => {
  const email = await newAccount(page, 'totp');
  const { secret } = await enrollTotp(page);

  await expect(
    page.getByRole('region', { name: 'Two-step sign-in' }).getByText('On', { exact: true }),
  ).toBeVisible();

  await signOut(page);
  await fillSignIn(page, email);

  const form = page.getByRole('form', { name: 'Enter your code' });
  const field = form.getByLabel('Code from your authenticator app, or a recovery code');

  // The challenge stays in the page, never in the URL.
  expect(page.url()).not.toContain('challenge');

  await field.fill('000000');
  await form.getByRole('button', { name: 'Continue' }).click();
  await expect(form.getByRole('alert')).toContainText('not valid');

  // The next step's code: the one that turned it on is spent. Grouped with a space, as authenticator apps show it.
  const challengeCode = totp(secret, Date.now(), 1);

  await field.fill(`${challengeCode.slice(0, 3)} ${challengeCode.slice(3)}`);
  await form.getByLabel('Remember this device for 30 days').check();
  await form.getByRole('button', { name: 'Continue' }).click();
  await page.waitForURL('/account');
  expect(await signedInAs(page)).toBe(email);

  // The device cookie is HttpOnly, like the session cookie.
  const device = (await context.cookies()).find((each) => each.name === 'device');

  expect(device?.httpOnly).toBe(true);

  // Remembered: the next sign-in on this browser asks for no code.
  await signOut(page);
  await signIn(page, email);
  expect(await signedInAs(page)).toBe(email);
});

test('a recovery code signs in once, and the account page counts what is left', async ({
  page,
}) => {
  const email = await newAccount(page, 'recovery');
  const { recoveryCodes } = await enrollTotp(page);
  const [first] = recoveryCodes;

  await signOut(page);
  await fillSignIn(page, email);

  const form = page.getByRole('form', { name: 'Enter your code' });

  await form.getByLabel(/recovery code/u).fill(first ?? '');
  await form.getByRole('button', { name: 'Continue' }).click();
  await page.waitForURL('/account');
  await expect(page.getByText('9 recovery codes left.')).toBeVisible();

  // Spent: the same code is refused next time.
  await signOut(page);
  await fillSignIn(page, email);
  await form.getByLabel(/recovery code/u).fill(first ?? '');
  await form.getByRole('button', { name: 'Continue' }).click();
  await expect(form.getByRole('alert')).toContainText('not valid');
});

test('turning it off after the window asks for the password, then a code', async ({ page }) => {
  await newAccount(page, 'step-up', LINK_ORIGIN);

  const { secret } = await enrollTotp(page);
  const block = page.getByRole('region', { name: 'Two-step sign-in' });

  await outwaitFreshAuth(page);
  await block.getByRole('button', { name: 'Turn off two-step sign-in' }).click();

  const password = block.getByRole('group', {
    name: 'Enter your password to turn off two-step sign-in',
  });

  await expect(password.getByLabel('Current password')).toBeFocused();
  await password.getByLabel('Current password').fill(PASSWORD);
  await block.getByRole('button', { name: 'Confirm and continue' }).click();

  const code = block.getByRole('group', { name: 'Enter a code to turn off two-step sign-in' });

  const stepUpCode = totp(secret, Date.now(), 1);

  await code
    .getByLabel(/authenticator app/u)
    .fill(`${stepUpCode.slice(0, 3)} ${stepUpCode.slice(3)}`);

  await block.getByRole('button', { name: 'Confirm and continue' }).click();
  await expect(block.getByText('Off', { exact: true })).toBeVisible();
  await expect(block.getByRole('button', { name: 'Set up two-step sign-in' })).toBeVisible();
});

test('the prompt names the change, and Cancel puts the form back', async ({ page }) => {
  await newAccount(page, 'cancel', LINK_ORIGIN);
  await outwaitFreshAuth(page);

  const block = page.getByRole('region', { name: 'Two-step sign-in' });

  await block.getByRole('button', { name: 'Set up two-step sign-in' }).click();

  const prompt = block.getByRole('group', {
    name: 'Enter your password to set up two-step sign-in',
  });

  await expect(prompt).toBeVisible();
  await prompt.getByRole('button', { name: 'Cancel' }).click();
  await expect(prompt).toHaveCount(0);

  await block.getByRole('button', { name: 'Set up two-step sign-in' }).click();
  await prompt.getByLabel('Current password').fill(PASSWORD);
  await block.getByRole('button', { name: 'Confirm and continue' }).click();
  await expect(block.getByTestId('totp-secret')).toBeVisible();
  await expect(block.getByRole('img', { name: /QR code/u })).toBeVisible();

  // Leaving setup half done throws the pending key away.
  await block.getByRole('button', { name: 'Cancel setup' }).click();
  await expect(block.getByRole('button', { name: 'Set up two-step sign-in' })).toBeVisible();
});

test('changing the password with two-step sign-in on asks for a code after the password', async ({
  page,
}) => {
  const email = await newAccount(page, 'change-2fa', LINK_ORIGIN);
  const { recoveryCodes } = await enrollTotp(page);

  await outwaitFreshAuth(page);

  const block = page.getByRole('region', { name: 'Password' });
  const change = block.getByRole('form', { name: 'Change password' });
  const newPassword = 'a second brand new passphrase';

  await change.getByLabel('Current password').fill(PASSWORD);
  await change.getByLabel('New password').fill(newPassword);
  await change.getByRole('button', { name: 'Change password' }).click();

  // The typed password renewed the proof; the code is asked for in place.
  const code = block.getByRole('group', { name: 'Enter a code to change your password' });

  await code.getByLabel(/recovery code/u).fill(recoveryCodes[0] ?? '');
  await block.getByRole('button', { name: 'Confirm and continue' }).click();
  await expect(code).toHaveCount(0);
  await expect(change.getByRole('status')).toContainText('Password changed');

  await signOut(page);
  await fillSignIn(page, email, newPassword, LINK_ORIGIN);
  await expect(page.getByRole('form', { name: 'Enter your code' })).toBeVisible();
});

test('a reset for a user with two-step sign-in asks for a code too', async ({ page }) => {
  const email = await newAccount(page, 'reset-2fa');
  const { recoveryCodes } = await enrollTotp(page);

  await signOut(page);
  await page.goto('/reset');

  const request = page.getByRole('form', { name: 'Send a reset link' });

  await request.getByLabel('Email').fill(email);
  await request.getByRole('button').click();
  await page.goto(await resetLink(email));

  const reset = page.getByRole('form', { name: 'Set the new password' });
  const newPassword = 'a reset passphrase for a careful user';

  await reset.getByLabel('New password').fill(newPassword);
  await reset.getByRole('button', { name: 'Set the new password' }).click();

  // A mailbox alone does not take the account: the second factor is asked for.
  const code = reset.getByRole('group', { name: 'Enter a code to set the new password' });

  await code.getByLabel(/recovery code/u).fill(recoveryCodes[0] ?? '');
  await reset.getByRole('button', { name: 'Confirm and continue' }).click();
  await page.waitForURL('/login');

  // The new password works, and the second factor still guards it.
  await fillSignIn(page, email, newPassword);
  await expect(page.getByRole('form', { name: 'Enter your code' })).toBeVisible();
});
