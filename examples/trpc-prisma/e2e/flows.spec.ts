// Every screen of the client, driven the way a person uses it, against the
// Postgres stores.
import { expect, newBrowser, test } from './fixtures';
import { CODE_ORIGIN, SHORT_FRESH_AUTH_SECONDS } from './settings';
import { PASSWORD, fillSignIn, mailTo, newAccount, signIn, signedIn, webStorage } from './support';
import { nowMs } from '../src/clock';
import { totp } from './totp';

test.describe('flows', () => {
  test('register, sign in, confirm the address by link, sign out', async ({ page }) => {
    const email = await newAccount(page, 'link');
    const emailBlock = page.getByRole('region', { name: 'Email address' });

    await expect(emailBlock.getByText('Not confirmed')).toBeVisible();
    // The one registering sent, then the one this click sends, which replaces it.
    await mailTo(email, 'verify-email');
    await emailBlock.getByRole('button', { name: 'Send a confirmation link' }).click();
    await expect(emailBlock.getByRole('status')).toContainText('A link is on its way');

    const { url } = await mailTo(email, 'verify-email', 1);

    await page.goto(url ?? '');

    // The page takes the token out of the address bar as soon as it reads it.
    await expect(page.getByRole('button', { name: 'Confirm my address' })).toBeVisible();
    expect(new URL(page.url()).hash).toBe('');

    await page.getByRole('button', { name: 'Confirm my address' }).click();
    await expect(page.getByRole('status').filter({ hasText: 'confirmed' })).toBeVisible();
    await page.getByRole('link', { name: 'Go to your account' }).click();
    await expect(emailBlock.getByText('Confirmed', { exact: true })).toBeVisible();

    expect(await webStorage(page)).toBe('{}{}');

    await page
      .getByRole('navigation', { name: 'Account' })
      .getByRole('button', { name: 'Sign out' })
      .click();

    await expect(page.getByRole('heading', { level: 1, name: 'Sign in' })).toBeVisible();
    expect(await signedIn(page)).toBe(false);
  });

  test('confirm the address with a code (EMAIL_VERIFICATION=code)', async ({ page }) => {
    const email = await newAccount(page, 'code', { origin: CODE_ORIGIN });
    const emailBlock = page.getByRole('region', { name: 'Email address' });

    // The one registering sent, then the one this click sends, which replaces it.
    await mailTo(email, 'verify-email');
    await emailBlock.getByRole('button', { name: 'Send a code' }).click();

    const { code } = await mailTo(email, 'verify-email', 1);
    const form = emailBlock.getByRole('form', { name: 'Confirm with the code' });

    await form.getByLabel('Code from the mail').fill('000000');
    await form.getByRole('button', { name: 'Confirm address' }).click();

    // The error is tied to its field, so a screen reader reads it with the field.
    const field = form.getByLabel('Code from the mail');

    await expect(field).toHaveAttribute('aria-invalid', 'true');
    await expect(field).toHaveAccessibleDescription(/code/iu);

    await field.fill(code ?? '');
    await form.getByRole('button', { name: 'Confirm address' }).click();
    await expect(emailBlock.getByText('Confirmed', { exact: true })).toBeVisible();
  });

  test('changing the password asks for it again once the proof is old', async ({ page }) => {
    const email = await newAccount(page, 'fresh', { origin: CODE_ORIGIN });

    await page.waitForTimeout((SHORT_FRESH_AUTH_SECONDS + 1) * 1000);

    const block = page.getByRole('region', { name: 'Password' });
    const change = block.getByRole('form', { name: 'Change password' });
    const newPassword = 'a brand new long passphrase';

    await change.getByLabel('Current password').fill(PASSWORD);
    await change.getByLabel('New password').fill(newPassword);
    await change.getByRole('button', { name: 'Change password' }).click();

    const prompt = block.getByRole('form', { name: 'Confirm your password' });

    await prompt.getByLabel('Current password').fill(PASSWORD);
    await prompt.getByRole('button', { name: 'Confirm and continue' }).click();
    await expect(change.getByRole('status')).toContainText('Password changed');

    await page
      .getByRole('navigation', { name: 'Account' })
      .getByRole('button', { name: 'Sign out' })
      .click();

    await signIn(page, email, { origin: CODE_ORIGIN, password: newPassword });
  });

  test('turn on two-step sign-in, then answer the challenge', async ({ page }) => {
    const email = await newAccount(page, 'totp');
    const block = page.getByRole('region', { name: 'Two-step sign-in' });

    await block.getByRole('button', { name: 'Set up two-step sign-in' }).click();

    const secret = (await block.getByTestId('totp-secret').innerText()).replace(/\s/gu, '');
    const turnOn = block.getByRole('form', { name: 'Turn on two-step sign-in' });

    await turnOn.getByLabel('Code the app shows').fill(totp(secret, nowMs()));
    await turnOn.getByRole('button', { name: 'Turn on' }).click();
    await expect(block.getByTestId('recovery-codes').getByRole('listitem')).toHaveCount(10);
    await block.getByRole('button', { name: 'I have saved them' }).click();
    await expect(block.getByText('10 recovery codes left.')).toBeVisible();

    await page
      .getByRole('navigation', { name: 'Account' })
      .getByRole('button', { name: 'Sign out' })
      .click();

    await fillSignIn(page, email);
    await expect(page.getByRole('heading', { level: 1, name: 'Two-step sign-in' })).toBeVisible();

    // The challenge is held in memory, never in the URL.
    expect(page.url()).not.toContain('challenge');

    const form = page.getByRole('form', { name: 'Second factor' });

    // The next step's code: the one that turned it on is spent.
    await form.getByLabel('Code from your authenticator app').fill(totp(secret, nowMs(), 1));
    await form.getByRole('button', { name: 'Continue' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Your account' })).toBeVisible();
  });

  test('reset a forgotten password from the mailed link', async ({ page }) => {
    const email = await newAccount(page, 'reset');

    await page
      .getByRole('navigation', { name: 'Account' })
      .getByRole('button', { name: 'Sign out' })
      .click();

    await page.getByRole('link', { name: 'Forgot your password?' }).click();

    const request = page.getByRole('form', { name: 'Send a reset link' });

    await request.getByLabel('Email').fill(email);
    await request.getByRole('button', { name: 'Send reset link' }).click();
    await expect(request.getByRole('status')).not.toBeEmpty();

    const { url } = await mailTo(email, 'password-reset');
    const response = await page.goto(url ?? '');

    expect(response?.headers()['referrer-policy']).toBe('no-referrer');

    const form = page.getByRole('form', { name: 'Set the new password' });
    const newPassword = 'the reset long passphrase';

    expect(new URL(page.url()).hash).toBe('');

    await form.getByLabel('New password').fill(newPassword);
    await form.getByRole('button', { name: 'Set new password' }).click();

    await expect(
      page.getByRole('status').filter({ hasText: 'Sign in with the new one' }),
    ).toBeVisible();

    await fillSignIn(page, email, newPassword);
    await expect(page.getByRole('heading', { level: 1, name: 'Your account' })).toBeVisible();
  });

  test('sign out other devices, and the other device says why it was signed out', async ({
    browser,
    page,
  }) => {
    const email = await newAccount(page, 'devices');
    const phone = await newBrowser(browser);
    const phonePage = await phone.newPage();

    await signIn(phonePage, email);
    await page.reload();

    const sessions = page.getByRole('region', { name: 'Where you are signed in' });

    await expect(
      sessions.getByRole('list', { name: 'Sessions' }).getByRole('listitem'),
    ).toHaveCount(2);

    await sessions.getByRole('button', { name: 'Sign out other devices' }).click();
    await expect(sessions.getByRole('status')).toContainText('Every other device is signed out');

    await expect(
      sessions.getByRole('list', { name: 'Sessions' }).getByRole('listitem'),
    ).toHaveCount(1);

    // The phone's tab notices when it is looked at again.
    await phonePage.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
    await expect(phonePage.getByRole('heading', { level: 1, name: 'Sign in' })).toBeVisible();
    await expect(phonePage.getByText('signed out from another device')).toBeVisible();

    await phone.close();
  });

  test('signing out in one tab signs out the others at once', async ({ context, page }) => {
    await newAccount(page, 'tabs');

    const other = await context.newPage();

    await other.goto('/account');
    await expect(other.getByRole('heading', { level: 1, name: 'Your account' })).toBeVisible();

    await page
      .getByRole('navigation', { name: 'Account' })
      .getByRole('button', { name: 'Sign out' })
      .click();

    await expect(other.getByText('You signed out in another tab.')).toBeVisible();
  });
});
