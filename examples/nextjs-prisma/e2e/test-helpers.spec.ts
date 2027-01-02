// The users and the signed-in browser e2e/global-setup.ts made with
// @noctcore/auth/testing, used the way an app's own suite would: a spec that
// starts signed in from the storage state, and a sign-in that answers the
// challenge with a code from the test user's key.
import { authenticatorCode } from '@noctcore/auth/testing';
import { expect, test } from './fixtures';
import { helperUsers } from './helpers';
import { SIGNED_IN_STATE } from './settings';
import { fillSignIn, signOut, signedInAs } from './support';

test.describe('a browser from the storage state', () => {
  test.use({ storageState: SIGNED_IN_STATE });

  test('opens the account page signed in, and signs out', async ({ page }) => {
    const { signedIn } = helperUsers();

    await page.goto('/account');
    await expect(page).toHaveURL('/account');
    expect(await signedInAs(page)).toBe(signedIn.email);

    // Signing out is a Server Action: it passes the CSRF check.
    await signOut(page);
    expect(await signedInAs(page)).toBeNull();
  });
});

test('a test user with two-step sign-in passes the challenge with a code from its key', async ({
  page,
}) => {
  const { twoStep } = helperUsers();

  await fillSignIn(page, twoStep.email, twoStep.password);

  const form = page.getByRole('form', { name: 'Enter your code' });

  await form
    .getByLabel('Code from your authenticator app, or a recovery code')
    .fill(authenticatorCode(twoStep.totpSecret));

  await form.getByRole('button', { name: 'Continue' }).click();
  await page.waitForURL('/account');
  expect(await signedInAs(page)).toBe(twoStep.email);
});
