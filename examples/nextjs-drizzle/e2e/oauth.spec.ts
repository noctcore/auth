// Sign-in through GitHub, and linking and unlinking GitHub on an account,
// against the production build, with the provider accounts in the Drizzle
// store. GitHub is the stand-in in e2e/github.ts, run by this process, and the app
// sends the browser to its authorize page.
import { expect, newBrowser, test } from './fixtures';
import { standInGitHub } from './github';
import { GITHUB_ORIGIN } from './settings';
import {
  ageProof,
  newAccount,
  PASSWORD,
  postAction,
  signedInAs,
  signIn,
  uniqueEmail,
  verifyAddress,
} from './support';

const github = standInGitHub();
let subject = Date.now();

/** A new GitHub user id. */
const nextSubject = (): string => String(++subject);

test.beforeAll(async () => {
  await github.start();
});

test.afterAll(async () => {
  await github.stop();
});

test('signs up a new person with a vouched address and keeps their only sign-in method', async ({
  browser,
  page,
}) => {
  const email = uniqueEmail('octo');
  const who = nextSubject();

  github.person(who, email);
  github.consentAs(who);

  await page.goto('/login');
  await page.getByRole('link', { name: 'Continue with GitHub' }).click();
  await page.waitForURL('/account');

  expect(await signedInAs(page)).toBe(email);
  // GitHub vouched for the address, so it counts as confirmed.
  await expect(page.getByTestId('email-status')).toHaveText('Confirmed');
  await expect(page.getByTestId('github-status')).toContainText('Linked');

  // A second sign-in, in another browser, finds the same account by GitHub's user id.
  const other = await newBrowser(browser);
  const otherPage = await other.newPage();

  github.consentAs(who);
  await otherPage.goto('/auth/oauth/github');
  await otherPage.waitForURL('/account');
  expect(await signedInAs(otherPage)).toBe(email);
  await other.close();

  // No password and no other provider: unlinking would lock the account out.
  const unlink = page.getByRole('form', { name: 'Unlink GitHub' });

  await unlink.getByRole('button').click();

  await expect(unlink.getByRole('alert')).toHaveText(
    'Keep at least one way to sign in before removing this one.',
  );
});

test('refuses a sign-up from an address GitHub does not vouch for', async ({ page }) => {
  const who = nextSubject();

  github.person(who, uniqueEmail('unvouched'), false);
  github.consentAs(who);

  await page.goto('/auth/oauth/github');
  await page.waitForURL('/login?error=oauth_failed');
  await expect(page.getByText('Signing in with GitHub did not work. Try again.')).toBeVisible();
  expect(await signedInAs(page)).toBeNull();
});

test("refuses the attacker's callback in another browser (login CSRF)", async ({
  browser,
  page,
}) => {
  const who = nextSubject();

  github.person(who, uniqueEmail('mallory'));

  // The attacker starts a flow in their own browser and gets GitHub's code...
  const attacker = await newBrowser(browser);
  const start = await attacker.request.get('/auth/oauth/github', { maxRedirects: 0 });
  const params = github.approve(start.headers()['location'] ?? '', who);

  // ...and gets the victim to open the callback. The state cookie is not there.
  await page.goto(`/auth/oauth/github/callback?${params}`);
  await page.waitForURL('/login?error=oauth_failed');
  expect(await signedInAs(page)).toBeNull();
  await attacker.close();
});

test('does not sign in to a password account through an unlinked GitHub with its address', async ({
  browser,
  page,
}) => {
  const email = await newAccount(page, 'owner');
  const intruder = await newBrowser(browser);
  const intruderPage = await intruder.newPage();
  const who = nextSubject();

  // The address is not confirmed by its owner here, so nothing links by address.
  github.person(who, email);
  github.consentAs(who);
  await intruderPage.goto('/auth/oauth/github');
  await intruderPage.waitForURL(/\/login\?error=/u);
  expect(await signedInAs(intruderPage)).toBeNull();
  await intruder.close();
});

test('links GitHub to a password account, signs in with it, and unlinks it', async ({
  browser,
  page,
}) => {
  const email = await newAccount(page, 'linker');
  const who = nextSubject();

  const atGitHub = uniqueEmail('linker-at-github');

  // Another address at GitHub: a link is by the signed-in session, not by address.
  github.person(who, atGitHub);
  github.consentAs(who);

  // GitHub links only to an account whose address is confirmed: clicking Link
  // shows the `email_unverified` refusal and keeps the user on /account.
  const linkForm = page.getByRole('form', { name: 'Link GitHub' });

  await linkForm.getByRole('button', { name: 'Link GitHub' }).click();

  await expect(linkForm.getByRole('alert')).toHaveText(
    'Confirm your email address in the Email address section above, then try again.',
  );

  await expect(page).toHaveURL('/account');

  await verifyAddress(page, email);
  await page.goto('/account');
  await expect(page.getByTestId('github-status')).toHaveText('Not linked');

  // Signed in a moment ago, so the password proof is fresh. The action sends
  // the browser to GitHub, and GitHub's callback back to the account page.
  await page.getByRole('form', { name: 'Link GitHub' }).getByRole('button').click();
  await expect(page.getByTestId('github-status')).toContainText('Linked');
  expect(await signedInAs(page)).toBe(email);

  // GitHub now signs in to this account, in a browser with no session.
  const other = await newBrowser(browser);
  const otherPage = await other.newPage();

  github.consentAs(who);
  await otherPage.goto('/auth/oauth/github');
  await otherPage.waitForURL('/account');
  expect(await signedInAs(otherPage)).toBe(email);

  // With the password still there, unlinking is allowed.
  await page.reload();
  await page.getByRole('form', { name: 'Unlink GitHub' }).getByRole('button').click();
  await expect(page.getByTestId('github-status')).toHaveText('Not linked');

  // And GitHub no longer reaches the account: the same GitHub user now signs
  // up an account of its own, on the address GitHub vouches for.
  await otherPage.getByRole('form', { name: 'Sign out', exact: true }).getByRole('button').click();
  await otherPage.waitForURL('/login?notice=signed-out');
  await otherPage.goto('/auth/oauth/github');
  await otherPage.waitForURL('/account');
  expect(await signedInAs(otherPage)).toBe(atGitHub);

  // The password still signs in to the first account.
  await otherPage.getByRole('form', { name: 'Sign out', exact: true }).getByRole('button').click();
  await otherPage.waitForURL('/login?notice=signed-out');
  await signIn(otherPage, email);
  expect(await signedInAs(otherPage)).toBe(email);
  await other.close();
});

test('the server refuses to link GitHub for an unconfirmed address or a stale password proof', async ({
  page,
}) => {
  const email = await newAccount(page, 'link-refused');

  const link = (): ReturnType<typeof postAction> =>
    postAction(page, 'src/app/account/actions.ts', 'linkGitHub');

  // An unconfirmed account sees the `email_unverified` refusal when clicking Link,
  // and posting the action directly starts no flow either (no redirect to GitHub).
  const unconfirmedForm = page.getByRole('form', { name: 'Link GitHub' });

  await unconfirmedForm.getByRole('button', { name: 'Link GitHub' }).click();

  await expect(unconfirmedForm.getByRole('alert')).toHaveText(
    'Confirm your email address in the Email address section above, then try again.',
  );

  await expect(page).toHaveURL('/account');

  const unconfirmed = await link();

  expect(unconfirmed.status()).toBe(200);
  expect(unconfirmed.headers()['location']).toBeUndefined();

  // Confirmed now, but the password proof is 11 minutes old (the limit is 10).
  await verifyAddress(page, email);
  await ageProof(page, 11);

  const stale = await link();

  expect(stale.status()).toBe(200);
  expect(stale.headers()['location']).toBeUndefined();

  // Submitting the Link GitHub form on the account page with the stale proof
  // renders the fresh-auth sentence, so a CSRF refusal cannot pass for it.
  await page.goto('/account');

  const linkForm = page.getByRole('form', { name: 'Link GitHub' });

  await linkForm.getByRole('button', { name: 'Link GitHub' }).click();

  await expect(linkForm.getByRole('alert')).toHaveText(
    'Confirm your password first, then try again.',
  );

  await expect(page).toHaveURL('/account');

  // The control: a fresh proof, and the same post is sent on to GitHub.
  const proof = page.getByRole('form', { name: 'Confirm your password' });

  await proof.getByLabel('Password', { exact: true }).fill(PASSWORD);
  await proof.getByRole('button', { name: 'Confirm' }).click();
  await expect(proof).toBeHidden();

  const fresh = await link();

  expect(fresh.status()).toBe(303);

  // The stand-in's authorize page, not GitHub's: that is where the app sends the browser.
  const target = new URL(fresh.headers()['location'] ?? '');

  expect(`${target.origin}${target.pathname}`).toBe(`${GITHUB_ORIGIN}/login/oauth/authorize`);

  // Reload to read the server's state after the direct posts: nothing was linked.
  await page.reload();
  await expect(page.getByTestId('github-status')).toHaveText('Not linked');
});
