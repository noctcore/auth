// What the specs share: unique accounts, the UI steps, the mails from the
// outbox and the Server Action ids from the build.
import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { expect, type BrowserContext, type Page } from '@playwright/test';
import { OUTBOX } from './settings';
import { totp } from './totp';

export const PASSWORD = 'correct horse battery staple';

/** A fresh address per test, so tests never share an account or a rate limit. */
export const uniqueEmail = (tag: string): string => `${tag}-${randomUUID()}@example.com`;

/** `path` on the default app, or on `origin` when a spec names the link-mode one. */
export const at = (origin: string, path: string): string => `${origin}${path}`;

export async function register(
  page: Page,
  email: string,
  password = PASSWORD,
  origin = '',
): Promise<void> {
  await page.goto(at(origin, '/register'));

  const form = page.getByRole('form', { name: 'Register' });

  await form.getByLabel('Email').fill(email);
  await form.getByLabel('Password').fill(password);
  await form.getByRole('button', { name: 'Create account' }).click();
  await expect(form.getByRole('status')).toContainText('sign in');
}

/** Fills and sends the sign-in form; what comes next is the caller's to check. */
export async function fillSignIn(
  page: Page,
  email: string,
  password = PASSWORD,
  origin = '',
): Promise<void> {
  await page.goto(at(origin, '/login'));

  const form = page.getByRole('form', { name: 'Sign in' });

  await form.getByLabel('Email').fill(email);
  await form.getByLabel('Password').fill(password);
  await form.getByRole('button', { name: 'Sign in' }).click();
}

export async function signIn(
  page: Page,
  email: string,
  password = PASSWORD,
  origin = '',
): Promise<void> {
  await fillSignIn(page, email, password, origin);
  await page.waitForURL(at(origin, '/account'));
}

/** Registers and signs in a new account in this page's browser. */
export async function newAccount(page: Page, tag: string, origin = ''): Promise<string> {
  const email = uniqueEmail(tag);

  await register(page, email, PASSWORD, origin);
  await signIn(page, email, PASSWORD, origin);

  return email;
}

/** Signs out from the top bar and waits for the sign-in page. */
export async function signOut(page: Page): Promise<void> {
  await page
    .getByRole('navigation', { name: 'Account' })
    .getByRole('button', { name: 'Sign out' })
    .click();

  // Wait for the sign-out to land: navigating at once could abort it.
  await expect(page.getByRole('heading', { level: 1, name: 'Sign in' })).toBeVisible();
}

/** Confirms the address with the mailed code from the account page. */
export async function confirmEmail(page: Page, email: string): Promise<void> {
  const block = page.getByRole('region', { name: 'Email address' });

  // The one registering sent, then the one this click sends, which replaces it.
  await mailTo(email, 'verify-email');
  await block.getByRole('button', { name: 'Send a code' }).click();

  const { code } = await mailTo(email, 'verify-email', 1);
  const form = block.getByRole('form', { name: 'Confirm with the code' });

  await form.getByLabel('Code from the mail').fill(code ?? '');
  await form.getByRole('button', { name: 'Confirm address' }).click();
  await expect(block.getByText('Confirmed', { exact: true })).toBeVisible();
}

/** A cookie's value in this browser, or null. */
export async function cookie(context: BrowserContext, name: string): Promise<string | null> {
  return (await context.cookies()).find((each) => each.name === name)?.value ?? null;
}

/** The store key of a session: the SHA-256 of its cookie token. */
export const sessionId = (token: string): string =>
  createHash('sha256').update(token).digest('hex');

interface Mail {
  readonly type: string;
  readonly to: string;
  readonly url?: string;
  readonly code?: string;
}

async function mails(email: string, type: string): Promise<Mail[]> {
  const lines = (await readFile(OUTBOX, 'utf8').catch(() => '')).split('\n');

  return lines
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line) as Mail)
    .filter((mail) => mail.type === type && mail.to === email);
}

/** The newest mail of a type to this address, once the mailer has written more than `after` of them. */
export async function mailTo(email: string, type: string, after = 0): Promise<Mail> {
  let found: Mail[] = [];

  await expect
    .poll(async () => {
      found = await mails(email, type);

      return found.length;
    })
    .toBeGreaterThan(after);

  return found.at(-1) as Mail;
}

/** The reset link mailed to this address, once the mailer has written it. */
export async function resetLink(email: string): Promise<string> {
  return (await mailTo(email, 'password-reset')).url ?? '';
}

/** The id Next.js gave a Server Action in this build, from its server reference manifest. */
export function actionId(file: string, name: string): string {
  const manifest = JSON.parse(
    readFileSync(
      new URL('../.next/server/server-reference-manifest.json', import.meta.url),
      'utf8',
    ),
  ) as { node: Record<string, { filename: string; exportedName: string }> };

  const found = Object.entries(manifest.node).find(
    ([, entry]) => entry.filename.endsWith(file) && entry.exportedName === name,
  );

  if (!found) throw new Error(`No Server Action ${name} in ${file}`);

  return found[0];
}

/** Whether this browser's session cookie is still accepted, asked of the guarded Route Handler. */
export async function signedInAs(page: Page, origin = ''): Promise<string | null> {
  const response = await page.request.get(at(origin, '/api/me'));

  if (response.status() !== 200) return null;

  return ((await response.json()) as { email: string }).email;
}

/** What the browser keeps in Web Storage: no token ever goes there. */
export function webStorage(page: Page): Promise<string> {
  return page.evaluate(() => JSON.stringify(localStorage) + JSON.stringify(sessionStorage));
}

/**
 * Turns on two-step sign-in from the account page with a fresh session, the
 * way a person with the app does: the key, the first code, the recovery
 * codes saved. Returns the key and the codes.
 */
export async function enrollTotp(page: Page): Promise<{ secret: string; recoveryCodes: string[] }> {
  const block = page.getByRole('region', { name: 'Two-step sign-in' });

  await block.getByRole('button', { name: 'Set up two-step sign-in' }).click();

  const secret = (await block.getByTestId('totp-secret').innerText()).replace(/\s/gu, '');
  const turnOn = block.getByRole('form', { name: 'Turn on two-step sign-in' });
  const enrollmentCode = totp(secret, Date.now());

  await turnOn
    .getByLabel('Code the app shows')
    .fill(`${enrollmentCode.slice(0, 3)} ${enrollmentCode.slice(3)}`);

  await turnOn.getByRole('button', { name: 'Turn on' }).click();

  const list = block.getByTestId('recovery-codes').getByRole('listitem');

  await expect(list).toHaveCount(10);

  const recoveryCodes = await list.allInnerTexts();

  await block.getByRole('button', { name: 'I have saved them' }).click();
  await expect(block.getByText('10 recovery codes left.')).toBeVisible();

  return { secret, recoveryCodes };
}
