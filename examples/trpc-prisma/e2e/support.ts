// What the specs share: unique accounts, the UI steps and the mail outbox.
import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { expect, type Page } from '@playwright/test';
import { OUTBOX } from './settings';

export const PASSWORD = 'correct horse battery staple';

/** A fresh address per test, so tests never share an account or a rate limit. */
export const uniqueEmail = (tag: string): string => `${tag}-${randomUUID()}@example.com`;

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

/**
 * The newest mail of a type to this address, once the mailer has written
 * more than `after` of them. Registering already mails a verification, and a
 * new one replaces it, so the specs wait for the second.
 */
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

/** `path` on the page's server: the link-mode app unless `origin` names the code-mode one. */
const at = (origin: string | undefined, path: string): string =>
  origin === undefined ? path : `${origin}${path}`;

export async function register(
  page: Page,
  email: string,
  options: { origin?: string; password?: string } = {},
): Promise<void> {
  await page.goto(at(options.origin, '/register'));

  const form = page.getByRole('form', { name: 'Create account' });

  await form.getByLabel('Email').fill(email);
  await form.getByLabel('Password', { exact: true }).fill(options.password ?? PASSWORD);
  await form.getByRole('button', { name: 'Create account' }).click();
  await expect(page.getByRole('status').filter({ hasText: 'you can sign in' })).toBeVisible();
}

export async function signIn(
  page: Page,
  email: string,
  options: { origin?: string; password?: string } = {},
): Promise<void> {
  await page.goto(at(options.origin, '/sign-in'));
  await fillSignIn(page, email, options.password);
  await expect(page.getByRole('heading', { level: 1, name: 'Your account' })).toBeVisible();
}

/** Fills and sends the sign-in form on the page already open. */
export async function fillSignIn(page: Page, email: string, password = PASSWORD): Promise<void> {
  const form = page.getByRole('form', { name: 'Sign in' });

  await form.getByLabel('Email').fill(email);
  await form.getByLabel('Password', { exact: true }).fill(password);
  await form.getByRole('button', { name: 'Sign in' }).click();
}

/** Registers and signs in a new account in this page's browser. */
export async function newAccount(
  page: Page,
  tag: string,
  options: { origin?: string } = {},
): Promise<string> {
  const email = uniqueEmail(tag);

  await register(page, email, options);
  await signIn(page, email, options);

  return email;
}

/** Whether this browser's session is accepted, asked of the `me` query. */
export async function signedIn(page: Page, origin?: string): Promise<boolean> {
  const response = await page.request.get(at(origin, '/trpc/me'));

  return response.status() === 200;
}

/** Everything the page stored in Web Storage. The kit stores nothing there. */
export function webStorage(page: Page): Promise<string> {
  return page.evaluate(
    () => JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }),
  );
}
