// What the specs share: unique accounts, the UI steps, the reset link from
// the outbox and the Server Action ids from the build.
import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { expect, type BrowserContext, type Page } from '@playwright/test';
import { OUTBOX } from './settings';

export const PASSWORD = 'correct horse battery staple';

/** A fresh address per test, so tests never share an account or a rate limit. */
export const uniqueEmail = (tag: string): string => `${tag}-${randomUUID()}@example.com`;

export async function register(page: Page, email: string, password = PASSWORD): Promise<void> {
  await page.goto('/register');

  const form = page.getByRole('form', { name: 'Register' });

  await form.getByLabel('Email').fill(email);
  await form.getByLabel('Password').fill(password);
  await form.getByRole('button', { name: 'Create account' }).click();
  await expect(form.getByRole('status')).toContainText('sign in');
}

export async function signIn(page: Page, email: string, password = PASSWORD): Promise<void> {
  await page.goto('/login');

  const form = page.getByRole('form', { name: 'Sign in' });

  await form.getByLabel('Email').fill(email);
  await form.getByLabel('Password').fill(password);
  await form.getByRole('button', { name: 'Sign in' }).click();
  await page.waitForURL('/account');
}

/** Registers and signs in a new account in this page's browser. */
export async function newAccount(page: Page, tag: string): Promise<string> {
  const email = uniqueEmail(tag);

  await register(page, email);
  await signIn(page, email);

  return email;
}

/** A cookie's value in this browser, or null. */
export async function cookie(context: BrowserContext, name: string): Promise<string | null> {
  return (await context.cookies()).find((each) => each.name === name)?.value ?? null;
}

/** The store key of a session: the SHA-256 of its cookie token. */
export const sessionId = (token: string): string =>
  createHash('sha256').update(token).digest('hex');

/** The reset link mailed to this address, once the mailer has written it. */
export async function resetLink(email: string): Promise<string> {
  let link: string | undefined;

  await expect
    .poll(async () => {
      const lines = (await readFile(OUTBOX, 'utf8').catch(() => '')).split('\n');

      link = lines
        .filter((line) => line.length > 0)
        .map((line) => JSON.parse(line) as { type: string; to: string; url?: string })
        .filter((mail) => mail.type === 'password-reset' && mail.to === email)
        .at(-1)?.url;

      return link;
    })
    .toBeDefined();

  return link as string;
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
export async function signedInAs(page: Page): Promise<string | null> {
  const response = await page.request.get('/api/me');

  if (response.status() !== 200) return null;

  return ((await response.json()) as { email: string }).email;
}
