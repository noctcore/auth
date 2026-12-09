// What the specs share: unique accounts, the UI steps, the mailed links from
// the outbox and the Server Action ids from the build.
import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { expect, type APIResponse, type BrowserContext, type Page } from '@playwright/test';
import { createDatabase } from '../src/lib/db';
import { APP_ORIGIN, OUTBOX } from './settings';

export const PASSWORD = 'correct horse battery staple';

/** A fresh address per test, so tests never share an account or a rate limit. */
export const uniqueEmail = (tag: string): string => `${tag}-${randomUUID()}@example.com`;

export async function register(page: Page, email: string, password = PASSWORD): Promise<void> {
  await page.goto('/register');

  const form = page.getByRole('form', { name: 'Create an account' });

  await form.getByLabel('Email', { exact: true }).fill(email);
  await form.getByLabel('Password', { exact: true }).fill(password);
  await form.getByRole('button', { name: 'Create account' }).click();
  await expect(page.getByRole('status').filter({ hasText: 'Check your inbox' })).toBeVisible();
}

export async function signIn(page: Page, email: string, password = PASSWORD): Promise<void> {
  await page.goto('/login');

  const form = page.getByRole('form', { name: 'Sign in' });

  await form.getByLabel('Email', { exact: true }).fill(email);
  await form.getByLabel('Password', { exact: true }).fill(password);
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

/** Confirms this account's address through the link mailed at sign-up, in this signed-in page. */
export async function verifyAddress(page: Page, email: string): Promise<void> {
  await page.goto(await mailedLink('verify-email', email));
  await page.getByRole('button', { name: 'Confirm my address' }).click();
  await expect(page.getByRole('status').filter({ hasText: 'session was renewed' })).toBeVisible();
}

/** A cookie's value in this browser, or null. */
export async function cookie(context: BrowserContext, name: string): Promise<string | null> {
  return (await context.cookies()).find((each) => each.name === name)?.value ?? null;
}

/** The store key of a session: the SHA-256 of its cookie token. */
export const sessionId = (token: string): string =>
  createHash('sha256').update(token).digest('hex');

/** The link in the last mail of `type` to this address, once the mailer has written it. */
export async function mailedLink(
  type: 'password-reset' | 'verify-email',
  email: string,
  after = 0,
): Promise<string> {
  let link: string | undefined;

  await expect
    .poll(async () => {
      const mails = (await readFile(OUTBOX, 'utf8').catch(() => ''))
        .split('\n')
        .filter((line) => line.length > 0)
        .map((line) => JSON.parse(line) as { type: string; to: string; url?: string })
        .filter((mail) => mail.type === type && mail.to === email);

      link = mails.length > after ? mails.at(-1)?.url : undefined;

      return link;
    })
    .toBeDefined();

  return link as string;
}

/** How many mails of `type` this address got so far. */
export async function mailCount(type: string, email: string): Promise<number> {
  return (await readFile(OUTBOX, 'utf8').catch(() => ''))
    .split('\n')
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line) as { type: string; to: string })
    .filter((mail) => mail.type === type && mail.to === email).length;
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

/**
 * Posts a Server Action of `file` the way a form without JavaScript does, with
 * this browser's cookies and CSRF token and the app's own Origin, and returns
 * the answer without following a redirect. This is how a forged or replayed
 * call reaches the server, whatever the page shows.
 */
export async function postAction(
  page: Page,
  file: string,
  name: string,
  path = '/account',
): Promise<APIResponse> {
  const token = (await cookie(page.context(), 'csrf')) ?? '';

  return page.request.post(path, {
    headers: { origin: APP_ORIGIN },
    multipart: { [`$ACTION_ID_${actionId(file, name)}`]: '', csrf_token: token },
    maxRedirects: 0,
  });
}

/** Moves this browser's last password proof `minutes` into the past, in the session store. */
export async function ageProof(page: Page, minutes: number): Promise<void> {
  const token = (await cookie(page.context(), 'session')) ?? '';

  const database = createDatabase(
    process.env['DATABASE_URL'] ?? 'postgresql://auth:auth@localhost:5440/auth',
  );

  try {
    const result = await database.pool.query(
      'UPDATE auth_session SET authenticated_at = authenticated_at - $1 WHERE id = $2',
      [minutes * 60_000, sessionId(token)],
    );

    expect(result.rowCount).toBe(1);
  } finally {
    await database.pool.end();
  }
}

/** Whether this browser's session cookie is still accepted, asked of the guarded Route Handler. */
export async function signedInAs(page: Page): Promise<string | null> {
  const response = await page.request.get('/api/me');

  if (response.status() !== 200) return null;

  return ((await response.json()) as { email: string }).email;
}
