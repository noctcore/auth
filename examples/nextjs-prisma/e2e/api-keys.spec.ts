// An API key made on the account page, shown once, used by the kit's script
// (scripts/whoami.ts) the way a CLI would, and refused once revoked.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { expect, test } from './fixtures';
import { APP_ORIGIN } from './settings';
import { newAccount } from './support';

const run = promisify(execFile);

/** Runs scripts/whoami.ts with this key (tsx is on PATH under the package script): its exit code and JSON. */
async function whoami(key: string): Promise<{ exit: number; status: number; body: unknown }> {
  const done = await run('tsx', ['scripts/whoami.ts'], {
    shell: process.platform === 'win32',
    env: { ...process.env, API_KEY: key, APP_ORIGIN },
  }).then(
    (result) => ({ exit: 0, stdout: result.stdout }),
    (error: { code: number; stdout: string }) => ({ exit: error.code, stdout: error.stdout }),
  );

  const { status, body } = JSON.parse(done.stdout) as { status: number; body: unknown };

  return { exit: done.exit, status, body };
}

test('makes a key, shows it once, calls the API with it, and revokes it', async ({ page }) => {
  const email = await newAccount(page, 'keys');
  const block = page.getByRole('region', { name: 'API keys' });
  const make = block.getByRole('form', { name: 'Make a key' });

  await make.getByLabel('Name').fill('laptop script');
  await make.getByLabel('Expires after').selectOption('7d');
  await make.getByRole('button', { name: 'Make a key' }).click();

  const shown = block.getByTestId('api-key');
  const key = await shown.innerText();

  expect(key).toMatch(/^nxk_[0-9a-f]{24}_/u);

  // The list names it by its public start, never the secret.
  const listed = block.getByRole('list', { name: 'API keys' }).getByRole('listitem');

  await expect(listed).toHaveCount(1);
  await expect(listed).toContainText('laptop script');
  await expect(listed).toContainText('account:read');
  expect(await listed.innerText()).not.toContain(key.split('_')[2] ?? key);

  // Once: a reload shows the list and not the key.
  await page.reload();
  await expect(block.getByTestId('api-key')).toHaveCount(0);
  expect(await page.content()).not.toContain(key);

  const answer = await whoami(key);

  expect(answer).toMatchObject({
    exit: 0,
    status: 200,
    body: { email, emailVerified: false, key: { name: 'laptop script', scopes: ['account:read'] } },
  });

  // No cookies and no CSRF token: the key alone, and a wrong one is refused.
  expect((await whoami(`${key.slice(0, -2)}xx`)).status).toBe(401);
  expect((await page.request.get('/api/v1/account')).status()).toBe(401);

  await block.getByRole('form', { name: 'Revoke laptop script' }).getByRole('button').click();
  await expect(block.getByText('No keys yet.')).toBeVisible();
  expect(await whoami(key)).toMatchObject({ exit: 1, status: 401 });
});

test('a key without the scope of the route is refused by it', async ({ page }) => {
  await newAccount(page, 'keys-none');

  const block = page.getByRole('region', { name: 'API keys' });
  const make = block.getByRole('form', { name: 'Make a key' });

  await make.getByLabel('Name').fill('no scopes');
  await make.getByLabel('account:read').uncheck();
  await make.getByRole('button', { name: 'Make a key' }).click();

  const key = await block.getByTestId('api-key').innerText();

  // A valid key, but not for this route: 403, not 401.
  expect(await whoami(key)).toMatchObject({ exit: 1, status: 403 });
});
