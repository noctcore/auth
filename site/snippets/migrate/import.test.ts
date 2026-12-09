import assert from 'node:assert/strict';
import { test } from 'node:test';
import { normalizeEmail } from '@noctcore/auth';
import { memoryStores, MemoryProviderAccountStore } from '@noctcore/auth/testing';
import { importProviderAccount } from './import-provider-accounts.ts';
import { importUsers, planImport, type ExportedUser } from './import-users.ts';

const rows: ExportedUser[] = [
  { sourceId: 'a', email: 'Ada@Example.com', emailVerified: true, passwordHash: 'pbkdf2$old' },
  { sourceId: 'b', email: 'ada@example.com', emailVerified: false, passwordHash: null },
  { sourceId: 'c', email: 'grace@exämple.com', emailVerified: true, passwordHash: null },
  { sourceId: 'd', email: 'linus@example.com', emailVerified: false, passwordHash: null },
];

test('the plan puts every row in one list: importable, refused or duplicate', () => {
  const plan = planImport(rows, normalizeEmail);

  assert.deepEqual(
    plan.importable.map((p) => p.row.sourceId),
    ['a', 'd'],
  );
  assert.deepEqual(
    plan.refused.map((r) => r.sourceId),
    ['c'],
  );
  assert.deepEqual(
    plan.duplicates.map((r) => r.sourceId),
    ['b'],
  );
});

test('the import keeps the old hash, carries only a true verified flag and skips a taken address', async () => {
  const { users } = memoryStores();
  const plan = planImport(rows, normalizeEmail);
  const first = await importUsers(users, plan.importable);

  const ada = await users.findCredentialById(first.ids.get('a') ?? '');
  const linus = await users.findCredentialById(first.ids.get('d') ?? '');

  assert.equal(ada?.passwordHash, 'pbkdf2$old');
  assert.equal(ada?.emailVerified, true);
  assert.equal(linus?.passwordHash, null);
  assert.equal(linus?.emailVerified, false);

  const again = await importUsers(users, plan.importable);

  assert.equal(again.ids.size, 0);
  assert.equal(again.taken.length, 2);
});

test('a provider account links once per subject and once per user and provider', async () => {
  const accounts = new MemoryProviderAccountStore();
  const row = { userId: 'u1', provider: 'google', subject: '1234', linkedAt: 1 };

  assert.equal(await importProviderAccount(accounts, 'https://accounts.google.com', row), true);
  assert.equal(await importProviderAccount(accounts, 'https://accounts.google.com', row), false);
  // Another user cannot take a subject that is linked already.
  assert.equal(await importProviderAccount(accounts, null, { ...row, userId: 'u2' }), false);
  // The same user cannot hold a second account at one provider.
  assert.equal(await importProviderAccount(accounts, null, { ...row, subject: '5678' }), false);
  // A different provider is a different account.
  assert.equal(
    await importProviderAccount(accounts, null, { ...row, provider: 'github', subject: '9' }),
    true,
  );

  const stored = await accounts.find('google', '1234');

  assert.equal(stored?.issuer, 'https://accounts.google.com');
  assert.equal(stored?.accessToken, null);
});
