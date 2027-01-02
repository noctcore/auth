import assert from 'node:assert/strict';
import { pbkdf2Sync, randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { createAuth } from '@noctcore/auth';
import { memoryStores, recordingMailer } from '@noctcore/auth/testing';
import { hasher } from './hasher.ts';

const meta = { ip: '127.0.0.1' };
const password = 'correct horse battery staple';

/** A hash as Django's PBKDF2PasswordHasher stores it, made here with node:crypto. */
function oldHash(plain: string): string {
  const salt = randomBytes(16).toString('hex').slice(0, 22);
  const hash = pbkdf2Sync(plain, salt, 1_000, 32, 'sha256');

  return `pbkdf2_sha256$1000$${salt}$${hash.toString('base64')}`;
}

test('an old hash verifies, a wrong password and a damaged hash do not, and none throws', async () => {
  const stored = oldHash(password);

  assert.equal(await hasher.verify(stored, password), true);
  assert.equal(await hasher.verify(stored, 'another long passphrase'), false);
  assert.equal(await hasher.verify('pbkdf2_sha256$1000$zz$zz', password), false);
  assert.equal(hasher.needsRehash(stored), true);
});

test('a corrupt old row is a refusal, never a throw', async () => {
  const [, iterations, salt, hash] = oldHash(password).split('$') as [string, string, string, string];
  const rows = [
    `pbkdf2_sha256$0$${salt}$${hash}`,
    `pbkdf2_sha256$01000$${salt}$${hash}`,
    `pbkdf2_sha256$${iterations}$${salt}.$${hash}`,
    `pbkdf2_sha256$${iterations}$${salt}$${hash.slice(0, -2)}`,
    `pbkdf2_sha1$${iterations}$${salt}$${hash}`,
    `PBKDF2_SHA256$${iterations}$${salt}$${hash}`,
    'pbkdf2_sha256$',
    '',
  ];

  for (const stored of rows) {
    assert.equal(await hasher.verify(stored, password), false, stored);
    assert.equal(hasher.needsRehash(stored), true, stored);
  }
});

test('the next sign-in rewrites an old hash as Argon2id, and a wrong password leaves it alone', async () => {
  const stores = memoryStores();
  const auth = createAuth({
    stores,
    password: { hasher, breachCheck: false },
    session: { cookie: { secure: false } },
    secret: 'test-auth-secret-that-is-32-bytes-or-more',
    urls: { resetPassword: (token) => `http://localhost/reset#${token}` },
    mailer: recordingMailer(),
    allowTestHelpers: true,
  });
  const stored = oldHash(password);
  const email = auth.normalizeEmail('ada@example.com');

  assert.ok(email);

  const user = await stores.users.create({ email, passwordHash: stored });

  assert.ok(user);

  const wrong = await auth.login({ email: 'ada@example.com', password: 'not the password', meta });

  assert.equal(wrong.ok, false);
  assert.equal((await stores.users.findCredentialById(user.id))?.passwordHash, stored);

  const right = await auth.login({ email: 'ada@example.com', password, meta });

  assert.equal(right.ok, true);

  const after = (await stores.users.findCredentialById(user.id))?.passwordHash ?? '';

  assert.match(after, /^\$argon2id\$/u);
  assert.equal(hasher.needsRehash(after), false);
  assert.equal(await hasher.verify(after, password), true);
});
