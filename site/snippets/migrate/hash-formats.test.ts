import assert from 'node:assert/strict';
import { pbkdf2Sync, randomBytes, scryptSync } from 'node:crypto';
import { test } from 'node:test';
import {
  fromBcrypt,
  fromBetterAuth,
  fromMixedTable,
  fromPbkdf2,
  fromPepperedBcrypt,
  fromScrypt,
} from './hash-formats.ts';

const password = 'correct horse battery staple';
const salt = randomBytes(16);
const b64 = (bytes: Buffer) => bytes.toString('base64').replace(/=+$/u, '');

// Made with node:crypto, the way each source system writes them.
const django = `pbkdf2_sha256$1000$${salt.toString('hex').slice(0, 22)}$${pbkdf2Sync(password, salt.toString('hex').slice(0, 22), 1000, 32, 'sha256').toString('base64')}`;
const passlibScrypt = `$scrypt$ln=10,r=8,p=1$${b64(salt)}$${b64(scryptSync(password, salt, 32, { N: 1024, r: 8, p: 1 }))}`;
const betterAuthSalt = salt.toString('hex');
const betterAuth = `${betterAuthSalt}:${scryptSync(password.normalize('NFKC'), betterAuthSalt, 64, { N: 16384, r: 16, p: 1, maxmem: 64 * 1024 * 1024 }).toString('hex')}`;
// crypt_blowfish's own test vector for the password "U*U".
const bcrypt = '$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW';
// bcrypt over hex(HMAC-SHA-256(pepper, "correct horse")), made with Python's hmac and pyca/bcrypt.
const peppered = '$2b$04$TL9UQXa/vlTd1ZkxScwlr.RhumGtrL0p41WpBto1E8B6SNXI4N/Ja';

test('each hasher reads its format and asks for a rehash', async () => {
  const cases = [
    [fromBcrypt, bcrypt, 'U*U'],
    [fromPbkdf2, django, password],
    [fromScrypt, passlibScrypt, password],
    [fromBetterAuth, betterAuth, password],
    [fromPepperedBcrypt("an old app's pepper"), peppered, 'correct horse'],
  ] as const;

  for (const [hasher, stored, plain] of cases) {
    assert.equal(await hasher.verify(stored, plain), true, stored);
    assert.equal(await hasher.verify(stored, `${plain}!`), false, stored);
    assert.equal(hasher.needsRehash(stored), true, stored);
  }
});

test('a mixed table reads each format, and a format it does not know is refused', async () => {
  assert.equal(await fromMixedTable.verify(bcrypt, 'U*U'), true);
  assert.equal(await fromMixedTable.verify(django, password), true);
  assert.equal(await fromMixedTable.verify(passlibScrypt, password), true);
  assert.equal(await fromMixedTable.verify(`md5$${salt.toString('hex')}`, password), false);
});
