// What a store's error carries when the database cannot be reached, on both
// real drivers. postgres.js decorates the error of every in-flight query, a
// refused connection included, with the query and its parameters, so a
// password write against a dead port would hand the new hash to whatever
// logs the error. The store's error, its cause and every property on either
// (enumerable or not) carry none of it.
import { createServer } from 'node:net';
import { afterAll, describe, expect, it } from 'vitest';
import type { NormalizedEmail } from '@noctcore/auth';
import { DrizzleTokenStore, DrizzleUserStore } from '../src';
import { databaseUrl, nodePostgres, postgresJs } from './support/database';
import { users } from './support/schema';

const HASH = '$argon2id$v=19$m=19456,t=2,p=1$outage-salt$outage-new-hash';
const EMAIL = 'outage-victim@example.com' as NormalizedEmail;
const TOKEN_HASH = 'outage-token-hash-0123456789abcdef';

async function closedPort(): Promise<number> {
  const server = createServer();

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));

  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;

  await new Promise((resolve) => server.close(resolve));

  return port;
}

/** Every string reachable from the error: own properties of any kind, causes, three levels deep. */
function everything(value: unknown, depth = 0, seen = new Set<unknown>()): string {
  if (value === null || value === undefined) return '';

  if (typeof value !== 'object' && typeof value !== 'function')
    return String(value as string | number | boolean | bigint | symbol);

  if (seen.has(value) || depth > 4) return '';

  seen.add(value);

  const parts: string[] = [];

  for (const key of Object.getOwnPropertyNames(value)) {
    const inner = (value as Record<string, unknown>)[key];

    parts.push(key, everything(inner, depth + 1, seen));
  }

  return parts.join(' ');
}

async function failure(run: () => Promise<unknown>): Promise<Error> {
  try {
    await run();
  } catch (error) {
    return error as Error;
  }

  throw new Error('the call did not fail');
}

describe.skipIf(!databaseUrl)('store errors during an outage', async () => {
  const port = await closedPort();
  const url = `postgresql://auth:auth@127.0.0.1:${port}/auth`;

  const drivers = [
    ['node-postgres', nodePostgres({ url })],
    ['postgres.js', postgresJs({ url })],
  ] as const;

  afterAll(async () => {
    await Promise.all(drivers.map(([, open]) => open.close()));
  });

  for (const [name, { db }] of drivers) {
    it(`${name}: a password write against a refused port lets out no hash, address or statement`, async () => {
      const store = new DrizzleUserStore({ db, table: users });

      const errors = [
        await failure(() => store.setPasswordHash('user-1', HASH, { expected: 'old-hash' })),
        await failure(() => store.create({ email: EMAIL, passwordHash: HASH })),
        await failure(() =>
          store.changeEmail('user-1', { from: EMAIL, to: EMAIL, clearPassword: true }),
        ),
        await failure(() => new DrizzleTokenStore({ db }).consume('password-reset', TOKEN_HASH)),
      ];

      for (const error of errors) {
        const text = everything(error);

        for (const leak of [
          HASH,
          'outage-new-hash',
          EMAIL,
          TOKEN_HASH,
          'old-hash',
          '"users"',
          '"password_hash"',
        ])
          expect(text).not.toContain(leak);

        const cause = error.cause as Record<string, unknown>;

        for (const key of ['query', 'parameters', 'args', 'types', 'params'])
          expect(Object.getOwnPropertyNames(cause)).not.toContain(key);

        // Why it failed is still there: the system fields, nothing else.
        expect(error.name).toBe('DrizzleAuthStoreError');
        expect(error.message).toMatch(/failed before the database answered$/u);
        expect(cause['name']).toBe('DrizzleDriverError');
        expect(cause['code']).toBe('ECONNREFUSED');
        expect(String(cause['message'])).toContain('ECONNREFUSED');
      }
    });
  }
});
