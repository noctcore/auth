// A122: guessing passwords while the database behind the Postgres counter
// store is unreachable.
//
// With the throttle's counters in Postgres, an outage (or a database the
// attacker overloads until it stops answering) must not turn into unlimited
// guesses. A store that answered "no count" or a zero window when its
// statement failed would read as "under the limit".
//
// Stopped by: auth-prisma src/counter-store.ts (every method is one awaited
//   statement and lets its rejection through, catching nothing); core
//   throttle/throttle.ts (a counter that throws fails closed: the login
//   rejects before the password is checked).
// Learn: Brute force and lockout (/auth/learn/brute-force-and-lockout/)
import { createServer } from 'node:net';
import { PrismaPg } from '@prisma/adapter-pg';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { createAuth, type NormalizedEmail } from '@noctcore/auth';
import { memoryStores, plainHasher } from '@noctcore/auth/testing';
import { PrismaCounterStore } from '../../src';
import { PrismaClient } from '../generated/prisma/client';

async function closedPort(): Promise<number> {
  const server = createServer();

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));

  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;

  await new Promise((resolve) => server.close(resolve));

  return port;
}

describe('A122 guessing while the counter database is down', async () => {
  const unreachable = new PrismaClient({
    adapter: new PrismaPg({
      connectionString: `postgresql://auth:auth@127.0.0.1:${await closedPort()}/auth`,
      connectionTimeoutMillis: 2_000,
    }),
  });

  afterAll(async () => {
    await unreachable.$disconnect();
  });

  const counters = new PrismaCounterStore({ client: unreachable });

  it('rejects every counter call instead of answering under the limit', async () => {
    await expect(counters.increment('k', 60_000)).rejects.toThrow();
    await expect(counters.get('k')).rejects.toThrow();
    await expect(counters.set('k', 1, 60_000)).rejects.toThrow();
    await expect(counters.decrement('k')).rejects.toThrow();
    await expect(counters.reset('k')).rejects.toThrow();
  });

  it('fails the login closed: no password check, no session', async () => {
    const stores = memoryStores();
    const hasher = plainHasher();

    const base = {
      password: { hasher },
      mailer: { send: async () => undefined },
      secret: 'postgres-outage-secret-at-least-32-bytes-long',
      urls: { resetPassword: (t: string) => t },
    };

    const email = 'victim@example.com' as NormalizedEmail;
    const password = 'correct horse battery staple';
    const healthy = createAuth({ allowTestHelpers: true, ...base, stores });

    expect((await healthy.register({ email, password, meta: { ip: '203.0.113.7' } })).ok).toBe(
      true,
    );

    const down = createAuth({ allowTestHelpers: true, ...base, stores: { ...stores, counters } });
    const verify = vi.spyOn(hasher, 'verify');

    for (const guess of ['wrong-1', 'wrong-2', password]) {
      await expect(
        down.login({ email, password: guess, meta: { ip: '198.51.100.9' } }),
      ).rejects.toThrow();
    }

    expect(verify).not.toHaveBeenCalled();

    const user = await stores.users.findCredentialByEmail(email);

    expect(await stores.sessions.listByUser(user?.id ?? '')).toEqual([]);
  });
});
