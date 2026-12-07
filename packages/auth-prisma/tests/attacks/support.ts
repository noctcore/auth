// Shared pieces of the Postgres store attack tests.
import { uniqueId } from '@noctcore/auth/testing';
import { systemClock, type StoredSession } from '@noctcore/auth';
import type { PrismaRawClient, PrismaSessionClient } from '../../src';

export { databaseUrl, postgresClient } from '../postgres';

export function sampleSession(overrides: Partial<StoredSession> = {}): StoredSession {
  const now = systemClock.now();

  return {
    id: uniqueId('sid'),
    userId: uniqueId('user'),
    createdAt: now,
    authenticatedAt: now,
    lastActiveAt: now,
    expiresAt: now + 60_000,
    idleTimeoutMs: 30 * 60_000,
    epoch: 0,
    rememberMe: false,
    persistentCookie: false,
    ip: '203.0.113.7',
    userAgent: 'attack',
    attributes: {},
    ...overrides,
  };
}

/**
 * Resolves once a connection named `applicationName` (one the test opened
 * with `postgresClient(undefined, applicationName)`) is waiting on a row lock
 * in a statement that contains `statement`: the moment a race is set up, read
 * from the server instead of guessed with a timer. The name keeps any other
 * connection on the database from answering for it.
 */
export async function waitForLockWaiter(
  observer: PrismaRawClient,
  applicationName: string,
  statement: string,
): Promise<void> {
  const pattern = `%${statement}%`;

  for (let attempt = 0; attempt < 500; attempt++) {
    const rows = await observer.$queryRaw<{ waiting: number }[]>`
      SELECT count(*)::int AS "waiting" FROM pg_stat_activity
      WHERE "application_name" = ${applicationName}
        AND "wait_event_type" = 'Lock'
        AND "query" LIKE ${pattern}`;

    if ((rows[0]?.waiting ?? 0) > 0) return;

    await new Promise((resolve) => setTimeout(resolve, 5));
  }

  throw new Error(`no connection waited on a lock in: ${statement}`);
}

/**
 * A session client over a transaction's client, for the one-statement
 * methods (`get`, `touch`, `delete`): inside one transaction `now()` stands
 * still, which puts a row exactly at the expiry boundary.
 */
export function inTransaction(tx: PrismaRawClient): PrismaSessionClient {
  return {
    $queryRaw: tx.$queryRaw.bind(tx),
    $executeRaw: tx.$executeRaw.bind(tx),
    $transaction: () => Promise.reject(new Error('no nested transactions in this test')),
  };
}
