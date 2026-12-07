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
