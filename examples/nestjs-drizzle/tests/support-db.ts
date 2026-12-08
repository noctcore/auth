// The integration tests' own view of the database: the services check, the
// signed-up accounts they make, and the rows they leave behind.
import { randomUUID } from 'node:crypto';
import type { INestApplication } from '@nestjs/common';
import type { RecordingMailer } from '@noctcore/auth/testing';
import { eq, inArray } from 'drizzle-orm';
import { expect, vi } from 'vitest';
import { createDatabase } from '../src/db';
import {
  authProviderAccountOwners,
  authProviderAccounts,
  authSessionEpochs,
  authSessions,
  authTokens,
  users,
} from '../src/schema';
import { Browser } from './support';

export const databaseUrl = process.env['DATABASE_URL'];

if (!databaseUrl && process.env['AUTH_REQUIRE_SERVICES'] === '1') {
  throw new Error('DATABASE_URL is required when AUTH_REQUIRE_SERVICES=1');
}

export const PASSWORD = 'correct horse battery staple';

/** A test database on DATABASE_URL, which deletes every account made through it on `close`. */
export function testDatabase() {
  const database = createDatabase(databaseUrl ?? '');
  const emails: string[] = [];

  return {
    ...database,
    /** A fresh address, removed again on `close`. */
    email(name: string): string {
      const email = `${name}-${randomUUID()}@example.com`;

      emails.push(email);

      return email;
    },
    async close(): Promise<void> {
      const rows = emails.length
        ? await database.db.select({ id: users.id }).from(users).where(inArray(users.email, emails))
        : [];

      const ids = rows.map((row) => row.id);

      if (ids.length) {
        await database.db.delete(authSessions).where(inArray(authSessions.userId, ids));
        await database.db.delete(authSessionEpochs).where(inArray(authSessionEpochs.userId, ids));
        await database.db.delete(authTokens).where(inArray(authTokens.userId, ids));

        await database.db
          .delete(authProviderAccounts)
          .where(inArray(authProviderAccounts.userId, ids));

        await database.db
          .delete(authProviderAccountOwners)
          .where(inArray(authProviderAccountOwners.userId, ids));

        await database.db.delete(users).where(inArray(users.id, ids));
      }

      await database.pool.end();
    },
    /** Sets the role column, as an admin tool of the app would. */
    async setRole(email: string, role: string): Promise<void> {
      await database.db.update(users).set({ role }).where(eq(users.email, email));
    },
  };
}

let ip = 0;

/** A browser from an address of its own, so no two tests share a per-IP limit. */
export function newBrowser(app: INestApplication): Browser {
  ip += 1;

  return new Browser(app, `198.51.100.${ip}`);
}

/** The code of the last verification mail, once the mailer has it (mail goes out in the background). */
export function verificationCode(mailer: RecordingMailer, email: string): Promise<string> {
  return vi.waitFor(() => {
    const sent = mailer.last('verify-email');

    expect(sent?.to).toBe(email);

    return sent?.code ?? '';
  });
}

/** The token in the fragment of the last reset link, once the mailer has it. */
export function resetToken(mailer: RecordingMailer, email: string): Promise<string> {
  return vi.waitFor(() => {
    const sent = mailer.last('password-reset');

    expect(sent?.to).toBe(email);

    const url = new URL(sent?.url ?? '');

    expect(url.pathname).toBe('/reset-password');

    return url.hash.slice(1);
  });
}

/** Registers `email`, signs in and verifies the address with the mailed code. */
export async function signUp(
  app: INestApplication,
  mailer: RecordingMailer,
  email: string,
): Promise<Browser> {
  const browser = newBrowser(app);

  await browser.send('GET', '/auth/session');

  expect((await browser.send('POST', '/auth/register', { email, password: PASSWORD })).status).toBe(
    201,
  );

  const code = await verificationCode(mailer, email);

  expect((await browser.send('POST', '/auth/login', { email, password: PASSWORD })).status).toBe(
    201,
  );

  expect(await browser.send('POST', '/account/verify-email', { code })).toMatchObject({
    status: 201,
    body: { verified: true },
  });

  return browser;
}
