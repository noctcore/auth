// The example end to end on a real PostgreSQL, nothing else: register and
// verify the address, sign in, read the account, the session list and revoke,
// a role granted and taken away, rotation, fresh auth, a password reset,
// signing out, and the cleanup job.
import type { INestApplication } from '@nestjs/common';
import type { RecordingMailer } from '@noctcore/auth/testing';
import { inArray } from 'drizzle-orm';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { cleanUpExpiredRows } from '../src/cleanup';
import { authCounters, authSessions } from '../src/schema';
import { bootApp } from './support';
import { databaseUrl, newBrowser, PASSWORD, resetToken, signUp, testDatabase } from './support-db';

describe.skipIf(!databaseUrl)('NestJS with Drizzle end to end', () => {
  const database = testDatabase();
  let app: INestApplication;
  let mailer: RecordingMailer;

  beforeAll(async () => {
    ({ app, mailer } = await bootApp({ DATABASE_URL: databaseUrl }));
  });

  afterAll(async () => {
    await app.close();
    await database.close();
  });

  it('registers, verifies, signs in, reads the account, rotates and signs out', async () => {
    const email = database.email('ada');
    const browser = await signUp(app, mailer, email);

    expect(browser.cookies.has('csrf')).toBe(true);

    expect(await browser.send('GET', '/account/me')).toMatchObject({
      status: 200,
      body: { user: { email, emailVerified: true } },
    });

    const sessions = await browser.send('GET', '/account/sessions');
    const listed = sessions.body['sessions'] as { handle: string; current: boolean }[];

    // One session, named by its public handle, never its store key.
    expect(listed.map((s) => s.current)).toEqual([true]);
    expect(listed[0]?.handle).toMatch(/^[\w-]{43}$/u);
    expect(listed[0]).not.toHaveProperty('id');

    const unknown = await browser.send('POST', '/account/sessions/revoke', { handle: 'nope' });

    expect(unknown).toMatchObject({ status: 201, body: { revoked: false } });

    const before = browser.cookies.get('session');

    expect(
      (await browser.send('POST', '/account/reauthenticate', { password: PASSWORD })).status,
    ).toBe(201);

    expect(browser.cookies.get('session')).not.toBe(before);
    expect((await browser.send('GET', '/account/me')).status).toBe(200);

    // Signing out another device answers `revoked` only, never the session's store key.
    const phone = newBrowser(app);

    await phone.send('GET', '/auth/session');

    expect((await phone.send('POST', '/auth/login', { email, password: PASSWORD })).status).toBe(
      201,
    );

    const both = (await browser.send('GET', '/account/sessions')).body['sessions'] as {
      handle: string;
      current: boolean;
    }[];

    const ended = await browser.send('POST', '/account/sessions/revoke', {
      handle: both.find((s) => !s.current)?.handle,
    });

    expect(ended).toMatchObject({ status: 201 });
    expect(ended.body).toEqual({ revoked: true });
    expect((await phone.send('GET', '/account/me')).status).toBe(401);

    expect((await browser.send('POST', '/auth/logout')).status).toBe(201);
    expect((await browser.send('GET', '/account/me')).status).toBe(401);
  });

  it('refuses a wrong verification code', async () => {
    const email = database.email('wrong-code');
    const browser = newBrowser(app);

    await browser.send('GET', '/auth/session');
    await browser.send('POST', '/auth/register', { email, password: PASSWORD });
    await browser.send('POST', '/auth/login', { email, password: PASSWORD });

    expect((await browser.send('POST', '/account/verify-email', { code: '00000000' })).status).toBe(
      400,
    );

    expect((await browser.send('GET', '/account/me')).body).toMatchObject({
      user: { emailVerified: false },
    });
  });

  it('reads the role from the database on every request', async () => {
    const email = database.email('role');
    const browser = await signUp(app, mailer, email);

    expect((await browser.send('GET', '/admin')).status).toBe(403);

    await database.setRole(email, 'admin');

    expect((await browser.send('GET', '/admin')).status).toBe(200);

    await database.setRole(email, 'member');

    expect((await browser.send('GET', '/admin')).status).toBe(403);
  });

  it('changes the password behind a fresh proof and keeps this browser signed in', async () => {
    const email = database.email('change');
    const browser = await signUp(app, mailer, email);

    const changed = await browser.send('POST', '/account/password', {
      currentPassword: PASSWORD,
      newPassword: 'a different horse battery staple',
    });

    expect(changed.status).toBe(201);
    expect((await browser.send('GET', '/account/me')).status).toBe(200);
  });

  it('resets a forgotten password by the mailed link and signs every session out', async () => {
    const email = database.email('reset');
    const signedIn = await signUp(app, mailer, email);
    const browser = newBrowser(app);
    const newPassword = 'a brand new horse battery staple';

    await browser.send('GET', '/auth/session');

    // An unknown address gets the same answer, so the route tells nobody who has an account.
    for (const address of [email, database.email('nobody')])
      expect(await browser.send('POST', '/auth/password-reset', { email: address })).toMatchObject({
        status: 201,
        body: { status: 'check-your-email' },
      });

    const token = await resetToken(mailer, email);

    expect(
      await browser.send('POST', '/auth/password-reset/confirm', { token, password: newPassword }),
    ).toMatchObject({ status: 201, body: { status: 'password-changed' } });

    // The link works once.
    expect(
      (await browser.send('POST', '/auth/password-reset/confirm', { token, password: newPassword }))
        .status,
    ).toBe(400);

    expect((await signedIn.send('GET', '/account/me')).status).toBe(401);

    expect((await browser.send('POST', '/auth/login', { email, password: PASSWORD })).status).toBe(
      401,
    );

    expect(
      (await browser.send('POST', '/auth/login', { email, password: newPassword })).status,
    ).toBe(201);
  });

  it('deletes expired session and counter rows and keeps live ones', async () => {
    const { db } = database;
    const past = new Date(Date.now() - 60 * 60_000);
    const future = new Date(Date.now() + 60 * 60_000);
    const stamp = Date.now();

    const session = (id: string, validUntil: Date) => ({
      id,
      userId: `cleanup-${stamp}`,
      epoch: 0,
      createdAt: stamp,
      authenticatedAt: stamp,
      lastActiveAt: stamp,
      expiresAt: validUntil.getTime(),
      idleTimeoutMs: 60_000,
      rememberMe: false,
      persistentCookie: false,
      ip: '192.0.2.1',
      userAgent: 'test',
      attributes: null,
      validUntil,
    });

    const ids = [`expired-${stamp}`, `live-${stamp}`];
    const keys = [`cleanup:expired:${stamp}`, `cleanup:live:${stamp}`];

    await db
      .insert(authSessions)
      .values([session(ids[0] ?? '', past), session(ids[1] ?? '', future)]);

    await db.insert(authCounters).values([
      { key: keys[0] ?? '', count: 1, validUntil: past },
      { key: keys[1] ?? '', count: 1, validUntil: future },
    ]);

    const deleted = await cleanUpExpiredRows(database);

    expect(deleted.sessions).toBeGreaterThanOrEqual(1);
    expect(deleted.counters).toBeGreaterThanOrEqual(1);

    const sessions = await db
      .select({ id: authSessions.id })
      .from(authSessions)
      .where(inArray(authSessions.id, ids));

    const counters = await db
      .select({ key: authCounters.key })
      .from(authCounters)
      .where(inArray(authCounters.key, keys));

    expect(sessions.map((row) => row.id)).toEqual([ids[1]]);
    expect(counters.map((row) => row.key)).toEqual([keys[1]]);

    await db.delete(authSessions).where(inArray(authSessions.id, ids));
    await db.delete(authCounters).where(inArray(authCounters.key, keys));
  });
});
