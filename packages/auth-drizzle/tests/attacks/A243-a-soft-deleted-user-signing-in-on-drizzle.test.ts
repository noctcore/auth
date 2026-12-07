// A243: signing in to, or getting tokens for, a soft-deleted account on the
// Drizzle user store.
//
// The app closes an account by setting `deleted_at` and keeps the row. The
// former owner (or whoever took over the mailbox or the password) tries the
// old password, asks for a reset link, or uses a link minted just before the
// deletion. A store that still finds the row hands out a session or a token,
// and a reset would bring a closed account back to life.
//
// Stopped by: auth-drizzle src/user-store.ts (every lookup and every
//   credential write carries `deleted_at IS NULL` in its WHERE, so a deleted
//   row is not found and a write to it changes no row).
// Learn: Password reset (/auth/learn/password-reset/)
import { eq } from 'drizzle-orm';
import { afterAll, describe, expect, it } from 'vitest';
import { authTokens } from '../../src';
import {
  databaseUrl,
  drizzleApp,
  meta,
  NEW_PASSWORD,
  newEmail,
  nodePostgres,
  PASSWORD,
  softDelete,
  users,
} from './support';

describe.skipIf(!databaseUrl)('A243 a soft-deleted user signing in on drizzle', () => {
  const open = nodePostgres();

  afterAll(async () => {
    await open.close();
  });

  async function deletedAccount() {
    const app = drizzleApp(open.db);
    const email = newEmail();
    const registered = await app.auth.register({ email, password: PASSWORD, meta });

    if (!registered.ok) throw new Error('registration failed');

    const user = await app.userStore.findCredentialByEmail(email as never);

    return { app, email, id: user?.id ?? '' };
  }

  it('refuses the login with the right password, and issues no session', async () => {
    const { app, email, id } = await deletedAccount();

    await softDelete(open.db, id);

    const login = await app.auth.login({ email, password: PASSWORD, meta });

    expect(login.ok).toBe(false);
    expect(await app.memory.sessions.listByUser(id)).toEqual([]);
  });

  /** The purposes of the user's stored tokens. */
  async function purposes(id: string): Promise<string[]> {
    const rows = await open.db
      .select({ purpose: authTokens.purpose })
      .from(authTokens)
      .where(eq(authTokens.userId, id));

    return rows.map((r) => r.purpose).sort();
  }

  it('mails no reset link and stores no token for a deleted account', async () => {
    const { app, email, id } = await deletedAccount();

    await softDelete(open.db, id);

    // Registration stored its verification token; the reset request adds nothing.
    const before = await purposes(id);

    expect(await app.resetLink(email)).toBe('');
    expect(await purposes(id)).toEqual(before);
  });

  it('refuses a reset link minted before the deletion, and keeps the old hash', async () => {
    const { app, email, id } = await deletedAccount();
    const before = await purposes(id);
    const link = await app.resetLink(email);

    expect(link).not.toBe('');
    expect((await purposes(id)).length).toBe(before.length + 1);

    await softDelete(open.db, id);

    const hashOf = async () =>
      (await open.db.select({ hash: users.passwordHash }).from(users).where(eq(users.id, id)))[0]
        ?.hash;

    const hash = await hashOf();
    const reset = await app.auth.resetPassword({ token: link, password: NEW_PASSWORD, meta });

    expect(reset.ok).toBe(false);
    expect(await hashOf()).toBe(hash);
    expect(await app.userStore.findCredentialById(id)).toBeNull();
    expect((await app.auth.login({ email, password: NEW_PASSWORD, meta })).ok).toBe(false);
  });
});
