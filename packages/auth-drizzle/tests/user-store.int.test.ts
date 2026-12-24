// The user store beyond the conformance suite, against a real PostgreSQL:
// the app's own write guard, the app's columns and user type, a failed
// statement that lets no hash out, and sign-up that never fails a statement
// on a taken address.
import { eq, isNull, sql } from 'drizzle-orm';
import { afterAll, describe, expect, it } from 'vitest';
import { uniqueId } from '@noctcore/auth/testing';
import type { NormalizedEmail } from '@noctcore/auth';
import { DrizzleUserStore, drizzleStores } from '../src';
import { databaseUrl, nodePostgres } from './support/database';
import { accounts, users } from './support/schema';

const email = () => `${uniqueId('person')}@example.com` as NormalizedEmail;

describe.skipIf(!databaseUrl)('drizzle user store on postgres', () => {
  const open = nodePostgres();

  afterAll(async () => {
    await open.close();
  });

  const { db } = open;

  it('refuses every credential write on an account the app closed, through writeWhere, but reverts it', async () => {
    const store = new DrizzleUserStore({ db, table: users, writeWhere: isNull(users.closedAt) });
    const address = email();
    const user = await store.create({ email: address, passwordHash: 'h1' });

    expect(user).not.toBeNull();

    const id = user?.id ?? '';

    await db
      .update(users)
      .set({ closedAt: sql`now()` })
      .where(eq(users.id, id));

    expect(await store.setPasswordHash(id, 'h2')).toBe(false);
    expect(await store.setPasswordHash(id, 'h2', { expected: 'h1' })).toBe(false);
    expect(await store.markEmailVerified(id, address)).toBe(false);
    expect(await store.changeEmail(id, { from: address, to: email() })).toBe('stale');
    expect((await store.findCredentialById(id))?.passwordHash).toBe('h1');

    // A revert only takes access away, so the closed account still takes it.
    const back = email();

    expect(await store.changeEmail(id, { from: address, to: back, clearPassword: true })).toBe(
      'changed',
    );

    expect(await store.findCredentialById(id)).toMatchObject({ email: back, passwordHash: null });
  });

  it('stamps a tombstone with the time it is given and keeps the other columns', async () => {
    const store = new DrizzleUserStore({ db, table: users });
    const user = await store.create({ email: email(), passwordHash: 'h1' });
    const id = user?.id ?? '';
    const at = Date.UTC(2001, 0, 2);

    expect(await store.deleteUser(id, { tombstone: { email: `t${id}`, deletedAt: at } })).toBe(
      'deleted',
    );

    const [row] = await db.select().from(users).where(eq(users.id, id));

    expect(row?.deletedAt?.getTime()).toBe(at);
    expect(row).toMatchObject({ email: `t${id}`, passwordHash: null, emailVerified: false });
  });

  it('creates an account with no password, as the port allows (an OAuth sign-up)', async () => {
    const store = new DrizzleUserStore({ db, table: users });
    const address = email();
    // Typed through the store's own signature: a narrower one fails the typecheck.
    const input: Parameters<typeof store.create>[0] = { email: address, passwordHash: null };
    const user = await store.create(input);

    expect(user).not.toBeNull();
    expect(await store.findCredentialByEmail(address)).toMatchObject({ passwordHash: null });
    expect(await store.setPasswordHash(user?.id ?? '', 'first', { expected: null })).toBe(true);
  });

  it('compares-and-sets from no password at all', async () => {
    const store = new DrizzleUserStore({ db, table: users });
    const address = email();
    const user = await store.create({ email: address, passwordHash: 'h' });
    const id = user?.id ?? '';

    expect(await store.changeEmail(id, { from: address, to: address, clearPassword: true })).toBe(
      'changed',
    );

    expect(await store.setPasswordHash(id, 'set', { expected: 'h' })).toBe(false);
    expect(await store.setPasswordHash(id, 'set', { expected: null })).toBe(true);
    expect(await store.setPasswordHash(id, 'again', { expected: null })).toBe(false);
    expect((await store.findCredentialById(id))?.passwordHash).toBe('set');
  });

  it("reads the app's columns into its user type, and never hands toUser the hash", async () => {
    const seen: Record<string, unknown>[] = [];

    const store = new DrizzleUserStore({
      db,
      table: accounts,
      columns: {
        id: accounts.accountId,
        email: accounts.mail,
        emailVerified: accounts.confirmed,
        passwordHash: accounts.digest,
        deletedAt: null,
      },
      select: { tenant: accounts.tenant },
      createData: () => ({ tenant: 'acme' }),
      toUser: (row) => {
        seen.push(row);

        return {
          id: String(row['id']),
          email: String(row['email']),
          emailVerified: Boolean(row['emailVerified']),
          tenant: String(row['tenant']),
        };
      },
    });

    const address = email();
    const user = await store.create({ email: address, passwordHash: 'digest' });

    expect(user).toMatchObject({ email: address, tenant: 'acme', emailVerified: false });

    const credential = await store.findCredentialByEmail(address);

    expect(credential).toMatchObject({ tenant: 'acme', passwordHash: 'digest' });
    expect(seen.length).toBe(2);

    for (const row of seen) expect(Object.values(row)).not.toContain('digest');
  });

  it('answers a taken address as null without a failed statement, through drizzleStores', async () => {
    const { users: store, tokens } = drizzleStores({ db, table: users });
    const address = email();

    expect(tokens).toBeDefined();
    expect(await store.create({ email: address, passwordHash: 'h' })).not.toBeNull();

    // Inside a transaction a failed statement aborts it, so the read after the
    // second sign-up would fail too: it succeeds only if nothing failed.
    const after = await db.transaction(async (tx) => {
      const taken = await new DrizzleUserStore({ db: tx, table: users }).create({
        email: address,
        passwordHash: 'h',
      });

      const [row] = await tx.select({ id: users.id }).from(users).where(eq(users.email, address));

      return { taken, found: row !== undefined };
    });

    expect(after).toEqual({ taken: null, found: true });
  });

  it('rethrows a refused email change without its statement, and a refused password write too', async () => {
    // A guard on a column of another table: PostgreSQL refuses the statement.
    const store = new DrizzleUserStore({
      db,
      table: users,
      writeWhere: isNull(accounts.removedAt),
    });

    const address = email();

    const user = await new DrizzleUserStore({ db, table: users }).create({
      email: address,
      passwordHash: 'h',
    });

    const id = user?.id ?? '';
    const to = email();

    const changed = await store.changeEmail(id, { from: address, to }).catch((e: unknown) => e);
    const written = await store.setPasswordHash(id, 'secret-new-hash').catch((e: unknown) => e);

    for (const failure of [changed, written]) {
      expect(failure).toMatchObject({ name: 'DrizzleAuthStoreError', code: '42P01' });
      expect((failure as Error).message).not.toContain(to);
      expect((failure as Error).message).not.toContain('secret-new-hash');
    }
  });

  it('lets no hash, statement or address out of a refused insert', async () => {
    // No createData: the legacy table's NOT NULL tenant refuses the insert.
    const store = new DrizzleUserStore({
      db,
      table: accounts,
      columns: {
        id: accounts.accountId,
        email: accounts.mail,
        emailVerified: accounts.confirmed,
        passwordHash: accounts.digest,
        deletedAt: accounts.removedAt,
      },
    });

    const address = email();
    const hash = `$argon2id$${uniqueId('secret')}`;

    const failure = await store
      .create({ email: address, passwordHash: hash })
      .catch((e: unknown) => e);

    expect(failure).toMatchObject({ name: 'DrizzleAuthStoreError', code: '23502' });

    const text = JSON.stringify({
      message: (failure as Error).message,
      stack: (failure as Error).stack,
      own: Object.entries(failure as object),
      cause: String((failure as Error).cause),
    });

    for (const leak of [hash, address, 'pw_digest', 'insert into'])
      expect(text).not.toContain(leak);
  });
});
