// An app that upgrades without migrating for account deletion: its user
// table was built from authDisabledColumns() before the request id column
// existed, and its database has no disabled_ref. Sign-in, validation and
// the disabled state work as before, on both drivers; only the deletion
// calls refuse, naming the column to map.
import { afterAll, describe, expect, it } from 'vitest';
import { AuthConfigError, createAuth, type NormalizedEmail } from '@noctcore/auth';
import { memoryStores, plainHasher, recordingMailer, uniqueId } from '@noctcore/auth/testing';
import { DrizzleUserStore } from '../src';
import { databaseUrl, DRIVERS } from './support/database';
import { preDeletionUsers } from './support/schema';

const PASSWORD = 'correct horse battery staple';
const meta = { ip: '203.0.113.7' };

describe.skipIf(!databaseUrl)('a user table from before account deletion', () => {
  for (const driver of DRIVERS) {
    describe(driver.name, () => {
      const open = driver.open();

      afterAll(async () => {
        await open.close();
      });

      it('signs in, validates and closes accounts without disabled_ref', async () => {
        const users = new DrizzleUserStore({
          db: open.db,
          table: preDeletionUsers,
          columns: { disabledAt: preDeletionUsers.disabledAt },
        });

        const auth = createAuth({
          allowTestHelpers: true,
          stores: { ...memoryStores(), users },
          password: { hasher: plainHasher(), breachCheck: false },
          secret: 'pre-deletion-table-secret-32-bytes-long',
          mailer: recordingMailer(),
          urls: { resetPassword: (token: string) => `https://app.example/#${token}` },
        });

        const email = `${uniqueId('ada')}@example.com` as NormalizedEmail;

        await auth.register({ email, password: PASSWORD, meta });
        await auth.flush();

        const login = await auth.login({ email, password: PASSWORD, meta });

        if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

        const { token, session } = login.value.session;
        const validated = await auth.validateRequest({ token, meta });

        expect(validated.ok && validated.value.userId).toBe(session.userId);

        expect(
          await auth.accounts.disable({ userId: session.userId, reason: 'banned', actor: 'admin' }),
        ).toEqual({ result: 'disabled' });

        expect((await auth.validateRequest({ token, meta })).ok).toBe(false);

        expect(await auth.accounts.enable({ userId: session.userId, actor: 'admin' })).toEqual({
          result: 'enabled',
        });

        // Deletion needs the column, and says which mapping turns it on.
        const refused: unknown = await auth.accounts
          .delete({ userId: session.userId, actor: 'admin' })
          .catch((error: unknown) => error);

        expect(refused).toBeInstanceOf(AuthConfigError);
        expect((refused as Error).message).toMatch(/columns\.disabledRef/u);
      });
    });
  }
});
