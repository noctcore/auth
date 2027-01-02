// The marker of an email change's revert link, stored through this package's
// token store against a real PostgreSQL: a later version tells links issued to
// a verified address by it, so it has to survive the JSON column.
import { afterAll, expect, it, describe } from 'vitest';
import { createAuth, type NormalizedEmail } from '@noctcore/auth';
import { memoryStores, plainHasher, recordingMailer, uniqueId } from '@noctcore/auth/testing';
import { PrismaTokenStore } from '../src';
import { databaseUrl, postgresClient } from './postgres';

const PASSWORD = 'correct horse battery staple';
const meta = { ip: '203.0.113.7' };
const link = (token: string) => `https://app.example/#${token}`;

describe.skipIf(!databaseUrl)(
  'the revert link of an email change on the prisma token store',
  () => {
    const prisma = postgresClient();

    afterAll(async () => {
      await prisma.$disconnect();
    });

    const tokens = new PrismaTokenStore(prisma.authToken);

    it('keeps the marker that its old address was verified', async () => {
      const mailer = recordingMailer();
      const users = memoryStores().users;

      const auth = createAuth({
        allowTestHelpers: true,
        stores: { ...memoryStores(), users, tokens },
        password: { hasher: plainHasher(), breachCheck: false },
        secret: 'email-revert-marker-secret-32-bytes-long',
        urls: { resetPassword: link, revertEmailChange: link },
        mailer,
      });

      const from = `${uniqueId('ada')}@example.com` as NormalizedEmail;
      const to = `${uniqueId('ada')}@example.org`;

      await auth.register({ email: from, password: PASSWORD, meta });
      await auth.flush();

      const login = await auth.login({ email: from, password: PASSWORD, meta });

      if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

      const { session } = login.value.session;

      await users.markEmailVerified(session.userId, from);
      await auth.requestEmailChange({ session, newEmail: to, meta });
      await auth.flush();

      const code = mailer.last('email-change-confirm')?.code ?? '';
      const confirmed = await auth.confirmEmailChangeCode({ session, code, meta });

      if (!confirmed.ok) throw new Error(confirmed.reason);

      expect((await tokens.findByUser('email-revert', session.userId))?.data).toEqual({
        email: from,
        to,
        verified: 'true',
      });
    });
  },
);
