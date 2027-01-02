// A device login's name and user agent on the Prisma token store against a
// real PostgreSQL. The login is a token row whose data is JSON (`jsonb`), and
// PostgreSQL refuses a lone UTF-16 surrogate or a NUL there: the write throws.
// So the plugin refuses such a device name with a typed answer, and keeps a
// user agent with either as U+FFFD, before anything reaches the store.
import { afterAll, describe, expect, it } from 'vitest';
import { createAuth } from '@noctcore/auth';
import { deviceCode } from '@noctcore/auth/device-code';
import { memoryStores, plainHasher, recordingMailer, uniqueId } from '@noctcore/auth/testing';
import { PrismaTokenStore } from '../src';
import { databaseUrl, postgresClient } from './postgres';

const PASSWORD = 'correct horse battery staple';
const meta = { ip: '203.0.113.7' };

describe.skipIf(!databaseUrl)('device code text on the prisma token store', () => {
  const prisma = postgresClient();

  afterAll(async () => {
    await prisma.$disconnect();
  });

  const tokens = new PrismaTokenStore(prisma.authToken);

  it('needs the guard: the store throws on a lone surrogate or a NUL in token data', async () => {
    for (const name of ['box\uD800', 'box\u0000'])
      await expect(
        tokens.put({
          purpose: 'conformance',
          userId: uniqueId('user'),
          hash: uniqueId('hash'),
          expiresAt: Date.now() + 60_000,
          attempts: 0,
          data: { name },
        }),
      ).rejects.toThrow();
  });

  it('refuses such a device name, typed, and stores such a user agent as U+FFFD', async () => {
    const device = deviceCode({
      store: tokens,
      verificationUri: 'https://app.example/device',
      clients: { cli: { name: 'CLI' } },
      credential: { kind: 'session' },
    });

    const created = createAuth({
      allowTestHelpers: true,
      stores: { ...memoryStores(), tokens },
      password: { hasher: plainHasher(), breachCheck: false },
      secret: 'prisma-device-text-secret-at-32-bytes-long',
      urls: { resetPassword: (token) => `https://app.example/reset#${token}` },
      mailer: recordingMailer(),
      plugins: [device],
    });

    const auth = created as typeof created & {
      deviceCode: ReturnType<NonNullable<typeof device.flows>>;
    };

    const email = `${uniqueId('ada')}@example.com`;

    await auth.register({ email, password: PASSWORD, meta });

    const login = await auth.login({ email, password: PASSWORD, meta });

    if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

    for (const deviceName of ['box\uD800', '\uDC00box'])
      expect(await auth.deviceCode.start({ clientId: 'cli', deviceName, meta })).toMatchObject({
        ok: false,
        reason: 'invalid_device_name',
      });

    const started = await auth.deviceCode.start({
      clientId: 'cli',
      deviceName: 'box \u{1F600}',
      meta: { ip: '198.51.100.20', userAgent: 'cli\uD800/1\u0000' },
    });

    if (!started.ok) throw new Error(started.reason);

    const found = await auth.deviceCode.lookup({
      session: login.value.session.session,
      userCode: started.value.userCode,
      meta,
    });

    expect(found).toMatchObject({
      ok: true,
      value: { deviceName: 'box \u{1F600}', startedFrom: { userAgent: 'cli�/1�' } },
    });
  });
});
