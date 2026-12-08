// The same router on the Postgres stores: sessions, counters and two-factor
// rows through Prisma, then the cleanup job on what expired. Needs the
// database from docker-compose.yml with the schema pushed (`npm run db:push`).
import { manualClock } from '@noctcore/auth/testing';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { totp } from '../e2e/totp';
import { prismaAuthStores } from '../src/server/auth';
import { nowMs } from '../src/clock';
import { cleanupExpiredRows } from '../src/server/cleanup';
import { createPrisma, type Prisma } from '../src/server/db';
import { TestBrowser, testApp } from './support';

const databaseUrl = process.env['DATABASE_URL'];

if (!databaseUrl && process.env['AUTH_REQUIRE_SERVICES'] === '1')
  throw new Error('DATABASE_URL is required when AUTH_REQUIRE_SERVICES=1');

describe.skipIf(!databaseUrl)('on the Postgres stores', () => {
  let prisma: Prisma;
  const email = `int-${crypto.randomUUID()}@example.com`;

  beforeAll(() => {
    prisma = createPrisma(databaseUrl ?? '');
  });

  afterAll(async () => {
    const user = await prisma.user.findUnique({ where: { email } });

    if (user) {
      const where = { where: { userId: user.id } };

      await prisma.$transaction([
        prisma.authSession.deleteMany(where),
        prisma.authTwoFactor.deleteMany(where),
        prisma.authRecoveryCodes.deleteMany(where),
        prisma.authStepUp.deleteMany(where),
        prisma.authToken.deleteMany(where),
        prisma.user.delete({ where: { id: user.id } }),
      ]);
    }

    await prisma.$disconnect();
  });

  it('runs sign-in, two-step enrollment and the challenge through Prisma', async () => {
    // The database clock decides session expiry; the app clock only drives TOTP here.
    const app = testApp({ stores: prismaAuthStores(prisma), clock: manualClock(nowMs()) });
    const browser = new TestBrowser(app.handle, '10.1.0.1');

    await browser.signUp(email);

    expect((await browser.query('me')).data).toMatchObject({ email });

    const { secret } = (await browser.mutate('twoFactorEnroll')).data as { secret: string };

    expect(
      (await browser.mutate('twoFactorConfirm', { code: totp(secret, app.clock.now()) })).status,
    ).toBe(200);

    const user = await prisma.user.findUniqueOrThrow({ where: { email } });
    const factor = await prisma.authTwoFactor.findUniqueOrThrow({ where: { userId: user.id } });

    // The secret is stored encrypted, never as the base32 the user saw.
    expect(JSON.stringify(factor)).not.toContain(secret);

    await browser.mutate('logout');

    const { challenge } = (await browser.signIn(email)).data as { challenge: string };

    const answer = await browser.mutate('secondFactor', {
      challenge,
      method: 'totp',
      code: totp(secret, app.clock.now(), 1),
    });

    expect(answer.status).toBe(200);
    expect((await browser.query('sessions')).data).toHaveLength(1);
    expect(await prisma.authSession.count({ where: { userId: user.id } })).toBeGreaterThan(0);

    await app.auth.flush({ timeout: '5s' });
  });

  it('the cleanup job removes rows past their end and keeps the live ones', async () => {
    const user = await prisma.user.findUniqueOrThrow({ where: { email } });
    const past = new Date(nowMs() - 60 * 60_000);

    await prisma.$transaction([
      prisma.authToken.create({
        data: {
          purpose: 'cleanup-test',
          hash: `expired-${crypto.randomUUID()}`,
          userId: user.id,
          expiresAt: past,
        },
      }),
    ]);

    const live = await prisma.authSession.count({ where: { userId: user.id } });
    const result = await cleanupExpiredRows(prisma);

    expect(result.tokens).toBeGreaterThanOrEqual(1);
    expect(await prisma.authToken.count({ where: { purpose: 'cleanup-test' } })).toBe(0);
    expect(await prisma.authSession.count({ where: { userId: user.id } })).toBe(live);
  });
});
