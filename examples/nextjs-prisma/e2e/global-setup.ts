// Runs once before the specs, in Playwright's own process: builds an auth on
// the app's stores (src/lib/build-auth.ts, with the suite's settings from
// e2e/app-env.ts), makes two users through the real sign-up with
// @noctcore/auth/testing, and writes a browser signed in as the first. The
// app itself has no route for any of this. The specs read what is made here
// from the environment (e2e/helpers.ts).
import { randomUUID } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { testSession, testUser } from '@noctcore/auth/testing';
import { Redis } from 'ioredis';
import { buildAuth } from '../src/lib/build-auth';
import { readConfig } from '../src/lib/config';
import { createPrisma } from '../src/lib/db';
import { appEnv } from './app-env';
import { HELPER_USERS, type HelperUsers } from './helpers';
import { SIGNED_IN_STATE } from './settings';

export default async function globalSetup(): Promise<void> {
  const config = readConfig(appEnv());
  const prisma = createPrisma(config.databaseUrl);
  const redis = new Redis(config.redisUrl);

  try {
    // Refused without allowTestHelpers, as this process loads the testing entry.
    const auth = buildAuth(config, { prisma, redis }, { allowTestHelpers: true });

    const signedIn = await testUser({
      auth,
      email: `helpers-${randomUUID()}@example.com`,
      verified: true,
    });

    const session = await testSession({
      auth,
      userId: signedIn.id,
      csrf: { secrets: [config.csrfSecret], allowedOrigins: [config.origin] },
    });

    await writeFile(SIGNED_IN_STATE, JSON.stringify(session.storageState(config.origin)));

    const twoStep = await testUser({
      auth,
      email: `helpers-totp-${randomUUID()}@example.com`,
      verified: true,
      twoFactor: true,
    });

    const users: HelperUsers = {
      signedIn: { email: signedIn.email },
      twoStep: {
        email: twoStep.email,
        password: twoStep.password,
        totpSecret: twoStep.totpSecret ?? '',
      },
    };

    // Playwright hands the runner's environment to the specs.
    process.env[HELPER_USERS] = JSON.stringify(users);
  } finally {
    await redis.quit();
    await prisma.$disconnect();
  }
}
