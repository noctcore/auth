// The production check at boot: `createApp` runs it over the auth, this
// app's proxy count and its CSRF origin and secret when NODE_ENV is
// production. Nothing here connects: building the app opens no connection.
import { randomBytes } from 'node:crypto';
import { markNotForProduction, type Mailer } from '@noctcore/auth';
import { Redis } from 'ioredis';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createApp, type AppOptions } from '../src/app';
import { createPrisma } from '../src/db';

const redis = new Redis('redis://127.0.0.1:1', { lazyConnect: true });

const mailer: Mailer = { send: async () => undefined };

function boot(overrides: Partial<AppOptions>) {
  return createApp({
    prisma: createPrisma('postgresql://auth:auth@127.0.0.1:1/auth'),
    redis,
    secret: randomBytes(32).toString('hex'),
    csrfSecret: randomBytes(32).toString('hex'),
    twoFactorKey: randomBytes(32).toString('base64'),
    origin: 'https://app.example',
    secureCookies: true,
    mailer,
    ...overrides,
  });
}

describe('the production check at boot', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('starts in production on durable stores and a real mailer, with only warnings left', () => {
    vi.stubEnv('NODE_ENV', 'production');

    expect(() => boot({ productionCheck: true })).not.toThrow();
  });

  it('refuses a production start on the stdout mailer, a local origin or plain cookies', () => {
    vi.stubEnv('NODE_ENV', 'production');

    const stdout = markNotForProduction<Mailer>({ ...mailer }, 'writes mail to stdout');

    expect(() => boot({ productionCheck: true, mailer: stdout })).toThrow(/- mailer: /u);

    expect(() => boot({ productionCheck: true, origin: 'http://localhost:3000' })).toThrow(
      /- csrf-origins: /u,
    );

    expect(() => boot({ productionCheck: true, secureCookies: false })).toThrow(
      /- cookie-secure: /u,
    );
  });

  it('starts when the finding is accepted by id, or outside production', () => {
    vi.stubEnv('NODE_ENV', 'production');

    expect(() =>
      boot({ productionCheck: { accept: ['cookie-secure'] }, secureCookies: false }),
    ).not.toThrow();

    vi.stubEnv('NODE_ENV', 'test');
    expect(() => boot({ productionCheck: true, secureCookies: false })).not.toThrow();
  });
});
