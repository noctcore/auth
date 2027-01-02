import type { AddressInfo } from 'node:net';
import { Redis } from 'ioredis';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { recordingMailer } from '@noctcore/auth/testing';
import { createApp } from '../src/app';
import { createPrisma } from '../src/db';
import { TEST_TWO_FACTOR_KEY } from './support';
import {
  fixtureProviders,
  NAMED_CLIENT_ID,
  NAMED_CLIENT_SECRET,
  type Named,
} from './fixture-providers';

const databaseUrl = process.env['DATABASE_URL'];
const redisUrl = process.env['REDIS_URL'];

if ((!databaseUrl || !redisUrl) && process.env['AUTH_REQUIRE_SERVICES'] === '1') {
  throw new Error('DATABASE_URL and REDIS_URL are required when AUTH_REQUIRE_SERVICES=1');
}

const NAMED: readonly Named[] = ['google', 'github', 'discord'];

const AUTHORIZE: Record<Named, RegExp> = {
  google: /^https:\/\/accounts\.google\.com\/authorize\?/u,
  github: /^https:\/\/github\.com\/login\/oauth\/authorize\?/u,
  discord: /^https:\/\/discord\.com\/oauth2\/authorize\?/u,
};

/** A browser that keeps cookies and does not follow redirects, so the test sees each hop. */
class Browser {
  readonly cookies = new Map<string, string>();

  constructor(
    private readonly base: string,
    private readonly origin: string,
  ) {}

  async request(method: string, path: string) {
    const response = await fetch(`${this.base}${path}`, {
      method,
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
      headers: {
        origin: this.origin,
        'sec-fetch-site': 'same-origin',
        'x-csrf-token': this.cookies.get('csrf') ?? '',
        cookie: [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; '),
      },
    });

    for (const line of response.headers.getSetCookie()) {
      const [pair, ...attributes] = line.split(';');
      const [name, ...rest] = (pair ?? '').split('=');

      if (!name) continue;
      if (attributes.some((a) => a.trim().toLowerCase() === 'max-age=0')) this.cookies.delete(name);
      else this.cookies.set(name, decodeURIComponent(rest.join('=')));
    }

    const text = await response.text();
    const json = (text ? JSON.parse(text) : {}) as Record<string, unknown>;

    return { status: response.status, location: response.headers.get('location'), json };
  }
}

describe.skipIf(!databaseUrl || !redisUrl)(
  'example app: sign-in through Google, GitHub and Discord',
  () => {
    const prisma = createPrisma(databaseUrl ?? '');
    const redis = new Redis(redisUrl ?? '');
    const providers = fixtureProviders(() => Date.now());
    const prefix = `named-${Date.now()}:`;
    const origin = 'http://app.test';
    const stamp = Date.now();
    const emails = NAMED.map((provider) => `${provider}-${stamp}@example.com`);
    let base = '';
    let close: () => Promise<void> = async () => undefined;

    const credentials = (id: Named) => ({
      clientId: NAMED_CLIENT_ID,
      clientSecret: NAMED_CLIENT_SECRET,
      redirectUri: `http://localhost/api/oauth/${id}/callback`,
    });

    beforeAll(async () => {
      const { server } = createApp({
        allowTestHelpers: true,
        prisma,
        redis,
        mailer: recordingMailer(),
        origin,
        secret: 'named-secret-that-is-at-least-32-bytes!',
        csrfSecret: 'named-csrf-secret-at-least-32-bytes-long',
        twoFactorKey: TEST_TWO_FACTOR_KEY,
        secureCookies: false,
        redisPrefix: prefix,
        providers: {
          google: credentials('google'),
          github: credentials('github'),
          discord: credentials('discord'),
          fetch: providers.fetch,
        },
      });

      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
      close = () => new Promise((resolve) => server.close(() => resolve()));
    });

    afterAll(async () => {
      await close();
      const keys = await redis.keys(`${prefix}*`);

      if (keys.length) await redis.del(...keys);

      const users = await prisma.user.findMany({ where: { email: { in: emails } } });
      const ids = users.map((u) => u.id);

      await prisma.$transaction([
        prisma.authProviderAccount.deleteMany({ where: { userId: { in: ids } } }),
        prisma.authProviderAccountOwner.deleteMany({ where: { userId: { in: ids } } }),
        prisma.user.deleteMany({ where: { id: { in: ids } } }),
      ]);

      await redis.quit();
      await prisma.$disconnect();
    });

    /** Starts at the app, consents at `provider` as `subject`, and returns the callback answer. */
    async function signIn(browser: Browser, provider: Named, subject: string) {
      const start = await browser.request(
        'GET',
        `/api/oauth/${provider}/authorize?returnTo=%2Fsettings`,
      );

      expect(start.status).toBe(302);
      expect(start.location).toMatch(AUTHORIZE[provider]);

      const params = providers.approve(provider, start.location ?? '', subject);

      return browser.request('GET', `/api/oauth/${provider}/callback?${params}`);
    }

    it.each(NAMED)(
      '%s: signs up a new person with a vouched address and signs them in',
      async (provider) => {
        const browser = new Browser(base, origin);
        const email = `${provider}-${stamp}@example.com`;
        const subject = `${stamp}${NAMED.indexOf(provider)}`;

        providers.person(provider, subject, email);

        expect(await signIn(browser, provider, subject)).toMatchObject({
          status: 302,
          location: '/settings',
        });

        expect(browser.cookies.has('session')).toBe(true);

        expect((await browser.request('GET', '/api/me')).json['user']).toMatchObject({
          email,
          emailVerified: true,
        });

        expect((await browser.request('GET', '/api/oauth/accounts')).json['accounts']).toEqual([
          { provider, createdAt: expect.any(Number) as number },
        ]);

        // A second sign-in finds the same account by the provider id.
        const again = new Browser(base, origin);

        expect(await signIn(again, provider, subject)).toMatchObject({ location: '/settings' });
        expect((await again.request('GET', '/api/me')).json['user']).toMatchObject({ email });
      },
    );

    it.each(NAMED)(
      '%s: refuses a sign-up from an address the provider does not vouch for',
      async (provider) => {
        const browser = new Browser(base, origin);
        const subject = `${stamp}${NAMED.indexOf(provider) + 5}`;

        providers.person(provider, subject, `unvouched-${provider}-${stamp}@example.com`, false);

        expect(await signIn(browser, provider, subject)).toMatchObject({
          status: 302,
          location: '/sign-in?error=oauth_failed',
        });

        expect(browser.cookies.has('session')).toBe(false);
      },
    );
  },
);
