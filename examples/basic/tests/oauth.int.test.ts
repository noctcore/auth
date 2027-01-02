import type { AddressInfo } from 'node:net';
import { Redis } from 'ioredis';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { recordingMailer, testOidcProvider, type TestOidcUser } from '@noctcore/auth/testing';
import { createApp } from '../src/app';
import { createPrisma } from '../src/db';
import { TEST_TWO_FACTOR_KEY, totp } from './support';

const databaseUrl = process.env['DATABASE_URL'];
const redisUrl = process.env['REDIS_URL'];

if ((!databaseUrl || !redisUrl) && process.env['AUTH_REQUIRE_SERVICES'] === '1') {
  throw new Error('DATABASE_URL and REDIS_URL are required when AUTH_REQUIRE_SERVICES=1');
}

const ISSUER = 'https://idp.example';
const CLIENT_ID = 'example-client';
const CLIENT_SECRET = 'example-client-secret';

/** A browser that keeps cookies and does not follow redirects, so the test sees each hop. */
class Browser {
  readonly cookies = new Map<string, string>();
  csrf = '';

  constructor(
    private readonly base: string,
    private readonly origin: string,
  ) {}

  async request(method: string, path: string, body?: unknown) {
    const response = await fetch(`${this.base}${path}`, {
      method,
      redirect: 'manual',
      headers: {
        origin: this.origin,
        'sec-fetch-site': 'same-origin',
        'x-csrf-token': this.csrf,
        cookie: [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; '),
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });

    for (const line of response.headers.getSetCookie()) {
      const [pair, ...attributes] = line.split(';');
      const [name, ...rest] = (pair ?? '').split('=');

      if (!name) continue;
      if (attributes.some((a) => a.trim().toLowerCase() === 'max-age=0')) this.cookies.delete(name);
      else this.cookies.set(name, decodeURIComponent(rest.join('=')));
    }

    const text = await response.text();
    const isJson = (response.headers.get('content-type') ?? '').includes('application/json');
    const json = (isJson && text ? JSON.parse(text) : {}) as Record<string, unknown>;

    if (typeof json['csrfToken'] === 'string') this.csrf = json['csrfToken'];
    if (this.cookies.has('csrf')) this.csrf = this.cookies.get('csrf') ?? '';

    return { status: response.status, location: response.headers.get('location'), json };
  }
}

describe.skipIf(!databaseUrl || !redisUrl)('example app: sign-in through an OIDC provider', () => {
  const prisma = createPrisma(databaseUrl ?? '');
  const redis = new Redis(redisUrl ?? '');
  const mailer = recordingMailer();

  // The test identity provider from @noctcore/auth/testing, at the issuer the
  // app is configured with: discovery, the key set and the token endpoint
  // answer through its `fetch`, which the app hands its unchanged oidc(), so
  // no real provider is called. It signs RS256, as a real provider does.
  const idp = testOidcProvider({
    issuer: ISSUER,
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
  });

  const people = new Map<string, TestOidcUser>();

  const person = (sub: string, email: string, emailVerified = true) =>
    people.set(sub, { sub, email, emailVerified });

  /** The person signs in at the provider as `sub` and consents: the callback's query. */
  const approve = (authorizationUrl: string, sub: string) =>
    idp.approve(authorizationUrl, people.get(sub) ?? { sub }).searchParams;

  const prefix = `oauth-${Date.now()}:`;
  const origin = 'http://app.test';
  const stamp = Date.now();

  const emails = [
    `new-${stamp}@example.com`,
    `ada-${stamp}@example.com`,
    `guarded-${stamp}@example.com`,
  ];

  let base = '';
  let close: () => Promise<void> = async () => undefined;

  beforeAll(async () => {
    const { server } = createApp({
      allowTestHelpers: true,
      prisma,
      redis,
      mailer,
      origin,
      secret: 'oauth-secret-that-is-at-least-32-bytes!',
      csrfSecret: 'oauth-csrf-secret-at-least-32-bytes-long',
      twoFactorKey: TEST_TWO_FACTOR_KEY,
      secureCookies: false,
      redisPrefix: prefix,
      oidc: {
        issuer: ISSUER,
        clientId: CLIENT_ID,
        clientSecret: CLIENT_SECRET,
        redirectUri: 'http://localhost/api/oauth/idp/callback',
        fetch: idp.fetch,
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
      prisma.authTwoFactor.deleteMany({ where: { userId: { in: ids } } }),
      prisma.authRecoveryCodes.deleteMany({ where: { userId: { in: ids } } }),
      prisma.authStepUp.deleteMany({ where: { userId: { in: ids } } }),
      prisma.user.deleteMany({ where: { id: { in: ids } } }),
    ]);

    await redis.quit();
    await prisma.$disconnect();
  });

  /** Starts at the app, consents at the provider as `subject`, and returns the callback answer. */
  async function signIn(browser: Browser, subject: string, returnTo = '/settings') {
    const start = await browser.request(
      'GET',
      `/api/oauth/idp/authorize?returnTo=${encodeURIComponent(returnTo)}`,
    );

    expect(start.status).toBe(302);
    expect(start.location).toMatch(/^https:\/\/idp\.example\/authorize\?/u);
    expect(browser.cookies.has('oauth-state')).toBe(true);

    const params = approve(start.location ?? '', subject);

    return browser.request('GET', `/api/oauth/idp/callback?${params}`);
  }

  it('signs up a new person, signs them in, and keeps their only sign-in method', async () => {
    const browser = new Browser(base, origin);
    const email = emails[0] ?? '';

    person(`sub-new-${stamp}`, email);

    const done = await signIn(browser, `sub-new-${stamp}`);

    expect(done).toMatchObject({ status: 302, location: '/settings' });
    expect(browser.cookies.has('oauth-state')).toBe(false);
    expect(browser.cookies.has('session')).toBe(true);

    expect((await browser.request('GET', '/api/me')).json['user']).toMatchObject({
      email,
      emailVerified: true,
    });

    expect((await browser.request('GET', '/api/oauth/accounts')).json['accounts']).toEqual([
      { provider: 'idp', createdAt: expect.any(Number) as number },
    ]);

    expect(await browser.request('POST', '/api/oauth/idp/unlink')).toMatchObject({
      status: 409,
      json: { error: { code: 'last_sign_in_method' } },
    });
  });

  it("refuses the attacker's callback in another browser (login CSRF)", async () => {
    const attacker = new Browser(base, origin);
    const victim = new Browser(base, origin);

    person(`sub-mallory-${stamp}`, `mallory-${stamp}@example.com`);

    const start = await attacker.request('GET', '/api/oauth/idp/authorize');
    const params = approve(start.location ?? '', `sub-mallory-${stamp}`);
    const answer = await victim.request('GET', `/api/oauth/idp/callback?${params}`);

    expect(answer).toMatchObject({ status: 302, location: '/sign-in?error=oauth_failed' });
    expect(victim.cookies.has('session')).toBe(false);
  });

  it('links a provider to a signed-in password account and unlinks it again', async () => {
    const browser = new Browser(base, origin);
    const email = emails[1] ?? '';
    const password = 'correct horse battery staple';

    await browser.request('GET', '/api/csrf');
    await browser.request('POST', '/api/register', { email, password });

    const code = await vi.waitFor(() => {
      const sent = mailer.last('verify-email');

      expect(sent?.to).toBe(email);

      return sent?.code;
    });

    await browser.request('POST', '/api/login', { email, password });
    await browser.request('POST', '/api/verify-email', { code });

    const started = await browser.request('POST', '/api/oauth/idp/link');

    expect(started.status).toBe(200);

    // The provider gives another address: linking from a session never reads it.
    person(`sub-ada-${stamp}`, `elsewhere-${stamp}@example.com`, false);

    const params = approve(String(started.json['url']), `sub-ada-${stamp}`);

    expect(await browser.request('GET', `/api/oauth/idp/callback?${params}`)).toMatchObject({
      status: 302,
      location: '/',
    });

    expect((await browser.request('GET', '/api/oauth/accounts')).json['accounts']).toHaveLength(1);

    expect(await browser.request('POST', '/api/oauth/idp/unlink')).toMatchObject({
      status: 200,
      json: { unlinked: true },
    });
  });

  it('sends an account with a second factor to the second-factor page, with the challenge in the fragment', async () => {
    const browser = new Browser(base, origin);
    const email = emails[2] ?? '';
    const subject = `sub-guarded-${stamp}`;

    person(subject, email);

    expect((await signIn(browser, subject)).status).toBe(302);

    // Turn a factor on from the signed-in session.
    const enrolled = await browser.request('POST', '/api/2fa/enroll');
    const secret = String(enrolled.json['secret']);

    expect(
      (await browser.request('POST', '/api/2fa/confirm', { code: totp(secret, Date.now()) }))
        .status,
    ).toBe(200);

    await browser.request('POST', '/api/logout');
    expect(browser.cookies.has('session')).toBe(false);

    // The next provider sign-in is a challenge, never a session.
    const challenged = await signIn(browser, subject);

    expect(browser.cookies.has('session')).toBe(false);
    expect(challenged.status).toBe(302);

    const location = new URL(challenged.location ?? '', origin);

    expect(location.pathname).toBe('/sign-in/second-factor');
    expect(location.searchParams.get('returnTo')).toBe('/settings');
    expect(location.search).not.toContain(location.hash.slice(1));

    const challenge = location.hash.slice(1);

    expect(challenge.length).toBeGreaterThan(20);

    // The page it names serves, and the code finishes the sign-in.
    const page = await browser.request('GET', '/sign-in/second-factor');

    expect(page.status).toBe(200);

    const passed = await browser.request('POST', '/api/login/second-factor', {
      challenge,
      // The next TOTP step: the one used to confirm is spent.
      code: totp(secret, Date.now() + 30_000),
    });

    expect(passed.status).toBe(200);
    expect(browser.cookies.has('session')).toBe(true);
    expect((await browser.request('GET', '/api/me')).json['user']).toMatchObject({ email });
  });
});
