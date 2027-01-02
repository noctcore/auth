// A scripted CLI (src/device-cli.ts) signs in through the example app's
// device-code routes while a browser, signed in, approves or denies the
// code: start, poll at the server's interval, the key handed once to the
// CLI and never to the browser, the key working on a Bearer route, and a
// replayed device code refused.
import type { AddressInfo } from 'node:net';
import { Redis } from 'ioredis';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { recordingMailer } from '@noctcore/auth/testing';
import { createApp } from '../src/app';
import { createPrisma } from '../src/db';
import { TEST_TWO_FACTOR_KEY } from './support';
import { deviceLogin } from '../src/device-cli';

const databaseUrl = process.env['DATABASE_URL'];
const redisUrl = process.env['REDIS_URL'];

if ((!databaseUrl || !redisUrl) && process.env['AUTH_REQUIRE_SERVICES'] === '1') {
  throw new Error('DATABASE_URL and REDIS_URL are required when AUTH_REQUIRE_SERVICES=1');
}

/** A browser-ish client: keeps cookies, sends Origin, Sec-Fetch-Site and the CSRF header. */
class Browser {
  readonly cookies = new Map<string, string>();
  csrf = '';

  constructor(
    private readonly base: string,
    private readonly origin: string,
  ) {}

  async request(method: string, path: string, body?: unknown, csrf = true) {
    const headers: Record<string, string> = {
      origin: this.origin,
      'sec-fetch-site': 'same-origin',
      cookie: [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; '),
      ...(csrf ? { 'x-csrf-token': this.csrf } : {}),
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    };

    const response = await fetch(`${this.base}${path}`, {
      method,
      headers,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(10_000),
    });

    for (const line of response.headers.getSetCookie()) {
      const [pair] = line.split(';');
      const [name, ...rest] = (pair ?? '').split('=');

      if (name) this.cookies.set(name, decodeURIComponent(rest.join('=')));
    }

    const text = await response.text();
    const json = (text ? JSON.parse(text) : {}) as Record<string, unknown>;

    if (typeof json['csrfToken'] === 'string') this.csrf = json['csrfToken'];

    return { status: response.status, json, text };
  }
}

describe.skipIf(!databaseUrl || !redisUrl)('device-code login end to end', () => {
  const prisma = createPrisma(databaseUrl ?? '');
  const redis = new Redis(redisUrl ?? '');
  const prefix = `e2e-device-${Date.now()}:`;
  const origin = 'http://app.test';
  const password = 'correct horse battery staple';
  const emails: string[] = [];
  let base = '';
  let close: () => Promise<void> = async () => undefined;

  /** A signed-in browser. */
  async function signedIn() {
    const email = `device-${emails.length}-${Date.now()}@example.com`;
    const browser = new Browser(base, origin);

    emails.push(email);
    await browser.request('GET', '/api/csrf');
    await browser.request('POST', '/api/register', { email, password });
    expect((await browser.request('POST', '/api/login', { email, password })).status).toBe(200);

    return { browser, email };
  }

  /** Records what the CLI sent and received, to replay it and search it. */
  function recordingFetch() {
    const exchanges: { path: string; body: string; answer: string }[] = [];

    const recorded: typeof fetch = async (input, init) => {
      const response = await fetch(input, init);
      const answer = await response.clone().text();

      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

      exchanges.push({
        path: new URL(url).pathname,
        body: typeof init?.body === 'string' ? init.body : '',
        answer,
      });

      return response;
    };

    return { exchanges, recorded };
  }

  beforeAll(async () => {
    const { server } = createApp({
      allowTestHelpers: true,
      prisma,
      redis,
      mailer: recordingMailer(),
      origin,
      secret: 'e2e-secret-that-is-at-least-32-bytes!',
      csrfSecret: 'e2e-csrf-secret-at-least-32-bytes-long',
      twoFactorKey: TEST_TWO_FACTOR_KEY,
      secureCookies: false,
      redisPrefix: prefix,
      deviceInterval: 1,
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
      prisma.authApiKey.deleteMany({ where: { userId: { in: ids } } }),
      prisma.authToken.deleteMany({ where: { userId: { startsWith: 'device-flow:' } } }),
      prisma.user.deleteMany({ where: { id: { in: ids } } }),
    ]);

    await redis.quit();
    await prisma.$disconnect();
  });

  it('signs a scripted CLI in with an API key the browser approves, once', async () => {
    const { browser, email } = await signedIn();
    const { exchanges, recorded } = recordingFetch();
    const answers: unknown[] = [];

    const outcome = await deviceLogin({
      base,
      clientId: 'example-cli',
      deviceName: 'ci-runner-7',
      scopes: ['repo:read'],
      fetch: recorded,
      show: ({ userCode, verificationUri }) => {
        expect(verificationUri).toBe(`${origin}/device`);

        // The user, in their own browser: what asks, then the approval.
        void (async () => {
          const shown = await browser.request('POST', '/api/device/lookup', {
            user_code: userCode,
          });

          answers.push(shown.json);

          expect(shown.json['login']).toMatchObject({
            client: { id: 'example-cli', name: 'Example CLI' },
            deviceName: 'ci-runner-7',
            scopes: ['repo:read'],
          });

          // Without the confirmation, or without the CSRF token, nothing is approved.
          const unconfirmed = await browser.request('POST', '/api/device/approve', {
            user_code: userCode,
          });

          expect(unconfirmed.status).toBe(400);

          const forged = await browser.request(
            'POST',
            '/api/device/approve',
            { user_code: userCode, started_on_my_device: true },
            false,
          );

          expect(forged.status).toBe(403);

          const approved = await browser.request('POST', '/api/device/approve', {
            user_code: userCode,
            started_on_my_device: true,
          });

          answers.push(approved.text);
          expect(approved).toMatchObject({ status: 200, json: { approved: true } });
        })();
      },
    });

    expect(outcome).toMatchObject({ ok: true, scopes: ['repo:read'] });

    if (!outcome.ok) throw new Error(outcome.error);

    expect(outcome.token).toMatch(/^example_[0-9a-f]{24}_[0-9a-f]{64}$/u);

    // The browser never saw the key.
    expect(JSON.stringify(answers)).not.toContain(outcome.token);

    const whoami = await fetch(`${base}/api/keys/whoami`, {
      headers: { authorization: `Bearer ${outcome.token}` },
      signal: AbortSignal.timeout(10_000),
    });

    expect(await whoami.json()).toEqual({ email, scopes: ['repo:read'] });

    // Replaying the device code after the success gets nothing.
    const poll = exchanges.find((e) => e.path === '/api/device/token');

    await new Promise((resolve) => setTimeout(resolve, 1_100));

    const replay = await fetch(`${base}/api/device/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: poll?.body ?? '',
      signal: AbortSignal.timeout(10_000),
    });

    expect(replay.status).toBe(400);
    expect(await replay.json()).toEqual({ error: 'expired_token' });
  });

  it('tells the CLI access_denied when the user denies, and slow_down when it polls too fast', async () => {
    const { browser } = await signedIn();

    const outcome = await deviceLogin({
      base,
      clientId: 'example-cli',
      deviceName: 'unknown-laptop',
      scopes: ['repo:write'],
      show: ({ userCode }) => {
        void browser.request('POST', '/api/device/deny', { user_code: userCode });
      },
    });

    expect(outcome).toEqual({ ok: false, error: 'access_denied' });

    // A client that does not wait: the server keeps the interval.
    const started = await fetch(`${base}/api/device/code`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ client_id: 'example-cli', device_name: 'impatient' }),
      signal: AbortSignal.timeout(10_000),
    });

    const { device_code: deviceCode } = (await started.json()) as { device_code: string };

    const poll = async () => {
      const response = await fetch(`${base}/api/device/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ client_id: 'example-cli', device_code: deviceCode }),
        signal: AbortSignal.timeout(10_000),
      });

      return (await response.json()) as Record<string, unknown>;
    };

    expect(await poll()).toEqual({ error: 'authorization_pending', interval: 1 });
    expect(await poll()).toEqual({ error: 'slow_down', interval: 6 });
  });
});
