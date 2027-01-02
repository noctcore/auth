// Shared by the integration tests of the flows: a browser-ish client, a TOTP
// generator, a clock the test can move, and a lookup in the recorded mail.
import { createHmac } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Redis } from 'ioredis';
import { vi } from 'vitest';
import type { AuthMailEvent } from '@noctcore/auth';
import { recordingMailer, type RecordingMailer } from '@noctcore/auth/testing';
import { createApp, type AppOptions } from '../src/app';
import { createPrisma } from '../src/db';

/**
 * A fixed 32-byte key for the TOTP cipher: tests only. 32 distinct bytes, as
 * `aesGcmCipher` refuses a key of one repeated byte.
 */
export const TEST_TWO_FACTOR_KEY = Buffer.from(
  Array.from({ length: 32 }, (_, i) => (i * 73 + 19) % 256),
).toString('base64');

export const ORIGIN = 'http://app.test';
export const PASSWORD = 'correct horse battery staple';

export interface Answer {
  readonly status: number;
  readonly json: Record<string, unknown>;
  readonly text: string;
  readonly headers: Headers;
  readonly location: string | null;
}

/**
 * A browser: keeps cookies, sends the Origin, Sec-Fetch-Site and CSRF header
 * the app asks for, and does not follow redirects, so a test sees each hop.
 */
let nextAddress = 1 + Math.floor(Math.random() * 200);

export class Client {
  readonly cookies = new Map<string, string>();
  csrf = '';
  /** Its own client address (the app runs with `trustedHops: 1` here), so the per-IP limits do not pool every test. */
  readonly ip = `198.51.100.${nextAddress++ % 250}`;

  constructor(
    private readonly base: string,
    private readonly origin: string = ORIGIN,
  ) {}

  async request(
    method: string,
    path: string,
    body?: unknown,
    options: { csrf?: boolean } = {},
  ): Promise<Answer> {
    const response = await fetch(`${this.base}${path}`, {
      method,
      redirect: 'manual',
      headers: {
        origin: this.origin,
        'sec-fetch-site': 'same-origin',
        'x-forwarded-for': this.ip,
        cookie: [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; '),
        ...(options.csrf === false ? {} : { 'x-csrf-token': this.csrf }),
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(10_000),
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

    return {
      status: response.status,
      json,
      text,
      headers: response.headers,
      location: response.headers.get('location'),
    };
  }

  /** Gets a CSRF token for a signed-out browser. */
  async start(): Promise<this> {
    await this.request('GET', '/api/csrf');

    return this;
  }
}

/** Listens on a free port and returns its base URL and a way to stop it. */
export async function listen(
  server: Server,
  port = 0,
): Promise<{ base: string; close: () => Promise<void> }> {
  await new Promise<void>((resolve) => server.listen(port, '127.0.0.1', resolve));

  return {
    base: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

/** A port nothing listens on right now. */
export function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const probe = createServer();

    probe.once('error', reject);

    probe.listen(0, '127.0.0.1', () => {
      const { port } = probe.address() as AddressInfo;

      probe.close(() => resolve(port));
    });
  });
}

/** A clock the test moves forward, to reach the next TOTP step without waiting 30 seconds. */
export function movableClock() {
  let offset = 0;

  return {
    now: () => Date.now() + offset,
    advance(ms: number) {
      offset += ms;
    },
  };
}

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** The 6-digit TOTP code (RFC 6238, SHA-1, 30 s) for a base32 secret at a time. */
export function totp(secret: string, nowMs: number): string {
  let bits = '';

  for (const char of secret.replace(/[\s=]/gu, '').toUpperCase())
    bits += BASE32.indexOf(char).toString(2).padStart(5, '0');

  const key = Buffer.from((bits.match(/.{8}/gu) ?? []).map((byte) => Number.parseInt(byte, 2)));

  const counter = Buffer.alloc(8);

  counter.writeBigUInt64BE(BigInt(Math.floor(nowMs / 30_000)));

  const hmac = createHmac('sha1', key).update(counter).digest();
  const offset = (hmac[hmac.length - 1] ?? 0) & 0xf;

  const value =
    (((hmac[offset] ?? 0) & 0x7f) << 24) |
    ((hmac[offset + 1] ?? 0) << 16) |
    ((hmac[offset + 2] ?? 0) << 8) |
    (hmac[offset + 3] ?? 0);

  return String(value % 1_000_000).padStart(6, '0');
}

/** The most recent mail of a type sent to an address. */
export function mailTo<T extends AuthMailEvent['type']>(
  mailer: RecordingMailer,
  type: T,
  to: string,
): Extract<AuthMailEvent, { type: T }> | undefined {
  for (let i = mailer.sent.length - 1; i >= 0; i--) {
    const event = mailer.sent[i];

    if (event?.type === type && 'to' in event && event.to === to) return event as never;
  }

  return undefined;
}

/** The token after the `#` of a mailed link. */
export function fragmentOf(url: string | undefined): string {
  const fragment = new URL(url ?? 'http://none.test/').hash.slice(1);

  if (!fragment) throw new Error(`No fragment in ${url ?? 'undefined'}`);

  return fragment;
}

/** The mail of a type sent to an address, once the background send has landed. */
export function waitForMail<T extends AuthMailEvent['type']>(
  mailer: RecordingMailer,
  type: T,
  to: string,
): Promise<Extract<AuthMailEvent, { type: T }>> {
  return vi.waitFor(() => {
    const event = mailTo(mailer, type, to);

    if (!event) throw new Error(`No ${type} mail to ${to} yet`);

    return event;
  });
}

export const databaseUrl = process.env['DATABASE_URL'];
export const redisUrl = process.env['REDIS_URL'];

if ((!databaseUrl || !redisUrl) && process.env['AUTH_REQUIRE_SERVICES'] === '1') {
  throw new Error('DATABASE_URL and REDIS_URL are required when AUTH_REQUIRE_SERVICES=1');
}

export const servicesUp = Boolean(databaseUrl && redisUrl);

export interface TestUser {
  readonly client: Client;
  readonly email: string;
  readonly id: string;
}

/** The example app on a free port, against real Redis and Postgres, and the way to clean up after it. */
export async function startApp(
  name: string,
  extra: Partial<AppOptions> = {},
  options: { browser?: boolean } = {},
) {
  // A real browser sends the page's own origin, so the app's origin must be the
  // address it listens on: pick a free port first.
  const port = options.browser ? await freePort() : 0;
  const origin = options.browser ? `http://127.0.0.1:${port}` : ORIGIN;

  const prisma = createPrisma(databaseUrl ?? '');
  const redis = new Redis(redisUrl ?? '');
  const mailer = recordingMailer();
  const clock = movableClock();
  const prefix = `${name}-${Date.now()}:`;
  const stamp = Date.now();
  const emails: string[] = [];

  const { server, auth } = createApp({
    prisma,
    redis,
    mailer,
    allowTestHelpers: true,
    origin,
    secret: 'flows-secret-that-is-at-least-32-bytes!',
    csrfSecret: 'flows-csrf-secret-at-least-32-bytes-long',
    twoFactorKey: TEST_TWO_FACTOR_KEY,
    secureCookies: false,
    trustedHops: 1,
    redisPrefix: prefix,
    clock,
    ...extra,
  });

  const { base, close } = await listen(server, port);

  /** A new address nobody else uses; cleaned up with the app. */
  function newEmail(label: string): string {
    const email = `${name}-${label}-${emails.length}-${stamp}@example.com`;

    emails.push(email);

    return email;
  }

  /** Registers, signs in and (in code mode) verifies a new account. */
  async function signUp(label: string, options: { verify?: boolean } = {}): Promise<TestUser> {
    const email = newEmail(label);
    const client = await new Client(base, origin).start();

    await client.request('POST', '/api/register', { email, password: PASSWORD });
    await client.request('POST', '/api/login', { email, password: PASSWORD });

    if (options.verify !== false) {
      const sent = await waitForMail(mailer, 'verify-email', email);

      await client.request('POST', '/api/verify-email', { code: sent.code });
    }

    const me = await client.request('GET', '/api/me');

    return { client, email, id: (me.json['user'] as { id: string }).id };
  }

  async function stop() {
    await close();

    const keys = await redis.keys(`${prefix}*`);

    if (keys.length) await redis.del(...keys);

    const users = await prisma.user.findMany({ where: { email: { in: emails } } });
    const ids = users.map((u) => u.id);
    const seats = await prisma.authMember.findMany({ where: { userId: { in: ids } } });
    const scopes = [...new Set(seats.map((seat) => seat.scope))];

    await prisma.$transaction([
      prisma.authInvitation.deleteMany({
        where: { OR: [{ scope: { in: scopes } }, { inviterId: { in: ids } }] },
      }),
      prisma.authMember.deleteMany({ where: { scope: { in: scopes } } }),
      prisma.authMemberScope.deleteMany({ where: { scope: { in: scopes } } }),
      prisma.authTwoFactor.deleteMany({ where: { userId: { in: ids } } }),
      prisma.authRecoveryCodes.deleteMany({ where: { userId: { in: ids } } }),
      prisma.authTrustedDevice.deleteMany({ where: { userId: { in: ids } } }),
      prisma.authStepUp.deleteMany({ where: { userId: { in: ids } } }),
      prisma.authApiKey.deleteMany({ where: { userId: { in: ids } } }),
      prisma.authToken.deleteMany({ where: { userId: { in: ids } } }),
      prisma.user.deleteMany({ where: { id: { in: ids } } }),
    ]);

    await redis.quit();
    await prisma.$disconnect();
  }

  return { base, origin, auth, prisma, redis, mailer, clock, newEmail, signUp, stop };
}

export type TestApp = Awaited<ReturnType<typeof startApp>>;
