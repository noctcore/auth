// Two-factor sign-in through @noctcore/auth-trpc: login answers a challenge
// without writing cookies, secondFactor writes the session, device, CSRF and
// remembered-device cookies together via setSession(issued, { trustedDevice }),
// and the remembered device skips the code on the next sign-in.
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { AuthConfigError, createAuth } from '@noctcore/auth';
import {
  manualClock,
  memoryStores,
  MemoryTwoFactorStore,
  plainHasher,
  recordingMailer,
} from '@noctcore/auth/testing';
import {
  totpCode,
  twoFactor,
  TOTP_PERIOD_SECONDS,
  type SecretCipher,
  type TrustedDevice,
} from '@noctcore/auth/two-factor';
import { createTRPCClient, httpLink } from '@trpc/client';
import { initTRPC } from '@trpc/server';
import { fetchRequestHandler } from '@trpc/server/adapters/fetch';
import { createHTTPHandler } from '@trpc/server/adapters/standalone';
import { afterEach, describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  authErrorFormatter,
  authResponseMeta,
  createAuthContext,
  createAuthMiddlewares,
  csrfTokenOutput,
  loginInput,
  loginOutput,
  toTRPCError,
  type AuthContextOf,
  type AuthWriter,
} from '../src';
import { CSRF_SECRET, EMAIL, ORIGIN, PASSWORD } from './support';

const STEP = TOTP_PERIOD_SECONDS * 1000;
const META = { ip: '198.51.100.10', userAgent: 'test-browser' };

const cipher: SecretCipher = {
  encrypt: async (secret) => Buffer.from(secret).toString('hex'),
  decrypt: async (ciphertext) => new Uint8Array(Buffer.from(ciphertext, 'hex')),
};

function base32(text: string): Uint8Array {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bytes: number[] = [];
  let bits = 0;
  let value = 0;

  for (const char of text.replace(/=+$/u, '')) {
    value = (value << 5) | alphabet.indexOf(char);
    bits += 5;

    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
    }
  }

  return new Uint8Array(bytes);
}

interface Harness {
  readonly auth: ReturnType<typeof makeTwoFactorAuth>['auth'];
  readonly clock: ReturnType<typeof manualClock>;
  readonly codeFor: (secret: string) => string;
  readonly enrolled: () => Promise<string>;
  readonly client: ReturnType<typeof createTRPCClient<ReturnType<typeof buildTwoFactorRouter>>>;
  readonly cookies: Map<string, string>;
  readonly lastSetCookies: () => readonly string[];
  readonly lastCacheControl: () => string | null;
  readonly close: () => Promise<void>;
}

function makeTwoFactorAuth(secure: boolean) {
  const clock = manualClock();

  const auth = createAuth({
    allowTestHelpers: true,
    stores: memoryStores(clock),
    clock,
    password: { hasher: plainHasher(), breachCheck: false },
    session: { cookie: { secure } },
    secret: 'auth-secret-that-is-at-least-32-bytes-long',
    urls: { resetPassword: (token) => `${ORIGIN}/reset#${token}` },
    mailer: recordingMailer(),
    plugins: [twoFactor({ store: new MemoryTwoFactorStore(), cipher, issuer: 'Acme' })],
  });

  return { auth, clock };
}

type TwoFactorAuth = ReturnType<typeof makeTwoFactorAuth>['auth'];
type TwoFactorContext = AuthContextOf<TwoFactorAuth> & { readonly cookieHeader: string | null };

function buildTwoFactorRouter(auth: TwoFactorAuth) {
  const t = initTRPC.context<TwoFactorContext>().create({ errorFormatter: authErrorFormatter });
  const { publicProcedure, protectedProcedure, writesCookies } = createAuthMiddlewares(t);

  return t.router({
    health: publicProcedure.query(() => ({ ok: true })),
    whoami: protectedProcedure.query(({ ctx }) => ({ email: ctx.user.email })),
    login: publicProcedure
      .use(writesCookies)
      .input(loginInput)
      .output(loginOutput)
      .mutation(async ({ ctx, input }) => {
        const result = await auth.login({
          ...input,
          deviceToken: ctx.auth.deviceToken,
          meta: ctx.auth.meta,
        });

        if (!result.ok) throw toTRPCError(result);

        if (result.value.kind === 'challenge') {
          const token = auth.twoFactor.readTrustedDeviceToken(ctx.cookieHeader);

          if (token !== null) {
            const passed = await auth.twoFactor.verifyChallenge({
              challenge: result.value.challenge,
              proof: { kind: 'trusted-device', token },
              meta: ctx.auth.meta,
            });

            if (passed.ok) {
              return { kind: 'session' as const, ...ctx.auth.setSession(passed.value.session) };
            }
          }

          return result.value;
        }

        return { kind: 'session' as const, ...ctx.auth.setSession(result.value.session) };
      }),
    secondFactor: publicProcedure
      .use(writesCookies)
      .input(
        z.object({
          challenge: z.string().min(1),
          code: z.string().min(1),
          rememberDevice: z.boolean().exactOptional(),
        }),
      )
      .output(csrfTokenOutput)
      .mutation(async ({ ctx, input }) => {
        const result = await auth.twoFactor.verifyChallenge({
          challenge: input.challenge,
          proof: { kind: 'totp', code: input.code },
          rememberDevice: input.rememberDevice === true,
          meta: ctx.auth.meta,
        });

        if (!result.ok) throw toTRPCError(result);

        return ctx.auth.setSession(result.value.session, {
          trustedDevice: result.value.trustedDevice,
        });
      }),
    logout: publicProcedure
      .use(writesCookies)
      .output(csrfTokenOutput)
      .mutation(({ ctx }) => ctx.auth.signOut()),
  });
}

async function bootTwoFactor(transport: 'fetch' | 'node', secure: boolean): Promise<Harness> {
  const { auth, clock } = makeTwoFactorAuth(secure);
  const router = buildTwoFactorRouter(auth);

  const authContext = createAuthContext({
    auth,
    trustedHops: 0,
    csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] },
  });

  const codeFor = (secret: string) => totpCode(base32(secret), Math.floor(clock.now() / STEP));

  async function enrolled(): Promise<string> {
    await auth.register({ email: EMAIL, password: PASSWORD, meta: META });

    const login = await auth.login({ email: EMAIL, password: PASSWORD, meta: META });

    if (!login.ok || login.value.kind !== 'session') throw new Error('sign-in failed');

    const { session } = login.value.session;
    const started = await auth.twoFactor.enroll({ session, meta: META });

    if (!started.ok) throw new Error(started.reason);

    const confirmed = await auth.twoFactor.confirmEnrollment({
      session,
      code: codeFor(started.value.secret),
      meta: META,
    });

    if (!confirmed.ok) throw new Error(confirmed.reason);

    clock.advance(STEP);

    return started.value.secret;
  }

  let server: Server | undefined;
  let url = `${ORIGIN}/trpc`;
  const sendRequest: typeof fetch = fetch;

  if (transport === 'node') {
    const handler = createHTTPHandler({
      router,
      createContext: async (opts) => ({
        ...(await authContext.node(opts)),
        cookieHeader: opts.req.headers.cookie ?? null,
      }),
    });

    const httpServer = createServer((req, res) => {
      req.url = req.url?.replace(/^\/trpc/u, '') ?? '/';
      handler(req, res);
    });

    server = httpServer;
    await new Promise<void>((resolve) => httpServer.listen(0, '127.0.0.1', resolve));

    const { port } = httpServer.address() as AddressInfo;

    url = `http://127.0.0.1:${String(port)}/trpc`;
  }

  const cookies = new Map<string, string>();
  let lastSet: string[] = [];
  let lastCache: string | null = null;
  const csrfCookieName = secure ? '__Host-csrf' : 'csrf';

  const browserFetch: NonNullable<Parameters<typeof httpLink>[0]['fetch']> = async (
    input,
    init,
  ) => {
    const headers = new Headers(init?.headers as HeadersInit | undefined);

    if (cookies.size > 0) {
      headers.set(
        'cookie',
        [...cookies.entries()].map(([name, value]) => `${name}=${value}`).join('; '),
      );
    }

    headers.set('origin', ORIGIN);
    headers.set('sec-fetch-site', 'same-origin');

    const csrf = cookies.get(csrfCookieName);

    if (csrf !== undefined) headers.set('x-csrf-token', csrf);

    const req = new Request(input, { ...(init as RequestInit | undefined), headers });

    const res =
      transport === 'fetch'
        ? await fetchRequestHandler({
            endpoint: '/trpc',
            req,
            router,
            createContext: async (opts) => ({
              ...(await authContext.fetch(opts, { remoteAddress: META.ip })),
              cookieHeader: opts.req.headers.get('cookie'),
            }),
            responseMeta: authResponseMeta(),
          })
        : await sendRequest(req);

    lastSet = res.headers.getSetCookie();
    lastCache = res.headers.get('cache-control');

    for (const line of lastSet) {
      const [pair = ''] = line.split(';');
      const eq = pair.indexOf('=');

      if (eq === -1) continue;

      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();

      if (line.includes('Max-Age=0')) cookies.delete(name);
      else cookies.set(name, value);
    }

    return res;
  };

  const client = createTRPCClient<typeof router>({
    links: [httpLink({ url, fetch: browserFetch })],
  });

  return {
    auth,
    clock,
    codeFor,
    enrolled,
    client,
    cookies,
    lastSetCookies: () => lastSet,
    lastCacheControl: () => lastCache,
    close: () =>
      server
        ? new Promise<void>((resolve, reject) =>
            server.close((err) => (err ? reject(err) : resolve())),
          )
        : Promise.resolve(),
  };
}

describe.each(['fetch', 'node'] as const)('two-factor sign-in through tRPC (%s)', (transport) => {
  let harness: Harness | undefined;

  afterEach(async () => {
    await harness?.close();
    harness = undefined;
  });

  it('writes the remembered device cookie with core attributes, marks no-store, and skips the code next time', async () => {
    harness = await bootTwoFactor(transport, true);

    const secret = await harness.enrolled();

    await harness.client.health.query();

    const preSessionCsrf = harness.cookies.get('__Host-csrf');
    const login = await harness.client.login.mutate({ email: EMAIL, password: PASSWORD });

    expect(login.kind).toBe('challenge');
    expect(harness.lastSetCookies()).toEqual([]);
    expect(harness.cookies.get('__Host-session')).toBeUndefined();
    expect(harness.cookies.get('__Host-csrf')).toBe(preSessionCsrf);

    if (login.kind !== 'challenge') throw new Error('expected challenge');

    const answered = await harness.client.secondFactor.mutate({
      challenge: login.challenge,
      code: harness.codeFor(secret),
      rememberDevice: true,
    });

    const setCookies = harness.lastSetCookies();

    expect(setCookies.map((line) => line.split('=')[0])).toEqual([
      '__Host-session',
      '__Host-device',
      '__Host-two-factor-device',
      '__Host-csrf',
    ]);

    const remembered = setCookies.find((line) => line.startsWith('__Host-two-factor-device='));

    expect(remembered).toMatch(/; Path=\/; Max-Age=\d+; HttpOnly; Secure; SameSite=Lax$/u);
    expect(harness.lastCacheControl()).toBe('private, no-store');
    expect(answered.csrfToken).toBe(harness.cookies.get('__Host-csrf'));
    expect(answered.csrfToken).not.toBe(preSessionCsrf);
    expect(harness.cookies.get('__Host-two-factor-device')).toBeDefined();
    expect(await harness.client.whoami.query()).toEqual({ email: EMAIL });

    // Sign out, then sign in again: the remembered device cookie skips the code.
    await harness.client.logout.mutate();

    const again = await harness.client.login.mutate({ email: EMAIL, password: PASSWORD });

    expect(again.kind).toBe('session');
    expect(await harness.client.whoami.query()).toEqual({ email: EMAIL });
  });

  it('writes no trusted-device cookie when rememberDevice is false or omitted', async () => {
    harness = await bootTwoFactor(transport, false);

    const secret = await harness.enrolled();

    await harness.client.health.query();

    const login = await harness.client.login.mutate({ email: EMAIL, password: PASSWORD });

    if (login.kind !== 'challenge') throw new Error('expected challenge');

    await harness.client.secondFactor.mutate({
      challenge: login.challenge,
      code: harness.codeFor(secret),
      rememberDevice: false,
    });

    expect(
      harness.lastSetCookies().find((line) => line.includes('two-factor-device=')),
    ).toBeUndefined();

    expect(harness.cookies.get('two-factor-device')).toBeUndefined();
    expect(await harness.client.whoami.query()).toEqual({ email: EMAIL });
  });

  it('refuses a wrong code and a spent challenge, writing no session or trusted-device cookie', async () => {
    harness = await bootTwoFactor(transport, false);

    const secret = await harness.enrolled();

    await harness.client.health.query();

    const login = await harness.client.login.mutate({ email: EMAIL, password: PASSWORD });

    if (login.kind !== 'challenge') throw new Error('expected challenge');

    const code = harness.codeFor(secret);
    const wrong = code === '000000' ? '111111' : '000000';

    await expect(
      harness.client.secondFactor.mutate({
        challenge: login.challenge,
        code: wrong,
        rememberDevice: true,
      }),
    ).rejects.toThrow('invalid_second_factor');

    expect(harness.lastSetCookies()).toEqual([]);
    expect(harness.cookies.get('session')).toBeUndefined();
    expect(harness.cookies.get('two-factor-device')).toBeUndefined();

    // Spend the challenge with the right code, then try to replay it.
    await harness.client.secondFactor.mutate({
      challenge: login.challenge,
      code,
      rememberDevice: false,
    });

    await harness.client.logout.mutate();

    await expect(
      harness.client.secondFactor.mutate({
        challenge: login.challenge,
        code,
        rememberDevice: true,
      }),
    ).rejects.toThrow('invalid_second_factor');

    expect(harness.cookies.get('session')).toBeUndefined();
    expect(harness.cookies.get('two-factor-device')).toBeUndefined();
  });
});

describe('setSession trustedDevice guards', () => {
  async function writerFor(secure: boolean) {
    const { auth } = makeTwoFactorAuth(secure);

    await auth.register({ email: EMAIL, password: PASSWORD, meta: META });

    const login = await auth.login({ email: EMAIL, password: PASSWORD, meta: META });

    if (!login.ok || login.value.kind !== 'session') throw new Error('sign-in failed');

    const authContext = createAuthContext({
      auth,
      trustedHops: 0,
      csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] },
    });

    const written: string[] = [];
    const headerMap = new Map<string, string | string[]>();

    const res = {
      getHeader: (name: string) => headerMap.get(name.toLowerCase()),
      setHeader: (name: string, value: string | string[]) => {
        const lower = name.toLowerCase();

        headerMap.set(lower, value);

        if (lower === 'set-cookie') {
          written.length = 0;
          written.push(...(Array.isArray(value) ? value : [value]));
        }

        return res;
      },
    } as unknown as ServerResponse;

    // Run through writesCookies middleware so we get a real AuthWriter.
    const t = initTRPC.context<AuthContextOf<typeof auth>>().create();
    const { publicProcedure, writesCookies } = createAuthMiddlewares(t);

    let captured: AuthWriter | undefined;

    const router = t.router({
      capture: publicProcedure.use(writesCookies).mutation(({ ctx }) => {
        captured = ctx.auth;

        return null;
      }),
    });

    // Build a valid CSRF cookie/header by doing a GET first.
    const getResHeaders = new Headers();

    await authContext.fetch({
      req: { method: 'GET', headers: new Headers({ origin: ORIGIN }) },
      resHeaders: getResHeaders,
    });

    const cookiePairs = getResHeaders
      .getSetCookie()
      .map((line) => line.split(';')[0] ?? '')
      .filter(Boolean);

    const csrfName = secure ? '__Host-csrf' : 'csrf';

    const csrfValue =
      cookiePairs.find((pair) => pair.startsWith(`${csrfName}=`))?.slice(csrfName.length + 1) ?? '';

    const postReq = {
      method: 'POST',
      headers: {
        origin: ORIGIN,
        'sec-fetch-site': 'same-origin',
        cookie: cookiePairs.join('; '),
        'x-csrf-token': csrfValue,
      },
      socket: { remoteAddress: META.ip },
    } as unknown as IncomingMessage;

    const postCtx = await authContext.node({ req: postReq, res });

    await router.createCaller(postCtx).capture();

    if (!captured) throw new Error('writer not captured');

    return { writer: captured, issued: login.value.session, written };
  }

  it('refuses a remembered device cookie named like the session, device, CSRF or pre-session cookie and writes nothing', async () => {
    for (const name of ['__Host-session', '__Host-device', '__Host-csrf', '__Host-presession']) {
      const { writer, issued, written } = await writerFor(true);

      const trustedDevice: TrustedDevice = {
        token: 'device-token',
        expiresAt: 0,
        cookie: { ...issued.cookie, name },
      };

      expect(() => writer.setSession(issued, { trustedDevice })).toThrow(
        new AuthConfigError(
          `The remembered device cookie cannot be named ${name}: it would overwrite another auth cookie`,
        ),
      );

      expect(written).toEqual([]);
    }
  });

  it('keeps the one-write-per-request backstop when setSession is called twice with trustedDevice', async () => {
    const { writer, issued, written } = await writerFor(true);

    const trustedDevice: TrustedDevice = {
      token: 'device-token',
      expiresAt: 0,
      cookie: { ...issued.cookie, name: '__Host-two-factor-device', value: 'second-device' },
    };

    writer.setSession(issued);

    const afterFirst = [...written];

    expect(() => writer.setSession(issued, { trustedDevice })).toThrow(AuthConfigError);
    expect(written).toEqual(afterFirst);
    expect(written.some((line) => line.startsWith('__Host-two-factor-device='))).toBe(false);
  });
});
