// A203: overwriting another auth cookie or writing a two-factor trusted-device
// cookie on a refused path through tRPC.
//
// `ctx.auth.setSession(issued, { trustedDevice })` writes the remembered-device
// cookie alongside the session, device and CSRF cookies. Two things would break
// the adapter's guarantees if left unchecked:
//   1. A `trustedDevice.cookie` named like the session, device, CSRF or
//      pre-session cookie would overwrite that cookie on the response.
//   2. A forged-CSRF mutation, an unmarked procedure without `writesCookies`, or
//      a second `setSession` in the same request could plant a trusted-device
//      cookie on a refused path.
//
// Stopped by: auth-trpc src/context.ts (`setSession` refuses any
//   `trustedDevice.cookie.name` colliding with the session, device, CSRF or
//   pre-session cookie before writing anything; `once()` stops a second write
//   in one request; `refusingWriters` refuses an unmarked procedure) and
//   src/middlewares.ts (`writesCookies` enforces CSRF before the procedure runs).
// Learn: Build: Use with tRPC (/auth/build/trpc/)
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
import { initTRPC } from '@trpc/server';
import { fetchRequestHandler } from '@trpc/server/adapters/fetch';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import {
  authErrorFormatter,
  authResponseMeta,
  createAuthContext,
  createAuthMiddlewares,
  csrfTokenOutput,
  toTRPCError,
  type AuthContextOf,
  type AuthWriter,
} from '../../src';
import { CSRF_SECRET, EMAIL, ORIGIN, PASSWORD } from '../support';

const STEP = TOTP_PERIOD_SECONDS * 1000;
const META = { ip: '198.51.100.11', userAgent: 'attack-test' };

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

function setup() {
  const clock = manualClock();

  const auth = createAuth({
    allowTestHelpers: true,
    stores: memoryStores(clock),
    clock,
    password: { hasher: plainHasher(), breachCheck: false },
    session: { cookie: { secure: true } },
    secret: 'auth-secret-that-is-at-least-32-bytes-long',
    urls: { resetPassword: (token) => `${ORIGIN}/reset#${token}` },
    mailer: recordingMailer(),
    plugins: [twoFactor({ store: new MemoryTwoFactorStore(), cipher, issuer: 'Acme' })],
  });

  const authContext = createAuthContext({
    auth,
    trustedHops: 0,
    csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] },
  });

  return { auth, authContext, clock };
}

describe('A203 trusted-device cookie overwrite or refused write through tRPC', () => {
  it('refuses a trusted-device cookie colliding with session, device, CSRF or pre-session and writes zero cookies', async () => {
    const { auth, authContext } = setup();

    await auth.register({ email: EMAIL, password: PASSWORD, meta: META });

    const login = await auth.login({ email: EMAIL, password: PASSWORD, meta: META });

    if (!login.ok || login.value.kind !== 'session') throw new Error('sign-in failed');

    const issued = login.value.session;

    // Mint a valid pre-session + CSRF cookie pair via a GET.
    const getHeaders = new Headers();

    await authContext.fetch({
      req: { method: 'GET', headers: new Headers({ origin: ORIGIN }) },
      resHeaders: getHeaders,
    });

    const pairs = getHeaders
      .getSetCookie()
      .map((line) => line.split(';')[0] ?? '')
      .filter(Boolean);

    const csrf =
      pairs.find((pair) => pair.startsWith('__Host-csrf='))?.slice('__Host-csrf='.length) ?? '';

    for (const name of ['__Host-session', '__Host-device', '__Host-csrf', '__Host-presession']) {
      const resHeaders = new Headers();

      const ctx = await authContext.fetch(
        {
          req: {
            method: 'POST',
            headers: new Headers({
              origin: ORIGIN,
              'sec-fetch-site': 'same-origin',
              cookie: pairs.join('; '),
              'x-csrf-token': csrf,
            }),
          },
          resHeaders,
        },
        { remoteAddress: META.ip },
      );

      const t = initTRPC.context<AuthContextOf<typeof auth>>().create();
      const { publicProcedure, writesCookies } = createAuthMiddlewares(t);

      const trustedDevice: TrustedDevice = {
        token: 'attacker-token',
        expiresAt: 0,
        cookie: { ...issued.cookie, name, value: 'overwritten' },
      };

      const router = t.router({
        collide: publicProcedure.use(writesCookies).mutation(({ ctx: c }) => {
          c.auth.setSession(issued, { trustedDevice });

          return null;
        }),
      });

      let thrown: unknown;

      try {
        await router.createCaller(ctx).collide();
      } catch (error) {
        thrown = error;
      }

      expect(thrown).toMatchObject({ code: 'INTERNAL_SERVER_ERROR' });
      expect((thrown as { cause?: unknown }).cause).toBeInstanceOf(AuthConfigError);
      expect(resHeaders.getSetCookie()).toEqual([]);
    }
  });

  it('refuses a forged-CSRF secondFactor call with rememberDevice before verifyChallenge runs, writing no cookie', async () => {
    const { auth, authContext, clock } = setup();

    await auth.register({ email: EMAIL, password: PASSWORD, meta: META });

    const initial = await auth.login({ email: EMAIL, password: PASSWORD, meta: META });

    if (!initial.ok || initial.value.kind !== 'session') throw new Error('sign-in failed');

    const started = await auth.twoFactor.enroll({
      session: initial.value.session.session,
      meta: META,
    });

    if (!started.ok) throw new Error(started.reason);

    const codeFor = (secret: string) => totpCode(base32(secret), Math.floor(clock.now() / STEP));

    await auth.twoFactor.confirmEnrollment({
      session: initial.value.session.session,
      code: codeFor(started.value.secret),
      meta: META,
    });

    clock.advance(STEP);

    const challenged = await auth.login({ email: EMAIL, password: PASSWORD, meta: META });

    if (!challenged.ok || challenged.value.kind !== 'challenge')
      throw new Error('expected challenge');

    const verifySpy = vi.spyOn(auth.twoFactor, 'verifyChallenge');

    const t = initTRPC
      .context<AuthContextOf<typeof auth>>()
      .create({ errorFormatter: authErrorFormatter });

    const { publicProcedure, writesCookies } = createAuthMiddlewares(t);

    const router = t.router({
      secondFactor: publicProcedure
        .use(writesCookies)
        .input(z.object({ challenge: z.string(), code: z.string(), rememberDevice: z.boolean() }))
        .output(csrfTokenOutput)
        .mutation(async ({ ctx, input }) => {
          const result = await auth.twoFactor.verifyChallenge({
            challenge: input.challenge,
            proof: { kind: 'totp', code: input.code },
            rememberDevice: input.rememberDevice,
            meta: ctx.auth.meta,
          });

          if (!result.ok) throw toTRPCError(result);

          return ctx.auth.setSession(result.value.session, {
            trustedDevice: result.value.trustedDevice,
          });
        }),
    });

    const req = new Request(`${ORIGIN}/trpc/secondFactor`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'https://evil.example',
        'sec-fetch-site': 'cross-site',
      },
      body: JSON.stringify({
        challenge: challenged.value.challenge,
        code: codeFor(started.value.secret),
        rememberDevice: true,
      }),
    });

    const res = await fetchRequestHandler({
      endpoint: '/trpc',
      req,
      router,
      createContext: (opts) => authContext.fetch(opts, { remoteAddress: META.ip }),
      responseMeta: authResponseMeta(),
    });

    expect(res.status).toBe(403);
    expect(verifySpy).not.toHaveBeenCalled();
    expect(res.headers.getSetCookie()).toEqual([]);
  });

  it('refuses an unmarked procedure calling setSession with trustedDevice from untyped code', async () => {
    const { auth, authContext } = setup();

    await auth.register({ email: EMAIL, password: PASSWORD, meta: META });

    const login = await auth.login({ email: EMAIL, password: PASSWORD, meta: META });

    if (!login.ok || login.value.kind !== 'session') throw new Error('sign-in failed');

    const resHeaders = new Headers();

    const { auth: state } = await authContext.fetch(
      {
        req: { method: 'POST', headers: new Headers({ origin: ORIGIN }) },
        resHeaders,
      },
      { remoteAddress: META.ip },
    );

    const issued = login.value.session;

    const trustedDevice: TrustedDevice = {
      token: 'device-token',
      expiresAt: 0,
      cookie: { ...issued.cookie, name: '__Host-two-factor-device' },
    };

    expect(() => (state as unknown as AuthWriter).setSession(issued, { trustedDevice })).toThrow(
      AuthConfigError,
    );

    expect(resHeaders.getSetCookie()).toEqual([]);
  });
});
