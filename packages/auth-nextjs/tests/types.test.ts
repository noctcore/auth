// The session the helpers hand back goes straight into the same auth
// instance's flows, with the session attributes inferred from `auth`: no
// cast, typed attributes or not. Checked by `tsc` (the package typecheck);
// the runtime part only proves the calls work end to end.
import {
  AuthConfigError,
  createAuth,
  type AuthUser,
  type IssuedSession,
  type RequestMeta,
  type ValidatedSession,
} from '@noctcore/auth';
import type { TrustedDevice } from '@noctcore/auth/two-factor';
import { manualClock, memoryStores, plainHasher, recordingMailer } from '@noctcore/auth/testing';
import type { NextProxy } from 'next/server';
import { describe, expect, expectTypeOf, it } from 'vitest';
import {
  createNextAuth,
  type ApiKeyContext,
  type PresenceProxy,
  type SessionExtras,
  type SignedIn,
} from '../src';
import { onRequest } from './next-request';
import { AUTH_SECRET, CSRF_SECRET, EMAIL, keySetup, META, ORIGIN, PASSWORD } from './support';

interface Tenanted {
  readonly tenant: string;
}

function build<A>(auth: ReturnType<typeof createAuth<AuthUser, A>>) {
  return createNextAuth({
    auth,
    trustedHops: 0,
    csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] },
  });
}

function coreOptions() {
  const clock = manualClock();

  return {
    stores: memoryStores(clock),
    clock,
    allowTestHelpers: true,
    password: { hasher: plainHasher(), breachCheck: false },
    session: { cookie: { secure: false } },
    secret: AUTH_SECRET,
    urls: { resetPassword: (token: string) => `${ORIGIN}/reset#${token}` },
    mailer: recordingMailer(),
  } as const;
}

/** Signs the user in through the core and makes the session cookie the current request's. */
async function signIn<A>(auth: ReturnType<typeof createAuth<AuthUser, A>>): Promise<void> {
  await auth.register({ email: EMAIL, password: PASSWORD, meta: META });

  const login = await auth.login({ email: EMAIL, password: PASSWORD, meta: META });

  if (!login.ok || login.value.kind !== 'session') throw new Error('sign-in failed');

  onRequest({ cookie: `${auth.cookieName}=${login.value.session.token}` });
}

describe('session attribute types', () => {
  it('feeds an untyped-attributes session back into sessions.list and sessions.revoke', async () => {
    const auth = createAuth(coreOptions());

    const next = createNextAuth({
      auth,
      trustedHops: 0,
      csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] },
    });

    expectTypeOf(next.getSession).returns.resolves.toEqualTypeOf<SignedIn<
      AuthUser,
      Record<string, never>
    > | null>();

    await signIn(auth);

    const result = await next.requireSession();

    if (!result.ok) throw new Error('not signed in');

    const { session } = result.value;
    const listed = await auth.sessions.list(session);

    expect(listed).toHaveLength(1);

    const revoked = await auth.sessions.revoke({
      session,
      handle: listed[0]?.handle ?? '',
      meta: META,
    });

    expect(revoked).toMatchObject({ ok: true, value: { revoked: true } });
  });

  it('feeds a typed-attributes session back into sessions.list and sessions.revoke', async () => {
    const auth = createAuth<AuthUser, Tenanted>({
      ...coreOptions(),
      hooks: { sessionAttributes: () => ({ tenant: 'acme' }) },
    });

    const next = build(auth);

    await signIn(auth);

    const result = await next.requireSession();

    if (!result.ok) throw new Error('not signed in');

    const { session } = result.value;

    expectTypeOf(session).toEqualTypeOf<ValidatedSession<Tenanted>>();
    expect(session.attributes.tenant).toBe('acme');

    const listed = await auth.sessions.list(session);

    const revoked = await auth.sessions.revoke({
      session,
      handle: listed[0]?.handle ?? '',
      meta: META,
    });

    expect(revoked).toMatchObject({ ok: true, value: { revoked: true } });
  });

  it('refuses a session of other attributes at compile time', () => {
    type TypedList = ReturnType<typeof createAuth<AuthUser, Tenanted>>['sessions']['list'];
    type UntypedSession = SignedIn<AuthUser, Record<string, never>>['session'];

    expectTypeOf<UntypedSession>().not.toExtend<Parameters<TypedList>[0]>();
  });
});

describe('setSession extras types', () => {
  it("takes only the two-factor plugin's remembered device, never an issued session", () => {
    expectTypeOf<NonNullable<SessionExtras['trustedDevice']>>().toEqualTypeOf<TrustedDevice>();

    expectTypeOf<IssuedSession<unknown>>().not.toExtend<
      NonNullable<SessionExtras['trustedDevice']>
    >();
  });
});

describe('API key route types', () => {
  it('hands the body an API key context with no session, and refuses session options beside apiKey', () => {
    const { next } = keySetup();

    next.route(
      (_request, ctx) => {
        expectTypeOf(ctx).toEqualTypeOf<ApiKeyContext<AuthUser>>();
        expectTypeOf(ctx).not.toHaveProperty('signedIn');
        expectTypeOf(ctx).not.toHaveProperty('setSession');
        expectTypeOf(ctx).not.toHaveProperty('setCookie');
        expectTypeOf(ctx).not.toHaveProperty('readDeviceToken');

        return new Response();
      },
      { apiKey: { scope: 'repo:read' } },
    );

    // Each is refused at compile time, and thrown where it is defined for code the compiler never saw.
    const scoped = { scope: 'repo:read' };

    const mixed = [
      // @ts-expect-error a key route reads no session
      () => next.route(() => new Response(), { apiKey: scoped, session: 'optional' }),
      // @ts-expect-error a key route skips the CSRF check, so it takes no CSRF mode
      () => next.route(() => new Response(), { apiKey: scoped, csrf: 'origin' }),
      // @ts-expect-error the scope is required
      () => next.route(() => new Response(), { apiKey: {} }),
      // @ts-expect-error a Server Action takes no API key
      () => next.action(async () => 'ran', { apiKey: scoped }),
    ];

    for (const define of mixed) expect(define).toThrow(AuthConfigError);
  });
});

describe('requestMeta and presenceProxy types', () => {
  it('returns RequestMeta from requestMeta() and keeps PresenceProxy assignable to NextProxy', () => {
    const auth = createAuth(coreOptions());
    const next = build(auth);
    const proxy = next.presenceProxy({ protect: ['/account'], signIn: '/login' });

    expectTypeOf(next.requestMeta).returns.resolves.toEqualTypeOf<RequestMeta>();
    expectTypeOf(proxy).toEqualTypeOf<PresenceProxy>();
    expectTypeOf(proxy).toExtend<NextProxy>();
  });
});
