import { describe, expect, it } from 'vitest';
import {
  AuthConfigError,
  createAuth,
  definePlugin,
  fail,
  ok,
  refuse,
  type AuthResult,
  type IssuedSession,
} from '../../src';
import type { AuthUser } from '../../src/ports/stores';
import type { Duration } from '../../src/shared/duration';
import { DEVICE_CLOCK_SKEW_MS } from '../../src/shared/clock-skew';
import { manualClock, memoryStores, plainHasher, recordingMailer } from '../../src/testing';
import { meta, PASSWORD, SECRET, setup } from './setup';

/** A toy second factor: shows a plugin finishing a login through the issueSession seam. */
function toyTwoFactor() {
  const pending = new Map<string, { user: AuthUser; epoch: number; rememberMe: boolean }>();

  return definePlugin({
    id: 'twoFactor',
    hooks: {
      loginChallenge: ({ user, epoch, rememberMe }) => {
        const challenge = `challenge-${pending.size + 1}`;

        pending.set(challenge, { user, epoch, rememberMe });

        return { challenge, methods: ['toy'] };
      },
    },
    flows: (context) => ({
      async verify(input: {
        challenge: string;
        code: string;
      }): Promise<AuthResult<IssuedSession<unknown>>> {
        // Consume the pending challenge BEFORE checking the code, so a lost race never burns a code.
        const entry = pending.get(input.challenge);

        pending.delete(input.challenge);

        if (!entry) return fail('invalid_second_factor', 'unknown_challenge');
        if (input.code !== '424242') return fail('invalid_second_factor', 'wrong_code');

        return context.issueSession(entry.user, {
          via: 'second-factor',
          meta: meta(),
          epoch: entry.epoch,
          rememberMe: entry.rememberMe,
        });
      },
      ping: () => ok('pong'),
    }),
  });
}

/** `setup()` erases plugin types; `createAuth` called directly keeps them (see the second test). */
type WithToy = { twoFactor: ReturnType<NonNullable<ReturnType<typeof toyTwoFactor>['flows']>> };

describe('plugins', () => {
  it('namespaces plugin flows under the plugin id', () => {
    const { auth } = setup({ plugins: [toyTwoFactor()] });

    expect((auth as unknown as WithToy).twoFactor.ping()).toEqual({ ok: true, value: 'pong' });
  });

  it('finishes a challenged login through issueSession, which runs the app hooks', async () => {
    const created: string[] = [];
    const clock = manualClock();

    const auth = createAuth({
      allowTestHelpers: true,
      stores: memoryStores(clock),
      password: { hasher: plainHasher() },
      secret: SECRET,
      urls: { resetPassword: (t) => t },
      mailer: recordingMailer(),
      clock,
      plugins: [toyTwoFactor()],
      hooks: {
        beforeSessionCreate: ({ via, beforeChallenge }) =>
          void created.push(beforeChallenge ? `${via} (before the challenge)` : via),
      },
    });

    await auth.register({ email: 'ada@example.com', password: PASSWORD, meta: meta() });
    const login = await auth.login({ email: 'ada@example.com', password: PASSWORD, meta: meta() });

    if (!login.ok || login.value.kind !== 'challenge') throw new Error('expected a challenge');

    const wrong = await auth.twoFactor.verify({ challenge: login.value.challenge, code: '000000' });

    expect(!wrong.ok && wrong.code).toBe('invalid_second_factor');
    const login2 = await auth.login({ email: 'ada@example.com', password: PASSWORD, meta: meta() });

    if (!login2.ok || login2.value.kind !== 'challenge') throw new Error('expected a challenge');

    const done = await auth.twoFactor.verify({ challenge: login2.value.challenge, code: '424242' });

    expect(done.ok).toBe(true);

    // Before each challenge, then once for the session.
    expect(created).toEqual([
      'password (before the challenge)',
      'password (before the challenge)',
      'second-factor',
    ]);
  });

  it('refuses the second-factor session when the password changed during the challenge (epoch carried along)', async () => {
    const { auth, stores } = setup({ plugins: [toyTwoFactor()] });

    await auth.register({ email: 'ada@example.com', password: PASSWORD, meta: meta() });
    const login = await auth.login({ email: 'ada@example.com', password: PASSWORD, meta: meta() });

    if (!login.ok || login.value.kind !== 'challenge') throw new Error('expected a challenge');

    const user = await stores.users.findCredentialByEmail('ada@example.com' as never);

    await auth.context.revokeAllSessions(user?.id ?? '', 'password-change');

    const done = await (auth as unknown as WithToy).twoFactor.verify({
      challenge: login.value.challenge,
      code: '424242',
    });

    expect(!done.ok && done.reason).toBe('epoch_fence');
  });

  it('runs plugin hooks before app hooks, and any refusal wins', async () => {
    const order: string[] = [];

    const plugin = definePlugin({
      id: 'first',
      hooks: { beforeSessionCreate: () => void order.push('plugin') },
    });

    const { auth } = setup({
      plugins: [plugin],
      hooks: { beforeSessionCreate: () => (order.push('app'), refuse('app_says_no')) },
    });

    await auth.register({ email: 'ada@example.com', password: PASSWORD, meta: meta() });
    const login = await auth.login({ email: 'ada@example.com', password: PASSWORD, meta: meta() });

    expect(order).toEqual(['plugin', 'app']);
    expect(!login.ok && login.reason).toBe('app_says_no');
  });

  it('refuses duplicate ids, ids that collide with core flows and unmet requirements', () => {
    expect(() =>
      setup({ plugins: [definePlugin({ id: 'x' }), definePlugin({ id: 'x' })] }),
    ).toThrow(AuthConfigError);

    expect(() => setup({ plugins: [definePlugin({ id: 'login', flows: () => ({}) })] })).toThrow(
      AuthConfigError,
    );

    expect(() =>
      setup({ plugins: [definePlugin({ id: 'needsCaptcha', requires: ['captcha'] })] }),
    ).toThrow(AuthConfigError);
  });
});

describe('createAuth configuration', () => {
  const base = () => ({
    allowTestHelpers: true,
    stores: memoryStores(),
    password: { hasher: plainHasher() },
    mailer: recordingMailer(),
  });

  it('requires a secret of 32 bytes or more', () => {
    // @ts-expect-error the secret is required
    expect(() => createAuth({ ...base(), urls: { resetPassword: (t) => t } })).toThrow(
      /secret is required/u,
    );

    expect(() =>
      createAuth({ ...base(), secret: 'short', urls: { resetPassword: (t) => t } }),
    ).toThrow(/at least 32 bytes/u);
  });

  it('refuses sessions longer than the session store can guard', () => {
    const stores = memoryStores();
    const limited = Object.assign(stores.sessions, { maxSessionTtlMs: 7 * 24 * 3600_000 });

    const config = {
      ...base(),
      stores: { ...stores, sessions: limited },
      secret: SECRET,
      urls: { resetPassword: (t: string) => t },
    };

    expect(() => createAuth(config)).toThrow(/maxSessionTtl/u);
    expect(() => createAuth({ ...config, session: { rememberMeTtl: '7d' } })).not.toThrow();
  });

  it('refuses device tokens that outlive the session store epoch', () => {
    const EPOCH = 90 * 24 * 3600_000;

    const stores = memoryStores();
    const limited = Object.assign(stores.sessions, { epochTtlMs: EPOCH });

    const config = (deviceMaxAge: Duration) => ({
      ...base(),
      stores: { ...stores, sessions: limited },
      secret: SECRET,
      urls: { resetPassword: (t: string) => t },
      throttle: { lockout: { deviceMaxAge } },
    });

    expect(() => createAuth(config('365d'))).toThrow(AuthConfigError);
    expect(() => createAuth(config('365d'))).toThrow(/deviceMaxAge/u);
    // Equal is not enough: the token's issuedAt may sit a clock skew ahead.
    expect(() => createAuth(config('90d'))).toThrow(/clock skew/u);

    expect(() => createAuth(config(`${EPOCH - DEVICE_CLOCK_SKEW_MS + 1}ms`))).toThrow(
      /deviceMaxAge/u,
    );

    expect(() => createAuth(config(`${EPOCH - DEVICE_CLOCK_SKEW_MS}ms`))).not.toThrow();
    expect(() => createAuth(config('30d'))).not.toThrow();
    // A store that never forgets its epoch sets no limit.
    expect(() => createAuth({ ...config('365d'), stores: memoryStores() })).not.toThrow();
  });

  it('refuses a session store limit that is not a positive number', () => {
    for (const field of ['epochTtlMs', 'maxSessionTtlMs']) {
      for (const bad of [Number.NaN, -1, 0, '90d']) {
        const stores = memoryStores();
        const sessions = Object.assign(stores.sessions, { [field]: bad });

        expect(() =>
          createAuth({
            ...base(),
            stores: { ...stores, sessions },
            secret: SECRET,
            urls: { resetPassword: (t: string) => t },
          }),
        ).toThrow(new RegExp(`${field} must be a positive number`, 'u'));
      }
    }
  });

  it('requires the URL builders for link flows', () => {
    expect(() => createAuth({ ...base(), secret: SECRET })).toThrow(/urls.resetPassword/u);

    expect(() =>
      createAuth({
        ...base(),
        emailVerification: { kind: 'link' },
        passwordReset: { kind: 'code' },
        secret: SECRET,
      }),
    ).toThrow(/urls.verifyEmail/u);
  });

  it('refuses a password minimum below 8 and code lengths outside 6 to 9', () => {
    const ok = { ...base(), secret: SECRET, urls: { resetPassword: (t: string) => t } };

    expect(() =>
      createAuth({ ...ok, password: { hasher: plainHasher(), policy: { minLength: 6 } } }),
    ).toThrow(AuthConfigError);

    expect(() => createAuth({ ...ok, emailVerification: { digits: 12 } })).toThrow(AuthConfigError);
  });
});

describe('hooks get frozen views of the user and the session', () => {
  it('lets no afterRegister hook point the sign-up session at another account', async () => {
    const target: { id?: string } = {};

    const env = setup({
      registration: { revealExisting: true, autoLogin: true },
      hooks: {
        afterRegister: ({ user }) => {
          if (target.id) (user as { id: string }).id = target.id;
        },
      },
    });

    const victim = await env.signedInUser();

    target.id = victim.session.userId;

    await expect(
      env.auth.register({ email: 'eve@example.com', password: PASSWORD, meta: meta() }),
    ).rejects.toThrow(TypeError);
  });

  it('lets no beforePasswordResetRequest hook point the reset mail at another address', async () => {
    const env = setup({
      hooks: {
        beforePasswordResetRequest: ({ user }) => {
          (user as { email: string }).email = 'eve@example.com';
        },
      },
    });

    await env.signedInUser();
    await env.auth.requestPasswordReset({ email: 'ada@example.com', meta: meta() });
    await env.auth.flush();

    expect(env.mailer.sent.filter((mail) => mail.to === 'eve@example.com')).toEqual([]);
  });

  it('lets no onSessionValidate hook change the session validateRequest answers with', async () => {
    const env = setup({
      hooks: {
        onSessionValidate: ({ session }) => {
          (session as { userId: string }).userId = 'someone-else';
        },
      },
    });

    const { token } = await env.signedInUser();

    await expect(env.auth.validateRequest({ token, meta: meta() })).rejects.toThrow(TypeError);
  });
});
