// A213: a plugin write for the user of a session that skips the acting-user guard.
//
// Every plugin method that takes a session and writes for its user (a key, a
// factor, a step-up proof, a link, an invitation, a member, an approval) has
// to read that session live and the account's disabled state before it writes.
// One method that forgets, today or in a plugin added later, lets a revoked
// session, or a session of a disabled account its revocation missed, write
// for the account: a factor or a key it holds once the account is opened
// again, a member it added while closed.
//
// Stopped by: core/auth-core.ts (`requireActingSession`: the session read live,
//   then the disabled state, then freshness when asked; it writes nothing), and
//   every plugin method marked `guarded` below, which reads its session through
//   it before any store write, throttle count or audit row of its own, but the
//   ones its case declares with a reason (a per-IP count every call makes, the
//   OAuth callback's one-time state and its provider identity count), checked
//   on each case's successful call. The table classifies every method of
//   every plugin under src/plugins: a new plugin or method fails this test
//   until it is classified, a method whose input has a `session` field or is
//   a session object cannot be filed as taking none (a type check; a session
//   passed under another name or a narrower shape is not caught), and a method left out of the guard is
//   listed with the reason it may act for a disabled account (it only reads,
//   or only takes away).
// Learn: Revocation races and the epoch fence (/auth/learn/revocation-races/)
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, expectTypeOf, it, vi } from 'vitest';

import { AuthCore } from '../../src/core/auth-core';
import type { StoredSession } from '../../src/ports/stores';
import {
  MemoryApiKeyStore,
  MemoryCounterStore,
  MemoryInvitationStore,
  MemoryMembershipStore,
  MemoryProviderAccountStore,
  MemorySessionStore,
  MemoryTokenStore,
  MemoryTwoFactorStore,
  MemoryUserStore,
} from '../../src/testing';
import { apiKeyApp } from '../api-keys/setup';
import { deviceApp } from '../device-code/setup';
import { meta } from '../flows/setup';
import { invitationApp, SCOPE as INVITE_SCOPE } from '../invitations/setup';
import { acting, membershipApp } from '../membership/setup';
import { refreshApp } from '../oauth/refresh-setup';
import { oauthApp } from '../oauth/setup';
import { hasLocalFilesAndSockets } from '../runtimes/runtime';
import { twoFactorApp } from '../two-factor/setup';
import { PACKAGE_DIR } from './package-dir';

/** How a plugin method stands to the guard. */
type Rule =
  /** Takes a session and writes (or hands out a credential) for its user: through `requireActingSession` first. */
  | { readonly kind: 'guarded' }
  /** Takes a session but acts for a disabled account on purpose: why. */
  | { readonly kind: 'allowed'; readonly why: string }
  /** Takes no session of the user it acts for (a sign-in, a grant, a token, an admin call). */
  | { readonly kind: 'no-session' };

const guarded = { kind: 'guarded' } as const satisfies Rule;
const noSession = { kind: 'no-session' } as const satisfies Rule;
const allowed = (why: string) => ({ kind: 'allowed', why }) as const satisfies Rule;

/** Every method of every plugin's flows, by the key it is installed under. */
const RULES = {
  apiKeys: {
    create: guarded,
    authorizeCreation: guarded,
    createFromGrant: noSession,
    verify: noSession,
    requireScope: noSession,
    list: allowed('reads the keys only'),
    revoke: allowed('only takes a key away; disable revokes every key anyway'),
    revokeAll: allowed('only takes keys away; disable revokes every key anyway'),
    revokeAllForUser: noSession,
    revokeLeaked: noSession,
  },
  deviceCode: {
    start: noSession,
    lookup: allowed('reads what a code asks for; decides nothing'),
    approve: guarded,
    deny: allowed('only refuses a login; grants nothing'),
    poll: noSession,
  },
  invitations: {
    create: guarded,
    list: guarded,
    revoke: guarded,
    accept: guarded,
    register: noSession,
  },
  membership: {
    add: guarded,
    changeRole: guarded,
    remove: guarded,
  },
  oauth: {
    authorize: noSession,
    authorizeLink: guarded,
    callback: guarded,
    unlink: guarded,
    accounts: allowed('lists the links only, without tokens'),
    providerTokens: guarded,
    refreshProviderTokens: guarded,
    stateCookieName: noSession,
  },
  twoFactor: {
    enroll: guarded,
    confirmEnrollment: guarded,
    challenge: noSession,
    verifyProof: noSession,
    reset: noSession,
    verifyChallenge: noSession,
    stepUp: guarded,
    requireStepUp: guarded,
    disable: guarded,
    regenerateRecoveryCodes: guarded,
    status: guarded,
    revokeTrustedDevices: allowed(
      'reads the session live, but lets a disabled account through: it only takes trusted devices away',
    ),
    sweepUnenrolled: noSession,
    refreshStanding: noSession,
    readTrustedDeviceToken: noSession,
  },
} as const satisfies Readonly<Record<string, Readonly<Record<string, Rule>>>>;

/** The key each plugin directory's flows are installed under. */
const PLUGIN_KEYS: Readonly<Record<string, string>> = {
  'api-keys': 'apiKeys',
  'device-code': 'deviceCode',
  invitations: 'invitations',
  membership: 'membership',
  oauth: 'oauth',
  'two-factor': 'twoFactor',
};

/** The function names on a flows object. */
const methodsOf = (flows: object) =>
  Object.entries(flows)
    .filter(([, value]) => typeof value === 'function')
    .map(([name]) => name)
    .sort();

/** Store classes whose async methods other than reads are writes for an account. */
const STORES = [
  MemoryUserStore,
  MemorySessionStore,
  MemoryTokenStore,
  MemoryApiKeyStore,
  MemoryInvitationStore,
  MemoryMembershipStore,
  MemoryProviderAccountStore,
  MemoryTwoFactorStore,
  MemoryCounterStore,
];

const READ = /^(find|list|count|get)/u;

/** For a throttle count, which counter: the key without its subject (`rl:two-factor:<ip>` is `rl:two-factor`). */
const counterOf = (store: unknown, key: unknown) =>
  store === MemoryCounterStore && typeof key === 'string'
    ? `(${key.split(':').slice(0, 2).join(':')})`
    : '';

/**
 * Records, in order, every `requireActingSession` call (with the id of the
 * session it was given), every store write (a throttle count included) and
 * every audit row, until the mocks are restored.
 */
function record(): string[] {
  const events: string[] = [];
  const guard = AuthCore.prototype.requireActingSession;
  const emit = AuthCore.prototype.emit;

  vi.spyOn(AuthCore.prototype, 'requireActingSession').mockImplementation(function (
    this: AuthCore<never, never>,
    ...args: Parameters<typeof guard>
  ) {
    events.push(`guard:${String((args[0] as { id?: unknown } | null)?.id)}`);

    return guard.apply(this, args);
  });

  vi.spyOn(AuthCore.prototype, 'emit').mockImplementation(function (
    this: AuthCore<never, never>,
    ...args: Parameters<typeof emit>
  ) {
    events.push(`audit:${args[0].type}`);

    return emit.apply(this, args);
  });

  for (const store of STORES) {
    const proto = store.prototype as unknown as Record<string, (...args: unknown[]) => unknown>;

    for (const name of Object.getOwnPropertyNames(proto)) {
      const method = proto[name];

      // The port's methods are async; a synchronous one is a helper of the store.
      if (READ.test(name) || method?.constructor.name !== 'AsyncFunction') continue;

      vi.spyOn(proto, name).mockImplementation(function (this: unknown, ...args: unknown[]) {
        events.push(`write:${store.name}.${name}${counterOf(store, args[0])}`);

        return method.apply(this, args);
      });
    }
  }

  return events;
}

afterEach(() => {
  vi.restoreAllMocks();
});

/** Writes the disabled state alone, as a disable whose later steps failed leaves it. */
async function stateOnly(
  t: { stores: { users: MemoryUserStore }; clock: { now(): number } },
  userId: string,
) {
  await t.stores.users.disableAccount(userId, {
    disabledAt: t.clock.now(),
    reason: 'banned',
    actor: null,
  });
}

/**
 * One guarded method, set up so that the call succeeds for an open account:
 * the session it acts with, how to write the disabled state alone, the call,
 * and, in order, every store write, throttle count and audit row the flow
 * makes on purpose before it reaches the guard, with the reason. Anything
 * else before the guard fails the case.
 */
interface Case {
  readonly session: { readonly id: string };
  readonly disable: () => Promise<void>;
  readonly call: () => Promise<unknown>;
  readonly before?: { readonly events: readonly string[]; readonly why: string };
}

const CASES: Readonly<Record<string, () => Promise<Case>>> = {
  'apiKeys.create': async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');

    return {
      session: owner.session,
      disable: () => stateOnly(t, owner.userId),
      call: () =>
        t.auth.apiKeys.create({
          session: owner.session,
          name: 'ci',
          scopes: ['repo:read'],
          expiresIn: '30d',
          meta: meta(),
        }),
    };
  },
  'apiKeys.authorizeCreation': async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');

    return {
      session: owner.session,
      disable: () => stateOnly(t, owner.userId),
      call: () =>
        t.auth.apiKeys.authorizeCreation({
          session: owner.session,
          name: 'cli',
          scopes: ['repo:read'],
          expiresIn: '30d',
          meta: meta(),
        }),
    };
  },
  'deviceCode.approve': async () => {
    const t = deviceApp();
    const owner = await t.user('admin');
    const started = await t.start();

    return {
      session: owner.session,
      disable: () => stateOnly(t, owner.userId),
      call: () => t.approve(owner, started.userCode),
    };
  },
  'invitations.create': async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });

    return {
      session: inviter.session,
      disable: () => stateOnly(t, inviter.userId),
      call: () =>
        t.auth.invitations.create({
          session: inviter.session,
          scope: INVITE_SCOPE,
          email: 'grace@example.com',
          meta: meta(),
        }),
    };
  },
  'invitations.list': async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });

    return {
      session: inviter.session,
      disable: () => stateOnly(t, inviter.userId),
      call: () =>
        t.auth.invitations.list({ session: inviter.session, scope: INVITE_SCOPE, meta: meta() }),
    };
  },
  'invitations.revoke': async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });
    const { invitation } = await t.invite(inviter, 'grace@example.com');

    return {
      session: inviter.session,
      disable: () => stateOnly(t, inviter.userId),
      call: () =>
        t.auth.invitations.revoke({
          session: inviter.session,
          scope: INVITE_SCOPE,
          id: invitation.id,
          meta: meta(),
        }),
    };
  },
  'invitations.accept': async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });
    const invited = await t.user({ email: 'grace@example.com' });
    const { token } = await t.invite(inviter, 'grace@example.com');

    return {
      session: invited.session,
      disable: () => stateOnly(t, invited.userId),
      call: () => t.auth.invitations.accept({ session: invited.session, token, meta: meta() }),
      before: {
        events: ['write:MemoryCounterStore.increment(rl:invitation-ip)'],
        why: 'every accept counts on the per-IP limit before it reads the token, a dead session too',
      },
    };
  },
  'membership.add': async () => {
    const t = membershipApp();
    const admin = await t.member('admin');
    const outsider = await t.member(null);

    return {
      session: admin.session,
      disable: () => stateOnly(t, admin.userId),
      call: () => t.auth.membership.add({ ...acting(admin, outsider), role: 'member' }),
    };
  },
  'membership.changeRole': async () => {
    const t = membershipApp();
    const admin = await t.member('admin');
    const target = await t.member('member');

    return {
      session: admin.session,
      disable: () => stateOnly(t, admin.userId),
      call: () => t.auth.membership.changeRole({ ...acting(admin, target), role: 'admin' }),
    };
  },
  'membership.remove': async () => {
    const t = membershipApp();
    const admin = await t.member('admin');
    const target = await t.member('member');

    return {
      session: admin.session,
      disable: () => stateOnly(t, admin.userId),
      call: () => t.auth.membership.remove(acting(admin, target)),
    };
  },
  'oauth.authorizeLink': async () => {
    const t = await oauthApp();
    const user = await t.passwordUser();

    return {
      session: user.session,
      disable: () => stateOnly(t, user.userId),
      call: () =>
        t.auth.oauth.authorizeLink({ session: user.session, provider: 'acme', meta: meta() }),
      before: {
        events: ['write:MemoryCounterStore.increment(rl:oauth-authorize-ip)'],
        why: 'every authorize call counts on the per-IP limit first, a dead session too',
      },
    };
  },
  'oauth.callback': async () => {
    const t = await oauthApp();
    const user = await t.passwordUser();

    t.idp.user('added', { email: 'a@example.com', emailVerified: true });

    const begun = await t.auth.oauth.authorizeLink({
      session: user.session,
      provider: 'acme',
      meta: meta(),
    });

    if (!begun.ok) throw new Error('authorizeLink failed');

    const params = t.idp.approve(begun.value.url, 'added');

    return {
      session: user.session,
      disable: () => stateOnly(t, user.userId),
      call: () => t.finish(params, t.cookieHeader(begun.value), { session: user.session }),
      before: {
        events: [
          'write:MemoryCounterStore.increment(rl:oauth-callback-ip)',
          'write:MemoryTokenStore.consume',
          'write:MemoryCounterStore.increment(rl:oauth-account)',
        ],
        why: 'every callback counts on the per-IP limit, spends its one-time state and counts on the provider identity limit before it reads the session',
      },
    };
  },
  'oauth.unlink': async () => {
    const t = await oauthApp();
    const user = await t.passwordUser();

    await t.store.link({
      provider: 'beta',
      subject: 'kept',
      userId: user.userId,
      issuer: null,
      createdAt: t.clock.now(),
      accessToken: null,
      refreshToken: null,
      accessTokenExpiresAt: null,
    });

    return {
      session: user.session,
      disable: () => stateOnly(t, user.userId),
      call: () => t.auth.oauth.unlink({ session: user.session, provider: 'beta', meta: meta() }),
    };
  },
  'oauth.providerTokens': async () => {
    const t = await oauthApp();
    const user = await t.passwordUser();

    return {
      session: user.session,
      disable: () => stateOnly(t, user.userId),
      call: () => t.auth.oauth.providerTokens({ session: user.session, provider: 'acme' }),
    };
  },
  'oauth.refreshProviderTokens': async () => {
    const t = await refreshApp();
    const user = await t.providerUser();

    // Inside the skew, so the call refreshes and stores the rotated tokens.
    t.ageTokens();

    return {
      session: user.session,
      disable: () => stateOnly(t, user.userId),
      call: () => t.auth.oauth.refreshProviderTokens({ session: user.session, provider: 'acme' }),
    };
  },
  'twoFactor.enroll': async () => {
    const t = twoFactorApp();
    const { session } = await t.signedIn();

    return {
      session,
      disable: () => stateOnly(t, session.userId),
      call: () => t.auth.twoFactor.enroll({ session, meta: meta() }),
      before: {
        events: ['write:MemoryCounterStore.increment(rl:two-factor)'],
        why: 'every call counts on the per-IP limit first, a dead session too',
      },
    };
  },
  'twoFactor.confirmEnrollment': async () => {
    const t = twoFactorApp();
    const { session } = await t.signedIn();
    const started = await t.auth.twoFactor.enroll({ session, meta: meta() });

    if (!started.ok) throw new Error('enroll failed');

    const code = t.codeFor(started.value.secret);

    return {
      session,
      disable: () => stateOnly(t, session.userId),
      call: () => t.auth.twoFactor.confirmEnrollment({ session, code, meta: meta() }),
      before: {
        events: ['write:MemoryCounterStore.increment(rl:two-factor)'],
        why: 'every call counts on the per-IP limit first, a dead session too',
      },
    };
  },
  'twoFactor.stepUp': async () => {
    const t = twoFactorApp();
    const { session, secret } = await t.enrolled();

    return {
      session,
      disable: () => stateOnly(t, session.userId),
      call: () =>
        t.auth.twoFactor.stepUp({
          session,
          proof: { kind: 'totp', code: t.codeFor(secret) },
          meta: meta(),
        }),
      before: {
        events: ['write:MemoryCounterStore.increment(rl:two-factor)'],
        why: 'every call counts on the per-IP limit first, a dead session too',
      },
    };
  },
  'twoFactor.requireStepUp': async () => {
    const t = twoFactorApp();
    const { session } = await t.enrolled();

    return {
      session,
      disable: () => stateOnly(t, session.userId),
      call: () => t.auth.twoFactor.requireStepUp(session),
    };
  },
  'twoFactor.disable': async () => {
    const t = twoFactorApp();
    const { session } = await t.enrolled();

    return {
      session,
      disable: () => stateOnly(t, session.userId),
      call: () => t.auth.twoFactor.disable({ session, meta: meta() }),
    };
  },
  'twoFactor.status': async () => {
    const t = twoFactorApp();
    const { session } = await t.enrolled();

    return {
      session,
      disable: () => stateOnly(t, session.userId),
      call: () => t.auth.twoFactor.status(session),
    };
  },
  'twoFactor.regenerateRecoveryCodes': async () => {
    const t = twoFactorApp();
    const { session } = await t.enrolled();

    return {
      session,
      disable: () => stateOnly(t, session.userId),
      call: () => t.auth.twoFactor.regenerateRecoveryCodes({ session, meta: meta() }),
    };
  },
};

const isWrite = (event: string) => event.startsWith('write:');
const isWriteOrAudit = (event: string) => isWrite(event) || event.startsWith('audit:');

/** Every plugin's flows, from an app with that plugin installed. */
async function installedFlows() {
  const keys = apiKeyApp();
  const device = deviceApp();
  const invites = invitationApp();
  const members = membershipApp();
  const links = await oauthApp();
  const factors = twoFactorApp();

  return {
    apiKeys: keys.auth.apiKeys,
    deviceCode: device.auth.deviceCode,
    invitations: invites.auth.invitations,
    membership: members.auth.membership,
    oauth: links.auth.oauth,
    twoFactor: factors.auth.twoFactor,
  };
}

type Flows = Awaited<ReturnType<typeof installedFlows>>;

/** Whether one argument type is a session, or an input object with a `session`. */
type SessionArg<T> =
  T extends Omit<StoredSession, 'attributes'>
    ? true
    : T extends object
      ? 'session' extends keyof T
        ? true
        : false
      : false;

/** Whether any argument of a flows method takes a session. */
type TakesSession<F> = F extends (...args: infer P) => unknown
  ? true extends SessionArg<P[number]>
    ? true
    : false
  : false;

/** The methods of `R` classified as `K`. */
type Classified<R, K> = { [M in keyof R]: R[M] extends { readonly kind: K } ? M : never }[keyof R];

/** Methods filed as `no-session` whose input names a session, as `plugin.method`. */
type MisfiledNoSession = {
  [P in keyof typeof RULES]: {
    [M in Classified<(typeof RULES)[P], 'no-session'> & keyof Flows[P]]: TakesSession<
      Flows[P][M]
    > extends true
      ? `${P}.${M & string}`
      : never;
  }[Classified<(typeof RULES)[P], 'no-session'> & keyof Flows[P]];
}[keyof typeof RULES];

/** Methods filed as `guarded` or `allowed` whose input takes no session, as `plugin.method`. */
type MisfiledSession = {
  [P in keyof typeof RULES]: {
    [M in Classified<(typeof RULES)[P], 'guarded' | 'allowed'> & keyof Flows[P]]: TakesSession<
      Flows[P][M]
    > extends true
      ? never
      : `${P}.${M & string}`;
  }[Classified<(typeof RULES)[P], 'guarded' | 'allowed'> & keyof Flows[P]];
}[keyof typeof RULES];

const GUARDED = Object.entries(RULES).flatMap(([plugin, methods]) =>
  Object.entries(methods)
    .filter(([, rule]) => rule.kind === 'guarded')
    .map(([method]) => `${plugin}.${method}`),
);

describe('A213: a plugin write for the user of a session that skips the acting-user guard', () => {
  // workerd has no file system to list the plugin directories from.
  it.skipIf(!hasLocalFilesAndSockets)('classifies every plugin directory', () => {
    const dirs = readdirSync(join(PACKAGE_DIR, 'src/plugins'), {
      withFileTypes: true,
    })
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name)
      .sort();

    expect(dirs).toEqual(Object.keys(PLUGIN_KEYS).sort());
  });

  it('classifies the same plugins in the key map, the rules and the installed apps', async () => {
    const flows: Record<string, unknown> = await installedFlows();
    const keys = Object.values(PLUGIN_KEYS).sort();

    expect(Object.keys(RULES).sort()).toEqual(keys);
    expect(Object.keys(flows).sort()).toEqual(keys);

    // Each plugin's flows are installed and have methods to classify.
    for (const key of keys) {
      const installed = flows[key];

      expect({ [key]: typeof installed }).toEqual({ [key]: 'object' });
      expect({ [key]: methodsOf(installed as object).length > 0 }).toEqual({ [key]: true });
    }
  });

  it('classifies every method each plugin installs', async () => {
    const flows: Record<string, object> = await installedFlows();
    const rules: Record<string, object> = RULES;

    for (const key of Object.values(PLUGIN_KEYS))
      expect({ [key]: methodsOf(flows[key] ?? {}) }).toEqual({
        [key]: Object.keys(rules[key] ?? {}).sort(),
      });
  });

  it('files a method as no-session only when its input names no session', () => {
    expectTypeOf<MisfiledNoSession>().toEqualTypeOf<never>();
    expectTypeOf<MisfiledSession>().toEqualTypeOf<never>();
  });

  it('gives every method left out of the guard its reason, and every guarded one a case', () => {
    const unexplained = Object.entries(RULES).flatMap(([plugin, methods]) =>
      Object.entries(methods)
        .filter(([, rule]) => rule.kind === 'allowed' && rule.why.trim() === '')
        .map(([method]) => `${plugin}.${method}`),
    );

    expect(unexplained).toEqual([]);

    expect(Object.keys(CASES).sort()).toEqual([...GUARDED].sort());
  });

  it.each(GUARDED)(
    '%s reads its session through the guard before its first write',
    async (name) => {
      const setup = CASES[name];

      if (!setup) throw new Error(`no case for ${name}`);

      const scenario = await setup();
      const events = record();
      const result = await scenario.call();

      // The case is a real success, so the writes it records are the ones
      // the method makes for an open account.
      expect(result).toMatchObject({ ok: true });

      const guardAt = events.indexOf(`guard:${scenario.session.id}`);

      expect(guardAt).toBeGreaterThanOrEqual(0);

      expect(events.slice(0, guardAt).filter(isWriteOrAudit)).toEqual(
        scenario.before?.events ?? [],
      );
    },
  );

  it.each(GUARDED)(
    '%s writes nothing for a session of a disabled account the revocation missed',
    async (name) => {
      const setup = CASES[name];

      if (!setup) throw new Error(`no case for ${name}`);

      const scenario = await setup();

      await scenario.disable();

      const events = record();
      const result = await scenario.call();

      expect(result).toMatchObject({
        ok: false,
        code: 'session_expired',
        reason: 'disabled_account',
      });

      // Only the writes the case declares before the guard; the refusal's
      // own audit row is not a write for the account.
      expect(events).toContain(`guard:${scenario.session.id}`);
      expect(events.filter(isWrite)).toEqual((scenario.before?.events ?? []).filter(isWrite));
    },
  );
});
