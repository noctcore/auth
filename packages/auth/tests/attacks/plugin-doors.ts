// The plugin methods that take a session, classified by how they stand to the
// acting-user guard (`requireActingSession`), with a case per guarded method
// that succeeds for an open account. Shared by A213 (the guard runs before
// any write) and A237 (a session whose account owes an action is refused at
// every guarded door).
import { vi } from 'vitest';

import { AuthCore } from '../../src/core/auth-core';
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
import { twoFactorApp } from '../two-factor/setup';

/** How a plugin method stands to the guard. */
export type Rule =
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
export const RULES = {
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
export const PLUGIN_KEYS: Readonly<Record<string, string>> = {
  'api-keys': 'apiKeys',
  'device-code': 'deviceCode',
  invitations: 'invitations',
  membership: 'membership',
  oauth: 'oauth',
  'two-factor': 'twoFactor',
};

/** The function names on a flows object. */
export const methodsOf = (flows: object) =>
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
export function record(): string[] {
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

/** Writes the disabled state alone, as a disable whose later steps failed leaves it. */
export async function stateOnly(
  t: { stores: { users: MemoryUserStore }; clock: { now(): number } },
  userId: string,
) {
  await t.stores.users.disableAccount(userId, {
    disabledAt: t.clock.now(),
    reason: 'banned',
    actor: null,
  });
}

/** The account a case acts for: how to close it, and how to require an action of it. */
function account(
  t: { stores: { users: MemoryUserStore }; clock: { now(): number } },
  userId: string,
): Pick<Case, 'disable' | 'restrict'> {
  return {
    disable: () => stateOnly(t, userId),
    restrict: async (action) => {
      await t.stores.users.addPendingAction(userId, action);
    },
  };
}

/**
 * One guarded method, set up so that the call succeeds for an open account:
 * the session it acts with, how to write the disabled state alone (or a
 * pending action), the call,
 * and, in order, every store write, throttle count and audit row the flow
 * makes on purpose before it reaches the guard, with the reason. Anything
 * else before the guard fails the case.
 */
export interface Case {
  readonly session: { readonly id: string };
  readonly disable: () => Promise<void>;
  /** Writes one pending action for the session's user, straight to the store. */
  readonly restrict: (action: string) => Promise<void>;
  readonly call: () => Promise<unknown>;
  readonly before?: { readonly events: readonly string[]; readonly why: string };
}

export const CASES: Readonly<Record<string, () => Promise<Case>>> = {
  'apiKeys.create': async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');

    return {
      session: owner.session,
      ...account(t, owner.userId),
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
      ...account(t, owner.userId),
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
      ...account(t, owner.userId),
      call: () => t.approve(owner, started.userCode),
    };
  },
  'invitations.create': async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });

    return {
      session: inviter.session,
      ...account(t, inviter.userId),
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
      ...account(t, inviter.userId),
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
      ...account(t, inviter.userId),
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
      ...account(t, invited.userId),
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
      ...account(t, admin.userId),
      call: () => t.auth.membership.add({ ...acting(admin, outsider), role: 'member' }),
    };
  },
  'membership.changeRole': async () => {
    const t = membershipApp();
    const admin = await t.member('admin');
    const target = await t.member('member');

    return {
      session: admin.session,
      ...account(t, admin.userId),
      call: () => t.auth.membership.changeRole({ ...acting(admin, target), role: 'admin' }),
    };
  },
  'membership.remove': async () => {
    const t = membershipApp();
    const admin = await t.member('admin');
    const target = await t.member('member');

    return {
      session: admin.session,
      ...account(t, admin.userId),
      call: () => t.auth.membership.remove(acting(admin, target)),
    };
  },
  'oauth.authorizeLink': async () => {
    const t = await oauthApp();
    const user = await t.passwordUser();

    return {
      session: user.session,
      ...account(t, user.userId),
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
      ...account(t, user.userId),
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
      ...account(t, user.userId),
      call: () => t.auth.oauth.unlink({ session: user.session, provider: 'beta', meta: meta() }),
    };
  },
  'oauth.providerTokens': async () => {
    const t = await oauthApp();
    const user = await t.passwordUser();

    return {
      session: user.session,
      ...account(t, user.userId),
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
      ...account(t, user.userId),
      call: () => t.auth.oauth.refreshProviderTokens({ session: user.session, provider: 'acme' }),
    };
  },
  'twoFactor.enroll': async () => {
    const t = twoFactorApp();
    const { session } = await t.signedIn();

    return {
      session,
      ...account(t, session.userId),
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
      ...account(t, session.userId),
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
      ...account(t, session.userId),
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
      ...account(t, session.userId),
      call: () => t.auth.twoFactor.requireStepUp(session),
    };
  },
  'twoFactor.disable': async () => {
    const t = twoFactorApp();
    const { session } = await t.enrolled();

    return {
      session,
      ...account(t, session.userId),
      call: () => t.auth.twoFactor.disable({ session, meta: meta() }),
    };
  },
  'twoFactor.status': async () => {
    const t = twoFactorApp();
    const { session } = await t.enrolled();

    return {
      session,
      ...account(t, session.userId),
      call: () => t.auth.twoFactor.status(session),
    };
  },
  'twoFactor.regenerateRecoveryCodes': async () => {
    const t = twoFactorApp();
    const { session } = await t.enrolled();

    return {
      session,
      ...account(t, session.userId),
      call: () => t.auth.twoFactor.regenerateRecoveryCodes({ session, meta: meta() }),
    };
  },
};

export const isWrite = (event: string) => event.startsWith('write:');
export const isWriteOrAudit = (event: string) => isWrite(event) || event.startsWith('audit:');

/** Every plugin's flows, from an app with that plugin installed. */
export async function installedFlows() {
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

export type Flows = Awaited<ReturnType<typeof installedFlows>>;
