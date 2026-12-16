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
//   then the disabled state, then freshness when asked, before anything is
//   written), and every plugin method marked `guarded` below, which reads its
//   session through it before its first store write. The table classifies every
//   method of every plugin under src/plugins: a new plugin or method fails this
//   test until it is classified, and a method left out of the guard is listed
//   with the reason it may act for a disabled account (it only reads, or only
//   takes away).
// Learn: Revocation races and the epoch fence (/auth/learn/revocation-races/)
import { readdirSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { AuthCore } from '../../src/core/auth-core';
import {
  MemoryApiKeyStore,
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
import { oauthApp } from '../oauth/setup';
import { hasLocalFilesAndSockets } from '../runtimes/runtime';
import { twoFactorApp } from '../two-factor/setup';

/** How a plugin method stands to the guard. */
type Rule =
  /** Takes a session and writes (or hands out a credential) for its user: through `requireActingSession` first. */
  | { readonly kind: 'guarded' }
  /** Takes a session but acts for a disabled account on purpose: why. */
  | { readonly kind: 'allowed'; readonly why: string }
  /** Takes no session of the user it acts for (a sign-in, a grant, a token, an admin call). */
  | { readonly kind: 'no-session' };

const guarded: Rule = { kind: 'guarded' };
const noSession: Rule = { kind: 'no-session' };
const allowed = (why: string): Rule => ({ kind: 'allowed', why });

/** Every method of every plugin's flows, by the key it is installed under. */
const RULES: Readonly<Record<string, Readonly<Record<string, Rule>>>> = {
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
    status: allowed('reads the factor state only'),
    revokeTrustedDevices: allowed('only takes trusted devices away; grants nothing'),
    sweepUnenrolled: noSession,
    refreshStanding: noSession,
    readTrustedDeviceToken: noSession,
  },
};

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
];

const READ = /^(find|list|count|get)/u;

/**
 * Records, in order, every `requireActingSession` call (with the id of the
 * session it was given) and every store write, until the mocks are restored.
 */
function record(): string[] {
  const events: string[] = [];
  const guard = AuthCore.prototype.requireActingSession;

  vi.spyOn(AuthCore.prototype, 'requireActingSession').mockImplementation(function (
    this: AuthCore<never, never>,
    ...args: Parameters<typeof guard>
  ) {
    events.push(`guard:${String((args[0] as { id?: unknown } | null)?.id)}`);

    return guard.apply(this, args);
  });

  for (const store of STORES) {
    const proto = store.prototype as unknown as Record<string, (...args: unknown[]) => unknown>;

    for (const name of Object.getOwnPropertyNames(proto)) {
      const method = proto[name];

      // The port's methods are async; a synchronous one is a helper of the store.
      if (READ.test(name) || method?.constructor.name !== 'AsyncFunction') continue;

      vi.spyOn(proto, name).mockImplementation(function (this: unknown, ...args: unknown[]) {
        events.push(`write:${store.name}.${name}`);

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
 * and the writes the flow makes on its own before it reaches the session (the
 * OAuth callback spends its one-time state first), with the reason.
 */
interface Case {
  readonly session: { readonly id: string };
  readonly disable: () => Promise<void>;
  readonly call: () => Promise<unknown>;
  readonly before?: { readonly writes: readonly string[]; readonly why: string };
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
        writes: ['write:MemoryTokenStore.consume'],
        why: 'the callback spends its one-time state before it reads anything else',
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
  'twoFactor.enroll': async () => {
    const t = twoFactorApp();
    const { session } = await t.signedIn();

    return {
      session,
      disable: () => stateOnly(t, session.userId),
      call: () => t.auth.twoFactor.enroll({ session, meta: meta() }),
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

/** The store writes among `events`, but those the case makes on its own before the session. */
function writesIn(scenario: Case, events: readonly string[]): string[] {
  const own = new Set(scenario.before?.writes ?? []);

  return events.filter((event) => event.startsWith('write:') && !own.has(event));
}

/** Every plugin's flows, from an app with that plugin installed. */
async function installedFlows(): Promise<Record<string, object>> {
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

const GUARDED = Object.entries(RULES).flatMap(([plugin, methods]) =>
  Object.entries(methods)
    .filter(([, rule]) => rule.kind === 'guarded')
    .map(([method]) => `${plugin}.${method}`),
);

describe('A213: a plugin write for the user of a session that skips the acting-user guard', () => {
  // workerd has no file system to list the plugin directories from.
  it.skipIf(!hasLocalFilesAndSockets)('classifies every plugin directory', () => {
    const dirs = readdirSync(new URL('../../src/plugins/', import.meta.url), {
      withFileTypes: true,
    })
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name)
      .sort();

    expect(dirs).toEqual(Object.keys(PLUGIN_KEYS).sort());
  });

  it('classifies every method each plugin installs', async () => {
    const flows = await installedFlows();

    for (const key of Object.values(PLUGIN_KEYS))
      expect({ [key]: methodsOf(flows[key] ?? {}) }).toEqual({
        [key]: Object.keys(RULES[key] ?? {}).sort(),
      });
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
      expect(writesIn(scenario, events.slice(0, guardAt))).toEqual([]);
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

      expect(events).toContain(`guard:${scenario.session.id}`);
      expect(writesIn(scenario, events)).toEqual([]);
    },
  );
});
