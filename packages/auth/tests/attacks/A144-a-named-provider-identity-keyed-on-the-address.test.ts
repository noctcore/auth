// A144: signing in as someone through a named provider (Google, GitHub,
// Discord) by sharing their address or their old display name instead of
// their provider id.
//
// The victim signed up here through a provider. The attacker holds another
// account at the same provider with the same address (a provider that lets
// two accounts list one address, or the victim's old address now theirs),
// or takes over the victim's old login or username after a rename. If the
// provider were keyed on the address or the name, the attacker's sign-in
// would land in the victim's account.
//
// Stopped by: plugins/oauth/github.ts (the subject is the numeric `id`, not
//   the `login`), plugins/oauth/discord.ts (the snowflake `id`, not the
//   username), plugins/oauth/google.ts (the ID token's `sub`),
//   plugins/oauth/linking.ts (an unknown subject with an address an account
//   already holds is never signed in to that account; it is linked only by
//   the auto-link rules, which refuse a second account of one provider),
//   ports/provider-accounts.ts (keyed on provider and subject).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import { NAMED, providersApp } from '../oauth/providers-setup';

describe('A144: a named provider identity keyed on the address', () => {
  it.each(NAMED)(
    "%s: another provider account with the victim's address does not sign in as the victim",
    async (provider) => {
      const app = await providersApp();

      app.person(provider, '7001', 'ada@example.com', true);

      const victim = await app.signInWith(provider, '7001');

      if (!victim.ok || victim.value.kind !== 'session') throw new Error(JSON.stringify(victim));

      const victimId = victim.value.session.session.userId;

      app.person(provider, '7002', 'ada@example.com', true);

      expect(await app.signInWith(provider, '7002')).toMatchObject({
        ok: false,
        code: 'oauth_link_required',
        reason: 'provider_already_linked',
      });

      expect(await app.store.find(provider, '7002')).toBeNull();
      expect((await app.store.listByUser(victimId)).map((a) => a.subject)).toEqual(['7001']);
    },
  );

  it("github and discord: the victim's old login or username, now the attacker's, is not the identity", async () => {
    const app = await providersApp();

    app.githubApi.user('8001', {
      id: 8001,
      login: 'ada',
      emails: [{ email: 'ada@example.com', primary: true, verified: true }],
    });

    const first = await app.signInWith('github', '8001');

    if (!first.ok || first.value.kind !== 'session') throw new Error(JSON.stringify(first));

    const victimId = first.value.session.session.userId;

    app.discordApi.user('8001', {
      id: '8001',
      username: 'ada',
      email: 'ada@example.com',
      verified: true,
    });

    const both = await app.linkWith('discord', first.value.session.session, '8001');

    expect(both).toMatchObject({ ok: true, value: { kind: 'linked' } });

    // The victim renames; the attacker takes the old name, with an address of their own.
    app.githubApi.user('8002', {
      id: 8002,
      login: 'ada',
      emails: [{ email: 'mallory@example.com', primary: true, verified: true }],
    });

    app.discordApi.user('8002', {
      id: '8002',
      username: 'ada',
      email: 'mallory@example.com',
      verified: true,
    });

    for (const provider of ['github', 'discord'] as const) {
      const done = await app.signInWith(provider, '8002');

      if (!done.ok || done.value.kind !== 'session') throw new Error(JSON.stringify(done));

      expect(done.value.session.session.userId, provider).not.toBe(victimId);
    }
  });
});
