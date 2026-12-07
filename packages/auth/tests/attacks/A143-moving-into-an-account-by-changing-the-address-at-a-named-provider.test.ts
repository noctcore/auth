// A143: moving into another account by changing the address at a named
// provider (Google, GitHub, Discord).
//
// The attacker signs up here through their own provider account, then
// changes its address at the provider to the victim's (and gets it marked
// verified, which a provider may do for an address the attacker briefly
// controlled), and signs in again, hoping the provider or the plugin now
// resolves the sign-in by address.
//
// Stopped by: plugins/oauth/github.ts, plugins/oauth/discord.ts and
//   plugins/oauth/google.ts (the subject is the provider's user id, never an
//   address), plugins/oauth/linking.ts (a linked subject signs in to its own
//   account whatever address the provider now gives).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import { NAMED, providersApp } from '../oauth/providers-setup';

describe('A143: moving into an account by changing the address at a named provider', () => {
  it.each(NAMED)(
    "%s: the attacker keeps landing in their own account after the address becomes the victim's",
    async (provider) => {
      const app = await providersApp();
      const victim = await app.passwordUser('victim@example.com');

      app.person(provider, '6001', 'mallory@example.com', true);

      const first = await app.signInWith(provider, '6001');

      if (!first.ok || first.value.kind !== 'session') throw new Error(JSON.stringify(first));

      const attackerId = first.value.session.session.userId;

      app.person(provider, '6001', 'victim@example.com', true);

      const second = await app.signInWith(provider, '6001');

      expect(
        second.ok && second.value.kind === 'session' && second.value.session.session.userId,
      ).toBe(attackerId);

      expect(attackerId).not.toBe(victim.userId);
      expect(await app.store.listByUser(victim.userId)).toEqual([]);
      expect((await app.stores.users.findById(attackerId))?.email).toBe('mallory@example.com');
    },
  );
});
