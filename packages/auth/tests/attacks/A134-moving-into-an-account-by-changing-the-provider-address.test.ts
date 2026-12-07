// A134: moving into another account by changing the address at the
// provider.
//
// The attacker already has a provider account linked here. They change its
// address at the provider to the victim's (some providers even mark it
// verified), then sign in again, hoping the plugin looks the account up by
// address.
//
// Stopped by: plugins/oauth/linking.ts (an identity is the provider and its
//   subject; a linked subject signs in to its own account whatever address
//   the provider now gives, and the address is read only for a subject no
//   account holds), ports/provider-accounts.ts (keyed on provider and
//   subject, never on an address).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import { oauthApp } from '../oauth/setup';

describe('A134: moving into an account by changing the provider address', () => {
  it("keeps signing the attacker in to their own account after the address becomes the victim's", async () => {
    const app = await oauthApp();
    const victim = await app.passwordUser('victim@example.com');

    app.idp.user('attacker', { email: 'mallory@example.com', emailVerified: true });

    const first = await app.signIn('attacker');

    if (!first.ok || first.value.kind !== 'session') throw new Error('no session');

    const attackerId = first.value.session.session.userId;

    app.idp.user('attacker', { email: 'victim@example.com', emailVerified: true });

    const second = await app.signIn('attacker');

    expect(
      second.ok && second.value.kind === 'session' && second.value.session.session.userId,
    ).toBe(attackerId);

    expect(attackerId).not.toBe(victim.userId);
    expect(await app.store.listByUser(victim.userId)).toEqual([]);
    // The local address is not rewritten from the provider either.
    expect((await app.stores.users.findById(attackerId))?.email).toBe('mallory@example.com');
  });
});
