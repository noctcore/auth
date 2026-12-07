// A300: taking over an account through a named provider (Google, GitHub,
// Discord) that does not vouch for the address it hands over.
//
// Each provider has its own way to say an address is the person's: Google's
// `email_verified`, the `verified` flag of GitHub's primary address in its
// emails API, Discord's `verified`. GitHub's profile address is whatever the
// person typed, and a verified address that is not the primary one is not
// the one GitHub stands behind. If a provider read the wrong field, or
// passed on a flag that is not the boolean `true`, the attacker would put the
// victim's address on their provider account, sign in here and be linked
// into the victim's account.
//
// Stopped by: plugins/oauth/github.ts (the address only from the one
//   `primary` entry of `/user/emails`, vouched only when that entry is
//   `verified`; the profile address is never read), plugins/oauth/discord.ts
//   (`verified` only as the boolean `true`), plugins/oauth/google.ts and
//   plugins/oauth/oidc.ts (`email_verified` only as the boolean `true`),
//   plugins/oauth/linking.ts (an unvouched address names no account).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import { providersApp } from '../oauth/providers-setup';

const VICTIM = 'ada@example.com';

describe('A300: auto-linking through an unvouched address at a named provider', () => {
  it("github: the victim's address as the profile address, an unverified primary, or a verified non-primary", async () => {
    const app = await providersApp();
    const victim = await app.passwordUser(VICTIM);

    const attempts = [
      { email: VICTIM, emails: [{ email: 'mallory@example.com', primary: true, verified: false }] },
      { email: null, emails: [{ email: VICTIM, primary: true, verified: false }] },
      {
        email: null,
        emails: [
          { email: 'mallory@example.com', primary: true, verified: false },
          { email: VICTIM, primary: false, verified: true },
        ],
      },
      { email: VICTIM, emails: [] },
    ];

    for (const [index, attempt] of attempts.entries()) {
      const subject = String(9000 + index);

      app.githubApi.user(subject, { id: Number(subject), ...attempt });

      expect(await app.signInWith('github', subject), JSON.stringify(attempt)).toMatchObject({
        ok: false,
        code: 'oauth_failed',
      });
    }

    expect(await app.store.listByUser(victim.userId)).toEqual([]);
  });

  it('discord: verified false, missing or not the boolean true', async () => {
    const app = await providersApp();
    const victim = await app.passwordUser(VICTIM);

    for (const [index, verified] of [false, undefined, 'true', 1, null].entries()) {
      const subject = String(9100 + index);

      app.discordApi.user(subject, { id: subject, email: VICTIM, verified });

      expect(await app.signInWith('discord', subject), String(verified)).toMatchObject({
        ok: false,
        code: 'oauth_failed',
        reason: 'provider_email_unverified',
      });
    }

    expect(await app.store.listByUser(victim.userId)).toEqual([]);
  });

  it('google: email_verified false, missing or not the boolean true', async () => {
    const app = await providersApp();
    const victim = await app.passwordUser(VICTIM);

    for (const [index, emailVerified] of [false, undefined, 'true', 1].entries()) {
      const subject = `g-${index}`;

      app.googleIdp.user(subject, { email: VICTIM, emailVerified });

      expect(await app.signInWith('google', subject), String(emailVerified)).toMatchObject({
        ok: false,
        code: 'oauth_failed',
        reason: 'provider_email_unverified',
      });
    }

    expect(await app.store.listByUser(victim.userId)).toEqual([]);
  });
});
