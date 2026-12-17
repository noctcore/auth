// A182: a credential presented at a door made for another kind of credential.
//
// The app hands out many bearer values: the session token, the trusted-device
// cookie, session handles, CSRF tokens, mailed links, codes and tickets, the
// login challenge, recovery codes, API keys and creation grants, device and
// user codes, the OAuth state, invitation links. Several share a shape (64
// hex characters). A door that took one kind for another (a challenge as a
// session, a reset ticket as a grant, a CSRF token as a device cookie) or
// read identity from a header the app never meant to carry it would let a
// value leaked at one place open another.
//
// Every credential is minted through its real flow and presented, as its
// owner (the strongest case: the right account), at every door that reads a
// credential except its own: every one refuses. Two doors stand for headers
// no identity may come from: the session cookie reader given each value under
// every other cookie name, and the API key check given each value in every
// header but `Authorization`. Each credential then passes its own doors, so
// the refusals are about the kind, not a broken mint, and after every wrong
// door has seen it, still in the same app: no wrong door spent or broke it.
//
// The rows are tied to the registry: every token, keyed-hash and root key
// purpose names the credential that carries it, or why none does, so a new
// purpose fails here until its credential has a row.
//
// Stopped by: crypto/purposes.ts (one purpose per door), tokens/one-time-tokens.ts
//   (lookups bound to their purpose), core/auth-core.ts (sessions only from the
//   session store; the device and handle checks under their own keys),
//   plugins/api-keys/verify.ts (a key only from `Authorization`), http/cookie.ts
//   (the session only from its own cookie name).
// Learn: Entropy and tokens (/auth/learn/entropy-and-tokens/); core attacks A040, A151, A173, A176
import { describe, expect, it } from 'vitest';

import { KEYED_HASH_PURPOSE, ROOT_KEY_PURPOSE, TOKEN_PURPOSE } from '../../src/crypto/purposes';
import {
  DOORS,
  knockEverywhere,
  mintCredentials,
  ownDoor,
  passes,
  purposeWorld,
  type CredentialName,
} from './purpose-world';

/** Which credential carries each purpose, or why no credential does. */
type Carrier = CredentialName | { readonly none: string };

const TOKEN_CARRIERS: Record<keyof typeof TOKEN_PURPOSE, Carrier | readonly CredentialName[]> = {
  emailVerification: 'email verification link',
  passwordReset: ['password reset link', 'password reset code'],
  passwordResetTicket: 'password reset ticket',
  emailChange: 'email change link',
  emailRevert: 'email revert link',
  emailReserved: { none: 'a marker holding an address' },
  emailRevertLockout: { none: 'a marker holding a lock' },
  emailRevertRetry: { none: 'a marker found by the revert link' },
  emailChangeBlock: { none: 'a marker holding a blocked address' },
  twoFactorChallenge: 'login challenge',
  oauthState: 'OAuth state',
  apiKeyGrant: 'API key creation grant',
  deviceCode: 'device code',
  deviceUserCode: 'device user code',
  deviceDecision: { none: 'found by the device code, which carries it' },
  accountDeletionCancel: 'deletion cancel link',
};

const KEYED_CARRIERS: Record<keyof typeof KEYED_HASH_PURPOSE, Carrier> = {
  oauthAccount: { none: 'a throttle key' },
  deviceUserCode: 'device user code',
  twoFactorRecoveryCode: 'recovery code',
  twoFactorStanding: { none: 'a stamp the server writes and reads' },
  invitationAddress: { none: 'a throttle key' },
  accountTombstone: { none: 'a value written in place of a deleted address' },
  auditPseudonym: { none: 'a pseudonym written in audit rows' },
};

const ROOT_CARRIERS: Record<keyof typeof ROOT_KEY_PURPOSE, Carrier> = {
  codes: 'password reset code',
  device: 'trusted-device cookie',
  plugins: { none: 'only the root of the keyed-hash keys above' },
  sessionHandles: 'session handle',
};

describe('A182: a credential presented at a door made for another kind of credential', () => {
  it('names the credential behind every purpose in the registry', async () => {
    const message = 'A purpose has no row in the A182 carriers: name its credential, or why none';

    expect(Object.keys(TOKEN_CARRIERS).sort(), message).toEqual(Object.keys(TOKEN_PURPOSE).sort());

    expect(Object.keys(KEYED_CARRIERS).sort(), message).toEqual(
      Object.keys(KEYED_HASH_PURPOSE).sort(),
    );

    expect(Object.keys(ROOT_CARRIERS).sort(), message).toEqual(
      Object.keys(ROOT_KEY_PURPOSE).sort(),
    );

    // Every named carrier is a credential the matrix presents.
    const { credentials } = await mintCredentials(await purposeWorld());

    const named = [
      ...Object.values(TOKEN_CARRIERS),
      ...Object.values(KEYED_CARRIERS),
      ...Object.values(ROOT_CARRIERS),
    ].flatMap((carrier) =>
      typeof carrier === 'string' ? [carrier] : 'none' in carrier ? [] : carrier,
    );

    for (const name of named) expect(Object.keys(credentials), name).toContain(name);
  });

  it('refuses every credential at every door made for another', async () => {
    const { knocks } = await knockEverywhere(await purposeWorld());

    const crossed = knocks
      .filter(({ door, answer, thrown }) => thrown !== null || passes(door, answer))
      .map(
        ({ credential, door, thrown }) =>
          `${credential} at ${DOORS[door].name}${thrown ? ' threw' : ''}`,
      );

    expect(crossed).toEqual([]);
    expect(knocks.length).toBeGreaterThan(300);
  });

  it('leaves every credential working at its own doors after all the wrong ones', async () => {
    const w = await purposeWorld();
    const { credentials, totpSecret } = await knockEverywhere(w);

    // The session handle revokes the owner's session, which later doors read: last.
    const order = (Object.keys(credentials) as CredentialName[]).sort(
      (a, b) => Number(a === 'session handle') - Number(b === 'session handle'),
    );

    for (const name of order) {
      for (const door of credentials[name].doors) {
        const answer = await ownDoor(w, credentials[name], door, totpSecret);

        expect(
          passes(door, answer),
          `${name} at ${DOORS[door].name}: ${JSON.stringify(answer)}`,
        ).toBe(true);
      }
    }
  });

  it('lets each credential through its own doors', async () => {
    const names = Object.keys((await mintCredentials(await purposeWorld())).credentials);

    for (const name of names as CredentialName[]) {
      const w = await purposeWorld();
      const { credentials, totpSecret } = await mintCredentials(w);

      for (const door of credentials[name].doors) {
        const answer = await ownDoor(w, credentials[name], door, totpSecret);

        expect(
          passes(door, answer),
          `${name} at ${DOORS[door].name}: ${JSON.stringify(answer)}`,
        ).toBe(true);
      }
    }
  });
});
