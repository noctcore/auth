// A180: a one-time token redeemed at a door made for another purpose.
//
// Verification and reset links, reset tickets, email change and revert
// links, login challenges, OAuth states and API key creation grants are all
// 256-bit tokens of one shape in one token store. A door that looked a token
// up without its purpose, or under a purpose it shares with another door,
// would take a reset link as a challenge or a grant as a revert: a confused
// deputy. A door that spent whatever it was shown would also let anyone who
// holds a value void it for its real door.
//
// The matrix is generated from `TOKEN_PURPOSE`. Every purpose has a row: the
// doors that read it, or why it never reaches one (a marker holding no
// secret, a device login row the device-code plugin reads by a keyed lookup
// of its own, A182). For every purpose a token is minted, then:
// - at the token service, presented under every other purpose (peek, redeem,
//   extend, keyed find), and as a code under every other purpose, for its own
//   user and for another: always refused;
// - at every app door that reads another purpose, with the owner's session
//   and with an attacker's: refused with the same answer as a token nobody
//   issued, so the door cannot even tell it exists.
// Behaviour chosen: the token stays live, untouched, for its own door. A
// lookup under the wrong purpose finds nothing, so it never consumes,
// extends or counts an attempt on a row of another purpose; spending it there
// instead would hand every door a way to void every other door's tokens.
// A purpose added to the registry without a row fails the first test.
//
// Stopped by: tokens/one-time-tokens.ts (every lookup, consume and attempt
//   count is bound to the purpose it is given), crypto/purposes.ts (one name
//   per purpose; tests/lint/purpose-literals.test.ts keeps every caller on it).
// Learn: Entropy and tokens (/auth/learn/entropy-and-tokens/); core attacks A014, A039, A040, A155
import { describe, expect, it } from 'vitest';

import { generateToken } from '../../src';
import { sha256Hex } from '../../src/crypto/hash';
import { apiKeyGrantPurpose, TOKEN_PURPOSE } from '../../src/crypto/purposes';
import { OneTimeTokens } from '../../src/tokens/one-time-tokens';
import { manualClock, MemoryTokenStore } from '../../src/testing';
import {
  DOORS,
  purposeWorld,
  type DoorName,
  type PurposeWorld,
  type WorldUser,
} from './purpose-world';

type PurposeKey = keyof typeof TOKEN_PURPOSE;

type Row =
  /** A secret redeemed by these doors. */
  | { readonly doors: readonly DoorName[] }
  /** No door reads it as a secret: why. */
  | { readonly never: string };

const KEY_ID = '0123456789abcdef01234567';

const ROWS: Record<PurposeKey, Row> = {
  emailVerification: { doors: ['verifyEmailLink'] },
  passwordReset: { doors: ['inspectReset', 'resetLink'] },
  passwordResetTicket: { doors: ['resetTicket'] },
  emailChange: { doors: ['confirmEmailChange'] },
  emailRevert: { doors: ['revertEmailChange'] },
  twoFactorChallenge: { doors: ['challenge', 'enrollByChallenge'] },
  oauthState: { doors: ['oauthState'] },
  apiKeyGrant: { doors: ['apiKeyGrant'] },
  accountDeletionCancel: { doors: ['inspectDeletionCancel', 'cancelDeletion'] },
  emailReserved: { never: 'a marker found by the address it holds, never by a secret' },
  emailRevertLockout: { never: 'a marker read by user, never redeemed' },
  emailRevertRetry: { never: 'a marker found by its revert link, only inside the revert door' },
  emailChangeBlock: { never: 'a marker read by user, never redeemed' },
  deviceCode: { never: 'a device login row, found by a hash of the client id and code (A182)' },
  deviceUserCode: { never: 'a device login row, found by the keyed hash of a user code (A182)' },
  deviceDecision: { never: 'a device login row, found by a hash of the client id and code (A182)' },
};

/** The purpose a token is filed under: the grant's names the key id it pins. */
const filed = (key: PurposeKey) =>
  key === 'apiKeyGrant' ? apiKeyGrantPurpose(KEY_ID) : TOKEN_PURPOSE[key];

const PURPOSES = Object.keys(TOKEN_PURPOSE) as PurposeKey[];
const SECRET_PURPOSES = PURPOSES.filter((key) => 'doors' in ROWS[key]);
const doorsOf = (key: PurposeKey) => ('doors' in ROWS[key] ? ROWS[key].doors : []);

/** The value a door is shown for `token`: the grant door takes it behind the key id. */
const shown = (door: DoorName, token: string) =>
  door === 'apiKeyGrant' ? `${KEY_ID}.${token}` : token;

function service() {
  const clock = manualClock(Date.UTC(2026, 0, 1));
  const store = new MemoryTokenStore();
  const key = new TextEncoder().encode('code-key-that-is-at-least-32-bytes-long!');

  return {
    clock,
    store,
    tokens: new OneTimeTokens(store, clock, crypto.getRandomValues.bind(crypto), key),
  };
}

describe('A180: a one-time token redeemed at a door made for another purpose', () => {
  it('has a row for every token purpose in the registry', () => {
    expect(
      Object.keys(ROWS).sort(),
      'A purpose in TOKEN_PURPOSE has no row in the A180 matrix: name its doors, or why none reads it',
    ).toEqual(PURPOSES.slice().sort());

    for (const key of SECRET_PURPOSES) expect(doorsOf(key).length, key).toBeGreaterThan(0);
  });

  it.each(PURPOSES)(
    'a %s link is refused under every other purpose and stays live',
    async (key) => {
      const { tokens, store } = service();
      const { token } = await tokens.issueLink(filed(key), 'user-1', 60_000, { k: 'v' });
      const later = Date.UTC(2027, 0, 1);

      for (const other of PURPOSES.filter((p) => p !== key)) {
        const purpose = filed(other);

        expect(await tokens.peekLink(purpose, token), other).toEqual({ status: 'unknown' });
        expect(await tokens.redeemLink(purpose, token), other).toEqual({ status: 'unknown' });
        expect(await tokens.findKeyed(purpose, token), other).toBeNull();

        await tokens.extendLink(purpose, token, later);
        await tokens.voidLinkByHash(purpose, sha256Hex(token));
      }

      // Untouched: same expiry, no attempt counted, spent once at its own door.
      expect(await store.find(filed(key), sha256Hex(token))).toMatchObject({
        userId: 'user-1',
        attempts: 0,
        expiresAt: Date.UTC(2026, 0, 1) + 60_000,
      });

      expect(await tokens.redeemLink(filed(key), token)).toMatchObject({
        status: 'valid',
        userId: 'user-1',
        data: { k: 'v' },
      });

      expect(await tokens.redeemLink(filed(key), token)).toEqual({ status: 'unknown' });
    },
  );

  it.each(PURPOSES)(
    'a %s code is refused under every other purpose, for its user and another, and stays live',
    async (key) => {
      const { tokens, store } = service();
      const { code } = await tokens.issueCode(filed(key), 'user-1', 60_000, 6);

      for (const other of PURPOSES.filter((p) => p !== key)) {
        for (const userId of ['user-1', 'user-2']) {
          const redeemed = await tokens.redeemCode(filed(other), userId, code, 5);

          expect(redeemed, `${other} as ${userId}`).toEqual({ status: 'unknown' });
        }
      }

      // At its own door, for another user: refused, and the owner's code is not charged.
      expect(await tokens.redeemCode(filed(key), 'user-2', code, 5)).toEqual({ status: 'unknown' });
      expect(await store.findByUser(filed(key), 'user-1')).toMatchObject({ attempts: 0 });

      expect(await tokens.redeemCode(filed(key), 'user-1', code, 5)).toMatchObject({
        status: 'valid',
        userId: 'user-1',
      });
    },
  );

  describe.each(SECRET_PURPOSES)('a %s token at the app doors', (key) => {
    async function minted() {
      const w = await purposeWorld();
      const { token } = await w.app.context.tokens.issueLink(filed(key), w.victim.userId, 600_000);

      return { w, token };
    }

    /** What `door` answers to `value` as `who`, and the audit rows it wrote (type and account). */
    async function observe(w: PurposeWorld, door: DoorName, value: string, who: WorldUser) {
      const before = w.audit.events.length;
      const answer = await DOORS[door].knock(w, shown(door, value), who);

      await w.app.flush();

      const audit = w.audit.events.slice(before).map((e) => [e.type, e.userId ?? null]);

      return { answer, audit };
    }

    /** What `door` makes of a token nobody issued. */
    const unknownAnswer = (w: PurposeWorld, door: DoorName, who: WorldUser) =>
      observe(w, door, generateToken(), who);

    it('is refused at every door of another purpose, as a token nobody issued is', async () => {
      const { w, token } = await minted();
      const others = SECRET_PURPOSES.filter((p) => p !== key).flatMap(doorsOf);

      for (const door of others) {
        for (const who of [w.victim, w.attacker]) {
          const baseline = await unknownAnswer(w, door, who);
          const seen = await observe(w, door, token, who);

          expect(seen, `${DOORS[door].name} as ${who.email}`).toEqual(baseline);
          expect(baseline.answer, DOORS[door].name).toMatchObject({ ok: false });
        }
      }

      // Still live and untouched for its own door.
      expect(await w.app.context.tokens.peekLink(filed(key), token)).toMatchObject({
        status: 'valid',
        userId: w.victim.userId,
      });
    });

    it('is found at its own doors, so the refusals above are about the purpose', async () => {
      for (const door of doorsOf(key)) {
        const { w, token } = await minted();
        const baseline = await unknownAnswer(w, door, w.victim);
        const seen = await observe(w, door, token, w.victim);

        expect(seen, DOORS[door].name).not.toEqual(baseline);
      }
    });
  });
});
