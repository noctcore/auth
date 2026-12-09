// A181: a value keyed for one purpose verified where another purpose verifies.
//
// One server secret keys everything: stored code HMACs, trusted-device
// cookies, public session handles, and every keyed hash (recovery codes,
// device user codes, two-factor standing stamps, throttle keys). If two doors
// shared a key, or one key could be read as another, a value minted at one
// door (or read from one table) would pass at the other: a session handle
// listed to the user would be a device cookie, a CSRF token would be a code.
// During a rotation every door also accepts values under the previous secret,
// so the window doubles the keys an attacker could try to cross.
//
// The matrix is generated from the registry: each door below verifies under
// one purpose, and every key the registry names (each root key, each keyed
// hash key, under the current and the previous secret, plus the raw secret an
// app might also hand its CSRF check) forges the value that door would take.
// Only the door's own key, under either secret, is accepted. A purpose added
// to `ROOT_KEY_PURPOSE` or `KEYED_HASH_PURPOSE` without a door here fails the
// first test of each block.
//
// Stopped by: crypto/keys.ts (one key per purpose, derived from each secret
//   with the purpose in the message: `noctcore-auth:<purpose>`),
//   crypto/purposes.ts (one name per purpose), core/auth-core.ts (every
//   verifier tries only its own purpose's key under each secret).
// Learn: Entropy and tokens (/auth/learn/entropy-and-tokens/); core attacks A009, A087, A106
import { describe, expect, it } from 'vitest';

import type { AuthUser } from '../../src';
import type { AuthCore } from '../../src/core/auth-core';
import { hmacSha256Base64url, hmacSha256Hex } from '../../src/crypto/hash';
import { deriveKey } from '../../src/crypto/keys';
import {
  KEYED_HASH_PURPOSE,
  RETIRED_PURPOSE,
  ROOT_KEY_PURPOSE,
  TOKEN_PURPOSE,
} from '../../src/crypto/purposes';
import { createCsrfToken, verifyCsrfToken } from '../../src/http/csrf';
import { createDeviceToken } from '../../src/throttle/device-token';
import { meta, twoFactorApp } from '../two-factor/setup';

const NEW = 'the-new-server-secret-that-is-32-bytes-long';
const OLD = 'the-old-server-secret-that-is-32-bytes-long';
const bytes = (secret: string) => new TextEncoder().encode(secret);

/** The current secret and the previous one a rotation keeps verifying. */
const SECRETS = [
  ['the current secret', bytes(NEW)],
  ['the previous secret', bytes(OLD)],
] as const;

/** Every key the server can hold, by name: what forges a value for a door. */
const KEYS: Record<string, (secret: Uint8Array) => Uint8Array> = {
  ...Object.fromEntries(
    Object.values(ROOT_KEY_PURPOSE).map((purpose) => [
      `root:${purpose}`,
      (secret: Uint8Array) => deriveKey(secret, purpose),
    ]),
  ),
  ...Object.fromEntries(
    // A retired purpose stays a key: a key under it must forge nothing at a live door.
    [...Object.values(KEYED_HASH_PURPOSE), ...Object.values(RETIRED_PURPOSE)].map((purpose) => [
      `keyed:${purpose}`,
      (secret: Uint8Array) => deriveKey(deriveKey(secret, ROOT_KEY_PURPOSE.plugins), purpose),
    ]),
  ),
  // An app that reuses its server secret for its CSRF check: the worst case.
  'csrf:raw secret': (secret: Uint8Array) => secret,
};

async function world() {
  const t = twoFactorApp({}, { secret: NEW, previousSecret: OLD });
  const { session, userId, recoveryCodes } = await t.enrolled();
  const core = t.auth.context as unknown as AuthCore<AuthUser, never>;

  return { ...t, session, userId, recoveryCodes, core };
}

type World = Awaited<ReturnType<typeof world>>;

interface Door {
  /** What verifies at the door. */
  readonly name: string;
  /** The key name that may pass. */
  readonly own: string;
  /** The value the door would accept, were `key` its key. */
  forge(w: World, key: Uint8Array): Promise<string> | string;
  accepts(w: World, value: string): Promise<boolean> | boolean;
}

const CODE = '123456';
const BINDING = 'session:abc';

/** A door per root key: the verifier that reads values under it. */
const ROOT_DOORS: Record<keyof typeof ROOT_KEY_PURPOSE, Door> = {
  codes: {
    name: 'a mailed code (OneTimeTokens.redeemCode)',
    own: `root:${ROOT_KEY_PURPOSE.codes}`,
    async forge(w, key) {
      const purpose = TOKEN_PURPOSE.passwordReset;
      const hash = hmacSha256Hex(key, `${purpose}:${w.userId}:${CODE}`);

      await w.stores.tokens.put({
        purpose,
        userId: w.userId,
        hash,
        expiresAt: w.clock.now() + 60_000,
        attempts: 0,
        data: {},
      });

      return CODE;
    },
    async accepts(w, code) {
      const redeemed = await w.auth.context.tokens.redeemCode(
        TOKEN_PURPOSE.passwordReset,
        w.userId,
        code,
        5,
      );

      // A refused code is removed when it is spent or exhausted; clear it either way.
      await w.auth.context.tokens.revokeAll(w.userId, [TOKEN_PURPOSE.passwordReset]);

      return redeemed.status === 'valid';
    },
  },
  device: {
    name: 'a trusted-device cookie (verifyDevice)',
    own: `root:${ROOT_KEY_PURPOSE.device}`,
    forge: (w, key) =>
      createDeviceToken(key, { userId: w.userId, epoch: 0, issuedAt: w.clock.now() }),
    accepts: (w, token) => w.core.verifyDevice(w.userId, 0, token) !== null,
  },
  plugins: {
    name: 'a keyed hash, through the key derived from the plugins root (keyedHashes)',
    own: `root:${ROOT_KEY_PURPOSE.plugins}`,
    forge: (_, key) =>
      hmacSha256Hex(deriveKey(key, KEYED_HASH_PURPOSE.twoFactorRecoveryCode), 'message'),
    accepts: (w, hash) =>
      w.core.keyedHashes(KEYED_HASH_PURPOSE.twoFactorRecoveryCode, 'message').includes(hash),
  },
  sessionHandles: {
    name: 'a public session handle (matchesSessionHandle)',
    own: `root:${ROOT_KEY_PURPOSE.sessionHandles}`,
    forge: (w, key) => hmacSha256Base64url(key, w.session.id),
    accepts: (w, handle) => w.core.matchesSessionHandle(w.session.id, handle),
  },
};

/** Doors outside the registry that a confused key could still reach. */
const OTHER_DOORS: readonly Door[] = [
  {
    name: 'a CSRF token, with the server secrets reused as the CSRF secrets (verifyCsrfToken)',
    own: 'csrf:raw secret',
    forge: (_, key) => createCsrfToken(key, BINDING),
    accepts: (_, token) =>
      verifyCsrfToken({
        cookieToken: token,
        headerToken: token,
        binding: BINDING,
        secrets: SECRETS.map(([, secret]) => secret),
      }),
  },
];

/** A door per keyed-hash purpose: a stored HMAC looked up with `keyedHashes`. */
const KEYED_DOORS: Record<keyof typeof KEYED_HASH_PURPOSE, Door> = Object.fromEntries(
  Object.entries(KEYED_HASH_PURPOSE).map(([name, purpose]) => [
    name,
    {
      name: `a stored ${purpose} HMAC (keyedHashes)`,
      own: `keyed:${purpose}`,
      forge: (_: World, key: Uint8Array) => hmacSha256Hex(key, 'message'),
      accepts: (w: World, hash: string) => w.core.keyedHashes(purpose, 'message').includes(hash),
    },
  ]),
) as Record<keyof typeof KEYED_HASH_PURPOSE, Door>;

function cases(doors: readonly Door[]) {
  return doors.flatMap((door) =>
    Object.keys(KEYS).flatMap((key) =>
      SECRETS.map(([secretName, secret]) => ({ door, key, secretName, secret })),
    ),
  );
}

async function run(doors: readonly Door[]) {
  const w = await world();
  const crossed: string[] = [];

  for (const { door, key, secretName, secret } of cases(doors)) {
    const forged = await door.forge(w, (KEYS[key] as (s: Uint8Array) => Uint8Array)(secret));
    const accepted = await door.accepts(w, forged);

    if (accepted !== (key === door.own))
      crossed.push(`${door.name}: ${key} under ${secretName} ${accepted ? 'passed' : 'failed'}`);
  }

  return crossed;
}

describe('A181: a value keyed for one purpose verified where another purpose verifies', () => {
  it('has a door for every root key purpose', () => {
    expect(
      Object.keys(ROOT_DOORS).sort(),
      'A purpose in ROOT_KEY_PURPOSE has no door in A181: add one before shipping it',
    ).toEqual(Object.keys(ROOT_KEY_PURPOSE).sort());
  });

  it('has a door for every keyed-hash purpose', () => {
    expect(
      Object.keys(KEYED_DOORS).sort(),
      'A purpose in KEYED_HASH_PURPOSE has no door in A181: add one before shipping it',
    ).toEqual(Object.keys(KEYED_HASH_PURPOSE).sort());
  });

  it('derives a different key for every purpose, under every secret', () => {
    const keys = Object.values(KEYS).flatMap((key) =>
      SECRETS.map(([, secret]) => new TextDecoder().decode(key(secret))),
    );

    expect(new Set(keys).size).toBe(keys.length);
  });

  it('lets only the own key through a root key door, inside the rotation window too', async () => {
    expect(await run([...Object.values(ROOT_DOORS), ...OTHER_DOORS])).toEqual([]);
  });

  it('lets only the own key through a keyed-hash door, inside the rotation window too', async () => {
    expect(await run(Object.values(KEYED_DOORS))).toEqual([]);
  });

  it('refuses a recovery code stored under another keyed purpose, before and after a rotation', async () => {
    for (const [name, purpose] of Object.entries(KEYED_HASH_PURPOSE)) {
      for (const [, secret] of SECRETS) {
        const w = await world();
        const [shown = ''] = w.recoveryCodes;
        const code = shown.replace('-', '');
        const key = deriveKey(deriveKey(secret, ROOT_KEY_PURPOSE.plugins), purpose);

        await w.store.replaceRecoveryCodes(w.userId, [hmacSha256Hex(key, `${w.userId}:${code}`)]);

        const { challenge } = await w.challenged();

        const passed = await w.auth.twoFactor.verifyChallenge({
          challenge,
          proof: { kind: 'recovery-code', code: shown },
          meta: meta(),
        });

        expect(passed.ok, `${name} under ${new TextDecoder().decode(secret)}`).toBe(
          name === 'twoFactorRecoveryCode',
        );
      }
    }
  });
});
