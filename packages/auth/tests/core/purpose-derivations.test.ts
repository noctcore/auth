// Pins what the server secret derives, byte for byte: the per-purpose root
// keys, a keyed hash under every keyed-hash purpose, a session handle, a
// trusted-device cookie and a stored code HMAC. Deployed apps hold values made
// under these (stored recovery code and user code HMACs, two-factor standing
// stamps, device cookies, mailed codes, listed session handles), so a refactor
// that changes a purpose string or the derivation by one byte would void them
// all. A change here is a breaking change, never a test update.
import { describe, expect, it } from 'vitest';

import { createAuth, type AuthUser } from '../../src';
import type { AuthCore } from '../../src/core/auth-core';
import { deriveKey, deriveKeys } from '../../src/crypto/keys';
import * as purposes from '../../src/crypto/purposes';
import {
  apiKeyGrantPurpose,
  KEYED_HASH_PURPOSE,
  RETIRED_PURPOSE,
  ROOT_KEY_PURPOSE,
  SEALED_PURPOSE,
  TOKEN_PURPOSE,
} from '../../src/crypto/purposes';
import { createDeviceToken } from '../../src/throttle/device-token';
import { OneTimeTokens } from '../../src/tokens/one-time-tokens';
import { manualClock, memoryStores, plainHasher, recordingMailer } from '../../src/testing';

const SECRET = 'test-secret-that-is-at-least-32-bytes-long';
const bytes = new TextEncoder().encode(SECRET);
const text = (key: Uint8Array) => new TextDecoder().decode(key);

/** A random source that fills every buffer with one byte, so a minted value is fixed. */
const fixedRandom = (bytes: Uint8Array) => bytes.fill(7);

function app() {
  const clock = manualClock(Date.UTC(2026, 0, 1));

  return createAuth({
    allowTestHelpers: true,
    stores: memoryStores(clock),
    password: { hasher: plainHasher(), breachCheck: false },
    secret: SECRET,
    passwordReset: { kind: 'code' },
    mailer: recordingMailer(),
    clock,
  });
}

describe('what the server secret derives', () => {
  it.each([
    ['codes', '46274f82cff543c7c4fa03065ee4595f3e2fe8647f48f1735c845c799c253dd0'],
    ['device', '892e2a158d04332bc816e44c366f4655680cb616f30daba5a74bd673675f80ac'],
    ['plugins', 'bc26f5778ffa11081903d5aae9f3e78024a8898a1616448e1ae6c47db71d23be'],
    ['session-handles', '5fc0905200202b8b3213a2f6ca4886e2ebfba85b882139d0975ed4c2b30ca8bc'],
  ])('derives the %s root key unchanged', (purpose, key) => {
    expect(text(deriveKey(bytes, purpose))).toBe(key);
    expect(deriveKeys([bytes], purpose).map(text)).toEqual([key]);
  });

  it.each([
    ['oauth-account', '51f24d4f075024a0ea832747e73445db4122382a4a0fcaf1575a9e63eff60622'],
    ['device-user-code', '5e1c006861f28744f5cad3257a7013069e08530ec440e2538cd2b39af387037e'],
    [
      'two-factor-recovery-code',
      '56490e0a019d6bd0f92859a5cf765cacbc8772adc354c381bc1a01205d7eb226',
    ],
    ['two-factor-standing', 'aa79450d76669d0fe6078cc7ccca5e452f1926b3632caddc289f6f664b09e363'],
    ['invitation', '95693c8be0a9c24942b814d932ccf2745199d6bcdeaeabc86703b5db3341a5c8'],
    ['invitation-address', '4c057a7fb27b69b74127e7cdf8ebe2d118861c6a7d488fbded097c9fdfb1ca15'],
    ['account-tombstone', 'e1e43668480b56e32bd5f0613c7d3499041f838bca3229215e2d1cfba56ce22d'],
    ['audit-pseudonym', '9705a4e0e726f6bd39155af3e8b6abcf418222b6a2cb072b0b5ae58197dcd6b6'],
  ])('keeps the %s keyed hash unchanged', (purpose, hash) => {
    const { context } = app();

    expect(context.keyedHash(purpose, 'message')).toBe(hash);
    expect(context.keyedHashes(purpose, 'message')).toEqual([hash]);
  });

  it('keeps a session handle unchanged', () => {
    expect(app().context.sessionHandle('session-1')).toBe(
      'HyVbQzF5IC_n-pFuFLJ-p5MWBkTtV-kwpJbCRozFc4s',
    );
  });

  it('keeps a trusted-device cookie unchanged, and the app still accepts it', () => {
    const [deviceKey] = deriveKeys([bytes], 'device');
    const claims = { userId: 'user-1', epoch: 0, issuedAt: Date.UTC(2026, 0, 1) };
    const token = createDeviceToken(deviceKey, claims, fixedRandom);

    expect(token).toBe(
      '07070707070707070707070707070707.1767225600000.0.' +
        'f8219ce1bf0ef2289d5aa78aec42c511b17e9105eec27ffca99c6ec1dd5ac460',
    );

    expect(
      (app().context as unknown as AuthCore<AuthUser, never>).verifyDevice('user-1', 0, token),
    ).toBe('07070707070707070707070707070707');
  });

  it('keeps a stored code HMAC unchanged', async () => {
    const clock = manualClock(Date.UTC(2026, 0, 1));
    const { tokens: store } = memoryStores(clock);
    const tokens = new OneTimeTokens(store, clock, fixedRandom, deriveKeys([bytes], 'codes'));
    const { code } = await tokens.issueCode('password-reset', 'user-1', 60_000, 6);
    const row = await store.findByUser('password-reset', 'user-1');

    expect(code).toBe('901063');
    expect(row?.hash).toBe('f6b657723de99730fa397d8d385c4df4880b581de838ed154da4e0037b68b30a');
  });
});

describe('the purpose registry', () => {
  it('names every purpose by the value deployed apps hold rows and keys under', () => {
    expect(TOKEN_PURPOSE).toEqual({
      emailVerification: 'email-verification',
      passwordReset: 'password-reset',
      passwordResetTicket: 'password-reset-ticket',
      emailChange: 'email-change',
      emailRevert: 'email-revert',
      emailReserved: 'email-reserved',
      emailRevertLockout: 'email-revert-lockout',
      emailRevertRetry: 'email-revert-retry',
      emailChangeBlock: 'email-change-block',
      twoFactorChallenge: 'two-factor-challenge',
      oauthState: 'oauth-state',
      apiKeyGrant: 'api-key-grant',
      deviceCode: 'device-code',
      deviceUserCode: 'device-user-code',
      deviceDecision: 'device-decision',
      accountDeletionCancel: 'account-deletion-cancel',
    });

    expect(apiKeyGrantPurpose('0123456789abcdef01234567')).toBe(
      'api-key-grant:0123456789abcdef01234567',
    );

    expect(KEYED_HASH_PURPOSE).toEqual({
      oauthAccount: 'oauth-account',
      deviceUserCode: 'device-user-code',
      twoFactorRecoveryCode: 'two-factor-recovery-code',
      twoFactorStanding: 'two-factor-standing',
      invitationAddress: 'invitation-address',
      accountTombstone: 'account-tombstone',
      auditPseudonym: 'audit-pseudonym',
    });

    expect(ROOT_KEY_PURPOSE).toEqual({
      codes: 'codes',
      device: 'device',
      plugins: 'plugins',
      sessionHandles: 'session-handles',
    });

    expect(SEALED_PURPOSE).toEqual({ oauthToken: 'oauth-token' });
  });

  it('pins the retired purposes, frozen', () => {
    expect(RETIRED_PURPOSE).toEqual({ invitationToken: 'invitation' });
    expect(Object.isFrozen(RETIRED_PURPOSE)).toBe(true);
  });

  it('keeps every retired purpose out of every live registry', () => {
    // Every exported purpose object but the retired list, so a new registry is covered unnamed.
    const registries = Object.entries(purposes).filter(
      ([name, value]) => name !== 'RETIRED_PURPOSE' && typeof value === 'object' && value !== null,
    );

    expect(registries.length).toBeGreaterThan(0);

    const live = registries.flatMap(([, registry]) =>
      Object.values(registry as Record<string, unknown>),
    );

    for (const retired of Object.values(RETIRED_PURPOSE)) expect(live).not.toContain(retired);
  });
});
