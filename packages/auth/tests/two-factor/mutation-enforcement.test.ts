// Pins the corners of the enforcement policy read and of the 'at-issue' stamp check
// that the broader enforcement tests leave open: odd policy answers, forged and
// near-valid stamps, a rotated secret, and a sweep over users that do not exist.
import { describe, expect, it } from 'vitest';

import type { Logger } from '../../src';
import { sha256Hex } from '../../src/crypto/hash';
import { generateToken } from '../../src/crypto/random';
import {
  TWO_FACTOR_REQUIRED_REVOCATION,
  TWO_FACTOR_STANDING_REVOCATION,
  TWO_FACTOR_RESET_REVOCATION,
} from '../../src/plugins/two-factor';
import { standingApp, twoFactorApp } from './setup';

const MINUTE = 60_000;
const NO_READS = { factor: 0, user: 0, policy: 0 };
const LIVE = { factor: 1, user: 1, policy: 1 };

function logging() {
  const logged: string[] = [];
  const logger: Logger = { warn: () => undefined, error: (message) => void logged.push(message) };

  return { logged, logger };
}

describe('the enforcement policy answer', () => {
  it('reads an answer that is not an object as enrollment-only and logs it', async () => {
    const { logged, logger } = logging();
    const t = standingApp(undefined, { required: false }, { logger });
    const { token } = await t.signedIn();

    t.policy.current = undefined as never;

    expect((await t.validate(token)).standing).toEqual({ state: 'enrollment-only' });

    expect(logged).toContain(
      'twoFactor: the enforcement policy returned no answer; read as enrollment-only',
    );
  });

  it('reads a grace end that is not a finite number as no grace', async () => {
    const t = standingApp(undefined, { required: false });
    const { token } = await t.signedIn();
    const soon = t.clock.now() + 10 * MINUTE;

    t.policy.current = { required: true, graceEndsAt: soon };
    expect((await t.validate(token)).standing).toMatchObject({ state: 'grace' });

    t.policy.current = { required: true, graceEndsAt: Infinity };
    expect((await t.validate(token)).standing).toEqual({ state: 'enrollment-only' });

    t.policy.current = { required: true, graceEndsAt: String(soon) as never };
    expect((await t.validate(token)).standing).toEqual({ state: 'enrollment-only' });

    t.policy.current = { required: true, graceEndsAt: new Date(soon) };
    expect((await t.validate(token)).standing).toMatchObject({ state: 'grace' });
  });
});

describe('the reasons sessions are revoked for', () => {
  it('keeps the names the audit trail and the apps read', () => {
    expect(TWO_FACTOR_STANDING_REVOCATION).toBe('two-factor-standing');
    expect(TWO_FACTOR_REQUIRED_REVOCATION).toBe('two-factor-required');
    expect(TWO_FACTOR_RESET_REVOCATION).toBe('two-factor-reset');
  });
});

/** An at-issue app, and a helper that stores a session carrying the given attributes. */
async function stampedApp(
  standing: Parameters<typeof standingApp>[0] = 'at-issue',
  overrides: Parameters<typeof standingApp>[2] = {},
) {
  const t = standingApp(standing, { required: false }, overrides);
  const { session } = await t.signedIn();

  /** The stamp the plugin would compute, from the key at `index` of the rotation. */
  const stamp = (issuedAt: number, index = 0, version = '1') => {
    const message = `unrestricted:${session.userId.length}:${session.userId}:${version.length}:${version}:${session.epoch}:${issuedAt}`;

    return `${issuedAt}.${t.auth.context.keyedHashes('two-factor-standing', message)[index]}`;
  };

  /** A live session of the user that carries `twoFactorStanding: value`. */
  async function carrying(value: unknown) {
    const token = generateToken();

    await t.stores.sessions.create(
      { ...session, id: sha256Hex(token), attributes: { twoFactorStanding: value } as never },
      3600_000,
    );

    return token;
  }

  return { ...t, session, stamp, carrying };
}

describe("'at-issue': stamps that must not be trusted", () => {
  it('trusts a well-formed stamp the plugin could have computed', async () => {
    const t = await stampedApp();
    const token = await t.carrying(t.stamp(t.clock.now()));

    expect((await t.validate(token)).reads).toEqual(NO_READS);
  });

  it('reads a stamp issued in the future live', async () => {
    const t = await stampedApp();
    const token = await t.carrying(t.stamp(t.clock.now() + MINUTE));

    expect((await t.validate(token)).reads).toEqual(LIVE);
  });

  it('reads a stamp with anything after the hash live', async () => {
    const t = await stampedApp();
    const token = await t.carrying(`${t.stamp(t.clock.now())}00`);

    expect((await t.validate(token)).reads).toEqual(LIVE);
  });

  it('reads a value that only spells a stamp when turned into text live', async () => {
    const t = await stampedApp();
    const spelled = t.stamp(t.clock.now());
    const token = await t.carrying([spelled]);

    expect((await t.validate(token)).reads).toEqual(LIVE);
  });

  it('reads a session whose attributes are null live', async () => {
    const t = await stampedApp();
    const token = generateToken();

    await t.stores.sessions.create(
      { ...t.session, id: sha256Hex(token), attributes: null as never },
      3600_000,
    );

    expect((await t.validate(token)).reads).toEqual(LIVE);
  });

  it('reads a session whose attributes are undefined live', async () => {
    const t = await stampedApp();
    const token = generateToken();

    await t.stores.sessions.create(
      { ...t.session, id: sha256Hex(token), attributes: undefined as never },
      3600_000,
    );

    expect((await t.validate(token)).reads).toEqual(LIVE);
  });

  it('reads any stamp live when the version is not well-formed text', async () => {
    const t = await stampedApp({ mode: 'at-issue', version: 'v\uD800' });
    const [forged] = t.auth.context.keyedHashes('two-factor-standing', 'null');
    const token = await t.carrying(`${t.clock.now()}.${forged}`);

    expect((await t.validate(token)).reads).toEqual(LIVE);
  });

  it('trusts a stamp made under the previous secret while it is configured', async () => {
    const t = await stampedApp('at-issue', {
      secret: 'the-new-server-secret-that-is-32-bytes-long',
      previousSecret: 'test-secret-that-is-at-least-32-bytes-long',
    });

    const current = await t.carrying(t.stamp(t.clock.now(), 0));
    const previous = await t.carrying(t.stamp(t.clock.now(), 1));

    expect((await t.validate(current)).reads).toEqual(NO_READS);
    expect((await t.validate(previous)).reads).toEqual(NO_READS);
  });
});

describe('sweepUnenrolled over users that do not exist', () => {
  it('never asks the policy about them', async () => {
    const asked: unknown[] = [];

    const t = twoFactorApp({
      enforcement: ({ user }) => {
        asked.push(user);

        return { required: user.email.length > 0 };
      },
    });

    expect(await t.auth.twoFactor.sweepUnenrolled({ userIds: ['no-such-user'] })).toEqual({
      checked: 1,
      revoked: [],
      failed: 0,
    });

    expect(asked).toEqual([]);
  });

  it('counts them as checked and neither revokes nor fails', async () => {
    const t = standingApp(undefined, { required: true });

    expect(await t.auth.twoFactor.sweepUnenrolled({ userIds: ['no-such-user'] })).toEqual({
      checked: 1,
      revoked: [],
      failed: 0,
    });
  });

  it('skips revoking a user whose policy threw on the first read even if a second read would pass', async () => {
    let calls = 0;

    const t = twoFactorApp({
      enforcement: () => {
        calls++;

        if (calls === 1) throw new Error('transient');

        return { required: true };
      },
    });

    const { session, token } = await t.signedIn();

    expect(await t.auth.twoFactor.sweepUnenrolled({ userIds: [session.userId] })).toEqual({
      checked: 1,
      revoked: [],
      failed: 1,
    });

    expect((await t.auth.context.sessions.validate(token)).ok).toBe(true);
  });
});
