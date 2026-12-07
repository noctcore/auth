// A400: guessing a device login's user code.
//
// The user code is short on purpose: a person types it. Someone signed in
// who guesses a live code approves a stranger's CLI into their own account
// (or, worse, learns which codes are live), and someone who reads the token
// table would find every live code if it were stored as typed.
//
// Stopped by: plugins/device-code/approve.ts (every lookup, approve and deny
//   counts against `approvalsPerUser`, `approvalsPerIp` and the site-wide
//   `approvalsSiteWide`, each an atomic increment, before the code is
//   compared, right or wrong; a wrong, expired or decided code answers the
//   same `invalid_token`), plugins/device-code/codes.ts (9 characters from 31,
//   over 40 bits, stored only as an HMAC under the server secret),
//   ports/device-logins.ts (the lookup is by that HMAC).
// Learn: Device codes (/auth/learn/device-codes/)
import { describe, expect, it } from 'vitest';
import { USER_CODE_ALPHABET, USER_CODE_LENGTH } from '../../src/plugins/device-code';
import { deviceApp, meta } from '../device-code/setup';

const rowsOf = (t: ReturnType<typeof deviceApp>) => [
  ...(
    t.store as unknown as { tokens: Map<string, { hash: string; purpose: string }> }
  ).tokens.values(),
];

describe('A400: guessing a device user code', () => {
  it('has over 40 bits, and stores only an HMAC: a table read gives no code to approve', async () => {
    expect(USER_CODE_LENGTH * Math.log2(USER_CODE_ALPHABET.length)).toBeGreaterThan(40);

    const t = deviceApp();
    const owner = await t.user();
    const { userCode } = await t.start();
    const stored = rowsOf(t).find((row) => row.purpose === 'device-user-code');

    expect(stored?.hash).toMatch(/^[0-9a-f]{64}$/u);
    expect(JSON.stringify(rowsOf(t))).not.toContain(userCode.replace(/-/gu, ''));

    expect(await t.approve(owner, stored?.hash ?? '')).toMatchObject({
      ok: false,
      code: 'invalid_token',
    });
  });

  it('counts every guess before the comparison: past the cap even the right code is refused', async () => {
    const t = deviceApp({ plugin: { approvalsPerUser: { limit: 5, window: '15m' } } });
    const guesser = await t.user();
    const { userCode, deviceCode } = await t.start();

    const guesses = await Promise.all(
      Array.from({ length: 5 }, (_, i) =>
        t.auth.deviceCode.lookup({
          session: guesser.session,
          userCode: `22222222${USER_CODE_ALPHABET[i] ?? '2'}`,
          meta: meta(),
        }),
      ),
    );

    for (const guess of guesses) expect(guess).toMatchObject({ ok: false, code: 'invalid_token' });

    expect(await t.approve(guesser, userCode)).toMatchObject({
      ok: false,
      code: 'rate_limited',
      reason: 'rate_limited:device-approve-user',
    });

    expect(await t.poll(deviceCode)).toMatchObject({ error: 'authorization_pending' });
  });

  it('caps guesses per address across many accounts', async () => {
    const t = deviceApp({ plugin: { approvalsPerIp: { limit: 6, window: '15m' } } });
    const { userCode } = await t.start();

    for (let i = 0; i < 3; i++) {
      const account = await t.user();

      for (let j = 0; j < 2; j++)
        await t.auth.deviceCode.lookup({
          session: account.session,
          userCode: 'ZZZZZZZZZ',
          meta: meta(),
        });
    }

    const fresh = await t.user();

    expect(
      await t.auth.deviceCode.lookup({ session: fresh.session, userCode, meta: meta() }),
    ).toMatchObject({ ok: false, reason: 'rate_limited:device-approve-ip' });
  });

  it('answers a wrong code, an expired one, a decided one and junk the same', async () => {
    const t = deviceApp({ plugin: { approvalsPerUser: { limit: 50, window: '15m' } } });
    const owner = await t.user();
    const expired = await t.start();

    t.clock.advance(10 * 60_000);

    const decided = await t.start();

    await t.auth.deviceCode.deny({
      session: owner.session,
      userCode: decided.userCode,
      meta: meta(),
    });

    const answers = await Promise.all(
      ['ZZZ-ZZZ-ZZZ', expired.userCode, decided.userCode, 'not a code', ''].map((userCode) =>
        t.approve(owner, userCode),
      ),
    );

    for (const answer of answers)
      expect(answer).toEqual({ ok: false, code: 'invalid_token', reason: 'user_code_invalid' });
  });

  it('caps lookups site-wide, across many accounts and addresses, with one alert row', async () => {
    const t = deviceApp({ plugin: { approvalsSiteWide: { limit: 4, window: '1m' } } });
    const owner = await t.user();
    const { userCode } = await t.start();

    // A right code counts too: every lookup is one comparison.
    expect(
      await t.auth.deviceCode.lookup({ session: owner.session, userCode, meta: meta() }),
    ).toMatchObject({ ok: true });

    // Each guesser is a fresh account on a fresh address: within its own windows.
    for (let i = 0; i < 3; i++) {
      const guesser = await t.user();

      expect(await t.approve(guesser, 'ABC-DEF-GHJ', { ip: `192.0.2.${i + 10}` })).toMatchObject({
        ok: false,
        code: 'invalid_token',
      });
    }

    // Now every lookup is refused, the right code included, until the window resets.
    const late = await t.user();

    for (let i = 0; i < 2; i++)
      expect(await t.approve(late, userCode, { ip: '192.0.2.99' })).toMatchObject({
        ok: false,
        code: 'rate_limited',
      });

    const alerts = t.audit.events.filter(
      (e) => e.type === 'rate_limit.exceeded' && e.reason === 'device-approve-site',
    );

    expect(alerts).toHaveLength(1);

    t.clock.advance(60_000);

    expect(await t.approve(late, userCode, { ip: '192.0.2.99' })).toMatchObject({ ok: true });
  });

  it('holds the site-wide bound under a concurrent burst of guesses', async () => {
    // The per-user and per-address windows are wide here, so only the
    // site-wide one can stop the burst.
    const wide = { limit: 100, window: '1m' } as const;

    const t = deviceApp({
      plugin: {
        approvalsPerUser: wide,
        approvalsPerIp: wide,
        approvalsSiteWide: { limit: 3, window: '1m' },
      },
    });

    const guesser = await t.user();

    const answers = await Promise.all(
      Array.from({ length: 12 }, (_, i) =>
        t.approve(guesser, 'ABC-DEF-GHJ', { ip: `192.0.2.${i + 10}` }),
      ),
    );

    // Only as many codes as the window holds are ever compared.
    expect(answers.filter((a) => !a.ok && a.code === 'invalid_token')).toHaveLength(3);
    expect(answers.filter((a) => !a.ok && a.code === 'rate_limited')).toHaveLength(9);
  });
});
