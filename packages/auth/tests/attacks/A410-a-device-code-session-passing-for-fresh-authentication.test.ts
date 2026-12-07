// A410: a device-code session passing for fresh authentication.
//
// The CLI never typed a password. If its session were stamped as
// authenticated at the poll, it would count as fresh for the next minutes:
// it could approve another device login (whose session is fresh again, and
// so on forever), revoke the owner's other devices, or pass any other gate
// that asks for a recent sign-in. A key the CLI holds carries no session, so
// it can pass no such gate at all.
//
// Stopped by: plugins/device-code/poll.ts (the session is issued with the
//   approving session's `authenticatedAt`, so it is only as fresh as the
//   approval was, and goes stale when the approver's sign-in does).
// Learn: Device codes (/auth/learn/device-codes/)
import { describe, expect, it } from 'vitest';
import { deviceApp, meta } from '../device-code/setup';

const MINUTE = 60_000;

describe('A410: a device-code session passing for fresh authentication', () => {
  it('cannot approve another login once the approver is no longer fresh', async () => {
    const t = deviceApp({ credential: 'session' });
    const owner = await t.user();

    // The owner approves near the end of their fresh window.
    t.clock.advance(9 * MINUTE);

    const first = await t.start();

    expect(await t.approve(owner, first.userCode)).toMatchObject({ ok: true });

    const polled = await t.poll(first.deviceCode);

    if (!polled.ok || polled.value.kind !== 'session') throw new Error('no session');

    const cli = await t.sessionOf(polled.value.token);

    if (!cli) throw new Error('no cli session');

    expect(cli.authenticatedAt).toBe(owner.session.authenticatedAt);

    // Two minutes on, neither the owner nor the CLI is fresh.
    t.clock.advance(2 * MINUTE);

    const second = await t.start({ deviceName: 'another-box' });

    expect(await t.approve({ session: cli }, second.userCode)).toMatchObject({
      ok: false,
      code: 'fresh_auth_required',
    });

    expect(await t.poll(second.deviceCode)).toMatchObject({ error: 'authorization_pending' });
  });

  it('passes no other fresh-auth gate the approver was not fresh for', async () => {
    const t = deviceApp({ credential: 'session' });
    const owner = await t.user();

    t.clock.advance(9 * MINUTE);

    const { deviceCode, userCode } = await t.start();

    await t.approve(owner, userCode);

    const polled = await t.poll(deviceCode);

    if (!polled.ok || polled.value.kind !== 'session') throw new Error('no session');

    const cli = await t.sessionOf(polled.value.token);

    if (!cli) throw new Error('no cli session');

    t.clock.advance(2 * MINUTE);

    expect(t.auth.requireFreshAuth(cli)).toMatchObject({
      ok: false,
      code: 'fresh_auth_required',
    });

    expect(
      await t.auth.sessions.revoke({
        session: cli,
        handle: t.auth.sessions.handle(owner.session.id),
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'fresh_auth_required' });

    expect(await t.sessionOf(owner.token)).not.toBeNull();
  });
});
