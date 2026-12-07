// Pins the edges of the two-factor hooks that the other mutation tests leave open: the code of
// the refusal for a replaced stamp, a stamp on a session when the plugin issues none, the
// enrollment window boundary of an app's own re-issue, and which hooks the options switch on.
import { describe, expect, it, vi } from 'vitest';

import { definePlugin } from '../../src';
import { EMAIL, meta, PASSWORD, standingApp, twoFactorApp } from './setup';

type Hook = (context: unknown) => unknown;

const hooksOf = (t: { auth: { context: unknown } }) =>
  (t.auth.context as { hooks: Record<string, Hook[] | undefined> }).hooks;

const forger = definePlugin({
  id: 'forger',
  hooks: { sessionAttributes: () => ({ twoFactorStanding: `1.${'a'.repeat(64)}` }) },
});

describe('a replaced standing stamp', () => {
  it('is refused with the forbidden code', async () => {
    const t = standingApp('at-issue', { required: false }, { plugins: [forger] } as never);

    await t.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() })).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: 'two_factor_standing_replaced',
    });
  });

  it('is not looked at when the plugin issues no stamp (live standing)', async () => {
    const t = standingApp('live', { required: false }, { plugins: [forger] } as never);

    await t.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() })).toMatchObject({
      ok: true,
    });
  });

  it('allows a sign-in when the session attribute schema drops the standing stamp', async () => {
    const t = standingApp('at-issue', { required: false }, {
      session: { attributes: { parse: () => ({}) } },
    } as never);

    await t.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() })).toMatchObject({
      ok: true,
    });
  });
});

describe('which hooks the options switch on', () => {
  it('reads no standing without an enforcement option, and reads it with one', () => {
    expect(hooksOf(twoFactorApp())['sessionStanding'] ?? []).toHaveLength(0);
    expect(hooksOf(standingApp(undefined, { required: false }))['sessionStanding']).toHaveLength(1);
  });
});

describe('an app re-issue of a session under a confirmed factor', () => {
  it('passes from the instant the enrollment window has closed, and not a millisecond before', async () => {
    const t = twoFactorApp();
    const done = await t.enrolled();
    const factor = await t.store.findFactor(done.userId);
    const user = await t.stores.users.findById(done.userId);
    const window = 10 * 60_000;
    const hooks = hooksOf(t)['beforeSessionCreate'] ?? [];

    if (!factor || !user) throw new Error('setup');

    const reissue = async (createdAt: number) =>
      (
        await Promise.all(
          hooks.map((hook) =>
            hook({
              user,
              via: 'app-reissue',
              attributes: {},
              reissueOf: { ...done.session, id: 'no-step-up', createdAt },
              beforeChallenge: false,
              issue: {},
            }),
          ),
        )
      ).find((answer) => answer !== undefined);

    expect(await reissue(factor.createdAt + window)).toBeUndefined();
    expect(await reissue(factor.createdAt + window - 1)).toMatchObject({ refuse: true });
  });
});

describe('the standing of a session whose user is gone', () => {
  it('is the narrowest one, without asking the policy', async () => {
    const t = standingApp(undefined, { required: false });
    const { session } = await t.signedIn();
    const [hook] = hooksOf(t)['sessionStanding'] ?? [];

    if (!hook) throw new Error('setup');

    vi.spyOn(t.stores.users, 'findById').mockResolvedValue(null);
    t.policy.current = { required: false };

    try {
      expect(await hook({ session, meta: meta() })).toEqual({
        twoFactor: { state: 'enrollment-only' },
      });
    } finally {
      vi.restoreAllMocks();
    }
  });
});
