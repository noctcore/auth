// Email change corners: a link confirmation after the permanent lock, and the context
// logged when the user view of a change request cannot be made.
import { describe, expect, it } from 'vitest';

import { meta, PASSWORD, settled, setup } from './setup';

const EMAIL = 'ada@example.com';
const NEW = 'ada.new@example.com';
const MIN = 60_000;

const tokenOf = (url: string | undefined) => (url ?? '').split('#')[1] ?? '';

describe('confirming an email change link under the permanent lock', () => {
  it('refuses, and leaves the link unspent for after the lock is cleared', async () => {
    const t = setup({
      emailChange: { kind: 'link' },
      throttle: {
        lockout: {
          perAccount: { limit: 2, window: '15m' },
          perAccountIp: { limit: 100, window: '15m' },
          permanent: { afterLocks: 1 },
        },
      },
    });

    await t.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });
    await settled();

    const login = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

    const { session, deviceCookie } = login.value.session;

    await t.auth.requestEmailChange({ session, newEmail: NEW, meta: meta() });
    await settled();

    const token = tokenOf(t.mailer.last('email-change-confirm')?.url);

    const lockOnce = async () => {
      for (let i = 0; i < 3; i++)
        await t.auth.login({
          email: EMAIL,
          password: 'wrong passphrase!',
          meta: meta(`192.0.2.${i}`),
        });

      await settled();
    };

    await lockOnce();
    t.clock.advance(5 * MIN);
    await lockOnce();

    const back = await t.auth.login({
      email: EMAIL,
      password: PASSWORD,
      deviceToken: deviceCookie.value,
      meta: meta('198.51.100.20'),
    });

    if (!back.ok || back.value.kind !== 'session') throw new Error('device sign-in failed');

    const live = back.value.session.session;
    const refused = await t.auth.confirmEmailChangeLink({ token, session: live, meta: meta() });

    expect(!refused.ok && refused.reason).toBe('permanently_locked');

    await t.auth.lockout.clear({ userId: session.userId, meta: meta() });

    expect((await t.auth.confirmEmailChangeLink({ token, session: live, meta: meta() })).ok).toBe(
      true,
    );
  });
});

describe('a change request for a user that cannot be read', () => {
  it('is refused and logged under the email-change context', async () => {
    const logged: { message: string; context: Record<string, unknown> | undefined }[] = [];

    const t = setup({
      logger: {
        warn: () => undefined,
        error: (message: string, context?: Record<string, unknown>) =>
          void logged.push({ message, context }),
      },
    } as never);

    const { session } = await t.signedInUser();
    const findById = t.stores.users.findById.bind(t.stores.users);

    t.stores.users.findById = async (id) => {
      const found = await findById(id);

      if (!found) return found;

      return Object.defineProperty({}, 'id', {
        get() {
          throw new Error('unreadable');
        },
      }) as never;
    };

    const result = await t.auth.requestEmailChange({ session, newEmail: NEW, meta: meta() });

    expect(result).toMatchObject({ ok: false, reason: 'user_not_readable' });

    expect(logged).toContainEqual({
      message: 'A user handed to the hooks could not be frozen; refused',
      context: { context: 'email-change', reason: 'user_not_readable' },
    });
  });
});
