// Accept corners: the audit row marks only a sign-in-less accept, and an account
// that cannot be read is refused with a logged reason.
import { describe, expect, it } from 'vitest';

import { invitationApp, meta, PASSWORD, SCOPE } from './setup';

describe('invitation.accepted audit rows', () => {
  it('carry withoutSession only when nobody was signed in', async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });
    const bob = await t.user({ email: 'bob@example.com' });
    const { token } = await t.invite(inviter, 'bob@example.com');

    await t.auth.invitations.accept({ session: bob.session, token, meta: meta() });

    const withSession = t.audit.events.find((e) => e.type === 'invitation.accepted');

    expect(withSession?.data).not.toHaveProperty('withoutSession');
    expect(withSession?.data).toMatchObject({ scope: SCOPE, created: false });

    const fresh = await t.invite(inviter, 'new@example.com');

    await t.auth.invitations.register({ token: fresh.token, password: PASSWORD, meta: meta() });

    const registered = t.audit.events.filter((e) => e.type === 'invitation.accepted').at(-1);

    expect(registered?.data).toMatchObject({ created: true });
    expect(registered?.data).not.toHaveProperty('withoutSession');
  });
});

describe('an account that cannot be read', () => {
  it('is refused, and the operator is told which flow it was', async () => {
    const logged: { message: string; context: Record<string, unknown> | undefined }[] = [];

    const t = invitationApp({}, {
      logger: {
        warn: () => undefined,
        error: (message: string, context?: Record<string, unknown>) =>
          void logged.push({ message, context }),
      },
    } as never);

    const inviter = await t.user({ canInvite: true });
    const bob = await t.user({ email: 'bob@example.com' });
    const { token } = await t.invite(inviter, 'bob@example.com');

    const findById = t.stores.users.findById.bind(t.stores.users);

    t.stores.users.findById = async (id) => {
      const found = await findById(id);

      if (!found || id !== bob.userId) return found;

      return Object.defineProperty({}, 'id', {
        get() {
          throw new Error('unreadable');
        },
      }) as never;
    };

    expect(
      await t.auth.invitations.accept({ session: bob.session, token, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'forbidden', reason: 'user_not_readable' });

    expect(logged).toContainEqual({
      message: 'A user handed to the hooks could not be frozen; refused',
      context: { context: 'invitation', reason: 'user_not_readable' },
    });
  });
});
