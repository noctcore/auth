// A221: an email change that leaves the verified old address no way back.
//
// The revert link mailed to the old address is the owner's only way to undo a
// change. It must reach the mailer when the background queue is full and when
// the sessions cannot be ended, and a second confirm for the same account must
// not void it. And once the owner used it, the confirm must hand out no session.
//
// Stopped by: flows/email-change.ts (the `email-changed` mail takes no slot of
//   `background.maxPending`, is never dropped by it, and is handed over right
//   after the address moved, before the sessions are ended; the session is
//   issued at the epoch read after that, once the account is seen still at the
//   new address, so a revert in between fences it; once a code or link
//   checked out, confirms of one account run one at a time, and one that finds
//   another running is refused), throttle/throttle.ts (`claimEmailChange`: an
//   atomic count in the counter store).
// Learn: Email change (/auth/learn/email-change/)
import { describe, expect, it } from 'vitest';

import { meta, PASSWORD, settled, setup, tokenOf } from './support';
import { requestCode } from '../flows/email-change-support';

const OLD = 'ada@example.com';
const NEW = 'grace@example.com';
const OTHER = 'hopper@example.com';

async function account(overrides: Parameters<typeof setup>[0] = {}) {
  const t = setup(overrides);
  const { session } = await t.signedInUser(OLD);

  await t.stores.users.markEmailVerified(session.userId, OLD as never);

  return { ...t, session };
}

type Account = Awaited<ReturnType<typeof account>>;

/** Holds the first address write until `go()`, and says when it was reached. */
function holdFirstMove(t: Account) {
  const move = t.stores.users.changeEmail.bind(t.stores.users);
  let go = (): void => undefined;
  let reached = (): void => undefined;
  const released = new Promise<void>((resolve) => (go = resolve));
  const waiting = new Promise<void>((resolve) => (reached = resolve));
  let held = false;

  t.stores.users.changeEmail = async (...input) => {
    if (!held) {
      held = true;
      reached();
      await released;
    }

    return move(...input);
  };

  return { go: () => go(), waiting };
}

describe('A221: an email change that leaves the verified old address no way back', () => {
  it('hands the revert mail over while the queue is full', async () => {
    const t = await account({ background: { maxPending: 1 } });
    const code = await requestCode(t, t.session, NEW);
    const send = t.mailer.send.bind(t.mailer);

    // Someone else's mail never settles and holds the only slot.
    t.mailer.send = () => new Promise<void>(() => undefined);
    await t.auth.register({ email: OTHER, password: PASSWORD, meta: meta() });
    await settled();
    t.mailer.send = send;

    expect(
      await t.auth.confirmEmailChangeCode({ session: t.session, code, meta: meta() }),
    ).toMatchObject({ ok: true });

    const revert = t.mailer.last('email-changed');

    expect(revert?.to).toBe(OLD);

    expect(
      await t.auth.revertEmailChange({ token: tokenOf(revert?.revertUrl), meta: meta() }),
    ).toMatchObject({ ok: true });
  });

  it.each(['code', 'link'] as const)(
    'keeps the revert link working when a second confirm (%s) runs beside the first',
    async (kind) => {
      const t = await account({ emailChange: { kind } });

      const ask = async (newEmail: string) => {
        await t.auth.requestEmailChange({ session: t.session, newEmail, meta: meta() });
        await settled();

        const mail = t.mailer.last('email-change-confirm');

        return kind === 'code' ? (mail?.code ?? '') : tokenOf(mail?.url);
      };

      const confirm = (secret: string) =>
        kind === 'code'
          ? t.auth.confirmEmailChangeCode({ session: t.session, code: secret, meta: meta() })
          : t.auth.confirmEmailChangeLink({ session: t.session, token: secret, meta: meta() });

      const first = await ask(NEW);
      const move = holdFirstMove(t);
      const confirming = confirm(first);

      await move.waiting;

      // The account has not moved yet, so a second request is accepted.
      const second = await confirm(await ask(OTHER));

      move.go();
      expect(await confirming).toMatchObject({ ok: true });

      expect(second).toMatchObject({
        ok: false,
        code: 'rate_limited',
        reason: 'email_change_in_progress',
      });

      const revert = tokenOf(t.mailer.last('email-changed')?.revertUrl);

      expect(await t.auth.revertEmailChange({ token: revert, meta: meta() })).toMatchObject({
        ok: true,
      });

      expect((await t.stores.users.findById(t.session.userId))?.email).toBe(OLD);
    },
  );

  it('mails the revert link and writes the row when the sessions cannot be ended', async () => {
    const t = await account();
    const code = await requestCode(t, t.session, NEW);
    const bump = t.stores.sessions.bumpEpoch.bind(t.stores.sessions);

    t.stores.sessions.bumpEpoch = () => Promise.reject(new Error('sessions down'));

    await expect(
      t.auth.confirmEmailChangeCode({ session: t.session, code, meta: meta() }),
    ).rejects.toThrow('sessions down');

    expect((await t.stores.users.findById(t.session.userId))?.email).toBe(NEW);
    expectOwnerTold(t);

    t.stores.sessions.bumpEpoch = bump;

    const revert = t.mailer.last('email-changed');

    expect(revert?.to).toBe(OLD);

    expect(
      await t.auth.revertEmailChange({ token: tokenOf(revert?.revertUrl), meta: meta() }),
    ).toMatchObject({ ok: true });
  });

  it('lets the next confirm through when the first one failed', async () => {
    const t = await account();
    const first = await requestCode(t, t.session, NEW);
    const move = t.stores.users.changeEmail.bind(t.stores.users);
    let refused: unknown;

    t.stores.users.changeEmail = async () => {
      refused = await t.auth.confirmEmailChangeCode({
        session: t.session,
        code: await requestCode(t, t.session, OTHER),
        meta: meta(),
      });

      throw new Error('store down');
    };

    await expect(
      t.auth.confirmEmailChangeCode({ session: t.session, code: first, meta: meta() }),
    ).rejects.toThrow('store down');

    expect(refused).toMatchObject({ ok: false, reason: 'email_change_in_progress' });

    t.stores.users.changeEmail = move;

    // The failed confirm ended every session (its write might still land): sign in again.
    const login = await t.auth.login({ email: OLD, password: PASSWORD, meta: meta() });

    if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

    const session = login.value.session.session as typeof t.session;
    const next = await requestCode(t, session, NEW);

    expect(
      await t.auth.confirmEmailChangeCode({ session, code: next, meta: meta() }),
    ).toMatchObject({ ok: true });
  });

  it('answers a finished change even when the claim cannot be let go', async () => {
    const t = await account();
    const code = await requestCode(t, t.session, NEW);

    t.stores.counters.reset = () => Promise.reject(new Error('counters down'));

    expect(
      await t.auth.confirmEmailChangeCode({ session: t.session, code, meta: meta() }),
    ).toMatchObject({ ok: true });
  });

  /** One mail with the revert link to the old address, and one row for the change. */
  function expectOwnerTold(t: Pick<Account, 'audit' | 'mailer'>) {
    const mails = t.mailer.sent.filter((mail) => mail.type === 'email-changed');

    expect(mails.map((mail) => mail.to)).toEqual([OLD]);
    expect(t.audit.types().filter((type) => type === 'email.changed')).toHaveLength(1);
  }

  /**
   * An account whose confirm meets a whole revert at one point: call `revert`
   * there. The token comes from the link builder, so it is known before the
   * mail goes out.
   */
  async function revertedMidway(
    arrange: (revert: () => Promise<void>) => Parameters<typeof setup>[0],
  ) {
    let token = '';
    let reverted: unknown;
    const link = (path: string) => (value: string) => `https://app.example/${path}#${value}`;

    const revert = async () => {
      if (reverted !== undefined) return;

      reverted = 'running';
      reverted = await t.auth.revertEmailChange({ token, meta: meta() });
    };

    const t: Account = await account({
      urls: {
        resetPassword: link('reset'),
        verifyEmail: link('verify'),
        revertEmailChange: (value) => {
          token = value;

          return link('revert')(value);
        },
      },
      ...arrange(revert),
    });

    return { t, revert, outcome: () => reverted };
  }

  async function expectNoSessionLeft(
    { t, outcome }: Awaited<ReturnType<typeof revertedMidway>>,
    code: string,
  ) {
    const confirmed = await t.auth.confirmEmailChangeCode({
      session: t.session,
      code,
      meta: meta(),
    });

    expect(outcome()).toMatchObject({ ok: true });
    expect((await t.stores.users.findById(t.session.userId))?.email).toBe(OLD);

    const token = confirmed.ok ? confirmed.value.session.token : null;

    expect(token && (await t.sessionOf(token))).toBeNull();

    expect(confirmed).toMatchObject({ ok: false, code: 'session_expired' });
    expect(await t.stores.sessions.listByUser(t.session.userId)).toEqual([]);
    expectOwnerTold(t);
  }

  it('hands out no session when a revert finishes while the sessions are being ended', async () => {
    const run = await revertedMidway(() => ({}));
    const code = await requestCode(run.t, run.t.session, NEW);
    const bump = run.t.stores.sessions.bumpEpoch.bind(run.t.stores.sessions);

    run.t.stores.sessions.bumpEpoch = async (userId) => {
      const epoch = await bump(userId);

      await run.revert();

      return epoch;
    };

    await expectNoSessionLeft(run, code);
  });

  it('hands out no session when a revert finishes during the audit write of the change', async () => {
    const run = await revertedMidway(() => ({}));
    const code = await requestCode(run.t, run.t.session, NEW);
    const emit = run.t.audit.emit.bind(run.t.audit);

    run.t.audit.emit = async (event, about) => {
      await emit(event, about);

      if (event.type === 'email.changed') await run.revert();
    };

    await expectNoSessionLeft(run, code);
  });

  it('hands out no session when a revert finishes during a beforeSessionCreate hook', async () => {
    const run = await revertedMidway((revert) => ({
      hooks: {
        beforeSessionCreate: async ({ via }) => {
          if (via === 'email-changed') await revert();

          return undefined;
        },
      },
    }));

    await expectNoSessionLeft(run, await requestCode(run.t, run.t.session, NEW));
  });

  it('keeps the change and asks for a new sign-in when a hook ends the sessions itself', async () => {
    const t: Account = await account({
      hooks: {
        beforeSessionCreate: async ({ user, via }) => {
          if (via === 'email-changed') await t.stores.sessions.bumpEpoch(user.id);

          return undefined;
        },
      },
    });

    const code = await requestCode(t, t.session, NEW);

    expect(
      await t.auth.confirmEmailChangeCode({ session: t.session, code, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'session_expired' });

    expect(await t.auth.login({ email: NEW, password: PASSWORD, meta: meta() })).toMatchObject({
      ok: true,
    });
  });

  it.each(['session store', 'sessions.revoked audit write', 'onSessionsRevoked hook'] as const)(
    'mails the revert link while the %s hangs',
    async (hanging) => {
      const never = () => new Promise<never>(() => undefined);

      const t = await account(
        hanging === 'onSessionsRevoked hook' ? { hooks: { onSessionsRevoked: never } } : {},
      );

      const code = await requestCode(t, t.session, NEW);
      const emit = t.audit.emit.bind(t.audit);

      if (hanging === 'session store') t.stores.sessions.bumpEpoch = never;

      if (hanging === 'sessions.revoked audit write')
        t.audit.emit = (event, about) =>
          event.type === 'sessions.revoked' ? never() : emit(event, about);

      void t.auth.confirmEmailChangeCode({ session: t.session, code, meta: meta() });
      await settled();

      expectOwnerTold(t);
    },
  );

  it('ends the sessions while the audit write of the change hangs', async () => {
    const t = await account();
    const code = await requestCode(t, t.session, NEW);
    const emit = t.audit.emit.bind(t.audit);

    t.audit.emit = (event, about) =>
      event.type === 'email.changed' ? new Promise<never>(() => undefined) : emit(event, about);

    void t.auth.confirmEmailChangeCode({ session: t.session, code, meta: meta() });
    await settled();

    expect(t.mailer.last('email-changed')?.to).toBe(OLD);
    expect(await t.stores.sessions.listByUser(t.session.userId)).toEqual([]);
  });
});
