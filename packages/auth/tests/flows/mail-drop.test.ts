// What a mail dropped by `background.maxPending` leaves behind, for the flows
// that store something and then mail it: nothing new is stored, so whatever
// worked before the request still does.
import { describe, expect, it } from 'vitest';

import { requestCode } from './email-change-support';
import { meta, NEW_PASSWORD, PASSWORD, settled, setup } from './setup';
import { invitationApp, SCOPE } from '../invitations/setup';

const EMAIL = 'ada@example.com';
const NEW = 'grace@example.com';
const tokenOf = (url: string | undefined) => (url ?? '').split('#')[1] ?? '';

type App = ReturnType<typeof setup>;

/** Someone else's sign-up mail never settles and holds the only slot; `free` lets go of it. */
async function fillQueue(t: Pick<App, 'auth' | 'mailer'>) {
  const send = t.mailer.send.bind(t.mailer);
  let release = (): void => undefined;

  t.mailer.send = () => new Promise<void>((resolve) => (release = resolve));
  await t.auth.register({ email: 'queue@example.com', password: PASSWORD, meta: meta() });
  await settled();
  t.mailer.send = send;

  return {
    async free() {
      release();
      await settled();
    },
  };
}

const rows = (t: App, type: string) => t.audit.events.filter((event) => event.type === type);

describe('a dropped password reset mail', () => {
  const ask = async (t: App, email = EMAIL) => {
    const answer = await t.auth.requestPasswordReset({ email, meta: meta() });

    await settled();

    return answer;
  };

  it.each(['link', 'code'] as const)('leaves the %s mailed before working', async (kind) => {
    const t = setup({ passwordReset: { kind }, background: { maxPending: 1 } });

    await t.signedInUser(EMAIL);
    await ask(t);

    const url = t.mailer.last('password-reset')?.url;
    const code = t.mailer.last('password-reset-code')?.code ?? '';

    await fillQueue(t);
    await ask(t);

    // One row for the mail that was sent, none for the one that was not.
    expect(rows(t, 'password.reset_issued')).toHaveLength(1);

    const token =
      kind === 'link'
        ? tokenOf(url)
        : await t.auth
            .verifyPasswordResetCode({ email: EMAIL, code, meta: meta() })
            .then((checked) => (checked.ok ? checked.value.ticket : ''));

    expect(
      await t.auth.resetPassword({ token, password: NEW_PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: true });
  });

  it('answers a known and an unknown address the same, and keeps the ignored row', async () => {
    const t = setup({ background: { maxPending: 1 } });

    await t.signedInUser(EMAIL);
    await fillQueue(t);

    expect(await ask(t)).toEqual(await ask(t, 'ghost@example.com'));

    expect(rows(t, 'password.reset_request_ignored').map((row) => row.reason)).toEqual([
      'unknown_user',
    ]);
  });

  it('still rejects a queue job whose token could not be stored, so the queue retries it', async () => {
    const jobs: Parameters<App['auth']['jobs']['processPasswordReset']>[0][] = [];
    const t = setup({ passwordReset: { enqueue: async (job) => void jobs.push(job) } });

    await t.signedInUser(EMAIL);
    await ask(t);

    t.stores.tokens.put = () => Promise.reject(new Error('store down'));

    await expect(t.auth.jobs.processPasswordReset(jobs[0] as (typeof jobs)[0])).rejects.toThrow(
      'store down',
    );

    expect(rows(t, 'password.reset_issued')).toEqual([]);
  });

  it('rejects a queue job whose mail was dropped, so the queue retries it', async () => {
    const jobs: Parameters<App['auth']['jobs']['processPasswordReset']>[0][] = [];

    const t = setup({
      passwordReset: { enqueue: async (job) => void jobs.push(job) },
      background: { maxPending: 1 },
    });

    await t.signedInUser(EMAIL);
    await ask(t);

    const queue = await fillQueue(t);
    const run = () => t.auth.jobs.processPasswordReset(jobs[0] as (typeof jobs)[0]);

    await expect(run()).rejects.toThrow('background.maxPending');
    expect(rows(t, 'password.reset_issued')).toEqual([]);

    await queue.free();
    await run();
    expect(t.mailer.last('password-reset')?.to).toBe(EMAIL);
  });

  it('logs a mail dropped in-process once, as a drop', async () => {
    const errors: string[] = [];

    const t = setup({
      background: { maxPending: 1 },
      logger: { warn: () => undefined, error: (message: string) => void errors.push(message) },
    });

    await t.signedInUser(EMAIL);
    await fillQueue(t);
    await ask(t);

    expect(errors).toEqual(['Background task dropped: mail password-reset']);
  });

  it('does not hold a queue job for a mailer that hangs', async () => {
    const jobs: Parameters<App['auth']['jobs']['processPasswordReset']>[0][] = [];
    const t = setup({ passwordReset: { enqueue: async (job) => void jobs.push(job) } });

    await t.signedInUser(EMAIL);
    await ask(t);
    t.mailer.send = () => new Promise<void>(() => undefined);

    await expect(
      t.auth.jobs.processPasswordReset(jobs[0] as (typeof jobs)[0]),
    ).resolves.toBeUndefined();

    expect(rows(t, 'password.reset_issued')).toHaveLength(1);
  });
});

describe('a dropped email change mail', () => {
  it.each([
    ['free', false],
    ['taken', true],
  ])('leaves the code mailed before working, asked for a %s address', async (_, taken) => {
    const t = setup({ background: { maxPending: 1 } });
    const { session } = await t.signedInUser(EMAIL);

    if (taken) await t.signedInUser('taken@example.com', '198.51.100.2');

    const code = await requestCode(t, session, NEW);

    await fillQueue(t);

    const answer = await t.auth.requestEmailChange({
      session,
      newEmail: 'taken@example.com',
      meta: meta(),
    });

    expect(answer).toEqual({ ok: true, value: { expiresAt: t.clock.now() + 15 * 60_000 } });
    await settled();

    expect(await t.auth.confirmEmailChangeCode({ session, code, meta: meta() })).toMatchObject({
      ok: true,
    });

    expect((await t.stores.users.findById(session.userId))?.email).toBe(NEW);
  });

  it('takes one slot for a free and for a taken address, under one label', async () => {
    const dropped: string[] = [];

    const t = setup({
      background: { maxPending: 1 },
      metrics: {
        count: (_name: string, labels?: Readonly<Record<string, string>>) => {
          if (labels?.['outcome'] === 'dropped') dropped.push(labels['task'] ?? '');
        },
      },
    });

    const { session } = await t.signedInUser(EMAIL);

    await t.signedInUser('taken@example.com', '198.51.100.2');
    await fillQueue(t);

    for (const newEmail of ['taken@example.com', 'free@example.com'])
      await t.auth.requestEmailChange({ session, newEmail, meta: meta() });

    expect(dropped).toEqual(['mail email-change', 'mail email-change']);
  });
});

describe('a dropped invitation mail', () => {
  it('stores no invitation, says so, and lets the next invite through', async () => {
    const t = invitationApp({}, { background: { maxPending: 1 } });
    const inviter = await t.user({ canInvite: true });

    const create = () =>
      t.auth.invitations.create({
        session: inviter.session,
        scope: SCOPE,
        email: 'guest@example.com',
        meta: meta(),
      });

    const queue = await fillQueue(t);

    expect(await create()).toEqual({
      ok: false,
      code: 'rate_limited',
      reason: 'invitation_mail_dropped',
      retryAfterSeconds: 60,
    });

    expect(await t.store.listByScope(SCOPE, t.clock.now())).toEqual([]);

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'invitation.refused',
      userId: inviter.userId,
      reason: 'invitation_mail_dropped',
    });

    await queue.free();

    expect(await create()).toMatchObject({ ok: true, value: { invitation: { scope: SCOPE } } });
    expect(t.mailer.last('invitation')?.to).toBe('guest@example.com');
  });

  it('still rejects when the store refuses the write', async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });

    t.store.create = () => Promise.reject(new Error('store down'));

    await expect(t.invite(inviter, 'guest@example.com')).rejects.toThrow('store down');
  });
});
