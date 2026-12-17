// A217: a support reset handing out its link.
//
// A support agent (or whoever took over a support account) sends a reset for
// a user (`auth.admin.sendPasswordReset`) and reads the link, code or token
// from the call's answer, from an error it throws, from the logs (a mailer
// error that quotes the mail), or from the audit rows, or
// names an address of their own for the mail to go to. Any of these hands
// the agent the account: the link sets a password without the old one.
//
// Stopped by: flows/password-reset-request.ts (the answer is `{ sent }` and a
//   reason, never the link; the input has no address and the mail goes to the
//   address the account holds, read from the store into a frozen view, so no
//   field of the call or hook can point it elsewhere; an error thrown by
//   `urls.resetPassword` is replaced by one that cannot quote the token, and
//   logged by class only; the audit rows carry ids, the kind and the actor),
//   core/auth-core.ts (a mailer error is logged by its class name only, for
//   every mail kind; the support call awaits the hand-over and answers
//   `mail_failed` when it threw).
// Learn: Password reset (/auth/learn/password-reset/)
import { describe, expect, it } from 'vitest';

import { EMAIL, meta, PASSWORD, settled, setup, tokenOf } from './support';
import { refuse, type AuthMailEvent } from '../../src';
import { invitationApp } from '../invitations/setup';
import type { Logger } from '../../src/ports/logger';

const ACTOR = 'support-7';

/** Every log line, as text. */
function recordingLogger() {
  const lines: string[] = [];

  const log = (message: string, fields?: unknown) =>
    void lines.push(`${message} ${JSON.stringify(fields ?? {})}`);

  const logger: Logger = { warn: log, error: log };

  return { logger, lines };
}

/** Every string an error carries: message, stack, and the same for each cause. */
function errorText(error: unknown): string {
  const parts: string[] = [];
  let current: unknown = error;

  for (let depth = 0; current !== undefined && depth < 5; depth++) {
    if (current instanceof Error) {
      parts.push(current.message, current.stack ?? '', JSON.stringify(current));
      current = current.cause;
    } else {
      parts.push(JSON.stringify(current) ?? typeof current);
      current = undefined;
    }
  }

  return parts.join('\n');
}

async function signedUp(overrides: Parameters<typeof setup>[0] = {}) {
  const t = setup(overrides);
  const { session } = await t.signedInUser(EMAIL);

  return { t, userId: session.userId };
}

describe('A217: a support reset handing out its link', () => {
  it('answers no link, token or url, and writes none to the audit rows', async () => {
    const { t, userId } = await signedUp();
    const answer = await t.auth.admin.sendPasswordReset({ userId, actor: ACTOR, meta: meta() });

    await settled();

    const url = t.mailer.last('password-reset')?.url ?? '';
    const token = tokenOf(url);

    expect(token).toMatch(/^[0-9a-f]{64}$/u);
    expect(answer).toEqual({ sent: true });
    expect(JSON.stringify(answer)).not.toContain(token);
    expect(JSON.stringify(t.audit.events)).not.toContain(token);
  });

  it('answers no code in code mode', async () => {
    const { t, userId } = await signedUp({ passwordReset: { kind: 'code' } });
    const answer = await t.auth.admin.sendPasswordReset({ userId, actor: ACTOR });

    await settled();

    const code = t.mailer.last('password-reset-code')?.code ?? '';

    expect(code).not.toBe('');
    expect(JSON.stringify(answer)).not.toContain(code);
    expect(JSON.stringify(t.audit.events)).not.toContain(code);
  });

  it('throws no token when urls.resetPassword throws one in its message, and logs none', async () => {
    const seen: string[] = [];
    const { logger, lines } = recordingLogger();

    const { t, userId } = await signedUp({
      logger,
      urls: {
        resetPassword: (token) => {
          seen.push(token);

          throw new Error(`cannot build a link for ${token}`, { cause: new Error(token) });
        },
        verifyEmail: (token) => `https://app.example/verify#${token}`,
      },
    });

    const thrown = await t.auth.admin.sendPasswordReset({ userId, actor: ACTOR }).then(
      () => null,
      (error: unknown) => error,
    );

    await settled();

    const [token = ''] = seen;

    expect(token).toMatch(/^[0-9a-f]{64}$/u);
    expect(thrown).toBeInstanceOf(Error);
    expect(errorText(thrown)).not.toContain(token);
    expect(lines.join('\n')).not.toContain(token);
    expect(lines.join('\n')).toContain('urls.resetPassword threw; no reset mail was sent');
    expect(t.mailer.sent.filter((m) => m.type === 'password-reset')).toEqual([]);
  });

  it('answers mail_failed, and logs no token, when the mailer throws the link back', async () => {
    const { logger, lines } = recordingLogger();
    const { t, userId } = await signedUp({ logger });
    const urls: string[] = [];

    t.mailer.send = async (event) => {
      if (event.type !== 'password-reset') return;

      urls.push(event.url);

      throw new Error(`mail to ${event.to} with ${event.url} bounced`, {
        cause: new Error(event.url),
      });
    };

    const answer = await t.auth.admin.sendPasswordReset({ userId, actor: ACTOR });

    await settled();

    const token = tokenOf(urls[0]);

    expect(token).toMatch(/^[0-9a-f]{64}$/u);
    expect(answer).toEqual({ sent: false, reason: 'mail_failed' });
    expect(lines.some((line) => line.startsWith('Mailer failed'))).toBe(true);
    expect(lines.join('\n')).not.toContain(token);
  });

  it('logs no code when the mailer throws the code back in code mode', async () => {
    const { logger, lines } = recordingLogger();
    const { t, userId } = await signedUp({ logger, passwordReset: { kind: 'code' } });
    const codes: string[] = [];

    t.mailer.send = async (event) => {
      if (event.type !== 'password-reset-code') return;

      codes.push(event.code);

      throw new Error(`code ${event.code} bounced`);
    };

    const answer = await t.auth.admin.sendPasswordReset({ userId, actor: ACTOR });

    await settled();

    expect(codes).toHaveLength(1);
    expect(answer).toEqual({ sent: false, reason: 'mail_failed' });
    expect(lines.some((line) => line.startsWith('Mailer failed'))).toBe(true);
    expect(lines.join('\n')).not.toContain(codes[0]);
  });

  it('logs no link or code of any mail a throwing mailer quotes, in the user flows and plugins too', async () => {
    const { logger, lines } = recordingLogger();
    const sent: AuthMailEvent[] = [];

    const t = invitationApp({}, { logger, passwordReset: { kind: 'code' } });

    // Every mail fails with the whole event in its message.
    t.mailer.send = async (event) => {
      sent.push(event);

      throw new Error(`bounced ${JSON.stringify(event)}`);
    };

    const inviter = await t.user({ canInvite: true });

    await t.invite(inviter, 'bob@example.com').catch(() => undefined);
    await t.auth.register({ email: 'carol@example.com', password: PASSWORD, meta: meta() });
    await t.auth.requestPasswordReset({ email: inviter.email, meta: meta() });

    await t.auth.requestEmailChange({
      session: inviter.session,
      newEmail: 'ada@new.example',
      meta: meta(),
    });

    await settled();

    const secrets = sent.flatMap((event) =>
      Object.entries(event)
        .filter(([key, value]) => /url|code/iu.test(key) && typeof value === 'string')
        .map(([, value]) => value as string),
    );

    const kinds = new Set(sent.map((event) => event.type));

    for (const kind of [
      'invitation',
      'verify-email',
      'password-reset-code',
      'email-change-confirm',
    ])
      expect(kinds).toContain(kind);

    expect(secrets.length).toBeGreaterThanOrEqual(4);
    expect(lines.filter((line) => line.startsWith('Mailer failed')).length).toBe(sent.length);

    for (const secret of secrets) expect(lines.join('\n')).not.toContain(secret);
  });

  it("mails only the account's own address: an address in the call or a hook goes nowhere", async () => {
    const { t, userId } = await signedUp({
      hooks: {
        beforePasswordResetRequest: ({ user }) => {
          try {
            (user as { email: string }).email = 'thief@evil.example';
          } catch {
            return refuse('hook_threw');
          }

          return undefined;
        },
      },
    });

    const answer = await t.auth.admin.sendPasswordReset({
      userId,
      actor: ACTOR,
      email: 'thief@evil.example',
      to: 'thief@evil.example',
    } as never);

    await settled();

    // The frozen view refuses the hook's write, so the hook refuses: nothing
    // is mailed anywhere, the thief's address least of all.
    expect(answer).toEqual({ sent: false, reason: 'hook_threw' });
    expect(t.mailer.sent.filter((m) => 'to' in m && m.to === 'thief@evil.example')).toEqual([]);

    const plain = setup();
    const ada = await plain.signedInUser(EMAIL);

    await plain.auth.admin.sendPasswordReset({
      userId: ada.session.userId,
      actor: ACTOR,
      email: 'thief@evil.example',
    } as never);

    await settled();

    expect(plain.mailer.last('password-reset')?.to).toBe(EMAIL);
    expect(plain.mailer.sent.filter((m) => 'to' in m && m.to !== EMAIL)).toEqual([]);
  });
});
