import { h, replace, uid } from '../dom';
import { deviceName, timeAgo } from '../device';
import { describeError } from '../errors';
import { createForm, password } from '../form';
import { withProof } from '../fresh-auth';
import { liveRegion, type Live } from '../live';
import { qrCode } from '../qr';
import { currentSession, type User } from '../session';
import { api, authCode } from '../trpc';
import type { View, ViewContext } from '../view';

type SessionRow = Awaited<ReturnType<typeof api.sessions.query>>[number];

/** Where the kit's mail goes: its demo mailer prints instead of sending. */
export const MAIL_HINT =
  'In this kit the mail is printed in the server terminal (or written to MAIL_OUTBOX).';

/** A titled block of the account page; `body` is replaced when the block re-renders. */
function block(title: string, description: string) {
  const id = uid('section');
  const body = h('div', { class: 'block-body' });

  const element = h(
    'section',
    { class: 'block', 'aria-labelledby': id },
    h('h2', { id }, title),
    h('p', { class: 'block-description' }, description),
    body,
  );

  return { element, body };
}

interface ActionOptions {
  readonly label: string;
  readonly busy: string;
  readonly live: Live;
  readonly action: () => Promise<void>;
  /** Ends sessions or removes a protection: drawn in the stop color. */
  readonly danger?: boolean;
  readonly attributes?: Record<string, string>;
}

/** A button that runs `action`, disabled while it runs, with its answer in `live`. */
function actionButton(options: ActionOptions): HTMLButtonElement {
  const button = h(
    'button',
    {
      type: 'button',
      class: options.danger === true ? 'button secondary danger' : 'button secondary',
      ...options.attributes,
    },
    options.label,
  );

  button.addEventListener('click', () => {
    button.disabled = true;
    button.setAttribute('aria-busy', 'true');
    replace(button, options.busy);
    options.live.clear();

    options
      .action()
      .catch((error: unknown) => options.live.fail(describeError(error).message))
      .finally(() => {
        button.disabled = false;
        button.removeAttribute('aria-busy');
        replace(button, options.label);
      });
  });

  return button;
}

/** A button that copies `text`, and says so in a status region a screen reader reads. */
function copyButton(label: string, text: () => string, live: Live): HTMLButtonElement {
  const button = h('button', { type: 'button', class: 'button secondary' }, label);

  button.addEventListener('click', () => {
    navigator.clipboard
      .writeText(text())
      .then(() => live.say('Copied.'))
      .catch(() => live.fail('Copying did not work here: select the text and copy it instead.'));
  });

  return button;
}

function emailBlock(context: ViewContext, user: User) {
  const { element, body } = block(
    'Email address',
    'Confirming the address proves the mailbox is yours.',
  );

  const draw = (current: User): void => {
    const badge = h(
      'span',
      { class: current.emailVerified ? 'badge badge-ok' : 'badge' },
      current.emailVerified ? 'Confirmed' : 'Not confirmed',
    );

    const line = h(
      'p',
      { class: 'email-line' },
      h('span', { 'data-testid': 'email' }, current.email),
      badge,
    );

    if (current.emailVerified) {
      replace(body, line);

      return;
    }

    const live = liveRegion();
    const byCode = currentSession().emailVerification === 'code';
    const confirm = h('div', { class: 'stack' });

    const codeForm = () =>
      createForm({
        name: 'Confirm with the code',
        fields: [
          {
            name: 'code',
            label: 'Code from the mail',
            autocomplete: 'one-time-code',
            inputmode: 'numeric',
            maxlength: 64,
          },
        ],
        submit: 'Confirm address',
        busy: 'Checking…',
        fieldFor: { invalid_token: 'code' },
        onSubmit: async (form) => {
          await api.verifyEmailCode.mutate({ code: form.value('code') });
          await context.refresh();

          const refreshed = currentSession().user;

          if (refreshed !== null) draw(refreshed);
        },
      });

    const send = actionButton({
      label: byCode ? 'Send a code' : 'Send a confirmation link',
      busy: 'Sending…',
      live,
      action: async () => {
        await api.requestEmailVerification.mutate();

        live.say(
          `${byCode ? 'A code is on its way. Enter it below.' : 'A link is on its way. Open it from the mail to confirm.'} ${MAIL_HINT}`,
        );

        if (byCode) replace(confirm, codeForm().form);
      },
    });

    replace(body, line, h('div', { class: 'row' }, send), live.element, confirm);
  };

  draw(user);

  return element;
}

function passwordBlock() {
  const { element, body } = block(
    'Password',
    'Changing it signs out every other device and renews this session.',
  );

  // Where the code prompt shows when two-step sign-in is on.
  const gate = h('div', { class: 'gate' });

  const form = createForm({
    name: 'Change password',
    fields: [
      {
        name: 'currentPassword',
        label: 'Current password',
        type: 'password',
        autocomplete: 'current-password',
      },
      {
        name: 'newPassword',
        label: 'New password',
        type: 'password',
        autocomplete: 'new-password',
        hint: 'At least 12 characters.',
      },
    ],
    submit: 'Change password',
    busy: 'Saving…',
    secondary: true,
    fieldFor: {
      invalid_credentials: 'currentPassword',
      weak_password: 'newPassword',
      password_too_long: 'newPassword',
      breached_password: 'newPassword',
    },
    onSubmit: async (handle) => {
      const currentPassword = password(handle, 'currentPassword');
      const newPassword = password(handle, 'newPassword');

      const change = async (): Promise<void> => {
        await api.changePassword.mutate({ currentPassword, newPassword });
        handle.reset();
        handle.status('Password changed. Every other device is signed out.');
      };

      try {
        await change();

        return;
      } catch (error) {
        const code = authCode(error);

        // The form already asked for the current password: use it as the
        // fresh proof instead of asking for it a second time.
        if (code === 'fresh_auth_required')
          await api.reauthenticate.mutate({ password: currentPassword });
        else if (code !== 'second_factor_required') throw error;
      }

      // With two-step sign-in on, the change also needs a code proved in this
      // session. The proof is kept on the session, so it is asked for after
      // the reauthenticate above, which renews the session.
      await withProof(gate, 'change your password', change);
    },
  });

  replace(body, form.form, gate);

  return element;
}

/** The secret in groups of four, the way authenticator apps show it. */
const grouped = (secret: string): string => secret.replace(/(.{4})(?=.)/gu, '$1 ');

function twoFactorBlock(
  context: ViewContext,
  status: { enabled: boolean; recoveryCodesRemaining: number },
) {
  const { element, body } = block(
    'Two-step sign-in',
    'After your password, a code from an authenticator app. Recovery codes cover a lost phone.',
  );

  const gate = h('div', { class: 'gate' });

  const drawOn = (remaining: number): void => {
    const live = liveRegion();

    const fresh = actionButton({
      label: 'New recovery codes',
      busy: 'Making codes…',
      live,
      action: () =>
        withProof(gate, 'replace your recovery codes', async () => {
          const { recoveryCodes } = await api.twoFactorRecoveryCodes.mutate();

          drawCodes(recoveryCodes);
        }),
    });

    const off = actionButton({
      label: 'Turn off',
      busy: 'Turning off…',
      live,
      danger: true,
      action: () =>
        withProof(gate, 'turn off two-step sign-in', async () => {
          await api.twoFactorDisable.mutate();
          await context.refresh();
          drawOff('Two-step sign-in is off. Your password alone signs you in now.');
        }),
    });

    replace(
      body,
      h(
        'p',
        { class: 'email-line' },
        h('span', { class: 'badge badge-ok' }, 'On'),
        `${remaining} recovery code${remaining === 1 ? '' : 's'} left.`,
      ),
      h('div', { class: 'row' }, fresh, off),
      gate,
      live.element,
    );
  };

  const drawCodes = (codes: readonly string[]): void => {
    const live = liveRegion();
    const done = h('button', { type: 'button', class: 'button' }, 'I have saved them');

    done.addEventListener('click', () => {
      drawOn(codes.length);
      body.querySelector('button')?.focus();
    });

    replace(
      body,
      h('p', { class: 'email-line' }, h('span', { class: 'badge badge-ok' }, 'On')),
      h(
        'p',
        {},
        'Save these recovery codes somewhere safe, away from your phone. Each one signs you in once. They are shown only now.',
      ),
      h(
        'ul',
        { class: 'codes', 'aria-label': 'Recovery codes', 'data-testid': 'recovery-codes' },
        ...codes.map((code) => h('li', {}, code)),
      ),
      h(
        'div',
        { class: 'form-actions' },
        done,
        copyButton('Copy the codes', () => codes.join('\n'), live),
      ),
      live.element,
    );

    done.focus();
  };

  const drawEnrollment = (enrollment: { secret: string; uri: string }): void => {
    const live = liveRegion();

    const confirm = createForm({
      name: 'Turn on two-step sign-in',
      fields: [
        {
          name: 'code',
          label: 'Code the app shows',
          autocomplete: 'one-time-code',
          inputmode: 'numeric',
          maxlength: 64,
        },
      ],
      submit: 'Turn on',
      busy: 'Checking…',
      fieldFor: { invalid_second_factor: 'code', invalid_token: 'code' },
      onSubmit: async (form) => {
        const { recoveryCodes } = await api.twoFactorConfirm.mutate({ code: form.value('code') });

        await context.refresh();
        drawCodes(recoveryCodes);
      },
    });

    // Leaving setup half done throws the pending key away.
    const cancel = h('button', { type: 'button', class: 'button secondary' }, 'Cancel setup');

    cancel.addEventListener('click', () => {
      cancel.disabled = true;

      withProof(gate, 'cancel the setup', async () => {
        await api.twoFactorDisable.mutate();
        drawOff();
        body.querySelector('button')?.focus();
      }).catch((error: unknown) => {
        cancel.disabled = false;
        live.fail(describeError(error).message);
      });
    });

    confirm.form.querySelector('.form-actions')?.append(cancel);

    replace(
      body,
      h(
        'ol',
        { class: 'steps' },
        h(
          'li',
          {},
          h('p', {}, 'Scan this code with your authenticator app.'),
          h(
            'div',
            { class: 'enroll-key' },
            qrCode(enrollment.uri, 'QR code of the key for your authenticator app'),
            h(
              'div',
              { class: 'enroll-manual' },
              h('p', { class: 'hint' }, 'No camera? Type this key instead:'),
              h('p', { class: 'secret', 'data-testid': 'totp-secret' }, grouped(enrollment.secret)),
              h(
                'div',
                { class: 'row' },
                copyButton('Copy the key', () => enrollment.secret, live),
              ),
            ),
          ),
        ),
        h(
          'li',
          {},
          h('p', {}, 'Enter the 6‑digit code the app shows for this account.'),
          confirm.form,
        ),
      ),
      gate,
      live.element,
    );
  };

  const drawOff = (message?: string): void => {
    const live = liveRegion();

    const start = actionButton({
      label: 'Set up two-step sign-in',
      busy: 'Starting…',
      live,
      action: () =>
        withProof(gate, 'set up two-step sign-in', async () =>
          drawEnrollment(await api.twoFactorEnroll.mutate()),
        ),
    });

    replace(
      body,
      h('p', { class: 'email-line' }, h('span', { class: 'badge' }, 'Off')),
      h('div', { class: 'row' }, start),
      gate,
      live.element,
    );

    if (message !== undefined) live.say(message);
  };

  if (status.enabled) drawOn(status.recoveryCodesRemaining);
  else drawOff();

  return element;
}

function sessionsBlock() {
  const { element, body } = block(
    'Where you are signed in',
    'Every browser and device with a session on this account. Signing one out needs a recent password.',
  );

  const gate = h('div', { class: 'gate' });
  const live = liveRegion();

  const draw = async (): Promise<void> => {
    // This browser first, then the most recently active.
    const sessions = [...(await api.sessions.query())].sort(
      (a, b) => Number(b.current) - Number(a.current) || b.lastActiveAt - a.lastActiveAt,
    );

    const list = h(
      'ul',
      { class: 'sessions', 'aria-label': 'Sessions' },
      ...sessions.map((session) => row(session)),
    );

    const others = sessions.some((session) => !session.current);

    const everyone = others
      ? actionButton({
          label: 'Sign out other devices',
          busy: 'Signing out…',
          live,
          danger: true,
          action: () =>
            withProof(gate, 'sign out every other device', async () => {
              await api.revokeOtherSessions.mutate();
              await draw();
              live.say('Every other device is signed out.');
            }),
        })
      : null;

    replace(
      body,
      list,
      everyone === null ? null : h('div', { class: 'row' }, everyone),
      gate,
      live.element,
    );
  };

  const row = (session: SessionRow): HTMLElement => {
    const name = deviceName(session.userAgent);
    const seen = timeAgo(session.lastActiveAt);
    const meta = h('p', { class: 'session-meta' }, `${session.ip} · active ${seen}`);

    const title = h(
      'p',
      { class: 'session-name' },
      name,
      session.current ? h('span', { class: 'badge' }, 'This browser') : null,
    );

    const revoke = session.current
      ? null
      : actionButton({
          label: 'Sign out',
          busy: 'Signing out…',
          live,
          danger: true,
          action: () =>
            withProof(gate, `sign out ${name}`, async () => {
              const { revoked } = await api.revokeSession.mutate({ handle: session.handle });

              await draw();
              live.say(revoked ? `${name} is signed out.` : 'That session had already ended.');
            }),
          attributes: { 'aria-label': `Sign out ${name}, active ${seen}` },
        });

    return h('li', { class: 'session' }, h('div', {}, title, meta), revoke);
  };

  replace(body, h('p', { class: 'loading' }, 'Loading sessions…'));

  draw().catch((error: unknown) =>
    replace(body, h('p', { role: 'alert', class: 'form-error' }, describeError(error).message)),
  );

  return element;
}

export const accountView: View = {
  access: 'signed-in',
  async render(context) {
    const user = context.session.user;
    const status = await api.twoFactorStatus.query();

    if (user === null) return { title: 'Your account', body: [], notes: [] };

    return {
      title: 'Your account',
      files: ['src/client/views/account.ts', 'src/client/fresh-auth.ts', 'src/server/router.ts'],
      lead: 'Each change here proves something first, and renews the session when it does.',
      body: [
        emailBlock(context, user),
        passwordBlock(),
        twoFactorBlock(context, status),
        sessionsBlock(),
      ],
      notes: [
        {
          term: 'Fresh authentication',
          text: 'Setting up two-step sign-in and signing out devices need a password entered in the last few minutes (`freshAuth`). When it is older, the server answers `fresh_auth_required` and the block asks for it in place, naming the change it is for. The password form uses the current password it already asks for.',
        },
        {
          term: 'Step-up with the second factor',
          text: 'With two-step sign-in on, turning it off, replacing the recovery codes and changing the password also need a code proved in this session. The server answers `second_factor_required`, and the code goes to `twoFactorStepUp`: a stolen password alone cannot remove the second factor.',
        },
        {
          term: 'Recovery codes, once',
          text: 'The server stores only hashes of the recovery codes, so this page can show them once, right after they are made. Cancel setup throws the pending key away.',
        },
        {
          term: 'Handles, not session keys',
          text: 'The list names each session by a public handle. The key that finds a session in the database never leaves the server.',
        },
        {
          term: 'Revoked elsewhere',
          text: 'Sign this browser out from another device and this tab notices on its next request, when you come back to it, or within 30 seconds, and says why. Other tabs follow at once.',
        },
        {
          term: 'Rotation on every change',
          text: 'Each change that proves something (password, second factor, signing out others) issues a new session cookie and a new CSRF token.',
        },
      ],
    };
  },
};
