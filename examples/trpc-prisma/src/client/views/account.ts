import { h, replace, uid } from '../dom';
import { deviceName, timeAgo } from '../device';
import { describeError } from '../errors';
import { createForm, password } from '../form';
import { withFreshAuth } from '../fresh-auth';
import { currentSession, type User } from '../session';
import { api } from '../trpc';
import type { View, ViewContext } from '../view';

type SessionRow = Awaited<ReturnType<typeof api.sessions.query>>[number];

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

/** A button that runs `action`, disabled while it runs, with its answer in `live`. */
function actionButton(
  label: string,
  busy: string,
  live: HTMLElement,
  action: () => Promise<void>,
  attributes: Record<string, string> = {},
): HTMLButtonElement {
  const button = h('button', { type: 'button', class: 'button secondary', ...attributes }, label);

  button.addEventListener('click', () => {
    button.disabled = true;
    button.setAttribute('aria-busy', 'true');
    replace(button, busy);
    replace(live);

    action()
      .catch((error: unknown) => {
        live.setAttribute('role', 'alert');
        replace(live, describeError(error).message);
      })
      .finally(() => {
        button.disabled = false;
        button.removeAttribute('aria-busy');
        replace(button, label);
      });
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

    const live = h('p', { class: 'form-status', role: 'status' });
    const byCode = currentSession().emailVerification === 'code';
    const confirm = h('div', { class: 'stack' });

    const send = actionButton(
      byCode ? 'Send a code' : 'Send a confirmation link',
      'Sending…',
      live,
      async () => {
        await api.requestEmailVerification.mutate();
        live.setAttribute('role', 'status');

        replace(
          live,
          byCode
            ? 'A code is on its way. Enter it below.'
            : 'A link is on its way. Open it from the mail to confirm.',
        );

        if (byCode) replace(confirm, codeForm().form);
      },
    );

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

    replace(body, line, h('div', { class: 'row' }, send), live, confirm);
  };

  draw(user);

  return element;
}

function passwordBlock() {
  const { element, body } = block(
    'Password',
    'Changing it signs out every other device. It needs a password entered in the last few minutes.',
  );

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
    onSubmit: (handle) =>
      withFreshAuth(gate, async () => {
        await api.changePassword.mutate({
          currentPassword: password(handle, 'currentPassword'),
          newPassword: password(handle, 'newPassword'),
        });

        handle.reset();
        handle.status('Password changed. Every other device is signed out.');
      }),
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

  const drawOn = (remaining: number): void => {
    replace(
      body,
      h(
        'p',
        { class: 'email-line' },
        h('span', { class: 'badge badge-ok' }, 'On'),
        `${remaining} recovery code${remaining === 1 ? '' : 's'} left.`,
      ),
    );
  };

  const drawCodes = (codes: readonly string[]): void => {
    const done = h('button', { type: 'button', class: 'button' }, 'I have saved them');

    done.addEventListener('click', () => drawOn(codes.length));

    replace(
      body,
      h('p', { class: 'email-line' }, h('span', { class: 'badge badge-ok' }, 'On')),
      h(
        'p',
        {},
        'Save these recovery codes somewhere safe, away from your phone. Each one signs you in once. They are shown only now.',
      ),
      h(
        'ol',
        { class: 'codes', 'aria-label': 'Recovery codes', 'data-testid': 'recovery-codes' },
        ...codes.map((code) => h('li', {}, code)),
      ),
      h('div', { class: 'form-actions' }, done),
    );

    done.focus();
  };

  const drawEnrollment = (enrollment: { secret: string; uri: string }): void => {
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

    replace(
      body,
      h(
        'ol',
        { class: 'steps' },
        h(
          'li',
          {},
          h(
            'p',
            {},
            'Add this key to your authenticator app, or ',
            h('a', { href: enrollment.uri }, 'open it in the app'),
            '.',
          ),
          h('p', { class: 'secret', 'data-testid': 'totp-secret' }, grouped(enrollment.secret)),
        ),
        h(
          'li',
          {},
          h('p', {}, 'Enter the 6-digit code the app shows for this account.'),
          confirm.form,
        ),
      ),
    );
  };

  if (status.enabled) {
    drawOn(status.recoveryCodesRemaining);

    return element;
  }

  const gate = h('div', { class: 'gate' });
  const live = h('p', { class: 'form-error' });

  const start = actionButton('Set up two-step sign-in', 'Starting…', live, () =>
    withFreshAuth(gate, async () => drawEnrollment(await api.twoFactorEnroll.mutate())),
  );

  replace(
    body,
    h('p', { class: 'email-line' }, h('span', { class: 'badge' }, 'Off')),
    h('div', { class: 'row' }, start),
    live,
    gate,
  );

  return element;
}

function sessionsBlock() {
  const { element, body } = block(
    'Where you are signed in',
    'Every browser and device with a session on this account. Signing one out needs a recent password.',
  );

  const gate = h('div', { class: 'gate' });
  const live = h('p', { class: 'form-status', role: 'status' });

  const draw = async (): Promise<void> => {
    const sessions = await api.sessions.query();

    const list = h(
      'ul',
      { class: 'sessions', 'aria-label': 'Sessions' },
      ...sessions.map((session) => row(session)),
    );

    const others = sessions.some((session) => !session.current);

    const everyone = others
      ? actionButton('Sign out other devices', 'Signing out…', live, () =>
          withFreshAuth(gate, async () => {
            await api.revokeOtherSessions.mutate();
            await draw();
            replace(live, 'Every other device is signed out.');
          }),
        )
      : null;

    replace(
      body,
      list,
      everyone === null ? null : h('div', { class: 'row' }, everyone),
      gate,
      live,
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
      : actionButton(
          'Sign out',
          'Signing out…',
          live,
          () =>
            withFreshAuth(gate, async () => {
              const { revoked } = await api.revokeSession.mutate({ handle: session.handle });

              await draw();
              replace(live, revoked ? `${name} is signed out.` : 'That session had already ended.');
            }),
          { 'aria-label': `Sign out ${name}, active ${seen}` },
        );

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
      lead: `Signed in as ${user.email}.`,
      body: [
        emailBlock(context, user),
        passwordBlock(),
        twoFactorBlock(context, status),
        sessionsBlock(),
      ],
      notes: [
        {
          term: 'Fresh authentication',
          text: 'Changing the password, setting up two-step sign-in and signing out devices need a password entered in the last few minutes (freshAuth). When it is older, the server answers fresh_auth_required and this page asks for it in place.',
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
