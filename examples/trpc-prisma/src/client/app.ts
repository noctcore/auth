// The shell: header, navigation, the notice line, and the router that puts
// one screen in the page. Also watches for the session ending elsewhere.
import { isRoutePath, ROUTES, type RoutePath } from '../routes';
import { h, replace } from './dom';
import { describeError } from './errors';
import { currentSession, forgetUser, refreshSession } from './session';
import { onOtherTab, tellOtherTabs } from './tabs';
import { api, onSessionEnded } from './trpc';
import type { View, ViewContext } from './view';
import { accountView } from './views/account';
import { forgotPasswordView } from './views/forgot-password';
import { registerView } from './views/register';
import { resetPasswordView } from './views/reset-password';
import { secondFactorView } from './views/second-factor';
import { signInView } from './views/sign-in';
import { verifyEmailView } from './views/verify-email';

const VIEWS: Readonly<Record<Exclude<RoutePath, '/'>, View>> = {
  [ROUTES.signIn]: signInView,
  [ROUTES.register]: registerView,
  [ROUTES.secondFactor]: secondFactorView,
  [ROUTES.forgotPassword]: forgotPasswordView,
  [ROUTES.resetPassword]: resetPasswordView,
  [ROUTES.verifyEmail]: verifyEmailView,
  [ROUTES.account]: accountView,
};

/** Note text with `identifiers` in backticks, as text and code elements. */
function richText(text: string): (string | HTMLElement)[] {
  return text.split('`').map((part, index) => (index % 2 === 1 ? h('code', {}, part) : part));
}

/** How often an open, visible tab asks whether its session still stands. */
const SESSION_CHECK_MS = 30_000;

export function startApp(root: HTMLElement): void {
  const nav = h('nav', { class: 'topnav', 'aria-label': 'Account' });
  const notice = h('p', { class: 'notice', role: 'status' });
  const task = h('section', { class: 'task' });
  const notes = h('aside', { class: 'notes', 'aria-labelledby': 'notes-heading' });

  const main = h('main', { id: 'main', tabindex: '-1' }, h('div', { class: 'page' }, task, notes));

  replace(
    root,
    h('a', { class: 'skip', href: '#main' }, 'Skip to content'),
    h(
      'header',
      { class: 'topbar' },
      h(
        'a',
        { class: 'brand', href: ROUTES.home, 'data-route': true },
        h('img', { class: 'brand-mark', src: '/favicon.svg', alt: '', width: '28', height: '28' }),
        h('span', { class: 'brand-name' }, 'noctcore'),
        h('span', { class: 'brand-kit' }, 'tRPC kit'),
      ),
      nav,
    ),
    main,
    h(
      'footer',
      { class: 'footer' },
      h('p', {}, 'tRPC 11 on the fetch adapter, every store on Postgres through Prisma.'),
    ),
  );

  let renderCount = 0;

  /** The line at the top of the page; `stop` marks a failure, which reads differently. */
  const showNotice = (text: string | undefined, tone: 'info' | 'stop' = 'info'): void => {
    replace(notice, text ?? '');
    notice.hidden = text === undefined;
    notice.dataset['tone'] = tone;
  };

  const signOut = async (): Promise<void> => {
    await api.logout.mutate();
    forgetUser();
    tellOtherTabs('signed-out');
    go(ROUTES.signIn, 'You are signed out.');
  };

  const renderNav = (): void => {
    const { user } = currentSession();
    const current = location.pathname;

    const link = (path: RoutePath, label: string) =>
      h(
        'a',
        { href: path, 'data-route': true, 'aria-current': current === path ? 'page' : undefined },
        label,
      );

    if (user === null) {
      replace(nav, link(ROUTES.signIn, 'Sign in'), link(ROUTES.register, 'Create account'));

      return;
    }

    const button = h('button', { type: 'button', class: 'link-button' }, 'Sign out');

    button.addEventListener('click', () => {
      button.disabled = true;

      signOut().catch(() => {
        button.disabled = false;
        showNotice('Signing out did not work. Try again.', 'stop');
      });
    });

    replace(nav, link(ROUTES.account, 'Account'), button);
  };

  const render = async (pendingNotice?: string): Promise<void> => {
    renderCount += 1;

    const ticket = renderCount;
    const path = location.pathname;
    const session = currentSession();
    const target = isRoutePath(path) ? path : ROUTES.signIn;

    if (target === ROUTES.home) {
      go(session.user === null ? ROUTES.signIn : ROUTES.account, pendingNotice, true);

      return;
    }

    const view = VIEWS[target];

    if (view.access === 'signed-in' && session.user === null) {
      go(ROUTES.signIn, pendingNotice ?? 'Sign in to see your account.', true);

      return;
    }

    if (view.access === 'signed-out' && session.user !== null) {
      go(ROUTES.account, pendingNotice, true);

      return;
    }

    const context: ViewContext = {
      session,
      navigate: (to, text) => go(to, text),
      refresh: async () => {
        await refreshSession();
        renderNav();
      },
    };

    let output;

    // The screen being left dims while the next one loads.
    task.setAttribute('aria-busy', 'true');

    try {
      output = await view.render(context);
    } catch (error) {
      if (ticket === renderCount) {
        task.removeAttribute('aria-busy');
        showNotice(describeError(error).message, 'stop');
      }

      return;
    }

    // A newer navigation started while this screen was loading.
    if (ticket !== renderCount) return;

    const heading = h('h1', { tabindex: '-1' }, output.title);
    const notesHeading = h('h2', { id: 'notes-heading', tabindex: '-1' }, 'What this screen shows');

    // On a phone the notes come after the whole task: one tap takes you there.
    const jump = h(
      'button',
      { type: 'button', class: 'link-button notes-jump' },
      'How this screen works',
    );

    jump.addEventListener('click', () => {
      notesHeading.scrollIntoView();
      notesHeading.focus();
    });

    task.removeAttribute('aria-busy');

    // The notice comes right after the heading that takes focus, so reading on reaches it.
    replace(
      task,
      heading,
      notice,
      typeof output.lead === 'string'
        ? h('p', { class: 'lead' }, output.lead)
        : (output.lead ?? null),
      jump,
      ...output.body,
    );

    replace(
      notes,
      notesHeading,
      h(
        'dl',
        {},
        ...output.notes.flatMap((note) => [
          h('dt', {}, note.term),
          h('dd', {}, ...richText(note.text)),
        ]),
      ),
      output.files === undefined
        ? null
        : h(
            'p',
            { class: 'notes-files' },
            'In the code: ',
            ...output.files.flatMap((file, index) => [
              index === 0 ? '' : ', ',
              h('code', {}, file),
            ]),
          ),
    );

    showNotice(pendingNotice);
    document.title = `${output.title} · noctcore tRPC kit`;
    renderNav();
    heading.focus();
  };

  function go(path: RoutePath, text?: string, replaceEntry = false): void {
    if (replaceEntry) history.replaceState(null, '', path);
    else history.pushState(null, '', path);

    void render(text);
  }

  document.addEventListener('click', (event) => {
    // The skip link moves focus without a hash navigation, which would re-render the screen.
    if ((event.target as Element | null)?.closest('a.skip')) {
      event.preventDefault();
      main.focus();

      return;
    }

    const anchor = (event.target as Element | null)?.closest('a[data-route]');

    if (!(anchor instanceof HTMLAnchorElement) || event.metaKey || event.ctrlKey || event.shiftKey)
      return;

    const path = new URL(anchor.href).pathname;

    if (!isRoutePath(path)) return;

    event.preventDefault();
    go(path);
  });

  window.addEventListener('popstate', () => void render());

  // #region session-ended
  // The session ended while this tab was open: revoked from another device,
  // signed out in another tab, or expired. Say so instead of failing quietly.
  const ENDED = 'Your session ended: it was signed out from another device, or it expired.';

  const ended = (): void => {
    forgetUser();
    tellOtherTabs('signed-out');
    go(ROUTES.signIn, ENDED);
  };

  onSessionEnded(() => {
    if (currentSession().user !== null) ended();
  });

  onOtherTab((event) => {
    const wasSignedIn = currentSession().user !== null;

    refreshSession()
      .then(({ user }) => {
        if (event === 'signed-out' && wasSignedIn && user === null)
          go(ROUTES.signIn, 'You signed out in another tab.');
        else if (event === 'signed-in' && !wasSignedIn && user !== null)
          go(ROUTES.account, 'You signed in in another tab.');
        else renderNav();
      })
      .catch(() => undefined);
  });

  const check = (): void => {
    if (document.visibilityState !== 'visible' || currentSession().user === null) return;

    refreshSession()
      .then(({ user }) => {
        if (user === null) ended();
      })
      .catch(() => undefined);
  };

  document.addEventListener('visibilitychange', check);
  setInterval(check, SESSION_CHECK_MS);
  // #endregion session-ended

  refreshSession()
    .then(() => render())
    .catch(() => {
      showNotice('The server could not be reached. Reload the page to try again.', 'stop');
    });
}
