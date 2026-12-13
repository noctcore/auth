// The one page every emailed link opens: a heading, a few fields and a button
// per action. The token comes from the URL fragment, which the browser never
// sends to a server, and is posted as JSON from a click. A GET of the page
// spends nothing, so a mail scanner that opens the link changes nothing.

export interface PageField {
  readonly name: string;
  readonly label: string;
  readonly type: 'password' | 'text' | 'checkbox';
  readonly autocomplete: string;
}

export interface PageAction {
  readonly label: string;
  readonly endpoint: string;
  /** The fields this action posts, by name. */
  readonly fields: readonly string[];
  /** The JSON key the fragment's token goes under. Default `token`. */
  readonly tokenAs?: string;
}

export interface PageSpec {
  readonly title: string;
  readonly intro: string;
  readonly fields: readonly PageField[];
  readonly actions: readonly PageAction[];
  /** Shown after an action succeeds. */
  readonly done: string;
  /**
   * A path on this origin to go to after success. Set it only from
   * `sameOriginPath`; the page checks it again before it navigates.
   */
  readonly redirectTo?: string;
}

function hasControlOrBackslash(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);

    if (code < 0x20 || code === 0x7f || code === 0x5c) return true;
  }

  return false;
}

/**
 * True for a normalized path that is a plain same-origin path: one `/`, then
 * not another `/` or a backslash. Dot segments are resolved before this is
 * asked, so `/..//evil.com` (which normalizes to `//evil.com`, a
 * protocol-relative URL) fails here even though the input looked fine.
 */
function isPlainPath(path: string): boolean {
  return path === '/' || /^\/[^/\\]/u.test(path);
}

/**
 * The path (with its query and fragment) when `value` is a path on `origin`,
 * else null. The input must start with one `/`, hold no control character
 * (the URL parser drops a tab or newline, so `/\t/evil.com` would become
 * `//evil.com`), no backslash and no encoded slash or backslash. The returned
 * value is the normalized path and is checked itself: it never starts with
 * `//`, so it is safe as a redirect target on the same origin.
 */
export function sameOriginPath(value: string | null | undefined, origin: string): string | null {
  if (!value?.startsWith('/') || hasControlOrBackslash(value) || /%(?:2f|5c)/iu.test(value))
    return null;

  try {
    const url = new URL(value, origin);

    if (url.origin !== new URL(origin).origin || !isPlainPath(url.pathname)) return null;

    return `${url.pathname}${url.search}${url.hash}`;
  } catch {
    return null;
  }
}

const escapeHtml = (text: string) =>
  text.replace(/[&<>"']/gu, (char) => `&#${char.charCodeAt(0)};`);

/** JSON for a `<script type="application/json">` block: `<` can never close it. */
const jsonForScript = (value: unknown) => JSON.stringify(value).replace(/</gu, '\\u003c');

const SCRIPT = `
(async () => {
  const spec = JSON.parse(document.getElementById('spec').textContent);
  const status = document.getElementById('status');
  const token = location.hash.slice(1);

  // Out of the address bar and this tab's history entry. The mail client and
  // a saved global history still have the link. The token stays in memory.
  history.replaceState(null, '', location.pathname + location.search);

  if (!token) {
    status.textContent = 'This link is incomplete. Open it again from the email.';
    return;
  }

  let csrfToken;

  try {
    const csrfResponse = await fetch('/api/csrf', { credentials: 'same-origin' });

    if (!csrfResponse.ok) throw new Error('csrf');

    csrfToken = (await csrfResponse.json()).csrfToken;

    if (typeof csrfToken !== 'string' || csrfToken === '') throw new Error('csrf');
  } catch {
    status.textContent = 'The page could not load its security token. Reload it and try again.';

    return;
  }

  // The same rule as sameOriginPath in src/pages.ts, checked on the normalized path.
  const target = () => {
    const path = spec.redirectTo;

    if (
      typeof path !== 'string' ||
      !path.startsWith('/') ||
      /[\\u0000-\\u001f\\u007f\\\\]/.test(path) ||
      /%(?:2f|5c)/i.test(path)
    )
      return null;

    try {
      const url = new URL(path, location.origin);

      return url.origin === location.origin && /^\\/([^/\\\\]|$)/.test(url.pathname)
        ? url.pathname + url.search + url.hash
        : null;
    } catch {
      return null;
    }
  };

  for (const button of document.querySelectorAll('button[data-action]')) {
    button.addEventListener('click', async () => {
      const action = spec.actions[Number(button.dataset.action)];
      const body = { [action.tokenAs || 'token']: token };

      for (const name of action.fields) {
        const input = document.getElementById('f-' + name);

        body[name] = input.type === 'checkbox' ? input.checked : input.value;
      }

      button.disabled = true;

      const response = await fetch(action.endpoint, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json', 'x-csrf-token': csrfToken },
        body: JSON.stringify(body),
      });

      const json = await response.json().catch(() => ({}));

      if (json.csrfToken) csrfToken = json.csrfToken;

      if (!response.ok) {
        status.textContent = 'That did not work (' + ((json.error && json.error.code) || response.status) + ').';
        button.disabled = false;

        return;
      }

      status.textContent = spec.done;

      if (target()) location.assign(target());
    });
  }
})();
`;

export function renderPage(spec: PageSpec, nonce: string): string {
  const fields = spec.fields
    .map((field) => {
      const input = `<input id="f-${escapeHtml(field.name)}" type="${field.type}" autocomplete="${escapeHtml(field.autocomplete)}">`;
      const label = escapeHtml(field.label);

      return field.type === 'checkbox'
        ? `<label class="check">${input} ${label}</label>`
        : `<label>${label}${input}</label>`;
    })
    .join('');

  const buttons = spec.actions
    .map((action, index) => `<button data-action="${index}">${escapeHtml(action.label)}</button>`)
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${escapeHtml(spec.title)}</title>
<style nonce="${nonce}">
body{font:16px/1.5 system-ui,sans-serif;max-width:28rem;margin:4rem auto;padding:0 1rem}
label{display:block;margin:1rem 0}
input{display:block;width:100%;padding:.5rem;margin-top:.25rem;box-sizing:border-box}\n.check input{display:inline-block;width:auto}
button{padding:.5rem 1rem;margin:.5rem .5rem 0 0}
</style>
</head>
<body>
<h1>${escapeHtml(spec.title)}</h1>
<p>${escapeHtml(spec.intro)}</p>
${fields}
<div>${buttons}</div>
<p id="status" role="status"></p>
<script type="application/json" id="spec">${jsonForScript(spec)}</script>
<script nonce="${nonce}">${SCRIPT}</script>
</body>
</html>`;
}
