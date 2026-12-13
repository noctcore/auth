// The link page the guides show is the page examples/basic serves. The script
// rules (fragment, cleared before any post, POST only on a click) and the
// response headers are read back out of that example, so a change on either
// side fails here.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Script, runInNewContext } from 'node:vm';
import { describe, expect, it } from 'bun:test';
import { renderPage } from '../../examples/basic/src/pages';
import {
  LINK_PAGE_NONCE,
  linkPageHeaderBlock,
  linkPageHeaders,
  linkPageHtml,
  linkPages,
} from '../snippets/build/link-page/page';

const SITE = join(dirname(fileURLToPath(import.meta.url)), '..');
const REPO = join(SITE, '..');
const read = (path: string) => readFileSync(path, 'utf8');

const NO_STORE = /export const NO_STORE = '([^']+)';/u.exec(
  read(join(REPO, 'packages/auth/src/http/no-store.ts')),
)?.[1];

const httpSource = read(join(REPO, 'examples/basic/src/http.ts'));

function sendPageSource(): string {
  const start = httpSource.indexOf('export function sendPage');
  const end = httpSource.indexOf('export function header', start);

  expect(start).toBeGreaterThan(-1);
  expect(end).toBeGreaterThan(start);

  return httpSource.slice(start, end);
}

function scriptOf(html: string): string {
  const match = new RegExp(`<script nonce="${LINK_PAGE_NONCE}">([\\s\\S]*?)<\\/script>`, 'u').exec(
    html,
  );
  const script = match?.[1];

  if (script === undefined) throw new Error('link page has no inline script');

  return script;
}

function specJsonOf(html: string): string {
  const match = /<script type="application\/json" id="spec">([\s\S]*?)<\/script>/u.exec(html);
  const json = match?.[1];

  if (json === undefined) throw new Error('link page has no spec');

  return json;
}

/** Source-level rules shared by the guide's page and examples/basic. */
function assertScriptRules(script: string): void {
  const clearAt = script.indexOf(
    "history.replaceState(null, '', location.pathname + location.search)",
  );
  const clickAt = script.indexOf("addEventListener('click'");
  const postAt = script.indexOf("method: 'POST'");
  const fetches = [...script.matchAll(/fetch\(/gu)].map((match) => match.index ?? -1);

  expect(script).toContain('location.hash.slice(1)');
  expect(script).toContain("fetch('/api/csrf'");
  expect(script).toContain("'x-csrf-token'");
  expect(clearAt).toBeGreaterThan(-1);
  expect(clickAt).toBeGreaterThan(clearAt);
  expect(postAt).toBeGreaterThan(clickAt);
  expect(fetches).toHaveLength(2);

  const csrfFetch = fetches[0];
  const postFetch = fetches[1];

  if (csrfFetch === undefined || postFetch === undefined) throw new Error('missing fetch');

  expect(csrfFetch).toBeGreaterThan(clearAt);
  expect(csrfFetch).toBeLessThan(clickAt);
  expect(postFetch).toBeGreaterThan(clickAt);
  expect(() => new Script(script)).not.toThrow();
}

interface FetchCall {
  readonly url: string;
  readonly method: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string | undefined;
}

interface LoadedPage {
  readonly fetches: readonly FetchCall[];
  readonly replaced: string;
  readonly clicks: readonly (() => Promise<void>)[];
  readonly status: string;
}

async function loadPage(script: string, specJson: string, hash: string): Promise<LoadedPage> {
  const fetches: FetchCall[] = [];
  const clicks: (() => Promise<void>)[] = [];
  let replaced = '';
  const status = { textContent: '' };
  const spec = JSON.parse(specJson) as {
    readonly fields: readonly { readonly name: string; readonly type: string }[];
  };
  const inputs: Record<string, { type: string; value: string; checked: boolean }> = {};

  for (const field of spec.fields) {
    inputs[`f-${field.name}`] = { type: field.type, value: 'typed-value', checked: false };
  }

  const actions = (
    JSON.parse(specJson) as { readonly actions: readonly unknown[] }
  ).actions.map((_action, index) => ({
    dataset: { action: String(index) },
    disabled: false,
    addEventListener(type: string, fn: () => Promise<void>) {
      if (type === 'click') clicks.push(fn);
    },
  }));

  const pending: unknown = runInNewContext(script, {
    document: {
      getElementById(id: string) {
        if (id === 'spec') return { textContent: specJson };
        if (id === 'status') return status;

        return inputs[id] ?? null;
      },
      querySelectorAll(selector: string) {
        return selector === 'button[data-action]' ? actions : [];
      },
    },
    location: {
      hash,
      pathname: '/reset-password',
      search: '?from=mail',
      origin: 'http://app.test',
      assign(_url: string) {
        return undefined;
      },
    },
    history: {
      replaceState(_data: null, _title: string, url: string) {
        replaced = url;
      },
    },
    fetch(
      url: string,
      init?: { method?: string; headers?: Record<string, string>; body?: string },
    ) {
      fetches.push({
        url,
        method: init?.method ?? 'GET',
        headers: init?.headers ?? {},
        body: init?.body,
      });

      const token = url === '/api/csrf' ? 'csrf-1' : undefined;

      return Promise.resolve({
        ok: true,
        json: () => Promise.resolve(token ? { csrfToken: token } : {}),
      });
    },
    URL,
    JSON,
    Number,
  });

  await pending;

  return { fetches, replaced, clicks, status: status.textContent };
}

describe('the link page the guides show', () => {
  const shown = linkPageHtml;
  const served = renderPage(linkPages.reset, LINK_PAGE_NONCE);

  it('is the reset page examples/basic renders', () => {
    expect(shown).toBe(served);
    expect(shown).toContain('<meta name="referrer" content="no-referrer">');
    expect(shown).toContain(`<style nonce="${LINK_PAGE_NONCE}">`);
    expect(shown).toContain(`<script nonce="${LINK_PAGE_NONCE}">`);
  });

  it('reads the fragment, clears it, and posts only from a click', async () => {
    const script = scriptOf(shown);

    assertScriptRules(script);
    assertScriptRules(scriptOf(served));

    const spec = specJsonOf(shown);
    const loaded = await loadPage(script, spec, '#sekret');

    expect(loaded.replaced).toBe('/reset-password?from=mail');
    expect(loaded.replaced).not.toContain('#');
    expect(loaded.fetches.map((call) => `${call.method} ${call.url}`)).toEqual(['GET /api/csrf']);
    expect(loaded.clicks).toHaveLength(1);

    const click = loaded.clicks[0];

    if (click === undefined) throw new Error('missing click');

    await click();

    expect(loaded.fetches).toHaveLength(2);

    const post = loaded.fetches[1];

    if (post === undefined) throw new Error('missing post');

    expect(post.method).toBe('POST');
    expect(post.url).toBe('/api/password/reset');
    expect(post.headers['x-csrf-token']).toBe('csrf-1');
    expect(JSON.parse(post.body ?? '{}')).toEqual({
      token: 'sekret',
      password: 'typed-value',
      second_factor: 'typed-value',
    });
  });

  it('clears an incomplete link and posts nothing', async () => {
    const loaded = await loadPage(scriptOf(shown), specJsonOf(shown), '');

    expect(loaded.replaced).toBe('/reset-password?from=mail');
    expect(loaded.fetches).toEqual([]);
    expect(loaded.clicks).toEqual([]);
    expect(loaded.status).toBe('This link is incomplete. Open it again from the email.');
  });
});

describe('the link page headers', () => {
  const body = sendPageSource();

  it('matches sendPage, including the nonce and the no-store mark', () => {
    const policyAt = body.indexOf("'content-security-policy'");
    const joinAt = body.indexOf('.join(', policyAt);
    const list = body.slice(policyAt, joinAt);
    const separator = /\.join\('([^']*)'\)/u.exec(body.slice(joinAt))?.[1];
    const directives = [...list.matchAll(/"([^"]*)"|`([^`]*)`/gu)].map((match) =>
      (match[1] ?? match[2] ?? '').replaceAll('${nonce}', LINK_PAGE_NONCE),
    );

    expect(body.indexOf('enforceNoStore(res)')).toBeGreaterThan(-1);
    expect(body.indexOf('enforceNoStore(res)')).toBeLessThan(body.indexOf('res.writeHead'));
    expect(body).toContain("randomBytes(16).toString('base64')");
    expect(separator).toBe('; ');

    if (separator === undefined || NO_STORE === undefined) {
      throw new Error('missing header source');
    }
    expect(/'content-type': '([^']*)'/u.exec(body)?.[1]).toBe(linkPageHeaders['content-type']);
    expect(/'referrer-policy': '([^']*)'/u.exec(body)?.[1]).toBe(
      linkPageHeaders['referrer-policy'],
    );
    expect(/'x-content-type-options': '([^']*)'/u.exec(body)?.[1]).toBe(
      linkPageHeaders['x-content-type-options'],
    );
    expect(directives.join(separator)).toBe(linkPageHeaders['content-security-policy']);
    expect(NO_STORE).toBe(linkPageHeaders['cache-control']);
    expect(linkPageHeaderBlock).toContain(`Content-Type: ${linkPageHeaders['content-type']}`);
    expect(linkPageHeaderBlock).toContain(
      `Referrer-Policy: ${linkPageHeaders['referrer-policy']}`,
    );
    expect(linkPageHeaderBlock).toContain(
      `Content-Security-Policy: ${linkPageHeaders['content-security-policy']}`,
    );
    expect(linkPageHeaderBlock).toContain(
      `X-Content-Type-Options: ${linkPageHeaders['x-content-type-options']}`,
    );
    expect(linkPageHeaderBlock).toContain(`Cache-Control: ${NO_STORE}`);
  });
});

describe('the guides that describe a mailed link page', () => {
  const page = read(join(SITE, 'src/content/docs/build/link-page.mdx'));
  const routes = {
    reset: read(join(REPO, 'examples/basic/src/routes/password-reset.ts')),
    verify: read(join(REPO, 'examples/basic/src/routes/verify-email.ts')),
    invite: read(join(REPO, 'examples/basic/src/routes/invitations.ts')),
    revert: read(join(REPO, 'examples/basic/src/routes/email-change.ts')),
  } as const;

  it('shows the headers, the page and the four example flows', () => {
    expect(page).toContain('code={linkPageHtml}');
    expect(page).toContain('code={linkPageHeaderBlock}');
    expect(page).toContain('code={linkPageSpecBlock}');
    expect(page).toContain("randomBytes(16).toString('base64')");
    expect(page).toContain('<meta name="referrer" content="no-referrer">');
    expect(page).toContain('Content-Type');
    expect(page).toContain('Referrer-Policy');
    expect(page).toContain('Content-Security-Policy');
    expect(page).toContain('X-Content-Type-Options');
    expect(page).toContain('Cache-Control');

    for (const [name, source] of Object.entries(routes)) {
      const spec = linkPages[name as keyof typeof linkPages];

      expect(source).toContain(`'${spec.title}'`);

      for (const action of spec.actions) {
        expect(source).toContain(`'${action.endpoint}'`);
        expect(page).toContain(action.endpoint);
      }

      for (const field of spec.fields) expect(source).toContain(`'${field.name}'`);
    }

    expect(page).toContain('/reset-password');
    expect(page).toContain('/verify-email');
    expect(page).toContain('/invite');
    expect(page).toContain('/revert-email-change');
    expect(routes.reset).toContain("'/reset-password'");
    expect(routes.verify).toContain("'/verify-email'");
    expect(routes.invite).toContain("'/invite'");
    expect(routes.revert).toContain("'/revert-email-change'");
  });

  it('is linked from the reset, verify, invitation and revert guides', () => {
    const guides = [
      'src/content/docs/learn/password-reset.mdx',
      'src/content/docs/learn/email-verification.mdx',
      'src/content/docs/learn/invitations.mdx',
      'src/content/docs/learn/email-change.mdx',
      'src/content/docs/build/invitations.mdx',
      'src/content/docs/build/email-change.mdx',
      'src/content/docs/build/index.md',
    ];

    for (const guide of guides) {
      expect(read(join(SITE, guide)), guide).toContain('/auth/build/link-page/');
    }

    expect(read(join(SITE, 'astro.config.mjs'))).toContain("link: '/build/link-page/'");
  });
});
