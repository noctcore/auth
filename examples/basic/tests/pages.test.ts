import { ServerResponse } from 'node:http';
import { runInNewContext, Script } from 'node:vm';
import { describe, expect, it } from 'vitest';
import { renderPage, type PageSpec } from '../src/pages';
import { twoFactorRoutes } from '../src/routes/two-factor';
import type { App } from '../src/types';

const spec: PageSpec = {
  title: 'Title <b>&"',
  intro: 'Intro',
  fields: [
    { name: 'password', label: 'New "password"', type: 'password', autocomplete: 'new-password' },
  ],
  actions: [{ label: 'Go', endpoint: '/api/x', fields: ['password'] }],
  done: 'Done </script><script>alert(1)</script>',
  redirectTo: '/settings',
};

describe('the link page', () => {
  const html = renderPage(spec, 'abc123');

  it('escapes every server string and cannot be closed early by the spec', () => {
    expect(html).toContain('<title>Title &#60;b&#62;&#38;&#34;</title>');
    expect(html).not.toContain('</script><script>alert(1)');
    expect(html).toContain('\\u003c/script>');
  });

  it('has an inline script that compiles, carrying the nonce the policy allows', () => {
    const match = /<script nonce="abc123">([\s\S]*?)<\/script>/u.exec(html);

    expect(match?.[1]).toBeDefined();
    expect(() => new Script(match?.[1] ?? '')).not.toThrow();
  });

  it('spends nothing on load: the only request it makes before a click is the CSRF token', () => {
    const script = /<script nonce="abc123">([\s\S]*?)<\/script>/u.exec(html)?.[1] ?? '';
    const fetches = script.match(/fetch\(/gu) ?? [];

    // One for the token at load, one inside the button's click handler.
    expect(fetches).toHaveLength(2);
    expect(script.indexOf("addEventListener('click'")).toBeLessThan(script.lastIndexOf('fetch('));
  });
});

describe('the link page when its security token cannot be fetched', () => {
  const script = /<script nonce="n">([\s\S]*?)<\/script>/u.exec(renderPage(spec, 'n'))?.[1] ?? '';

  /** Runs the page script with a fake DOM and the given `/api/csrf` answer. */
  async function load(answer: () => Promise<unknown>) {
    const status = { textContent: '' };
    const requests: string[] = [];
    const listeners: string[] = [];

    await (runInNewContext(script, {
      document: {
        getElementById: (id: string) =>
          id === 'spec' ? { textContent: JSON.stringify(spec) } : status,
        querySelectorAll: () => [{ addEventListener: (type: string) => listeners.push(type) }],
      },
      history: { replaceState: () => undefined },
      location: { hash: '#tok', pathname: '/link', search: '', origin: ORIGIN },
      fetch: (url: string) => {
        requests.push(url);

        return answer();
      },
      URL,
    }) as Promise<void>);

    return { status: status.textContent, requests, listeners };
  }

  const CSRF_FAILED = 'The page could not load its security token. Reload it and try again.';

  it('shows an error, wires no button and sends nothing when the answer is not ok', async () => {
    const page = await load(async () => ({ ok: false, json: async () => ({ csrfToken: 'x' }) }));

    expect(page.status).toBe(CSRF_FAILED);
    expect(page.requests).toEqual(['/api/csrf']);
    expect(page.listeners).toEqual([]);
  });

  it('shows the same error when the request fails or the token is missing', async () => {
    const failed = await load(async () => {
      throw new Error('offline');
    });

    const empty = await load(async () => ({ ok: true, json: async () => ({ csrfToken: '' }) }));

    expect(failed.status).toBe(CSRF_FAILED);
    expect(failed.listeners).toEqual([]);
    expect(empty.status).toBe(CSRF_FAILED);
    expect(empty.listeners).toEqual([]);
  });

  it('wires the buttons when the answer is ok', async () => {
    const page = await load(async () => ({ ok: true, json: async () => ({ csrfToken: 't' }) }));

    expect(page.status).toBe('');
    expect(page.listeners).toEqual(['click']);
  });
});

const ORIGIN = 'http://app.test';

const REJECTED = [
  '/\t/evil.com',
  '/\n/evil.com',
  '/\r/evil.com',
  '//evil.com',
  '/\\evil.com',
  '/\\/evil.com',
  'https://evil.com',
  'evil.com',
  '/..//evil.com',
  '/.//evil.com',
  '/a/..//evil.com',
  '/%2e%2e//evil.com',
  '/%2E%2E/%2Fevil.com',
  '',
];

const ACCEPTED: [string, string][] = [
  ['/settings', '/settings'],
  ['/app/?tab=2#x', '/app/?tab=2#x'],
];

/** The `redirectTo` the second-factor page is served with for `?returnTo=value`. */
function served(value: string | null): unknown {
  const route = twoFactorRoutes({ options: { origin: ORIGIN } } as unknown as App).find(
    (r) => r.path === '/sign-in/second-factor',
  );

  const res = new ServerResponse({ method: 'GET', headers: {} } as never);
  let body = '';

  res.end = ((chunk: string) => {
    body = chunk;

    return res;
  }) as never;

  const url = new URL('/sign-in/second-factor', ORIGIN);

  if (value !== null) url.searchParams.set('returnTo', value);

  void route?.handler({ res, url } as never, []);

  const json = /<script type="application\/json" id="spec">([\s\S]*?)<\/script>/u.exec(body)?.[1];

  return (JSON.parse(json ?? 'null') as { redirectTo?: string } | null)?.redirectTo;
}

describe('the return path', () => {
  it('is kept on the server only when it is a path on this origin, else the fallback', () => {
    for (const value of REJECTED) expect(served(value), JSON.stringify(value)).toBe('/');

    for (const [value, kept] of ACCEPTED) expect(served(value)).toBe(kept);

    expect(served(null)).toBeUndefined();
  });

  it('is checked again by the page before it navigates', () => {
    const script = /<script nonce="n">([\s\S]*?)<\/script>/u.exec(renderPage(spec, 'n'))?.[1] ?? '';
    const target = /const target = \(\) => \{[\s\S]*?\n {2}\};/u.exec(script)?.[0] ?? '';

    expect(target).not.toBe('');

    const run = (redirectTo: string) =>
      runInNewContext(`${target}; target()`, {
        spec: { redirectTo },
        location: { origin: ORIGIN },
        URL,
      }) as string | null;

    for (const value of REJECTED) expect(run(value), JSON.stringify(value)).toBeNull();

    for (const [value, kept] of ACCEPTED) expect(run(value)).toBe(kept);
  });
});
