// "Validated once per request": React's `cache` only remembers inside a
// Server Components render, so these tests render a real tree with React's
// server renderer under the react-server condition (the build Next.js uses
// for Server Components), with two components that both read the session.
import { createElement, type ReactNode } from 'react';
import { renderToReadableStream } from 'react-server-dom-webpack/server';
import { describe, expect, it } from 'vitest';
import { Browser, issue, setup } from '../support';

/** Renders a tree to the end, as Next.js does for one page request. */
async function render(tree: ReactNode): Promise<string> {
  return new Response(renderToReadableStream(tree, {})).text();
}

describe('the session in one Server Components render', () => {
  it('is validated once, however many components read it, and again on the next request', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    const browser = new Browser();
    let validations = 0;
    const validate = auth.validateRequest.bind(auth);

    auth.validateRequest = async (input) => {
      validations += 1;

      return validate(input);
    };

    browser.hold(issued);

    async function Greeting(): Promise<ReactNode> {
      const required = await next.requireSession();
      const token = await next.csrfToken();

      return `${required.ok ? required.value.user.email : 'nobody'} ${token === null ? 'no-token' : 'token'}`;
    }

    async function Page(): Promise<ReactNode> {
      const signedIn = await next.getSession();

      return createElement('main', null, signedIn?.user.email ?? 'nobody', createElement(Greeting));
    }

    const html = await browser.render(() => render(createElement(Page)));

    expect(html).toContain('ada@example.com');
    expect(validations).toBe(1);

    await browser.render(() => render(createElement(Page)));

    expect(validations).toBe(2);
  });
});
