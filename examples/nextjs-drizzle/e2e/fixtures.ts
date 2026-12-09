// Every browser in the suite comes from its own client IP, the way one
// proxy in front of Next.js reports it (TRUST_PROXY=1, X-Forwarded-For set
// by the proxy). Without it every sign-in of the run shares one address and
// the per-IP login limit refuses the later ones, as it should.
import { randomInt } from 'node:crypto';
import {
  test as base,
  type Browser,
  type BrowserContext,
  type BrowserContextOptions,
} from '@playwright/test';

/** A made-up client address, different per call. */
const clientIp = (): string => `198.51.${randomInt(0, 256)}.${randomInt(1, 255)}`;

/** Another browser, from its own client IP. Close it at the end of the test. */
export function newBrowser(
  browser: Browser,
  options: BrowserContextOptions = {},
): Promise<BrowserContext> {
  return browser.newContext({
    ...options,
    extraHTTPHeaders: { 'x-forwarded-for': clientIp(), ...options.extraHTTPHeaders },
  });
}

/** Playwright's test, with the `context` (and so the `page`) of each test from its own client IP. */
export const test = base.extend({
  context: async ({ browser }, use) => {
    const context = await newBrowser(browser);

    await use(context);
    await context.close();
  },
});

export { expect } from '@playwright/test';
