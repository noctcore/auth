// Shared by the Playwright config, the specs and the stand-in servers.
import { fileURLToPath } from 'node:url';

/** The app as configured by default: email verification by code. */
export const APP_ORIGIN = 'http://localhost:3100';
/** Same site as the app (localhost), another origin: the case `Sec-Fetch-Site: same-site` covers. */
export const FOREIGN_ORIGIN = 'http://localhost:3101';
/** The same build started again with EMAIL_VERIFICATION=link and a short FRESH_AUTH_AGE. */
export const LINK_ORIGIN = 'http://localhost:3102';
/** The stand-in for GitHub (e2e/fake-github.ts). */
export const GITHUB_ORIGIN = 'http://localhost:3103';
/** FRESH_AUTH_AGE on LINK_ORIGIN, so a test can outwait it. */
export const SHORT_FRESH_AUTH_SECONDS = 3;
/** The OAuth app the suite registers with the stand-in. Test values: never reuse them. */
export const GITHUB_CLIENT_ID = 'e2e-github-client';
export const GITHUB_CLIENT_SECRET = 'e2e-github-client-secret';
/** The JSON-lines file the app's mailer appends to in the suite. */
export const OUTBOX = fileURLToPath(new URL('../.e2e/outbox.jsonl', import.meta.url));
/** The storage state e2e/global-setup.ts writes: a browser signed in as a test user. */
export const SIGNED_IN_STATE = fileURLToPath(new URL('../.e2e/signed-in.json', import.meta.url));
