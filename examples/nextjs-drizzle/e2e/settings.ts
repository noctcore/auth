// Shared by the Playwright config, the specs and the foreign-origin server.
import { fileURLToPath } from 'node:url';

export const APP_ORIGIN = 'http://localhost:3100';
/** Same site as the app (localhost), another origin: the case `Sec-Fetch-Site: same-site` covers. */
export const FOREIGN_ORIGIN = 'http://localhost:3101';
/** The stand-in for github.com and api.github.com, served by the suite itself (e2e/github.ts). */
export const GITHUB_ORIGIN = 'http://localhost:3102';
/** The JSON-lines file the app's mailer appends to in the suite. */
export const OUTBOX = fileURLToPath(new URL('../.e2e/outbox.jsonl', import.meta.url));

/** The OAuth app the suite registers with its stand-in GitHub: test values only. */
export const GITHUB_CLIENT_ID = 'e2e-github-client';
export const GITHUB_CLIENT_SECRET = 'e2e-github-client-secret';
