// Shared by the Playwright config, the specs and the foreign-origin server.
import { fileURLToPath } from 'node:url';

/** The app as `npm start` runs it, verifying addresses by link. */
export const APP_ORIGIN = 'http://localhost:3200';
/** Same site as the app (localhost), another origin: the page that tries a cross-site post. */
export const FOREIGN_ORIGIN = 'http://localhost:3201';
/** The same build with EMAIL_VERIFICATION=code and a short FRESH_AUTH_AGE. */
export const CODE_ORIGIN = 'http://localhost:3202';
/** How recent a password proof must be on the CODE_ORIGIN server. */
export const SHORT_FRESH_AUTH_SECONDS = 3;
/** The JSON-lines file the app's mailer appends to in the suite. */
export const OUTBOX = fileURLToPath(new URL('../.e2e/outbox.jsonl', import.meta.url));
