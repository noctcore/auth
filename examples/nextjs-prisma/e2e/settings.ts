// Shared by the Playwright config, the specs and the foreign-origin server.
import { fileURLToPath } from 'node:url';

export const APP_ORIGIN = 'http://localhost:3100';
/** Same site as the app (localhost), another origin: the case `Sec-Fetch-Site: same-site` covers. */
export const FOREIGN_ORIGIN = 'http://localhost:3101';
/** The JSON-lines file the app's mailer appends to in the suite. */
export const OUTBOX = fileURLToPath(new URL('../.e2e/outbox.jsonl', import.meta.url));
