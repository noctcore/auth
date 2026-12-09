// Mail goes to stdout, or to a JSON-lines file the end-to-end suite reads:
// this is a demo, not a mail setup. A real mailer enqueues and returns.
import { appendFile } from 'node:fs/promises';
import type { Mailer } from '@noctcore/auth';

/**
 * `dev` (`next dev`) prints a mail's link, so the run steps work without a
 * mail setup. Anywhere else stdout gets only the type and the address: a link
 * holds a live token, and logs are read by more people than the inbox.
 */
export function createMailer(outbox: string | undefined, dev: boolean): Mailer {
  return {
    send(event) {
      if (outbox !== undefined) return appendFile(outbox, `${JSON.stringify(event)}\n`);

      const link =
        dev && 'url' in event ? `\n[mail] dev only, never logged in production: ${event.url}` : '';

      process.stdout.write(`[mail] ${event.type} to ${event.to}${link}\n`);

      return Promise.resolve();
    },
  };
}
