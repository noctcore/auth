// Mail goes to stdout, or to a JSON-lines file the end-to-end suite reads:
// this is a demo, not a mail setup. A real mailer enqueues and returns.
import { appendFile } from 'node:fs/promises';
import type { Mailer } from '@noctcore/auth';

export function createMailer(outbox: string | undefined): Mailer {
  return {
    send(event) {
      if (outbox === undefined) {
        process.stdout.write(`[mail] ${event.type} to ${event.to}\n`);

        return Promise.resolve();
      }

      return appendFile(outbox, `${JSON.stringify(event)}\n`);
    },
  };
}
