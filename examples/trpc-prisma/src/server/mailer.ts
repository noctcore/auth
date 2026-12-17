// Mail goes to stdout, or to a JSON-lines file the end-to-end suite reads:
// this is a demo, not a mail setup. A real mailer enqueues and returns. It is
// marked, so the production check at boot reports it until one replaces it.
import { appendFile } from 'node:fs/promises';
import { markNotForProduction, type Mailer } from '@noctcore/auth';

export function createMailer(outbox: string | undefined): Mailer {
  return markNotForProduction<Mailer>(
    {
      send(event) {
        if (outbox === undefined) {
          // The link or code is printed so the flows work locally. It is a
          // secret: a real mailer never logs it.
          const secret = 'url' in event ? event.url : 'code' in event ? event.code : undefined;

          process.stdout.write(
            `[mail] ${event.type} to ${event.to}${secret ? `: ${secret}` : ''}\n`,
          );

          return Promise.resolve();
        }

        return appendFile(outbox, `${JSON.stringify(event)}\n`);
      },
    },
    'writes mail to stdout or a test outbox file',
  );
}
