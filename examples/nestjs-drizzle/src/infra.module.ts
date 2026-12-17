// The app's database, its mailer and the fetch OAuth calls GitHub through, as
// providers, so the tests can swap the mailer and the fetch and the auth module
// can inject all of them.
import {
  Global,
  Inject,
  Module,
  type DynamicModule,
  type OnApplicationShutdown,
} from '@nestjs/common';
import { markNotForProduction, type Mailer } from '@noctcore/auth';
import { CONFIG, type AppConfig } from './config';
import { createDatabase, type Database } from './db';

export const DATABASE = Symbol('database');
export const MAILER = Symbol('mailer');
export const OAUTH_FETCH = Symbol('oauth-fetch');

/**
 * Mail goes to stdout: this is a demo, not a mail setup. Marked, so the
 * production check at boot reports it until a real mailer replaces it.
 */
const stdoutMailer: Mailer = markNotForProduction<Mailer>(
  {
    send(event) {
      process.stdout.write(`[mail] ${event.type} to ${event.to}\n`);

      return Promise.resolve();
    },
  },
  'writes mail to stdout',
);

@Global()
@Module({})
export class InfraModule implements OnApplicationShutdown {
  constructor(@Inject(DATABASE) private readonly database: Database) {}

  static withConfig(config: AppConfig): DynamicModule {
    return {
      module: InfraModule,
      providers: [
        { provide: CONFIG, useValue: config },
        {
          provide: DATABASE,
          // Lazy: the pool connects on the first query.
          useFactory: (c: AppConfig) => createDatabase(c.databaseUrl),
          inject: [CONFIG],
        },
        { provide: MAILER, useValue: stdoutMailer },
        { provide: OAUTH_FETCH, useValue: globalThis.fetch },
      ],
      exports: [CONFIG, DATABASE, MAILER, OAUTH_FETCH],
    };
  }

  // AuthModule has already flushed the auth's background work (mail sends) in
  // `beforeApplicationShutdown`, which Nest runs before this hook, so nothing
  // still needs the pool when it closes.
  async onApplicationShutdown(): Promise<void> {
    await this.database.pool.end();
  }
}
