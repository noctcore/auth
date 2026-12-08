// The whole app. tests/app.test.ts boots this module as it is, so a provider
// that cannot be resolved fails in CI instead of at deploy.
import { Module, type DynamicModule } from '@nestjs/common';
import type { Mailer } from '@noctcore/auth';
import { AuthModule } from '@noctcore/auth-nestjs';
import { buildAuth, type AppUser } from './auth';
import { CONFIG, type AppConfig } from './config';
import {
  AccountController,
  AdminController,
  AuthController,
  HealthController,
} from './controllers';
import type { Database } from './db';
import { DATABASE, InfraModule, MAILER, OAUTH_FETCH } from './infra.module';
import { OAuthController, ProvidersController } from './oauth.controller';

@Module({})
export class AppModule {
  static withConfig(config: AppConfig): DynamicModule {
    return {
      module: AppModule,
      imports: [
        InfraModule.withConfig(config),
        AuthModule.forRootAsync<AppUser>({
          inject: [CONFIG, DATABASE, MAILER, OAUTH_FETCH],
          useFactory: (
            c: AppConfig,
            database: Database,
            mailer: Mailer,
            fetch: typeof globalThis.fetch,
          ) => ({
            auth: buildAuth(c, database.db, mailer, fetch),
            trustedHops: c.trustedHops,
            csrf: { secrets: [c.csrfSecret], allowedOrigins: [c.origin] },
            roles: (user) => [user.role],
          }),
        }),
      ],
      controllers: [
        HealthController,
        AuthController,
        AccountController,
        AdminController,
        OAuthController,
        ProvidersController,
      ],
    };
  }
}
