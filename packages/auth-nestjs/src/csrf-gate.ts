/**
 * Reading the body of a request the CSRF check is about to refuse.
 *
 * Nest middleware, `CsrfMiddleware` included, runs after Express's body
 * parsers, so a cross-site unsafe request is parsed (up to the parser cap)
 * before it is refused. `csrfGate` is the same check as plain Express
 * middleware, for `main.ts`, ahead of the parsers: a refused request is
 * answered with 403 before anything reads its body, and a request it lets
 * through is marked, so the module's middleware hands it on without a second
 * check or a second token.
 *
 * It takes its options from the app (`AuthModule` must be imported), so it
 * cannot drift from the module's: a gate mounted on an app without the module
 * stops the boot with an `AuthConfigError` instead of passing everything.
 *
 * Guide: Build, "Use with NestJS"; Learn, "CSRF".
 */
import type { INestApplicationContext } from '@nestjs/common';
import { AuthConfigError } from '@noctcore/auth';
import { judgeCsrf } from './csrf-check';
import type { ResolvedOptions } from './options';
import { AUTH_OPTIONS } from './tokens';

/** An Express request handler, as `app.use` takes it. */
export type CsrfGateHandler = (
  request: unknown,
  response: unknown,
  next: (error?: unknown) => void,
) => Promise<void>;

/**
 * The CSRF check as Express middleware, for `app.use(csrfGate(app))` in
 * `main.ts` after `NestFactory.create` and before `app.listen` (or
 * `app.init`), where Nest adds its body parsers. Throws an `AuthConfigError`
 * when the app has no `AuthModule`.
 */
export function csrfGate(app: Pick<INestApplicationContext, 'get'>): CsrfGateHandler {
  const options = optionsOf(app);

  return (request, response, next) => judgeCsrf(options, request, response, () => next());
}

function optionsOf(app: Pick<INestApplicationContext, 'get'>): ResolvedOptions {
  try {
    return app.get<symbol, ResolvedOptions>(AUTH_OPTIONS, { strict: false });
  } catch {
    throw new AuthConfigError(
      'csrfGate needs an app that imports AuthModule.forRoot or AuthModule.forRootAsync',
    );
  }
}
