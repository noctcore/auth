/**
 * Cross-site request forgery, checked before any guard or handler runs, for
 * an app that does not mount `csrfGate`.
 *
 * The module applies this to every route. It runs after Express's body
 * parsers, so a request it refuses has had its body read first (bounded by
 * the parser caps): `csrfGate`, mounted in `main.ts`, refuses before that.
 * Both call the same `judgeCsrf` with the same resolved options, and a
 * request the gate already let through is handed on here untouched, so one
 * request is judged once and gets one CSRF token.
 *
 * Guide: Learn, "CSRF".
 */
import { Inject, Injectable, type NestMiddleware } from '@nestjs/common';
import { judgeCsrf } from './csrf-check';
import type { ResolvedOptions } from './options';
import { AUTH_OPTIONS } from './tokens';

@Injectable()
export class CsrfMiddleware implements NestMiddleware {
  constructor(@Inject(AUTH_OPTIONS) private readonly options: ResolvedOptions) {}

  use(request: unknown, response: unknown, next: (error?: unknown) => void): Promise<void> {
    return judgeCsrf(this.options, request, response, () => next());
  }
}
