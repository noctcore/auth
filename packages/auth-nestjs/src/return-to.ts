/**
 * `@ReturnTo(options)`: the request's return location (`?returnTo=` by
 * default), checked by the core's `returnToCheck`.
 *
 * The parameter is read from the raw request URL, so it works the same under
 * Express and Fastify. A missing, repeated or refused parameter gives the
 * fallback; the handler never sees the raw value. The origin comes from the
 * options, never from the request's `Host` or `X-Forwarded-Host`.
 *
 * The options are checked when the decorator is applied, so a bad origin or
 * fallback fails when the controller is loaded, not on a request.
 */
import { createParamDecorator, type ExecutionContext } from '@nestjs/common';
import { returnToCheck, type ReturnToOptions } from '@noctcore/auth';
import { rawRequest } from './request';

export interface ReturnToParamOptions extends ReturnToOptions {
  /** The query parameter to read. Default `returnTo`. */
  readonly param?: string;
}

/** A base no request can name: only the query of the request URL is read. */
const BASE = 'http://request.invalid';

/** The checked return location from `req`'s query, or the fallback. */
export function readReturnTo(
  req: unknown,
  param: string,
  check: (value: unknown) => string,
): string {
  const raw = rawRequest(req);
  let values: string[];

  try {
    values = new URL(raw.originalUrl ?? raw.url ?? '/', BASE).searchParams.getAll(param);
  } catch {
    // An absolute-form request target (`GET http://1.2.3.4.5/...`) the URL
    // parser refuses: no return location can be read, so the fallback.
    values = [];
  }

  // A repeated parameter is ambiguous: two layers could read different ones.
  return check(values.length === 1 ? values[0] : undefined);
}

/**
 * The request's return location, checked: a path on `options.origin`, a URL
 * on an `options.allow` origin, or `options.fallback`.
 *
 * ```ts
 * @Public()
 * @Get('auth/github')
 * start(@ReturnTo({ origin: APP_ORIGIN, fallback: '/account' }) returnTo: string) {}
 * ```
 */
export function ReturnTo(options: ReturnToParamOptions): ParameterDecorator {
  const param = options.param ?? 'returnTo';
  const check = returnToCheck(options);

  return createParamDecorator((_data: unknown, context: ExecutionContext) =>
    readReturnTo(context.switchToHttp().getRequest(), param, check),
  )();
}
