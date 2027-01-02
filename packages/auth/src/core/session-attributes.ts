/**
 * The attributes a new session is stamped with: the ones it inherits (on a
 * step-up) and the ones the issue starts from (`IssueOptions.attributes`),
 * merged with what every `sessionAttributes` hook adds, in order,
 * then checked against the app's schema, and copied so no hook holds a
 * reference into what is minted.
 */
import type { HookLists } from './hooks';
import type { IssueOptions } from './plugin-context';
import type { Logger } from '../ports/logger';
import type { AuthUser } from '../ports/stores';
import type { AttributeSchema } from '../session/session-types';
import { describeError } from '../shared/describe-error';
import { fail, ok, type AuthResult } from '../shared/errors';

export interface AttributeSources<U extends AuthUser, A> {
  readonly hooks: HookLists<U, A>;
  readonly schema: AttributeSchema<A> | undefined;
  readonly logger: Logger;
}

export async function resolveSessionAttributes<U extends AuthUser, A>(
  sources: AttributeSources<U, A>,
  user: U,
  options: IssueOptions<A>,
  issue: object,
): Promise<AuthResult<A>> {
  const inherited = options.inherit?.attributes;

  let merged: Record<string, unknown> = {
    ...(inherited as Record<string, unknown> | undefined),
    ...(options.attributes as Record<string, unknown> | undefined),
  };

  for (const hook of sources.hooks.sessionAttributes) {
    const added = await hook({ user, via: options.via, inherited, issue });

    merged = { ...merged, ...added };
  }

  let parsed: A;

  try {
    parsed = sources.schema ? sources.schema.parse(merged) : (merged as A);
  } catch (error) {
    // A hook produced attributes the schema refuses: a bug in the app, never
    // something to mint a half-stamped session for.
    sources.logger.error('Session attributes failed the schema at issue time', {
      userId: user.id,
      error: describeError(error),
    });

    return fail('forbidden', 'invalid_session_attributes');
  }

  try {
    // A copy no hook holds a reference to: a `sessionAttributes` hook that
    // kept what it returned cannot change the session after the checks.
    return ok(structuredClone(parsed));
  } catch (error) {
    // A function, a symbol or another value the structured clone refuses:
    // no store could keep it either.
    sources.logger.error('Session attributes could not be copied at issue time', {
      userId: user.id,
      error: describeError(error),
    });

    return fail('forbidden', 'session_attributes_not_cloneable');
  }
}
