/**
 * The checks the admin calls (`auth.accounts`, `auth.admin`) make on the ids,
 * reasons and actors they write into the store and the audit trail. A value
 * they refuse is a bug in the app's admin route, so it throws
 * `AuthConfigError` instead of answering a result code.
 */
import { AuthConfigError } from './errors';

/** A control character or a lone surrogate: refused in a reason, an actor or a user id. */
const UNWRITABLE = /[\p{Cc}\p{Cs}]/u;

/** The longest user id or actor the admin calls take. */
export const MAX_ADMIN_TEXT_LENGTH = 255;

/**
 * Throws `AuthConfigError` (`<call>: <name> must be text of ...`) unless the
 * value is text of 1 to `max` characters without control characters. An
 * absent value passes when it is not `required`.
 */
export function assertAdminText(
  call: string,
  name: string,
  value: unknown,
  required: boolean,
  max = MAX_ADMIN_TEXT_LENGTH,
): void {
  if (value === undefined && !required) return;

  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > max ||
    UNWRITABLE.test(value)
  )
    throw new AuthConfigError(
      `${call}: ${name} must be text of 1 to ${max} characters without control characters`,
    );
}
