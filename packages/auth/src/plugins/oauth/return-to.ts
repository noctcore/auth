/**
 * The post-login destination: an app-relative path from the configured
 * allowlist, never a URL taken from a query parameter.
 *
 * A candidate goes through the core's return-to check (`http/return-to.ts`)
 * in its paths-only form: one leading `/`, no backslash, control character
 * or surrounding space, at most the core's length limit, parsed with the URL
 * parser, no leading `//` once dot segments are resolved and no encoded
 * slash, backslash, percent sign or control character in the path. Its path
 * must then equal an allowed entry or start with an entry ending in `/`.
 * What passes is returned normalised with the fragment dropped, so the
 * redirect target is always a path on the app's own origin.
 */
import { checkReturnTo } from '../../http/return-to';
import { AuthConfigError } from '../../shared/errors';

/**
 * A base no request can name, for resolving the path alone: the plugin is
 * not told the app's origin, and a path never leaves the origin it is
 * resolved against.
 */
const BASE = 'https://return-to.invalid';
const NO_OTHER_ORIGINS: ReadonlySet<string> = new Set();

const checkedPath = (candidate: unknown) => checkReturnTo(candidate, BASE, NO_OTHER_ORIGINS, true);

/** Refuses an allowlist entry or fallback that is not an app-relative path. */
export function checkAllowedPath(name: string, entry: unknown): void {
  if (checkedPath(entry) === null)
    throw new AuthConfigError(`${name} must be app-relative paths, such as '/settings'`);
}

/** The candidate as a path on the app's origin when the allowlist takes it, or null. */
export function safeReturnPath(candidate: unknown, allowed: readonly string[]): string | null {
  const url = checkedPath(candidate);

  if (url === null) return null;

  const path = url.pathname;

  const listed = allowed.some((entry) =>
    entry.endsWith('/') ? path.startsWith(entry) : path === entry,
  );

  return listed ? `${path}${url.search}` : null;
}
